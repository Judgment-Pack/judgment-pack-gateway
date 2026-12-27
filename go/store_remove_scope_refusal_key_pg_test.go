// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// refusalKeyBed is an instance serving alpha (callerScopeA) and beta
// (callerScopeB), each with a refusal journal, no session opened: each
// journal holds the key the start drew and no entry.
func refusalKeyBed(t *testing.T) (*pgTestDB, *gatewayService, func(scope string) (int, string)) {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	limits := rereadPgLimits(callerScopeA, callerScopeB) + `,"refusalJournal":{}`
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), limits, "alpha", "beta")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	// the journal's own connection, which serve's stop closes
	t.Cleanup(func() { h.g.refusals.store.close() })
	seed := filepath.Join(t.TempDir(), "gateway.seed")
	if err := os.WriteFile(seed, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	connection := writeConnection(t, db.migrator)
	run := func(command, scope string) (int, string) {
		code, _, stderr := runStore(command, "--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
			"--seed", seed, "--scope", scope, "--by", "operator-1", "--timeout", "60")
		return code, stderr
	}
	for _, scope := range []string{callerScopeA, callerScopeB} {
		if r, s := pgJournalRowsOf(t, db, scope); r != 0 || s != 1 {
			t.Fatalf("%s's refusal journal at the start: %d records, %d keys", scope, r, s)
		}
	}
	return db, h.g, func(scope string) (int, string) { return run("remove-scope", scope) }
}

// A recorded scope with no session, whose refusal journal holds its key and
// no entry: the removal takes the key with the scope. A refusal handed off
// to the instance's journal of it afterwards writes nothing -- no record,
// no key -- and the instance, told by the journal's write, tears the scope
// down; beta's journal is untouched.
func TestPostgresRemoveScopeTakesASessionlessScopesRefusalKeyAndItsJournalStops(t *testing.T) {
	db, g, remove := refusalKeyBed(t)
	_, secretsB := pgJournalRowsOf(t, db, callerScopeB)
	torn := make(chan string, 4)
	g.afterStoreRemovedTornDown = func(scope string) {
		select {
		case torn <- scope:
		default:
		}
	}
	if code, stderr := remove(callerScopeA); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	if r, s := pgJournalRowsOf(t, db, callerScopeA); r != 0 || s != 0 {
		t.Fatalf("after the removal: %d records, %d keys of alpha's journal", r, s)
	}
	if g.removals.removedFromStore(callerScopeA) {
		t.Fatal("the instance learned of the removal before any write met it")
	}
	s := g.refusals.scopes[limitScopeKey(callerScopeA)]
	if s == nil {
		t.Fatal("the instance holds no journal of alpha")
	}
	g.refusals.handOff(s, "/seal", refusalNote{reason: "session"}, 404, unitCaller(), nil, time.Now())
	g.refusals.round()
	select {
	case scope := <-torn:
		if scope != callerScopeA {
			t.Fatalf("torn down: %s", scope)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the instance did not tear alpha down once its journal's write met the removal")
	}
	g.refusals.round()
	wantNoRowOf(t, db, callerScopeA)
	if r, s := pgJournalRowsOf(t, db, callerScopeB); s != secretsB || r != 0 {
		t.Fatalf("beta's journal: %d records, %d keys", r, s)
	}
}

// A start's draw of a scope's refusal key racing the removal: the draw
// (refusalPG.key, as the start's journal set-up makes it) waits for the
// journal's lock the removal holds from its sixth step, then finds the
// scope removed and draws nothing, so no key of the scope survives the
// removal.
func TestPostgresRemoveScopeBesideARacingDrawOfTheScopesRefusalKey(t *testing.T) {
	db, g, remove := refusalKeyBed(t)
	kind := g.kind.(*pgKind)
	name := refusalJournalName(limitScopeKey(callerScopeA))
	type drawn struct {
		key []byte
		err error
	}
	got := make(chan drawn, 1)
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step != 7 {
			return nil
		}
		go func() {
			p := newRefusalPG(kind)
			defer p.close()
			k, _, err := p.key(limitScopeKey(callerScopeA), name)
			got <- drawn{k, err}
		}()
		pgWaitForLockWaiter(t, db, "advisory")
		return nil
	})
	if code, stderr := remove(callerScopeA); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	d := <-got
	if faultOf(d.err) != faultScopeRemoved || d.key != nil {
		t.Fatalf("the draw beside the removal: %x %v", d.key, d.err)
	}
	wantNoRowOf(t, db, callerScopeA)
}

// removal, release, start: the scope begins a new refusal journal under a
// new key, its first entry at ordinal 0 with no previous line.
func TestPostgresRemoveScopeThenReleaseBeginsTheScopesRefusalJournalAnew(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	name := refusalJournalName("scope-a")
	pgRefusalJournalsOf(t, b.db, "scope-a")
	old := asOwnerIn(t, b.db, pgNoScope, `SELECT value FROM gateway.secrets WHERE name = $1`, refusalKeyName(name))
	if r, _ := pgJournalRowsOf(t, b.db, "scope-a"); r != 1 || len(old.rows) != 1 {
		t.Fatalf("scope-a's journal before the removal: %d records, %d keys", r, len(old.rows))
	}
	if code, _, stderr := b.remove("scope-a"); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	wantNoRowOf(t, b.db, "scope-a")
	if code, _, stderr := b.releaseScope("scope-a"); code != 0 {
		t.Fatalf("the release: %d %q", code, stderr)
	}
	// the next start's record of the scope, then its journal's set-up
	kind := b.db.open(t, nil)
	if err := kind.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	h := limitsSetup(t, refusalLimits())
	j, err := newRefusalJournals(&refusalJournalConfig{maxBytes: refusalDefaultCap}, map[string]bool{"scope-a": true}, newRefusalPG(kind), h.g.store.signing.key, h.g.provenanceKeys, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.store.close)
	again := j.scopes["scope-a"]
	if again == nil || len(again.secret) != 32 || bytes.Equal(again.secret, old.rows[0][0]) {
		t.Fatalf("the re-created scope's key: %x, was %x", again.secret, old.rows[0][0])
	}
	j.handOff(again, "/seal", refusalNote{reason: "session"}, 404, unitCaller(), nil, time.Now())
	j.round()
	rows := asOwnerIn(t, b.db, pgNoScope, `SELECT ordinal::text, line FROM gateway.journal_records WHERE journal = $1 ORDER BY ordinal`, name)
	if len(rows.rows) != 1 || string(rows.rows[0][0]) != "0" || strings.Contains(string(rows.rows[0][1]), `"previous"`) {
		t.Fatalf("the re-created scope's journal: %q", rows.rows)
	}
}
