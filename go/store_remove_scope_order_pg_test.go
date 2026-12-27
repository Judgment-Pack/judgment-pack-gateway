package main

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

// The order of gateway store remove-scope (ADR-0095 §3), step by step:
// what a run cut off at each step leaves, the runs again where the store
// changed under it, and the mark decided after the holds.

// withRemovalStep sets the removal's step hook for the test.
func withRemovalStep(t *testing.T, fn func(step int, c *pgConn) error) {
	t.Helper()
	removalStep = fn
	t.Cleanup(func() { removalStep = nil })
}

// pgWholeStore is every row of every table of the gateway schema but the
// start lease's, whose renewals move it, read as the owner under no scope
// and under each of rows, in a stable order: what "nothing changed" is held
// to.
func pgWholeStore(t *testing.T, db *pgTestDB, rows ...string) map[string]string {
	t.Helper()
	tables := asOwnerIn(t, db, pgNoScope, `SELECT c.relname::text FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'gateway' AND c.relkind = 'r' AND c.relname <> 'start_lease' ORDER BY 1`)
	held := map[string]string{}
	for _, setting := range append([]string{pgNoScope}, rows...) {
		for _, r := range tables.rows {
			table := string(r[0])
			got := asOwnerIn(t, db, setting, `SELECT coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.`+table+` t`)
			held[table+" under "+setting] = string(got.rows[0][0])
		}
	}
	return held
}

// wantStoreAsBefore fails the test where a table differs from before.
func wantStoreAsBefore(t *testing.T, what string, before, now map[string]string) {
	t.Helper()
	for k, v := range before {
		if now[k] != v {
			t.Fatalf("%s: %s changed:\nbefore %q\nnow    %q", what, k, v, now[k])
		}
	}
}

// pgIdentifierState is the state of scope's identifier record, "" where
// there is none.
func pgIdentifierState(t *testing.T, db *pgTestDB, scope string) string {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT state FROM gateway.scope_identifiers WHERE identifier = $1`, pgRowScope(scope))
	if len(rows.rows) == 0 {
		return ""
	}
	return string(rows.rows[0][0])
}

// A run of the removal whose connection drops after any step of its order
// -- the migration's lock and the reads (1), the scope's key and row (2),
// its sessions (3), the counts and the action journal (4), the rows (5),
// the refusal journal (6), the records (7), the registry under the log's
// lock and the operator journal's entry (8), the instances (9), the
// scope's row (10) -- leaves every table of the store as it was: the run
// is one transaction, rolled back whole by the server, its locks with it.
// The command says nothing was removed, and a run after it completes.
func TestPostgresRemoveScopeCutOffAtEachStepLeavesTheStoreAndRunsAgain(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	rowA, rowB := pgRowScope("scope-a"), pgRowScope("scope-b")
	before := pgWholeStore(t, b.db, rowA, rowB)
	contentB := pgScopeContent(t, b.db, rowB)
	for kill := 1; kill <= 10; kill++ {
		reached := 0
		withRemovalStep(t, func(step int, c *pgConn) error {
			reached = step
			if step == kill {
				c.conn.Close()
			}
			return nil
		})
		code, stdout, stderr := b.remove("scope-a")
		if code == 0 || reached != kill || stdout != "" || !strings.Contains(stderr, "nothing was removed") {
			t.Fatalf("cut off after step %d (reached %d): %d %q %q", kill, reached, code, stdout, stderr)
		}
		wantStoreAsBefore(t, fmt.Sprintf("cut off after step %d", kill), before, pgWholeStore(t, b.db, rowA, rowB))
	}
	removalStep = nil
	code, _, stderr := b.remove("scope-a")
	if code != 0 || pgIdentifierState(t, b.db, "scope-a") != "removed" {
		t.Fatalf("the run after: %d %q", code, stderr)
	}
	if content := pgScopeContent(t, b.db, rowA); strings.Join(mapValues(content), "") != strings.Repeat("0 ", len(content)) {
		t.Fatalf("rows of the scope remain: %v", content)
	}
	if got := pgScopeContent(t, b.db, rowB); fmt.Sprint(got) != fmt.Sprint(contentB) {
		t.Fatalf("the other scope's rows changed:\n%v\n%v", contentB, got)
	}
}

// mapValues is m's values in its keys' order.
func mapValues(m map[string]string) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

// Whether the call marks the identifier is decided after the scope's key
// and row are held (ADR-0095 §17, item 4): an identifier a start records
// after the call's first reads, before its key, is held and marked; and an
// identifier recorded live whose row is not there -- recorded as the row
// was read for the hold -- is never taken for one not recorded: the run
// goes again, and after three the call removes nothing.
func TestPostgresRemoveScopeDecidesItsMarkAfterItsHolds(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step == 1 {
			// a start's record, between the call's first reads and its key
			return b.db.open(t, nil).recordScopes([]string{"scope-c"})
		}
		return nil
	})
	code, _, stderr := b.remove("scope-c")
	if code != 0 || pgIdentifierState(t, b.db, "scope-c") != "removed" ||
		!strings.Contains(stderr, "the scope identifier was recorded and held no row; its record is marked removed, and nothing else was") {
		t.Fatalf("an identifier recorded before the key: %d %q %q", code, stderr, pgIdentifierState(t, b.db, "scope-c"))
	}

	if err := b.db.open(t, nil).recordScopes([]string{"scope-d"}); err != nil {
		t.Fatal(err)
	}
	asOwnerIn(t, b.db, pgNoScope, `DELETE FROM gateway.scope_rows WHERE "row" = $1`, pgRowScope("scope-d"))
	runs := 0
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step == 1 {
			runs++
		}
		return nil
	})
	before := pgWholeStore(t, b.db)
	code, _, stderr = b.remove("scope-d")
	if code == 0 || runs != removalRuns || !strings.Contains(stderr, "changed in each of three runs; nothing was removed; run it again") {
		t.Fatalf("an identifier live without its row: %d runs, %d %q", runs, code, stderr)
	}
	wantStoreAsBefore(t, "an identifier live without its row", before, pgWholeStore(t, b.db))
	if pgIdentifierState(t, b.db, "scope-d") != "live" {
		t.Fatal("the identifier is no longer live")
	}
}

// A change the run meets -- an entry of the operator journal inserted as
// it ran, a deadlock the database found -- runs it again from the start,
// nothing of the run kept; a change in each of three runs removes nothing,
// and says to run it again.
func TestPostgresRemoveScopeRunsAgainOnAChangeAndStopsAfterThree(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	rowA, rowB := pgRowScope("scope-a"), pgRowScope("scope-b")
	before := pgWholeStore(t, b.db, rowA, rowB)
	var runs atomic.Int32
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step == 1 {
			runs.Add(1)
		}
		if step == 4 {
			return fmt.Errorf("%w: a test's change", errRemovalChanged)
		}
		return nil
	})
	code, stdout, stderr := b.remove("scope-a")
	if code == 0 || runs.Load() != removalRuns || stdout != "" ||
		stderr != "store remove-scope: the registry or the operator journal changed in each of three runs; nothing was removed; run it again\n" {
		t.Fatalf("three runs changed: %d runs, %d %q %q", runs.Load(), code, stdout, stderr)
	}
	wantStoreAsBefore(t, "three runs changed", before, pgWholeStore(t, b.db, rowA, rowB))

	for _, change := range []struct {
		step int
		err  error
	}{
		{8, fmt.Errorf("%w: an entry another writer inserted", errJournalChanged)},
		{5, &pgError{code: pgDeadlock}},
		{7, errors.Join(errRemovalChanged, io.EOF)},
	} {
		runs.Store(0)
		once := false
		withRemovalStep(t, func(step int, _ *pgConn) error {
			if step == 1 {
				runs.Add(1)
			}
			if step == change.step && !once {
				once = true
				return change.err
			}
			return nil
		})
		scope := map[int]string{8: "scope-a", 5: "scope-b", 7: "scope-c"}[change.step]
		if scope == "scope-c" {
			if err := b.db.open(t, nil).recordScopes([]string{"scope-c"}); err != nil {
				t.Fatal(err)
			}
		}
		code, _, stderr := b.remove(scope)
		if code != 0 || runs.Load() != 2 || pgIdentifierState(t, b.db, scope) != "removed" {
			t.Fatalf("a change at step %d: %d runs, %d %q", change.step, runs.Load(), code, stderr)
		}
	}
}
