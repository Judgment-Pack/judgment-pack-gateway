package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// pgCatalogScopedTables is every table of the gateway schema with a scope column,
// read from the catalog: a table a later migration adds is among them.
func pgCatalogScopedTables(t *testing.T, db *pgTestDB) []string {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT c.relname::text FROM pg_catalog.pg_attribute a
		JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'gateway' AND c.relkind = 'r' AND a.attname = 'scope' AND a.attnum > 0 AND NOT a.attisdropped
		ORDER BY 1`)
	var tables []string
	for _, r := range rows.rows {
		tables = append(tables, string(r[0]))
	}
	return tables
}

// pgScopeContent is, for each table with a scope column, its rows of the
// scope row names, read as the owner with gateway.scope set to row, in a
// stable order: what "byte-identical" is held to.
func pgScopeContent(t *testing.T, db *pgTestDB, row string) map[string]string {
	t.Helper()
	held := map[string]string{}
	for _, table := range pgCatalogScopedTables(t, db) {
		rows := asOwnerIn(t, db, row, `SELECT pg_catalog.count(*)::int8, coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.`+table+` t WHERE scope = $1`, row)
		n, ok := pgInt8(rows.rows[0][0])
		if !ok {
			t.Fatalf("%s did not count", table)
		}
		held[table] = strconv.FormatInt(n, 10) + " " + string(rows.rows[0][1])
	}
	// the scope's refusal journal, rows of no scope: its records, its key
	// and its forwarding cursor
	if row != pgNoScope {
		name := refusalJournalName(scopeOfRow(row))
		for what, q := range map[string]string{
			"refusal journal_records": `SELECT pg_catalog.count(*)::int8, coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.journal_records t WHERE journal = $1`,
			"refusal secrets":         `SELECT pg_catalog.count(*)::int8, coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.secrets t WHERE name = '` + refusalKeyName(name) + `' AND $1 <> ''`,
			"refusal documents":       `SELECT pg_catalog.count(*)::int8, coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.documents t WHERE scope = 'none' AND name = '` + pgForwardingCursorName(name) + `' AND $1 <> ''`,
		} {
			rows := asOwnerIn(t, db, pgNoScope, q, name)
			n, ok := pgInt8(rows.rows[0][0])
			if !ok {
				t.Fatalf("%s did not count", what)
			}
			held[what] = strconv.FormatInt(n, 10) + " " + string(rows.rows[0][1])
		}
	}
	return held
}

// pgActionBed is a database a gateway served, scope-a and scope-b recorded,
// each holding a session; then stopped, with a kind holding a row of the
// start lease that writes action rows through the contract.
type pgActionBed struct {
	db     *pgTestDB
	kind   *pgKind
	remove func(scope string) (int, string, string)
	// releaseScope runs gateway store release-scope, as remove runs
	// remove-scope
	releaseScope func(scope string) (int, string, string)
	dir, config  string // the gateway's configuration, and its directory
}

// release ends k's row of the start lease by the database's clock, as a
// stopped instance's ends, so the removal is not refused for it.
func (b *pgActionBed) release(t *testing.T, k *pgKind) {
	t.Helper()
	if rows := asOwnerIn(t, b.db, pgNoScope, `UPDATE gateway.start_lease SET expires = pg_catalog.clock_timestamp() WHERE holder = $1 RETURNING holder`, k.fence); len(rows.rows) != 1 {
		t.Fatalf("the kind's row of the start lease was not ended: %v", rows.rows)
	}
}

func newPgActionBed(t *testing.T) *pgActionBed {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	t.Setenv(envSourceHelper, "1")
	helper := sourceSpec{argv: []string{os.Args[0]}, env: helperEnv}
	scoped := func(scope string) sourceSpec { s := helper; s.scope = scope; return s }
	sources := map[string]sourceSpec{"screening-a": scoped("scope-a"), "screening-b": scoped("scope-b"), "plain": helper}
	_, started, server := scopedServiceStart(t, db, dir, sources)
	for _, body := range []string{
		`{"session":"s-a","source":"screening-a","scope":"scope-a","arguments":{"q":"acme"}}`,
		`{"session":"s-b","source":"screening-b","scope":"scope-b","arguments":{"q":"acme"}}`,
	} {
		if code, got := post(t, server, "/acquire", body); code != http.StatusOK {
			t.Fatalf("%s: %d %v", body, code, got)
		}
	}
	var said bytes.Buffer
	started.stop(&said)
	server.Close()
	kind, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	// the identifiers are recorded already; the kind's views write them
	// once it read so
	if err := kind.recordScopes([]string{"scope-a", "scope-b"}); err != nil {
		t.Fatal(err)
	}
	connection := writeConnection(t, db.migrator)
	seed := filepath.Join(dir, "gateway.seed")
	return &pgActionBed{db: db, kind: kind, dir: dir, config: filepath.Join(dir, "engine.json"),
		remove: func(scope string) (int, string, string) {
			return runStoreRemoveScope("--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
				"--seed", seed, "--scope", scope, "--by", "operator-1", "--timeout", "60")
		},
		releaseScope: func(scope string) (int, string, string) {
			return runStoreReleaseScope("--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
				"--seed", seed, "--scope", scope, "--by", "operator-1", "--timeout", "60")
		},
	}
}

// testNamespace is a journal name for what in scope: 64 lowercase hex.
func testNamespace(what, scope string) string {
	sum := sha256.Sum256([]byte(what + " " + scope))
	return hex.EncodeToString(sum[:])
}

// settledActions writes, in the scope's journal, a row of every action
// table that holds none pending: a key closed before its dispatch, a key
// whose dispatch was answered not dispatched, and a key answered with a
// response citing session, whose dispatch took a single-use record, where
// session is not ""; its first scope, and a delegated subject's.
func (b *pgActionBed) settledActions(t *testing.T, scope, session, salt string) {
	t.Helper()
	space := pgActionSpace{k: b.kind}
	j := conformJournal(t, space, scope)
	closed := conformEntry(t, j, testNamespace("closed", scope))
	if err := closed.closeDispatch(1); err != nil {
		t.Fatal(err)
	}
	released := conformEntry(t, j, testNamespace("released", scope))
	if err := released.claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if err := released.releaseDispatch(1, "the write program was never started"); err != nil {
		t.Fatal(err)
	}
	if session != "" {
		key := strings.Repeat(salt, 64)
		answered := conformEntry(t, j, testNamespace("answered", scope))
		use := &recordUse{id: recordUseID("platform-"+salt, "tool", "sha256:"+key), record: "sha256:" + key, platform: "platform-" + salt, tool: "tool"}
		if err := answered.claimDispatchTaking(1, nil, "", use); err != nil {
			t.Fatal(err)
		}
		if err := answered.recordAnswer(session, map[string]any{"receipt": map[string]any{"sessionId": session, "callIndex": 0, "signature": key,
			"action": map[string]any{"delivery": map[string]any{"key": key, "outcome": "response"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	first := conformFirst("subject-" + salt)
	if err := j.holdKeyIndex(first); err != nil {
		t.Fatal(err)
	}
	if err := j.holdSubjectKey(testNamespace("subject", scope), conformScopeOf("root-"+salt)); err != nil {
		t.Fatal(err)
	}
}

// The removal of a scope identifier on this kind takes every row of its
// action journal with its sessions, in the one transaction, and leaves every
// row of another scope as it was, byte for byte, and the takes of
// single-use records, which carry no scope (ADR-0086, slice 5): every table
// of the schema with a scope column holds no row of the removed scope, so
// a table a later migration adds is held to the same.
func TestPostgresRemoveScopeRemovesTheScopesActionRows(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "scope-a", "s-a", "a")
	b.settledActions(t, "scope-b", "s-b", "b")
	// a session refused after its admission leaves an empty series, and a
	// label its minted-id record (ADR-0086, slice 4); both are scope-a's
	view, err := b.kind.inScope("scope-a")
	if err != nil {
		t.Fatal(err)
	}
	minted, err := mintSessionID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := view.receipts().makeSeries(minted); err != nil {
		t.Fatal(err)
	}
	if _, err := (pgLabels{k: b.kind}).recordLabel("scope-a", "label-a", minted); err != nil {
		t.Fatal(err)
	}
	b.release(t, b.kind)

	tables := pgCatalogScopedTables(t, b.db)
	for _, want := range []string{"action_attempts", "action_entries", "action_key_index", "action_records", "entries", "series", "session_labels"} {
		if !slices.Contains(tables, want) {
			t.Fatalf("the catalog lists %v, without %s", tables, want)
		}
	}
	a, other := pgRowScope("scope-a"), pgRowScope("scope-b")
	for _, table := range []string{"action_attempts", "action_entries", "action_key_index", "action_records", "series", "session_labels"} {
		if got := pgScopeContent(t, b.db, a)[table]; strings.HasPrefix(got, "0 ") {
			t.Fatalf("scope-a holds no row of %s before the removal", table)
		}
	}
	otherBefore := pgScopeContent(t, b.db, other)
	takes := asOwnerIn(t, b.db, pgNoScope, `SELECT coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.record_takes t`)

	code, stdout, stderr := b.remove("scope-a")
	if code != 0 || !strings.Contains(stderr, "store remove-scope: removed the scope identifier's action journal\n") ||
		!strings.Contains(stderr, "store remove-scope: removed 2 session(s), 0 sealed, holding 1 receipt(s)") {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	if !strings.Contains(stdout, `"kind":"scope-removal"`) || !strings.Contains(stdout, `"openSessions":2`) {
		t.Fatalf("the record: %q", stdout)
	}
	for table, held := range pgScopeContent(t, b.db, a) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}
	if after := pgScopeContent(t, b.db, other); !maps2Equal(after, otherBefore) {
		t.Fatalf("scope-b's rows changed:\nbefore %v\nafter  %v", otherBefore, after)
	}
	if again := asOwnerIn(t, b.db, pgNoScope, `SELECT coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.record_takes t`); string(again.rows[0][0]) != string(takes.rows[0][0]) || len(takes.rows[0][0]) == 0 {
		t.Fatalf("the takes changed: %q, before %q", again.rows[0][0], takes.rows[0][0])
	}
	// a second run finds the mark, and changes nothing
	if code, stdout, stderr := b.remove("scope-a"); code != 0 || stdout != "" || stderr != pgSecondRemoval(t, b.db, "scope-a") {
		t.Fatalf("a second run: %d %q %q", code, stdout, stderr)
	}
}

func maps2Equal(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// The removal is refused, naming each key, while a key of the scope's
// journal is pending -- a dispatch claim with no answer, or an answer
// uncertain that no read-back in the store resolves -- and nothing is
// removed; once none is, a removal cut off before its commit rolls back
// whole, and a second run removes every row. A scope that holds an action
// journal and no session loses its journal and its record.
func TestPostgresRemoveScopeRefusesAPendingKeyAndResumes(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "scope-a", "s-a", "a")
	space := pgActionSpace{k: b.kind}
	j := conformJournal(t, space, "scope-a")
	begun := conformEntry(t, j, conformKey)
	if err := begun.claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	uncertain := conformEntry(t, j, conformOtherKey)
	if err := uncertain.claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("e", 64)
	if err := uncertain.recordAnswer("s-a", map[string]any{"receipt": map[string]any{"sessionId": "s-a", "callIndex": 0, "signature": key,
		"action": map[string]any{"delivery": map[string]any{"key": key, "outcome": "uncertain"}}}}); err != nil {
		t.Fatal(err)
	}
	// a scope recorded with no session, holding a journal: removed alone
	// below
	if err := b.kind.recordScopes([]string{"scope-d"}); err != nil {
		t.Fatal(err)
	}
	b.settledActions(t, "scope-d", "", "d")
	// and one holding a journal whose record is not there: removed alone,
	// said so
	if err := b.kind.recordScopes([]string{"scope-e"}); err != nil {
		t.Fatal(err)
	}
	b.settledActions(t, "scope-e", "", "e")
	b.release(t, b.kind)
	// its record taken away past the keys, as a restore run without the
	// keys' triggers leaves it: from schema version 22 the scope's rows
	// hold its row of gateway.scope_rows, and that row its record
	unrecordedJournal := b.db.super
	if unrecordedJournal {
		pgWritePastTheKeys(t, b.db, `WITH r AS (DELETE FROM gateway.scope_rows WHERE "row" = $1) DELETE FROM gateway.scope_identifiers WHERE identifier = $1`, pgRowScope("scope-e"))
	}

	a := pgRowScope("scope-a")
	before := pgScopeContent(t, b.db, a)
	code, stdout, stderr := b.remove("scope-a")
	// the first scope settledActions held names the entry by its key
	wantRefused := "store remove-scope: action key conformance-key is pending in the scope identifier's action journal: it was dispatched without an answer, or its dispatch record does not read; settle it before the scope identifier is removed\n" +
		"store remove-scope: action key " + key + " is pending in the scope identifier's action journal: it is uncertain, and no read-back in the store resolves it; settle it before the scope identifier is removed\n" +
		"store remove-scope: nothing was removed\n"
	if code != 1 || stdout != "" || stderr != wantRefused {
		t.Fatalf("a removal with keys pending: %d %q %q", code, stdout, stderr)
	}
	if after := pgScopeContent(t, b.db, a); !maps2Equal(after, before) {
		t.Fatalf("a refused removal changed the scope's rows:\nbefore %v\nafter  %v", before, after)
	}
	if rows := asOwnerIn(t, b.db, pgNoScope, `SELECT count(*)::text FROM gateway.scope_identifiers WHERE identifier = $1`, a); string(rows.rows[0][0]) != "1" {
		t.Fatal("a refused removal removed the scope identifier's record")
	}

	// the keys settled: the dispatch answered not dispatched by another
	// instance, and the uncertain answer's journal entry -- standing in for
	// one a read-back resolved -- removed by hand, as the owner
	again, _ := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	if err := again.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	settle, err := conformJournal(t, pgActionSpace{k: again}, "scope-a").openEntry(conformKey, conformIdentity, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(settle.close)
	if err := settle.releaseDispatch(1, "the write program was never started"); err != nil {
		t.Fatal(err)
	}
	b.release(t, again)
	asOwnerIn(t, b.db, a, `DELETE FROM gateway.action_records WHERE scope = $1 AND entry = $2`, a, conformOtherKey)
	asOwnerIn(t, b.db, a, `DELETE FROM gateway.action_attempts WHERE scope = $1 AND namespace = $2`, a, conformOtherKey)
	asOwnerIn(t, b.db, a, `DELETE FROM gateway.action_entries WHERE scope = $1 AND name = $2`, a, conformOtherKey)

	before = pgScopeContent(t, b.db, a)
	journalCutOff = func() error { return errors.New("the removal was cut off") }
	t.Cleanup(func() { journalCutOff = nil })
	if code, stdout, stderr := b.remove("scope-a"); code != 1 || stdout != "" || !strings.HasSuffix(stderr, "the removal was cut off; nothing was removed\n") {
		t.Fatalf("a removal cut off: %d %q %q", code, stdout, stderr)
	}
	if after := pgScopeContent(t, b.db, a); !maps2Equal(after, before) {
		t.Fatalf("a removal cut off changed the scope's rows:\nbefore %v\nafter  %v", before, after)
	}
	journalCutOff = nil
	if code, stdout, stderr := b.remove("scope-a"); code != 0 || !strings.Contains(stderr, "removed the scope identifier's action journal") || !strings.Contains(stdout, `"kind":"scope-removal"`) {
		t.Fatalf("the second run: %d %q %q", code, stdout, stderr)
	}
	for table, held := range pgScopeContent(t, b.db, a) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}

	// a scope holding an action journal and no session
	d := pgRowScope("scope-d")
	code, stdout, stderr = b.remove("scope-d")
	if code != 0 || stdout != "" || stderr != "store remove-scope: removed the scope identifier's action journal\n"+
		"store remove-scope: no session of the scope identifier is in the store; its record is marked removed beside its action journal\n" {
		t.Fatalf("a journal alone: %d %q %q", code, stdout, stderr)
	}
	for table, held := range pgScopeContent(t, b.db, d) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}
	// its record stays, marked removed (ADR-0095 §3)
	if rows := asOwnerIn(t, b.db, pgNoScope, `SELECT state FROM gateway.scope_identifiers WHERE identifier = $1`, d); len(rows.rows) != 1 || string(rows.rows[0][0]) != "removed" {
		t.Fatalf("the scope identifier's record: %v", rows.rows)
	}
	// and its row of the scope rows, which went first (ADR-0095 §17)
	if rows := asOwnerIn(t, b.db, pgNoScope, `SELECT count(*)::text FROM gateway.scope_rows WHERE "row" = $1`, d); string(rows.rows[0][0]) != "0" {
		t.Fatal("the scope identifier's row of the scope rows stayed")
	}

	if !unrecordedJournal {
		return
	}
	e := pgRowScope("scope-e")
	code, stdout, stderr = b.remove("scope-e")
	if code != 0 || stdout != "" || stderr != "store remove-scope: removed the scope identifier's action journal\n"+
		"store remove-scope: no session of the scope identifier is in the store, and no record of it; its action journal is removed, and nothing else was\n" {
		t.Fatalf("a journal alone, with no record of its scope identifier: %d %q %q", code, stdout, stderr)
	}
	for table, held := range pgScopeContent(t, b.db, e) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}
}
