package main

// What gateway store rotate carries of the action journal on the PostgreSQL
// kind (store_rotate_actions_pg.go; ADR-0086, decision 8, amended): every
// take, and every scope's first scopes, each under its own scope, byte for
// byte, in the transaction that makes the new registry; a rerun carries what
// a run cut off left out and refuses action rows that are not the old ones;
// and the rotation is refused, nothing written, while a key is pending.

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// pgRotationTables is what a store rotation does with each table of the
// gateway schema, and why: a table a later migration adds fails
// TestAPostgresStoreRotationCarriesTheTakesAndTheFirstScopesOfEveryScope
// until it is decided here.
var pgRotationTables = map[string]string{
	"record_takes":          "carried: every take, so a record taken stays taken (ADR-0085, decision 10; ADR-0086, decision 8)",
	"action_key_index":      "carried: every key's first-scope record, in its scope (ADR-0086, decision 8)",
	"action_entries":        "carried: each delegated subject's first scope, with the first-scope index; a key's reservation is not",
	"scope_identifiers":     "carried: the identifier of each scope whose first scopes are carried, recorded before its rows",
	"scope_rows":            "carried: the row of each identifier carried, made after its record and before any row of its scope (ADR-0095 §1)",
	"scope_removal_holders": "not carried: a holder names an instance live at a removal in the old database (ADR-0095 §7)",
	"action_records":        "not carried: a key's answer, mark and not-dispatched answers stay with its entry in the old database",
	"action_attempts":       "not carried: a key's dispatch claims stay with its entry in the old database",
	"action_abandonments":   "not carried: an abandonment names a key's state in the old database, which the new one does not hold (ADR-0097 §9)",
	"logs":                  "made: the registry, holding the store continuation alone (SPEC.md §3d)",
	"log_records":           "made: the registry's one record, the store continuation (SPEC.md §3d)",
	"key_history":           "made: the key history the continuation names (SPEC.md §3e)",
	"journal_records":       "made: the operator journal's store-continued entry (ADR-0056)",
	"schema_migrations":     "made: the migrations the new database is given",
	"references_recorded":   "made: the mark of the references recorded complete, which the new database's migration sets, the database holding no receipt (ADR-0094 §6)",
	"blobs":                 "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"capture_pins":          "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"documents":             "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"entries":               "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"entry_citations":       "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"limit_rates":           "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"removal_records":       "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"rotated":               "not carried: the mark is the old database's",
	"secrets":               "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"series":                "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"series_holders":        "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"session_labels":        "not carried: a rotation begins an empty store (SPEC.md §3d)",
	"start_lease":           "not carried: a rotation begins an empty store (SPEC.md §3d)",
}

// pgCatalogTables is every table of the gateway schema, from the catalog.
func pgCatalogTables(t *testing.T, db *pgTestDB) []string {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT c.relname::text FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'gateway' AND c.relkind = 'r' ORDER BY 1`)
	return pgNames(rows)
}

// pgActionContent is the action rows db holds, as the owner reads them, in a
// stable order: the takes and the scope identifiers recorded, and for each
// of rows its first-scope records, its delegated subjects' first scopes,
// its reservations, its named records and its dispatch claims.
func pgActionContent(t *testing.T, db *pgTestDB, rows []string) map[string]string {
	t.Helper()
	held := map[string]string{}
	of := func(name, row, query string) {
		r := asOwnerIn(t, db, row, `SELECT pg_catalog.count(*)::int8, coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM `+query, row)
		n, _ := pgInt8(r.rows[0][0])
		held[name] = strconv.FormatInt(n, 10) + " " + string(r.rows[0][1])
	}
	of("record_takes", pgNoScope, `gateway.record_takes t WHERE $1 = $1`)
	of("scope_identifiers", pgNoScope, `gateway.scope_identifiers t WHERE scope = $1`)
	of("scope_rows", pgNoScope, `gateway.scope_rows t WHERE scope = $1`)
	for _, row := range rows {
		of(row+" action_key_index", row, `gateway.action_key_index t WHERE scope = $1`)
		of(row+" subjects", row, `gateway.action_entries t WHERE scope = $1 AND intent IS NULL`)
		of(row+" reservations", row, `gateway.action_entries t WHERE scope = $1 AND intent IS NOT NULL`)
		of(row+" action_records", row, `gateway.action_records t WHERE scope = $1`)
		of(row+" action_attempts", row, `gateway.action_attempts t WHERE scope = $1`)
	}
	return held
}

// carriedOf is what the rotation is to leave in the new database of
// source: the takes, the identifiers and the first scopes, and nothing of a
// key's entry.
func carriedOf(source map[string]string) map[string]string {
	want := map[string]string{}
	for name, held := range source {
		switch {
		case strings.HasSuffix(name, " reservations"), strings.HasSuffix(name, " action_records"), strings.HasSuffix(name, " action_attempts"):
			want[name] = "0 "
		default:
			want[name] = held
		}
	}
	return want
}

func wantContent(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	for name := range want {
		if got[name] != want[name] {
			t.Errorf("%s: %s holds\n%s\nwant\n%s", what, name, got[name], want[name])
		}
	}
}

// A rotation carries every take and every scope's first scopes into the
// new database, each scope's rows under its own scope, byte for byte, with
// the identifier of each scope recorded; a settled key's reservation, its
// named records and its dispatch claims stay in the old database, which the
// carry does not change. In the new database a record taken stays taken,
// and a key's first scope and a delegated subject's refuse another, each
// answered as in the old one. Every table of the schema is carried, made or
// listed with the reason it is not.
func TestAPostgresStoreRotationCarriesTheTakesAndTheFirstScopesOfEveryScope(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "", "", "n")
	b.settledActions(t, "scope-a", "s-a", "a")
	b.settledActions(t, "scope-b", "s-b", "b")
	rows := []string{pgNoScope, pgRowScope("scope-a"), pgRowScope("scope-b")}
	source := pgActionContent(t, b.db, rows)
	if source["record_takes"][:2] != "2 " || source[pgRowScope("scope-a")+" reservations"][:2] != "3 " {
		t.Fatalf("the old database's action rows: %v", source)
	}
	answers := func(space pgActionSpace) []string {
		var out []string
		use := &recordUse{id: recordUseID("platform-a", "tool", "sha256:"+strings.Repeat("a", 64))}
		out = append(out, errText(use.holdUnusedIn(space, nil)))
		for _, scope := range []string{"", "scope-a", "scope-b"} {
			j := conformJournal(t, space, scope)
			held, err := j.keyIndexed(conformFirst("subject-" + map[string]string{"": "n", "scope-a": "a", "scope-b": "b"}[scope]))
			out = append(out, strconv.FormatBool(held)+" "+errText(err),
				errText(j.holdKeyIndex(conformFirst("subject-x"))),
				errText(j.holdSubjectKey(testNamespace("subject", scope), conformScopeOf("root-x"))))
		}
		return out
	}
	before := answers(pgActionSpace{k: b.kind})
	if before[0] != usedRefusal || before[1] != "true " || before[2] != errActionKeyFirstScope.Error() || before[3] != errActionScopeConflict.Error() {
		t.Fatalf("the old database's answers: %q", before)
	}
	b.release(t, b.kind)
	// the old database as one holding receipts from before version 13
	// stands: no mark of the recorded references
	pgUnrecorded(t, b.db)

	target := pgTestDBBeside(t, b.db)
	code, stdout, stderr := rotatePg(t, b.config, target, b.dir)
	if code != 0 || stderr != "store rotate: the new database holds the old one's 2 take(s) of single-use records and 6 first scope(s) of action keys and delegated subjects, of 3 journal(s); no key's entry, attempt or answer is carried\n" {
		t.Fatalf("the rotation: %d %q %q", code, stdout, stderr)
	}
	wantContent(t, "the new database", pgActionContent(t, target, rows), carriedOf(source))
	wantContent(t, "the old database", pgActionContent(t, b.db, rows), source)

	for _, table := range pgCatalogTables(t, target) {
		why, listed := pgRotationTables[table]
		if !listed {
			t.Errorf("gateway.%s is neither carried by a rotation nor listed with the reason it is not", table)
			continue
		}
		if !strings.HasPrefix(why, "not carried") {
			continue
		}
		for _, row := range rows {
			query := `SELECT pg_catalog.count(*)::int8 FROM gateway.` + table
			if slicesContain(pgCatalogScopedTables(t, target), table) {
				query += ` WHERE scope = $1`
			} else {
				query += ` WHERE $1 = $1`
			}
			if n, _ := pgInt8(asOwnerIn(t, target, row, query, row).rows[0][0]); n != 0 {
				t.Errorf("gateway.%s holds %d row(s) of %s in the new database: %s", table, n, row, why)
			}
		}
	}

	// the new database records its references complete, as its migration
	// set it, though the old one does not: no step of a rotation writes a
	// receipt, and nothing of the old one's mark is read (ADR-0094 §6)
	if mark := asOwnerIn(t, target, pgNoScope, `SELECT complete FROM gateway.references_recorded`); len(mark.rows) != 1 {
		t.Fatalf("the new database holds %d mark(s) of the recorded references", len(mark.rows))
	} else if complete, _ := pgBool(mark.rows[0][0]); !complete {
		t.Fatal("the new database does not record its references complete")
	}

	kind := target.open(t, nil)
	if err := kind.recordScopes([]string{"scope-a", "scope-b"}); err != nil {
		t.Fatal(err)
	}
	if after := answers(pgActionSpace{k: kind}); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Fatalf("the new database answers\n%q\nthe old one answered\n%q", after, before)
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func slicesContain(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// A rotation cut off while it carries leaves nothing in the new database,
// not even its migrations,
// and its rerun carries everything; one cut off after its commit, before
// its mark, leaves the continuation and the rows carried, and its rerun
// refuses a row there of other bytes, or one of a scope it records no
// identifier of, changing nothing, and carries again a row lost, so the
// new database ends holding each carried row once, under row security
// forced on the owner as before.
func TestAPostgresStoreRotationCarriesWhatARunCutOffLeftOutAndRefusesOtherActionRows(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "", "", "n")
	b.settledActions(t, "scope-a", "s-a", "a")
	b.release(t, b.kind)
	rows := []string{pgNoScope, pgRowScope("scope-a")}
	source := pgActionContent(t, b.db, rows)
	want := carriedOf(source)
	// scope-b, recorded and holding no first scope, is not recorded there
	want["scope_identifiers"] = "1 (none,scope:scope-a,live,)"
	want["scope_rows"] = "2 (none,none,)\n(none,scope:scope-a,live)"
	target := pgTestDBBeside(t, b.db)

	setHook(t, &rotateCarrying, func() error { return errors.New("cut off while carrying") })
	code, _, stderr := rotatePg(t, b.config, target, b.dir)
	if code != 1 || !strings.Contains(stderr, "cut off while carrying; the store is not rotated") {
		t.Fatalf("the rotation cut off while carrying: %d %q", code, stderr)
	}
	setHook(t, &rotateCarrying, nil)
	// the migration rolled back with the rows: the database holds no schema
	if pgHasSchema(t, target) {
		t.Fatal("a rotation cut off while carrying left the new database migrated")
	}

	setHook(t, &rotateContinued, func() error { return errors.New("cut off before the mark") })
	if code, _, stderr := rotatePg(t, b.config, target, b.dir); code != 1 || !strings.Contains(stderr, "cut off before the mark") {
		t.Fatalf("the rotation cut off before its mark: %d %q", code, stderr)
	}
	setHook(t, &rotateContinued, nil)
	wantContent(t, "the new database cut off before the mark", pgActionContent(t, target, rows), want)

	id := recordUseID("platform-a", "tool", "sha256:"+strings.Repeat("a", 64))
	asOwnerIn(t, target, pgNoScope, `UPDATE gateway.record_takes SET data = pg_catalog.convert_to($2, 'UTF8') WHERE id = $1 RETURNING id`, id, `{"useVersion":"1"}`)
	tampered := pgActionContent(t, target, rows)
	code, _, stderr = rotatePg(t, b.config, target, b.dir)
	if code != 1 || !strings.Contains(stderr, "the new database: it holds action rows that are not the old database's carried ones: gateway.record_takes of none; nothing was changed in it, and the old one is not marked rotated") {
		t.Fatalf("the rerun into a database holding a take of other bytes: %d %q", code, stderr)
	}
	wantContent(t, "the new database after the refused rerun", pgActionContent(t, target, rows), tampered)

	asOwnerIn(t, target, pgNoScope, `DELETE FROM gateway.record_takes WHERE id = $1 RETURNING id`, id)

	// a row of a scope the new database records no identifier of, which no
	// view of a scope it records reads: its key refuses it (schema version
	// 22), and a restore run without the keys' triggers leaves one, as a
	// superuser writes it here
	stray := pgRowScope("scope-stray")
	strayKey := `INSERT INTO gateway.action_key_index (scope, key, record) VALUES ($1, $2, pg_catalog.convert_to($3, 'UTF8'))`
	pgRefusedByScopeRowKey(t, target, "action_key_index", stray, strayKey, stray, strings.Repeat("5", 64), `{"stray":true}`)
	if target.super {
		pgWritePastTheKeys(t, target, strayKey, stray, strings.Repeat("5", 64), `{"stray":true}`)
		code, _, stderr = rotatePg(t, b.config, target, b.dir)
		if code != 1 || !strings.Contains(stderr, "the new database: it holds action rows that are not the old database's carried ones: gateway.action_key_index of scope:scope-stray; nothing was changed in it, and the old one is not marked rotated") {
			t.Fatalf("the rerun into a database holding a row of a scope it does not record: %d %q", code, stderr)
		}
		asOwnerIn(t, target, stray, `DELETE FROM gateway.action_key_index WHERE scope = $1 RETURNING key`, stray)
	}

	code, stdout, stderr := rotatePg(t, b.config, target, b.dir)
	if code != 0 || !strings.Contains(stderr, "the new database holds the old one's 1 take(s)") {
		t.Fatalf("the rerun: %d %q %q", code, stdout, stderr)
	}
	wantContent(t, "the new database after the rerun", pgActionContent(t, target, rows), want)
	wantContent(t, "the old database", pgActionContent(t, b.db, rows), source)
	forced := asOwnerIn(t, target, pgNoScope, `SELECT c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'gateway' AND c.relname::text LIKE $1 AND c.relrowsecurity AND c.relforcerowsecurity`, "action\\_%")
	if got := pgNames(forced); strings.Join(got, ",") != "action_abandonments,action_attempts,action_entries,action_key_index,action_records" {
		t.Fatalf("row security forced on the owner, after the reruns, on %v", got)
	}
}

// pgStoreContent is every row db holds, as the owner reads them, in a
// stable order, by table and, for a table with a scope column, by each of
// rows, but for the tables named in except: what "unchanged" and "empty"
// are held to, a table a later migration adds among them.
func pgStoreContent(t *testing.T, db *pgTestDB, rows []string, except ...string) map[string]string {
	t.Helper()
	held := map[string]string{}
	scoped := pgCatalogScopedTables(t, db)
	for _, table := range pgCatalogTables(t, db) {
		if slicesContain(except, table) {
			continue
		}
		of := func(name, row, where string) {
			r := asOwnerIn(t, db, row, `SELECT pg_catalog.count(*)::int8, coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.`+table+` t WHERE `+where, row)
			n, _ := pgInt8(r.rows[0][0])
			held[name] = strconv.FormatInt(n, 10) + " " + string(r.rows[0][1])
		}
		if !slicesContain(scoped, table) {
			of(table, pgNoScope, `$1 = $1`)
			continue
		}
		for _, row := range rows {
			of(row+" "+table, row, `scope = $1`)
		}
	}
	return held
}

// A rotation is refused while a key of the old database is pending -- here
// one an instance ended after its dispatch, before its answer -- naming the
// key and its journal: nothing is sealed or written in the old database and
// the new one is not migrated. Once the key is retried on the old database,
// which reads it back, the rotation carries the takes and the first scopes.
// After it, a key's retry cites the receipts of the database rotated from,
// which the new store does not hold: it is refused at its citations, before
// its key is read, and nothing is sent again.
func TestAPostgresStoreRotationIsRefusedWhileAKeyIsPendingAndCarriesOnceItIsReadBack(t *testing.T) {
	s := newPgActStore(t, "")
	g, _, down := s.up(t, "", nil)
	s.prepare(t, g)
	answered, crashed := strings.Repeat("1", 64), strings.Repeat("2", 64)
	if _, err := s.act(g, "act-1", answered); err != nil {
		t.Fatal(err)
	}
	s.crash(t, g, "crashed", crashed)
	down()
	rows := []string{pgNoScope}
	before := pgStoreContent(t, s.db, rows, "start_lease")
	target := pgTestDBBeside(t, s.db)
	code, stdout, stderr := rotatePg(t, s.seed, target, s.dir)
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "store rotate: action ") ||
		!strings.Contains(stderr, " is pending in the action journal of no scope identifier: it was dispatched without an answer, or its dispatch record does not read; settle it before the store is rotated\n") ||
		!strings.HasSuffix(stderr, "store rotate: "+storeRotateActionsPending+"\n") || strings.Count(stderr, "\n") != 2 {
		t.Fatalf("the rotation with a key pending: %d %q %q", code, stdout, stderr)
	}
	// the new database is as it was made: no schema, so no row of a store
	if pgHasSchema(t, target) {
		t.Fatal("a rotation refused for a key pending migrated the new database")
	}
	if after := pgStoreContent(t, s.db, rows, "start_lease"); !maps2Equal(after, before) {
		t.Fatalf("a rotation refused for a key pending changed the old database:\nbefore %v\nafter  %v", before, after)
	}

	g, _, down = s.up(t, "", nil)
	out, err := s.act(g, "crashed", crashed)
	if err != nil {
		t.Fatalf("the read-back: %v", err)
	}
	if _, read := out["reconciliation"].(map[string]any); !read {
		t.Fatalf("the key was not read back: %v", out)
	}
	wantSent(t, s.root, crashed, 1)
	down()

	source := pgActionContent(t, s.db, rows)
	if code, stdout, stderr := rotatePg(t, s.seed, target, s.dir); code != 0 {
		t.Fatalf("the rotation once the key was read back: %d %q %q", code, stdout, stderr)
	}
	wantContent(t, "the new database", pgActionContent(t, target, rows), carriedOf(source))

	dir := tempDirAt(t, 0o700)
	_, cfg := instancesPgConfig(t, target, dir, "engine.json", false)
	if err := os.WriteFile(filepath.Join(dir, "decisions", "decision.json"), []byte(readFile(t, filepath.Join(s.dir, "decisions", "decision.json"))), 0o600); err != nil {
		t.Fatal(err)
	}
	next := &pgActStore{rkStore: &rkStore{db: target, dir: dir, cfgs: map[string]engineConfig{"": cfg}, sources: s.sources}, root: s.root, c: s.c}
	g, _, _ = next.up(t, "", nil)
	for session, key := range map[string]string{"act-1": answered, "crashed": crashed} {
		_, err := next.act(g, session, key)
		if err == nil || err.Error() != "cites: citation read/0 does not resolve in this engine's store: no such session" {
			t.Fatalf("the retry of %s after the rotation: %v", session, err)
		}
		wantSent(t, s.root, key, 1)
	}
}

// A key answered uncertain, with no read-back in the store that resolves
// it, is pending too: the rotation is refused, naming that key and its
// scope's journal alone, while the journals of no scope and of another
// scope hold settled keys only; nothing is sealed or written.
func TestAPostgresStoreRotationIsRefusedWhileAnUncertainKeyOfOneScopeIsUnresolved(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "", "", "n")
	b.settledActions(t, "scope-a", "s-a", "a")
	b.settledActions(t, "scope-b", "s-b", "b")
	uncertain := conformEntry(t, conformJournal(t, pgActionSpace{k: b.kind}, "scope-b"), conformOtherKey)
	if err := uncertain.claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("e", 64)
	if err := uncertain.recordAnswer("s-b", map[string]any{"receipt": map[string]any{"sessionId": "s-b", "callIndex": 0, "signature": key,
		"action": map[string]any{"delivery": map[string]any{"key": key, "outcome": "uncertain"}}}}); err != nil {
		t.Fatal(err)
	}
	b.release(t, b.kind)
	rows := []string{pgNoScope, pgRowScope("scope-a"), pgRowScope("scope-b")}
	before := pgStoreContent(t, b.db, rows, "start_lease")
	target := pgTestDBBeside(t, b.db)
	code, stdout, stderr := rotatePg(t, b.config, target, b.dir)
	want := "store rotate: action key " + key + " is pending in the action journal of scope identifier scope-b: it is uncertain, and no read-back in the store resolves it; settle it before the store is rotated\n" +
		"store rotate: " + storeRotateActionsPending + "\n"
	if code != 1 || stdout != "" || stderr != want {
		t.Fatalf("the rotation with an uncertain key: %d %q %q", code, stdout, stderr)
	}
	if pgHasSchema(t, target) {
		t.Fatal("a rotation refused for a key pending migrated the new database")
	}
	if after := pgStoreContent(t, b.db, rows, "start_lease"); !maps2Equal(after, before) {
		t.Fatalf("a rotation refused for a key pending changed the old database:\nbefore %v\nafter  %v", before, after)
	}
}

// The rerun of a rotation cut off before its mark holds the old database's
// journals to the same check before anything else: a key an instance on the
// old database left pending after the cut-off refuses the rerun, naming it,
// and nothing is sealed or written in the old database, which is not marked
// rotated, or changed in the new one, which holds the continuation alone.
func TestAPostgresStoreRotationRerunIsRefusedWhileAKeyIsPending(t *testing.T) {
	s := newPgActStore(t, "")
	g, _, down := s.up(t, "", nil)
	s.prepare(t, g)
	if _, err := s.act(g, "act-1", strings.Repeat("1", 64)); err != nil {
		t.Fatal(err)
	}
	down()
	target := pgTestDBBeside(t, s.db)
	setHook(t, &rotateContinued, func() error { return errors.New("cut off before the mark") })
	if code, _, stderr := rotatePg(t, s.seed, target, s.dir); code != 1 || !strings.Contains(stderr, "cut off before the mark") {
		t.Fatalf("the rotation cut off before its mark: %d %q", code, stderr)
	}
	setHook(t, &rotateContinued, nil)

	g, _, down = s.up(t, "", nil)
	crashed := strings.Repeat("2", 64)
	s.crash(t, g, "crashed", crashed)
	down()
	rows := []string{pgNoScope}
	old, made := pgStoreContent(t, s.db, rows, "start_lease"), pgStoreContent(t, target, rows, "start_lease")
	code, stdout, stderr := rotatePg(t, s.seed, target, s.dir)
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "store rotate: action entry ") ||
		!strings.Contains(stderr, " is pending in the action journal of no scope identifier: it was dispatched without an answer, or its dispatch record does not read; settle it before the store is rotated\n") ||
		!strings.HasSuffix(stderr, "store rotate: "+storeRotateActionsPending+"\n") || strings.Count(stderr, "\n") != 2 {
		t.Fatalf("the rerun with a key pending: %d %q %q", code, stdout, stderr)
	}
	if after := pgStoreContent(t, s.db, rows, "start_lease"); !maps2Equal(after, old) {
		t.Fatalf("a rerun refused for a key pending changed the old database:\nbefore %v\nafter  %v", old, after)
	}
	if after := pgStoreContent(t, target, rows, "start_lease"); !maps2Equal(after, made) {
		t.Fatalf("a rerun refused for a key pending changed the new database:\nbefore %v\nafter  %v", made, after)
	}
	wantSent(t, s.root, crashed, 1)
}
