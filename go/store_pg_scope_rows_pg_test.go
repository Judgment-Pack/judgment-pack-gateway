package main

// Schema version 22 (ADR-0095 §1 and §7): every row of a scope is held by a
// row of its scope, gateway.scope_rows, which exists for an identifier only
// while its record is live; the record carries a mark the run-time login
// cannot write.

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// pgRecordAsOwner records each scope identifier as a gateway's start
// records it, as the owner: its row of gateway.scope_identifiers and, on a
// database at schema version 22 or later, its row of gateway.scope_rows.
func pgRecordAsOwner(t *testing.T, db *pgTestDB, scopes ...string) {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.to_regclass('gateway.scope_rows') IS NOT NULL`)
	keyed, _ := pgBool(rows.rows[0][0])
	for _, scope := range scopes {
		row := pgRowScope(scope)
		asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ($1, $2) ON CONFLICT (identifier) DO NOTHING`, pgNoScope, row)
		if keyed {
			asOwnerIn(t, db, pgNoScope, pgScopeRowInsert, pgNoScope, row)
		}
	}
}

// pgWritePastTheKeys runs query as the admin login, a superuser, with the
// foreign keys' triggers off for the transaction, as a restore run with
// them disabled writes: a row no key admits, which the gateway's own
// refusals behind the keys are tested on.
func pgWritePastTheKeys(t *testing.T, db *pgTestDB, query string, args ...any) {
	t.Helper()
	if !db.super {
		t.Fatal("a row past the keys is written by a superuser alone")
	}
	c, err := pgConnect(db.inDB, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.script("BEGIN; SET LOCAL session_replication_role = replica"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	if err := c.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
}

// pgRefusedByScopeRowKey runs query as the owner in row's scope and wants
// it refused by table's key to gateway.scope_rows, nothing written.
func pgRefusedByScopeRowKey(t *testing.T, db *pgTestDB, table, row, query string, args ...any) {
	t.Helper()
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.script("BEGIN; SET LOCAL ROLE " + db.roles.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		t.Fatal(err)
	}
	_, err = c.exec(query, args...)
	if pgCode(err) != pgForeignKeyViolation || pgConstraint(err) != table+"_scope_row_fkey" {
		t.Fatalf("%s, in a scope of no row of gateway.scope_rows: %v (%s), want refused by %s_scope_row_fkey", query, err, pgConstraint(err), table)
	}
	if err := c.script("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
}

// pgScopeRowWrites is a row of each table of pgScopeRowKeyed, of the scope
// $1, in the table's order there; the pin's blob is the blob's, the
// citation's receipt is one it writes in the series' session, which it
// cites, and a value a table keys across scopes is the scope's own.
var pgScopeRowWrites = []struct{ table, insert string }{
	{"series", `INSERT INTO gateway.series (scope, name) VALUES ($1, 'keyed-' || pg_catalog.md5($1))`},
	{"session_labels", `INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, 'keyed-label', pg_catalog.md5($1))`},
	{"blobs", `INSERT INTO gateway.blobs (scope, name, data) VALUES ($1, 'sha256:' || pg_catalog.repeat('2', 64), '\x00')`},
	{"capture_pins", `INSERT INTO gateway.capture_pins (scope, blob) VALUES ($1, 'sha256:' || pg_catalog.repeat('2', 64))`},
	{"documents", `INSERT INTO gateway.documents (scope, name, data, revision) VALUES ($1, 'keyed-document', '\x00', pg_catalog.repeat('3', 32))`},
	{"limit_rates", `INSERT INTO gateway.limit_rates (scope, tat) VALUES ($1, 0)`},
	{"action_entries", `INSERT INTO gateway.action_entries (scope, name, delegated_scope) VALUES ($1, pg_catalog.repeat('4', 64), '\x7b7d')`},
	{"action_records", `INSERT INTO gateway.action_records (scope, entry, name, data) VALUES ($1, pg_catalog.repeat('4', 64), 'answer', '\x7b7d')`},
	{"action_attempts", `INSERT INTO gateway.action_attempts (scope, namespace, attempt, closed, holder, written)
		VALUES ($1, pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to($1, 'UTF8')), 'hex'), 1, false, 'instance-' || pg_catalog.repeat('c', 32), '2026-12-01T00:00:00Z')`},
	{"action_key_index", `INSERT INTO gateway.action_key_index (scope, key, record) VALUES ($1, pg_catalog.repeat('6', 64), '\x7b7d')`},
	{"entry_citations", `WITH receipt AS (INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 'keyed-' || pg_catalog.md5($1), 'citing', '\x00') RETURNING series, name)
		INSERT INTO gateway.entry_citations (scope, series, name, cited) SELECT $1, r.series, r.name, r.series FROM receipt r`},
}

// pgCitationFrom is a citation of the scope $1 from the receipt
// pgScopeRowWrites writes in the scope $2, citing the session it writes of
// no scope. Where those rows are there, the citation's key to the receipt
// and its key to the cited session pass whatever $1 is, since neither
// names a scope: its own key alone holds it to $1's row.
const pgCitationFrom = `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 'keyed-' || pg_catalog.md5($2), 'citing', 'keyed-' || pg_catalog.md5('none'))`

// pgScopeRowsRead is every row of gateway.scope_rows, and every row of
// gateway.scope_identifiers, as text in order.
func pgScopeRowsRead(t *testing.T, db *pgTestDB) (rows, identifiers string) {
	t.Helper()
	read := func(query string) string {
		r := asOwnerIn(t, db, pgNoScope, query)
		var lines []string
		for _, row := range r.rows {
			lines = append(lines, string(row[0]))
		}
		return strings.Join(lines, "\n")
	}
	return read(`SELECT t::text FROM gateway.scope_rows t ORDER BY t::text`), read(`SELECT t::text FROM gateway.scope_identifiers t ORDER BY t::text`)
}

// Schema version 22 is migration 0022, which makes the scope rows, the
// holders of a removal and the mark of an identifier's record, and no
// earlier version names them. The two tables are scoped and under forced
// row security; the run-time role inserts a scope's row and reads the
// holders, and inserts the record's scope and identifier alone; the
// definitions the start holds the schema to carry the eleven keys and every
// check of ADR-0095 §1. Every scoped table the run-time role inserts into
// is keyed, held by its series' key, or of no scope but 'none'; and the
// migration's refusal walks a keyed table by its index on the scope where
// it has one and reads it in one pass where it has none.
func TestSchemaVersionTwentyTwoKeysEveryRowOfAScopeToItsScopesRow(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 22 || set.versions[21].version != 22 || set.versions[21].name != "0022_scope_rows.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 22 as the scope rows", len(set.versions))
	}
	for _, m := range set.versions[:21] {
		for _, name := range []string{"scope_rows", "scope_removal_holders", "removed_at"} {
			if bytes.Contains(m.sql, []byte(name)) {
				t.Fatalf("%s names %s, which version 22 makes", m.name, name)
			}
		}
	}
	for _, table := range []string{"scope_rows", "scope_removal_holders"} {
		if !slices.Contains(pgTables, table) || !slices.Contains(pgScopedTables, table) {
			t.Fatalf("the store's tables do not carry gateway.%s as a scoped table", table)
		}
	}
	for table, want := range map[string][]string{"scope_identifiers": {"SELECT"}, "scope_rows": {"SELECT", "INSERT"}, "scope_removal_holders": {"SELECT"}} {
		if granted := pgPrivileges[table]; !slices.Equal(granted, want) {
			t.Fatalf("the run-time role is to hold %v on gateway.%s, not %v", want, table, granted)
		}
	}
	if columns := pgColumnPrivileges["scope_identifiers"]["INSERT"]; !slices.Equal(columns, []string{"identifier", "scope"}) || len(pgColumnPrivileges["scope_identifiers"]) != 1 {
		t.Fatalf("the run-time role's column privileges: %v", pgColumnPrivileges)
	}
	for _, grant := range []string{
		"\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.scope_identifiers TO %I', runtime);",
		"\n    EXECUTE pg_catalog.format('GRANT INSERT (scope, identifier) ON gateway.scope_identifiers TO %I', runtime);",
		"\n    EXECUTE pg_catalog.format('GRANT SELECT, INSERT ON gateway.scope_rows TO %I', runtime);",
		"\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.scope_removal_holders TO %I', runtime);",
	} {
		if !bytes.Contains(set.grants, []byte(grant)) {
			t.Fatalf("grants.sql does not hold %q", grant)
		}
	}
	for table, n := range map[string]int{"gateway.scope_identifiers": 2, "gateway.scope_rows": 1, "gateway.scope_removal_holders": 1} {
		if got := bytes.Count(set.grants, []byte(table+" ")) + bytes.Count(set.grants, []byte(table+",")); got != n {
			t.Fatalf("grants.sql names %s %d times, not %d", table, got, n)
		}
	}
	want := []pgDefinition{
		{"scope_rows", "constraint", "scope_rows_none_check", `CHECK ((("row" = 'none'::text) = (state IS NULL)))`},
		{"scope_rows", "constraint", "scope_rows_state_check", `CHECK ((state = 'live'::text))`},
		{"scope_rows", "constraint", "scope_rows_identifier_fkey", `FOREIGN KEY ("row", state) REFERENCES gateway.scope_identifiers(identifier, state)`},
		{"scope_identifiers", "constraint", "scope_identifiers_state_check", `CHECK ((state = ANY (ARRAY['live'::text, 'removed'::text])))`},
		{"scope_identifiers", "constraint", "scope_identifiers_removed_at_check", `CHECK (((state = 'removed'::text) = (removed_at IS NOT NULL)))`},
		{"scope_identifiers", "constraint", "scope_identifiers_identifier_state_key", `UNIQUE (identifier, state)`},
		{"scope_removal_holders", "constraint", "scope_removal_holders_pkey", `PRIMARY KEY (identifier, holder)`},
	}
	if len(pgScopeRowKeyed) != 11 {
		t.Fatalf("the keyed tables are %v, not eleven", pgScopeRowKeyed)
	}
	for _, table := range pgScopeRowKeyed {
		want = append(want, pgDefinition{table, "constraint", table + "_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`})
	}
	for _, d := range want {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
	// every table of a scope the run-time role writes is keyed, held by its
	// keyed parent, or of no scope but 'none'
	held := map[string]pgDefinition{
		"entries":        {"entries", "constraint", "entries_scope_series_fkey", `FOREIGN KEY (scope, series) REFERENCES gateway.series(scope, name)`},
		"series_holders": {"series_holders", "constraint", "series_holders_scope_series_fkey", `FOREIGN KEY (scope, series) REFERENCES gateway.series(scope, name)`},
	}
	none := map[string]pgDefinition{
		"scope_identifiers": {"scope_identifiers", "constraint", "scope_identifiers_scope_check", `CHECK ((scope = 'none'::text))`},
		"scope_rows":        {"scope_rows", "constraint", "scope_rows_scope_check", `CHECK ((scope = 'none'::text))`},
	}
	for _, table := range pgScopedTables {
		inserts := slices.Contains(pgPrivileges[table], "INSERT") || len(pgColumnPrivileges[table]["INSERT"]) > 0
		parent, isHeld := held[table]
		check, isNone := none[table]
		switch {
		case !inserts || slices.Contains(pgScopeRowKeyed, table):
		case isHeld && slices.Contains(pgDefinitions, parent):
		case isNone && slices.Contains(pgDefinitions, check):
		default:
			t.Errorf("the run-time role inserts into gateway.%s, which no key holds to its scope's row", table)
		}
	}
	if len(pgScopeRowWrites) != len(pgScopeRowKeyed) {
		t.Fatalf("the writes of the keyed tables: %d, not %d", len(pgScopeRowWrites), len(pgScopeRowKeyed))
	}
	for i, w := range pgScopeRowWrites {
		if w.table != pgScopeRowKeyed[i] {
			t.Fatalf("the write %d is of %s, not of %s", i, w.table, pgScopeRowKeyed[i])
		}
	}
	// the refusal runs in migration 0022's step, so it reads the schema of
	// version 22: an index a later migration makes (0025's of the
	// citations) is not there yet
	later := func(index string) bool {
		for _, m := range set.versions[pgScopeRowsVersion:] {
			if bytes.Contains(m.sql, []byte(" "+index+" ")) {
				return true
			}
		}
		return false
	}
	for _, table := range pgScopeRowKeyed {
		indexed := false
		for _, d := range pgDefinitions {
			indexed = indexed || (d.table == table && d.kind == "index" && strings.Contains(d.definition, " USING btree (scope") && !later(d.name))
		}
		if indexed == pgScopeRowScanned[table] {
			t.Errorf("gateway.%s has an index leading with the scope at version 22: %v; the refusal reads it in one pass: %v", table, indexed, pgScopeRowScanned[table])
		}
	}
	for table := range pgScopeRowScanned {
		if !slices.Contains(pgScopeRowKeyed, table) {
			t.Errorf("gateway.%s is read in one pass and is not keyed", table)
		}
	}
}

// pgScopeIdentifiersAnyState is each string of the gateway that names
// gateway.scope_identifiers and does not hold it to state = 'live', with why
// it reads or writes the rows of every state. An entry is a file and words
// that one string literal of that file holds, spaces run together, and no
// other literal of the file does.
var pgScopeIdentifiersAnyState = []struct{ file, holds, why string }{
	{"store_pg_scopes.go", "INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES",
		"the record: a start, a re-read and a capture insert the identifier, and a marked row refuses it by its key"},
	{"store_release_scope.go", "AND state = 'removed' FOR UPDATE",
		"the release holds the mark it releases"},
	{"store_release_scope.go", "DELETE FROM gateway.scope_identifiers",
		"the release deletes the mark, a removed row alone"},
	{"store_pg_scope_mark.go", "SELECT state, (EXTRACT(EPOCH FROM removed_at) * 1000000)::int8 FROM gateway.scope_identifiers",
		"the mark's own read: whether the identifier is marked, and since when"},
	{"store_rotate_actions_pg.go", "WHERE scope = $1 AND state = 'removed' ORDER BY identifier",
		"the rotation reads the marks it carries, removed rows alone"},
	{"store_rotate_actions_pg.go", "INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at)",
		"the rotation carries a mark into the new database"},
	{"store_rotate_actions_pg.go", "INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES",
		"the rotation carries a live record into the new database"},
	{"store_rotate_pg.go", "OR EXISTS (SELECT 1 FROM gateway.scope_identifiers)",
		"the rotation's check that the new database is empty: a row of any state is a row"},
	{"store_pg_scope_rows.go", "NOT EXISTS (SELECT 1 FROM gateway.scope_identifiers i WHERE i.identifier = h.scope)",
		"migration 0022's refusal of a row no identifier records, which it reads before any row is marked"},
	{"store_pg_scope_rows.go", "NOT EXISTS (SELECT 1 FROM gateway.scope_identifiers i WHERE i.identifier = t.scope)",
		"migration 0022's refusal, on a table it reads in one pass"},
	{"store_pg_scope_rows.go", "which gateway.scope_identifiers does not record",
		"the words of migration 0022's refusal, not a statement"},
	{"refusal_journal_pg.go", "SELECT EXISTS (SELECT 1 FROM gateway.scope_identifiers WHERE scope = $1 AND identifier = $2)",
		"a refusal journal's scope is gone where its identifier is recorded, marked or not, and its row of gateway.scope_rows is not there (ADR-0095 §9)"},
	{"store_pg_definitions.go", "ON gateway.scope_identifiers USING btree (identifier, state)",
		"a definition the start holds the catalog to, not a statement"},
	{"store_pg_definitions.go", "ON gateway.scope_identifiers USING btree (identifier)",
		"a definition the start holds the catalog to, not a statement"},
	{"store_pg_definitions.go", "REFERENCES gateway.scope_identifiers(identifier, state)",
		"a definition the start holds the catalog to, not a statement"},
}

// Each of §7's readers reads live identifiers alone: every string literal
// of the gateway's code, tests and the migrations' SQL aside, that names
// gateway.scope_identifiers holds it to state = 'live' or is one of
// pgScopeIdentifiersAnyState, each of which is met exactly once. A reader
// added without the filter fails here, whatever its statement begins with.
func TestEveryReaderOfTheScopeIdentifiersReadsLiveRowsAlone(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	met := make([]int, len(pgScopeIdentifiersAnyState))
	live := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := goparser.ParseFile(token.NewFileSet(), name, nil, goparser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			text = strings.Join(strings.Fields(text), " ")
			if !strings.Contains(text, "gateway.scope_identifiers") {
				return true
			}
			if strings.Contains(text, "state = 'live'") {
				live++
				return true
			}
			found := -1
			for i, a := range pgScopeIdentifiersAnyState {
				if a.file == name && strings.Contains(text, a.holds) {
					if found >= 0 {
						t.Errorf("%s: %q is met by two entries", name, text)
					}
					found = i
				}
			}
			if found < 0 {
				t.Errorf("%s reads gateway.scope_identifiers without state = 'live' and is not listed as reading every state: %s", name, text)
				return true
			}
			met[found]++
			return true
		})
	}
	for i, a := range pgScopeIdentifiersAnyState {
		if met[i] != 1 {
			t.Errorf("%s: %q is met %d times, not once (%s)", a.file, a.holds, met[i], a.why)
		}
	}
	// §7 names ten readers; fewer means the scan no longer sees them
	if live < 10 {
		t.Fatalf("%d strings read the live scope identifiers, fewer than §7's ten", live)
	}
}

// Migration 0022 moves a database of schema version 21 to 22: every
// recorded identifier gets its live row, a recorded one never written
// alike, beside the row 'none'; no row changes; the eleven keys are validated
// and row security stays forced; this gateway starts on it; and a gateway
// whose migrations end at 21 refuses the database at 22 (ADR-0095 test 17).
func TestAPostgresStoreAtSchemaTwentyOneMigratesToTheScopeRows(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 22 || set.versions[21].name != "0022_scope_rows.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 22 as the scope rows", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:21], grants: pgGrantsOfVersion(t, set.grants, 21)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 21 {
		t.Fatalf("schema version 21: %v %v", applied, err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 21 and this gateway's is %d; apply the store's migrations", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 21: %v", err)
	}
	// scope-a holds a row in each keyed table, scope-b is recorded and
	// never written, and the rows of no scope are 'none''s
	pgRecordAsOwner(t, db, "scope-a", "scope-b", "scope-c")
	a := pgRowScope("scope-a")
	for _, w := range pgScopeRowWrites {
		asOwnerIn(t, db, a, w.insert, a)
		asOwnerIn(t, db, pgNoScope, w.insert, pgNoScope)
	}
	content := func() string {
		t.Helper()
		var read []string
		for _, table := range pgScopeRowKeyed {
			for _, row := range []string{pgNoScope, a} {
				// the columns of version 21: a later version's column
				// (the series' time made, ADR-0099) is no row changed
				for _, r := range asOwnerIn(t, db, row, `SELECT '`+table+` ' || (pg_catalog.to_jsonb(t) - 'made')::text FROM gateway.`+table+` t ORDER BY 1`).rows {
					read = append(read, string(r[0]))
				}
			}
		}
		return strings.Join(read, "\n")
	}
	before := content()
	if n := strings.Count(before, "\n") + 1; n != 2*len(pgScopeRowKeyed) {
		t.Fatalf("the rows written at 21: %d\n%s", n, before)
	}
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(22)) {
		t.Fatalf("the migration from version 21: %v %v", applied, err)
	}
	if after := content(); after != before {
		t.Fatalf("the migration changed the rows:\n%s\n%s", before, after)
	}
	rows, identifiers := pgScopeRowsRead(t, db)
	if rows != "(none,none,)\n(none,scope:scope-a,live)\n(none,scope:scope-b,live)\n(none,scope:scope-c,live)" {
		t.Fatalf("the scope rows after the migration:\n%s", rows)
	}
	if identifiers != "(none,scope:scope-a,live,)\n(none,scope:scope-b,live,)\n(none,scope:scope-c,live,)" {
		t.Fatalf("the identifiers after the migration:\n%s", identifiers)
	}
	keys := asOwnerIn(t, db, pgNoScope, `SELECT o.conname::text FROM pg_catalog.pg_constraint o JOIN pg_catalog.pg_namespace n ON n.oid = o.connamespace
		WHERE n.nspname = 'gateway' AND o.contype = 'f' AND o.convalidated AND o.confrelid = 'gateway.scope_rows'::regclass ORDER BY 1`)
	var want []string
	for _, table := range pgScopeRowKeyed {
		want = append(want, table+"_scope_row_fkey")
	}
	slices.Sort(want)
	if got := pgNames(keys); !slices.Equal(got, want) {
		t.Fatalf("the validated keys to the scope rows: %v", got)
	}
	unforced := asOwnerIn(t, db, pgNoScope, `SELECT c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'gateway' AND c.relkind = 'r' AND c.relname::text = ANY ($1::text[]) AND NOT (c.relrowsecurity AND c.relforcerowsecurity) ORDER BY 1`,
		"{"+strings.Join(pgScopedTables, ",")+"}")
	if got := pgNames(unforced); len(got) != 0 {
		t.Fatalf("scoped tables left without forced row security: %v", got)
	}
	if err := view.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	fingerprint := db.fingerprint(t)
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || len(applied) != 0 {
		t.Fatalf("the second run: %v %v", applied, err)
	}
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 21", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}

// Migration 0022 on a database at 21 holding a row of a scope no
// identifier records is refused, naming the table and the scope, for each
// keyed table, and nothing is migrated: the database is as it was, at 21
// (ADR-0095 test 17). A pin is written past its key to the blob, which a
// superuser alone does; a citation is one from scope-a's receipt, which its
// key at version 21 admits.
func TestAPostgresStoreMigrationToTwentyTwoRefusesARowOfAScopeNotRecorded(t *testing.T) {
	set := pgShippedMigrations()
	older := pgMigrationSet{versions: set.versions[:21], grants: pgGrantsOfVersion(t, set.grants, 21)}
	for _, w := range pgScopeRowWrites {
		t.Run(w.table, func(t *testing.T) {
			db := newPgTestDB(t)
			if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 21 {
				t.Fatalf("schema version 21: %v %v", applied, err)
			}
			// a recorded scope's row and a row of no scope beside it, which
			// the migration admits
			pgRecordAsOwner(t, db, "scope-a")
			a, x := pgRowScope("scope-a"), pgRowScope("scope-x")
			for _, row := range []string{pgNoScope, a} {
				switch w.table {
				case "capture_pins":
					asOwnerIn(t, db, row, pgScopeRowWrites[2].insert, row)
				case "entry_citations":
					asOwnerIn(t, db, row, pgScopeRowWrites[0].insert, row)
				}
				asOwnerIn(t, db, row, w.insert, row)
			}
			switch w.table {
			case "capture_pins":
				if !db.super {
					t.Skip(pgSkipNoSuperuser) // a pin of a scope no blob is of is written past its key by a superuser alone
				}
				pgWritePastTheKeys(t, db, w.insert, x)
			case "entry_citations":
				asOwnerIn(t, db, x, pgCitationFrom, x, a)
			default:
				asOwnerIn(t, db, x, w.insert, x)
			}
			print := db.fingerprint(t)
			_, err := migratePostgres(db.migrator, set, db.roles, time.Minute)
			if err == nil || !strings.Contains(err.Error(), `store: gateway.`+w.table+` holds a row of the scope identifier "scope-x", which gateway.scope_identifiers does not record;`) ||
				!strings.Contains(err.Error(), "nothing was migrated") {
				t.Fatalf("the migration over a row of a scope not recorded: %v", err)
			}
			if after := db.fingerprint(t); after != print {
				t.Fatalf("the refused migration changed the database:\n%s\n%s", print, after)
			}
		})
	}
}

// As the run-time login: a scope's row is refused where its record is not
// live or where it is not of the identifier's form, no column of the mark
// is written, no row of the record or of the scope rows changes or goes,
// the holders are not written, and no row of a keyed table is written in a
// scope whose row is not there (ADR-0095 test 10).
func TestAPostgresRuntimeLoginCannotWriteAroundTheScopeRows(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	pgRecordAsOwner(t, db, "scope-a", "scope-b")
	// scope-b's session and the receipt a citation of another scope is
	// from, and the session of no scope it cites
	b := pgRowScope("scope-b")
	asOwnerIn(t, db, b, pgScopeRowWrites[0].insert, b)
	asOwnerIn(t, db, b, pgScopeRowWrites[len(pgScopeRowWrites)-1].insert, b)
	asOwnerIn(t, db, pgNoScope, pgScopeRowWrites[0].insert, pgNoScope)
	// scope-m is recorded and marked removed, by the owner, as a removal
	// marks it; scope-n is recorded, with no row of its scope yet
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at) VALUES ('none', 'scope:scope-m', 'removed', '2026-12-01T00:00:00Z')`)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ('none', 'scope:scope-n')`)
	c := db.runtimeConn(t)
	try := func(row, query string, args ...any) error {
		t.Helper()
		if err := c.script("BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
			t.Fatal(err)
		}
		_, err := c.exec(query, args...)
		if err := c.script("ROLLBACK"); err != nil {
			t.Fatal(err)
		}
		return err
	}
	before := db.fingerprint(t)
	rowsBefore, identifiersBefore := pgScopeRowsRead(t, db)
	for _, tc := range []struct {
		name, row, query string
		args             []any
		code, constraint string
	}{
		{"a scope's row of no state", pgNoScope, `INSERT INTO gateway.scope_rows (scope, "row", state) VALUES ('none', 'scope:scope-n', NULL)`, nil, pgCheckViolation, "scope_rows_none_check"},
		{"a scope's row of the state removed", pgNoScope, `INSERT INTO gateway.scope_rows (scope, "row", state) VALUES ('none', 'scope:scope-m', 'removed')`, nil, pgCheckViolation, "scope_rows_state_check"},
		{"a second row 'none'", pgNoScope, `INSERT INTO gateway.scope_rows (scope, "row", state) VALUES ('none', 'none', NULL)`, nil, pgUniqueViolation, "scope_rows_pkey"},
		{"a live row of a marked identifier", pgNoScope, pgScopeRowInsert, []any{pgNoScope, "scope:scope-m"}, pgForeignKeyViolation, "scope_rows_identifier_fkey"},
		{"a live row of an identifier not recorded", pgNoScope, pgScopeRowInsert, []any{pgNoScope, "scope:scope-u"}, pgForeignKeyViolation, "scope_rows_identifier_fkey"},
		{"a record naming its state", pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, state) VALUES ('none', 'scope:scope-u', 'live')`, nil, pgInsufficientPriv, ""},
		{"a record naming its time removed", pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, removed_at) VALUES ('none', 'scope:scope-u', NULL)`, nil, pgInsufficientPriv, ""},
		{"a second record of a marked identifier", pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ('none', 'scope:scope-m')`, nil, pgUniqueViolation, "scope_identifiers_pkey"},
		{"a record's state rewritten", pgNoScope, `UPDATE gateway.scope_identifiers SET state = 'live', removed_at = NULL WHERE identifier = 'scope:scope-m'`, nil, pgInsufficientPriv, ""},
		{"a record's state alone rewritten", pgNoScope, `UPDATE gateway.scope_identifiers SET state = 'live' WHERE identifier = 'scope:scope-m'`, nil, pgInsufficientPriv, ""},
		{"a record removed", pgNoScope, `DELETE FROM gateway.scope_identifiers WHERE identifier = 'scope:scope-m'`, nil, pgInsufficientPriv, ""},
		{"a scope's row rewritten", pgNoScope, `UPDATE gateway.scope_rows SET state = 'live' WHERE "row" = 'scope:scope-a'`, nil, pgInsufficientPriv, ""},
		{"a scope's row removed", pgNoScope, `DELETE FROM gateway.scope_rows WHERE "row" = 'scope:scope-a'`, nil, pgInsufficientPriv, ""},
		{"a holder written", pgNoScope, `INSERT INTO gateway.scope_removal_holders (scope, identifier, holder) VALUES ('none', 'scope:scope-a', 'instance-' || pg_catalog.repeat('a', 32))`, nil, pgInsufficientPriv, ""},
		{"a holder removed", pgNoScope, `DELETE FROM gateway.scope_removal_holders`, nil, pgInsufficientPriv, ""},
	} {
		err := try(tc.row, tc.query, tc.args...)
		if pgCode(err) != tc.code || (tc.constraint != "" && pgConstraint(err) != tc.constraint) {
			t.Errorf("%s: %v (%s), want %s %s", tc.name, err, pgConstraint(err), tc.code, tc.constraint)
		}
	}
	// a row of each keyed table, in a marked scope, a recorded scope of no
	// row and a scope not recorded: refused by the table's key; the pin by
	// its key to its blob or its own, whichever is checked first; a
	// citation, from scope-b's receipt, by its own
	for _, w := range pgScopeRowWrites {
		for _, scope := range []string{"scope-m", "scope-n", "scope-u"} {
			row := pgRowScope(scope)
			query, args := w.insert, []any{row}
			if w.table == "entry_citations" {
				query, args = pgCitationFrom, []any{row, b}
			}
			err := try(row, query, args...)
			keys := []string{w.table + "_scope_row_fkey"}
			if w.table == "capture_pins" {
				keys = append(keys, "capture_pins_scope_blob_fkey")
			}
			if pgCode(err) != pgForeignKeyViolation || !slices.Contains(keys, pgConstraint(err)) {
				t.Errorf("a row of %s in %s: %v (%s), want refused by %v", w.table, scope, err, pgConstraint(err), keys)
			}
		}
	}
	// and the same rows of a live scope are written: the keys refuse no
	// write of a scope whose row is there
	a := pgRowScope("scope-a")
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, a); err != nil {
		t.Fatal(err)
	}
	for _, w := range pgScopeRowWrites {
		if _, err := c.exec(w.insert, a); err != nil {
			t.Fatalf("a row of %s in a live scope: %v", w.table, err)
		}
	}
	if err := c.script("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	// the owner, which alone writes the mark, writes it with its time or
	// not at all
	for _, mark := range []string{
		`INSERT INTO gateway.scope_identifiers (scope, identifier, state) VALUES ('none', 'scope:scope-v', 'removed')`,
		`INSERT INTO gateway.scope_identifiers (scope, identifier, removed_at) VALUES ('none', 'scope:scope-v', '2026-12-01T00:00:00Z')`,
		`INSERT INTO gateway.scope_identifiers (scope, identifier, state) VALUES ('none', 'scope:scope-v', 'gone')`,
	} {
		owner := pgOwnerHolding(t, db)
		if _, err := owner.exec(mark); pgCode(err) != pgCheckViolation {
			t.Errorf("%s: %v, want refused by a check", mark, err)
		}
		if err := owner.script("ROLLBACK"); err != nil {
			t.Fatal(err)
		}
	}
	if after := db.fingerprint(t); after != before {
		t.Fatalf("a refused write changed the schema:\n%s\n%s", before, after)
	}
	if rows, identifiers := pgScopeRowsRead(t, db); rows != rowsBefore || identifiers != identifiersBefore {
		t.Fatalf("a refused write changed the record:\n%s\n%s\n%s\n%s", rowsBefore, rows, identifiersBefore, identifiers)
	}
}

// A citation's key to its receipt names the series and the receipt, not
// the scope (0013), so no key but its own holds a citation to its scope's
// row: the run-time login, in a scope not recorded, one recorded with no
// row, or one marked removed, cannot commit a citation from a live scope's
// receipt, and nothing of it is there after. The same citation of a live
// scope commits, so the citation's own key is what refuses it (ADR-0095
// §1).
func TestAPostgresRuntimeLoginCannotCommitACitationOfAScopeNotLive(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	pgRecordAsOwner(t, db, "scope-a", "scope-c")
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at) VALUES ('none', 'scope:scope-m', 'removed', '2026-12-01T00:00:00Z')`)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ('none', 'scope:scope-n')`)
	a := pgRowScope("scope-a")
	asOwnerIn(t, db, a, pgScopeRowWrites[0].insert, a)
	asOwnerIn(t, db, a, pgScopeRowWrites[len(pgScopeRowWrites)-1].insert, a)
	asOwnerIn(t, db, pgNoScope, pgScopeRowWrites[0].insert, pgNoScope)
	c := db.runtimeConn(t)
	cite := func(row string) (insert, commit error) {
		t.Helper()
		if err := c.script("BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
			t.Fatal(err)
		}
		_, insert = c.exec(pgCitationFrom, row, a)
		return insert, c.script("COMMIT")
	}
	held := func(row string) int64 {
		t.Helper()
		n, ok := pgInt8(asOwnerIn(t, db, row, `SELECT pg_catalog.count(*)::int8 FROM gateway.entry_citations WHERE scope = $1`, row).rows[0][0])
		if !ok {
			t.Fatal("the citations did not count")
		}
		return n
	}
	for _, scope := range []string{"scope-u", "scope-n", "scope-m"} {
		row := pgRowScope(scope)
		insert, _ := cite(row)
		if pgCode(insert) != pgForeignKeyViolation || pgConstraint(insert) != "entry_citations_scope_row_fkey" {
			t.Errorf("a citation of %s: %v (%s), want refused by entry_citations_scope_row_fkey", scope, insert, pgConstraint(insert))
		}
		if n := held(row); n != 0 {
			t.Errorf("%s holds %d citation(s) after the refusal", scope, n)
		}
	}
	live := pgRowScope("scope-c")
	if insert, commit := cite(live); insert != nil || commit != nil {
		t.Fatalf("a citation of a live scope: %v, %v", insert, commit)
	}
	if n := held(live); n != 1 {
		t.Fatalf("the live scope holds %d citation(s), not 1", n)
	}
}

// gateway store remove-scope takes a citation of a scope that holds no
// session, one from another scope's receipt, before the scope's row, whose
// key the citation holds: the removal is not refused for it, no row of the
// scope is there after, and the other scope's rows stay (ADR-0095 §1).
func TestPostgresRemoveScopeTakesTheCitationsOfAScopeOfNoSession(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	pgRecordAsOwner(t, b.db, "scope-c")
	other, row := pgRowScope("scope-b"), pgRowScope("scope-c")
	receipt := asOwnerIn(t, b.db, other, `SELECT series, name FROM gateway.entries WHERE scope = $1 ORDER BY series, name LIMIT 1`, other)
	if len(receipt.rows) != 1 {
		t.Fatal("scope-b holds no receipt")
	}
	c := b.db.runtimeConn(t)
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, $2, $3, $2)`, row, string(receipt.rows[0][0]), string(receipt.rows[0][1])); err != nil {
		t.Fatal(err)
	}
	if err := c.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	otherBefore := pgScopeContent(t, b.db, other)
	code, stdout, stderr := b.remove("scope-c")
	if code != 0 || !strings.Contains(stderr, "store remove-scope: no session of the scope identifier is in the store; its 1 citation(s), each from a receipt of another scope, are removed\n") {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	for table, held := range pgScopeContent(t, b.db, row) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}
	if rows, _ := pgScopeRowsRead(t, b.db); strings.Contains(rows, row) {
		t.Fatalf("the removed scope's row is there:\n%s", rows)
	}
	if after := pgScopeContent(t, b.db, other); !maps2Equal(after, otherBefore) {
		t.Fatalf("scope-b's rows changed:\nbefore %v\nafter  %v", otherBefore, after)
	}
}

// A start, a re-read and a descriptor capture record a scope by
// recordScopeRows: the identifier and its live row, in one transaction,
// again with nothing changed, the row made again where only the record was
// there, and nothing recorded where one identifier of the call is marked:
// its row's key refuses it (ADR-0095 §1 and §7).
func TestAPostgresRecordOfAScopeMakesItsScopesRow(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	if _, err := kind.scopeViews([]string{"scope-a", "scope-b"}); err != nil {
		t.Fatal(err)
	}
	want := "(none,none,)\n(none,scope:scope-a,live)\n(none,scope:scope-b,live)"
	if rows, _ := pgScopeRowsRead(t, db); rows != want {
		t.Fatalf("the scope rows after a start:\n%s", rows)
	}
	if err := kind.recordScopes([]string{"scope-a", "scope-b"}); err != nil {
		t.Fatalf("the record again: %v", err)
	}
	if rows, _ := pgScopeRowsRead(t, db); rows != want {
		t.Fatalf("the scope rows after the record again:\n%s", rows)
	}
	// a record of scope-c with no row of its scope, as a gateway of an
	// earlier schema left it: the record makes the row
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ('none', 'scope:scope-c')`)
	if err := kind.recordScopes([]string{"scope-c"}); err != nil {
		t.Fatal(err)
	}
	want += "\n(none,scope:scope-c,live)"
	if rows, _ := pgScopeRowsRead(t, db); rows != want {
		t.Fatalf("the scope rows after the record of scope-c:\n%s", rows)
	}
	// scope-m marked removed: the record of scope-d and scope-m is refused
	// by name (ADR-0095 §7), and scope-d is not recorded
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at) VALUES ('none', 'scope:scope-m', 'removed', '2026-12-01T00:00:00Z')`)
	rows, identifiers := pgScopeRowsRead(t, db)
	err := kind.recordScopes([]string{"scope-d", "scope-m"})
	var marked *errScopeMarkedRemoved
	if !errors.As(err, &marked) || err.Error() != "scope-removed: the scope identifier scope-m was removed from this store at 2026-12-01T00:00:00Z and is not released; take its platforms out of the configuration, or release it with gateway store release-scope --scope scope-m (as the migration login) once no instance live at its removal still runs" {
		t.Fatalf("the record of a marked identifier: %v", err)
	}
	if r, i := pgScopeRowsRead(t, db); r != rows || i != identifiers {
		t.Fatalf("the refused record changed the record:\n%s\n%s", r, i)
	}
}

// pgOwnerHolding is a connection of the owner in a transaction of no scope
// that ran hold, the transaction left open; it closes when the test ends.
func pgOwnerHolding(t *testing.T, db *pgTestDB, hold ...string) *pgConn {
	t.Helper()
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	if err := c.script("BEGIN; SET LOCAL ROLE " + db.roles.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', 'none', true)`); err != nil {
		t.Fatal(err)
	}
	for _, statement := range hold {
		if _, err := c.exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	return c
}

// pgRuntimeTry runs query as the run-time login in row's scope, with
// lock_timeout set where it is not "", in a transaction of its own, and
// answers how it ended and how long it took.
func pgRuntimeTry(t *testing.T, db *pgTestDB, row, lockTimeout, query string, args ...any) (error, time.Duration) {
	t.Helper()
	c, err := pgConnect(db.runtime, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		t.Fatal(err)
	}
	if lockTimeout != "" {
		if _, err := c.exec(`SELECT pg_catalog.set_config('lock_timeout', $1, true)`, lockTimeout); err != nil {
			t.Fatal(err)
		}
	}
	began := time.Now()
	_, err = c.exec(query, args...)
	took := time.Since(began)
	if rerr := c.script("ROLLBACK"); rerr != nil {
		t.Fatal(rerr)
	}
	return err, took
}

// The behaviour of PostgreSQL that ADR-0095 §2 builds on, under READ
// COMMITTED: a key's check on a row of a keyed table waits on its scope's
// row while another transaction holds it FOR UPDATE; once that transaction
// deletes the row and commits, the check is refused 23503, and where it
// rolls back instead, the write goes in.
func TestPostgresAKeysCheckWaitsOnAScopesRowHeldForUpdate(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	pgRecordAsOwner(t, db, "scope-a")
	a := pgRowScope("scope-a")
	series := `INSERT INTO gateway.series (scope, name) VALUES ($1, 'waits')`
	hold := `SELECT 1 FROM gateway.scope_rows WHERE "row" = 'scope:scope-a' FOR UPDATE`
	for _, commit := range []bool{false, true} {
		t.Run(fmt.Sprintf("commit=%v", commit), func(t *testing.T) {
			owner := pgOwnerHolding(t, db, hold)
			// the check waits: refused by lock_timeout, not answered at once
			err, took := pgRuntimeTry(t, db, a, "300ms", series, a)
			if pgCode(err) != pgLockNotAvailable || took < 250*time.Millisecond {
				t.Fatalf("a write of the scope while its row is held: %v after %v", err, took)
			}
			if commit {
				if _, err := owner.exec(`DELETE FROM gateway.scope_rows WHERE "row" = 'scope:scope-a'`); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() {
				err, _ := pgRuntimeTry(t, db, a, "", series, a)
				done <- err
			}()
			select {
			case err := <-done:
				t.Fatalf("the write returned while the row was held: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			end := "ROLLBACK"
			if commit {
				end = "COMMIT"
			}
			if err := owner.script(end); err != nil {
				t.Fatal(err)
			}
			err = <-done
			switch {
			case commit && (pgCode(err) != pgForeignKeyViolation || pgConstraint(err) != "series_scope_row_fkey"):
				t.Fatalf("the write once the row's delete committed: %v (%s)", err, pgConstraint(err))
			case !commit && err != nil:
				t.Fatalf("the write once the hold rolled back: %v", err)
			}
		})
	}
}

// The behaviour of PostgreSQL that recordScopeRows builds on: an insert
// ON CONFLICT DO NOTHING of a scope's row does not wait on the row where
// another transaction only holds it FOR UPDATE, and answers at once,
// inserting nothing. Where that transaction has deleted the row and marked
// the identifier, the insert waits for it, and once it commits the insert
// is refused by the row's key to its identifier.
func TestPostgresAScopesRowInsertDoesNotWaitOnARowOnlyLocked(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	pgRecordAsOwner(t, db, "scope-a")
	owner := pgOwnerHolding(t, db, `SELECT 1 FROM gateway.scope_rows WHERE "row" = 'scope:scope-a' FOR UPDATE`)
	err, took := pgRuntimeTry(t, db, pgNoScope, "300ms", pgScopeRowInsert, pgNoScope, "scope:scope-a")
	if err != nil || took >= 250*time.Millisecond {
		t.Fatalf("the insert of a row only locked: %v after %v", err, took)
	}
	if _, err := owner.exec(`DELETE FROM gateway.scope_rows WHERE "row" = 'scope:scope-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.exec(`UPDATE gateway.scope_identifiers SET state = 'removed', removed_at = '2026-12-01T00:00:00Z' WHERE identifier = 'scope:scope-a'`); err != nil {
		t.Fatal(err)
	}
	err, took = pgRuntimeTry(t, db, pgNoScope, "300ms", pgScopeRowInsert, pgNoScope, "scope:scope-a")
	if pgCode(err) != pgLockNotAvailable || took < 250*time.Millisecond {
		t.Fatalf("the insert of a row deleted and not committed: %v after %v", err, took)
	}
	done := make(chan error, 1)
	go func() {
		err, _ := pgRuntimeTry(t, db, pgNoScope, "", pgScopeRowInsert, pgNoScope, "scope:scope-a")
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the insert returned while the delete was open: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := owner.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; pgCode(err) != pgForeignKeyViolation || pgConstraint(err) != "scope_rows_identifier_fkey" {
		t.Fatalf("the insert once the mark committed: %v (%s)", err, pgConstraint(err))
	}
}
