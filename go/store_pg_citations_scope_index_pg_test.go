package main

// Schema version 25 (ADR-0095, amendment of 2026-12-27): the index of the
// receipts' citations by scope, so the check of the citations' key to the
// scope's row, at gateway store remove-scope's step 10 under the locks
// every scope's seals and starts need, reads that scope's citations alone.

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Schema version 25 is migration 0025, which makes the index of the
// citations by scope, and no earlier version names it. The definitions the
// start holds the schema to carry it; the primary key and the index on the
// cited session stay.
func TestSchemaVersionTwentyFiveIndexesTheCitationsByScope(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 25 || set.versions[24].version != 25 || set.versions[24].name != "0025_entry_citations_scope_index.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 25 as the citations' index by scope", len(set.versions))
	}
	for _, m := range set.versions[:24] {
		if bytes.Contains(m.sql, []byte("entry_citations_scope_idx")) {
			t.Fatalf("%s names the citations' index by scope, which version 25 makes", m.name)
		}
	}
	for _, d := range []pgDefinition{
		{"entry_citations", "index", "entry_citations_scope_idx", `CREATE INDEX entry_citations_scope_idx ON gateway.entry_citations USING btree (scope)`},
		{"entry_citations", "index", "entry_citations_cited_idx", `CREATE INDEX entry_citations_cited_idx ON gateway.entry_citations USING btree (cited)`},
		{"entry_citations", "constraint", "entry_citations_pkey", `PRIMARY KEY (series, name, cited)`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
}

// Every table whose column refers to gateway.scope_rows by a foreign key
// has a valid index, of every row, whose first column is that column: the
// check of each key at the delete of a scope's row (gateway store
// remove-scope's step 10, under the start lease's lock and the log's
// append lock) reads that scope's rows alone, not the table. The keys are
// read from the live catalog of a migrated database, so a table keyed
// later without such an index fails here; the keyed tables are the eleven
// of pgScopeRowKeyed. Under enable_seqscan off, the plan of each key's
// check, the statement PostgreSQL runs for it, reads by an index.
func TestAPostgresTableKeyedToTheScopeRowsHasAnIndexLeadingWithItsKey(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	keys := pgTestQuery(t, db.inDB, `SELECT c.conrelid::pg_catalog.regclass::text, c.conname::text, a.attname::text,
			pg_catalog.array_length(c.conkey, 1)::text,
			(SELECT pg_catalog.string_agg(i.indexrelid::pg_catalog.regclass::text, ' ' ORDER BY i.indexrelid::pg_catalog.regclass::text)
				FROM pg_catalog.pg_index i
				WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1] AND i.indpred IS NULL AND i.indisvalid)
		FROM pg_catalog.pg_constraint c
		JOIN pg_catalog.pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
		WHERE c.contype = 'f' AND c.confrelid = (SELECT r.oid FROM pg_catalog.pg_class r
			JOIN pg_catalog.pg_namespace n ON n.oid = r.relnamespace WHERE n.nspname = 'gateway' AND r.relname = 'scope_rows')
		ORDER BY 1`)
	var tables []string
	for _, k := range keys.rows {
		table, key, column, n, indexes := string(k[0]), string(k[1]), string(k[2]), string(k[3]), string(k[4])
		tables = append(tables, strings.TrimPrefix(table, "gateway."))
		if column != "scope" || n != "1" {
			t.Errorf("%s's key %s to the scope rows is of %s, %s column(s), not of the column scope alone", table, key, column, n)
		}
		if k[4] == nil || indexes == "" {
			t.Errorf("%s has no index whose first column is %s, which its key %s refers to the scope rows by: the key's check at a scope's removal reads the whole table", table, column, key)
		}
	}
	if want := slices.Sorted(slices.Values(pgScopeRowKeyed)); !slices.Equal(tables, want) {
		t.Fatalf("the tables keyed to the scope rows are %v, not %v", tables, want)
	}
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	row := pgRowScope("scope-a")
	if err := c.script("BEGIN; SET LOCAL ROLE " + db.roles.owner + "; SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		t.Fatal(err)
	}
	for _, table := range pgScopeRowKeyed {
		// the table's name is one of the constants of pgScopeRowKeyed
		plan, err := c.exec(`EXPLAIN SELECT 1 FROM ONLY gateway.`+table+` x WHERE $1::text OPERATOR(pg_catalog.=) scope FOR KEY SHARE OF x`, row)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, l := range plan.rows {
			lines = append(lines, string(l[0]))
		}
		text := strings.Join(lines, "\n")
		if strings.Contains(text, "Seq Scan") || !strings.Contains(text, "Index") {
			t.Errorf("the check of gateway.%s's key to the scope rows reads the table:\n%s", table, text)
		}
	}
	if err := c.script("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
}

// Migration 0025 moves a database of schema version 24 to 25 with every
// instance stopped: this gateway refuses the database at 24 at its start;
// the migration changes no row and makes the index; and a gateway whose
// migrations end at 24 refuses the database at 25, migrating and starting
// alike, and changes nothing.
func TestAPostgresStoreAtSchemaTwentyFourMigratesToTheCitationsScopeIndex(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 25 || set.versions[24].name != "0025_entry_citations_scope_index.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 25 as the citations' index by scope", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:24], grants: pgGrantsOfVersion(t, set.grants, 24)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 24 {
		t.Fatalf("schema version 24: %v %v", applied, err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 24 and this gateway's is %d; apply the store's migrations", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 24: %v", err)
	}
	// a session, a receipt and its citation of each of two scopes, each
	// recorded first, as a gateway records an identifier before it writes
	// a row of it
	pgRecordAsOwner(t, db, "scope-a", "scope-b")
	for _, scope := range []string{"scope-a", "scope-b"} {
		row := pgRowScope(scope)
		asOwnerIn(t, db, row, pgScopeRowWrites[0].insert, row)
		asOwnerIn(t, db, row, pgScopeRowWrites[len(pgScopeRowWrites)-1].insert, row)
	}
	rows := func() string {
		t.Helper()
		var read []string
		for _, scope := range []string{"scope-a", "scope-b"} {
			for _, r := range asOwnerIn(t, db, pgRowScope(scope), `SELECT t::text FROM gateway.entry_citations t ORDER BY series, name, cited`).rows {
				read = append(read, string(r[0]))
			}
		}
		return strings.Join(read, "\n")
	}
	before := rows()
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(25)) {
		t.Fatalf("the migration from version 24: %v %v", applied, err)
	}
	if after := rows(); after != before || strings.Count(after, "\n") != 1 {
		t.Fatalf("the migration changed the rows:\n%s\n%s", before, after)
	}
	if err := view.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	fingerprint := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 24", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}
