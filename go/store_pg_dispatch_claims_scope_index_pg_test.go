package main

// Schema version 20 (ADR-0097 §2): the index of the dispatch claims by
// scope, so a read of one scope's action journal reads that scope's claims.

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Schema version 20 is migration 0020, which makes the index of the
// dispatch claims by scope, and no earlier version names it. The
// definitions the start holds the schema to carry it; the primary key
// stays.
func TestSchemaVersionTwentyIndexesTheDispatchClaimsByScope(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 20 || set.versions[19].version != 20 || set.versions[19].name != "0020_action_attempts_scope_index.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 20 as the dispatch claims' index by scope", len(set.versions))
	}
	for _, m := range set.versions[:19] {
		if bytes.Contains(m.sql, []byte("action_attempts_scope_idx")) {
			t.Fatalf("%s names the dispatch claims' index by scope, which version 20 makes", m.name)
		}
	}
	for _, d := range []pgDefinition{
		{"action_attempts", "index", "action_attempts_scope_idx", `CREATE INDEX action_attempts_scope_idx ON gateway.action_attempts USING btree (scope)`},
		{"action_attempts", "constraint", "action_attempts_pkey", `PRIMARY KEY (namespace, attempt)`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
}

// Migration 0020 moves a database of schema version 19 to 20 with every
// instance stopped: this gateway refuses the database at 19 at its start;
// the migration changes no row and makes the index; and a gateway whose
// migrations end at 19 refuses the database at 20, migrating and starting
// alike, and changes nothing.
func TestAPostgresStoreAtSchemaNineteenMigratesToTheDispatchClaimsScopeIndex(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 20 || set.versions[19].name != "0020_action_attempts_scope_index.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 20 as the dispatch claims' index by scope", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:19], grants: pgGrantsOfVersion(t, set.grants, 19)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 19 {
		t.Fatalf("schema version 19: %v %v", applied, err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 19 and this gateway's is %d; apply the store's migrations", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 19: %v", err)
	}
	// recorded first, as a gateway records an identifier before it writes
	// a row of it
	pgRecordAsOwner(t, db, "scope-a", "scope-b")
	for _, scope := range []string{"scope-a", "scope-b"} {
		row := pgRowScope(scope)
		asOwnerIn(t, db, row, `INSERT INTO gateway.action_attempts (scope, namespace, attempt, closed, holder, written)
			SELECT $1, pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to($1 || ' ' || n::text, 'UTF8')), 'hex'), 1, false, 'instance-' || pg_catalog.repeat('c', 32), '2026-12-01T00:00:00Z'
			FROM pg_catalog.generate_series(0, 2) n`, row)
	}
	rows := func() string {
		t.Helper()
		var read []string
		for _, scope := range []string{"scope-a", "scope-b"} {
			for _, r := range asOwnerIn(t, db, pgRowScope(scope), `SELECT t::text FROM gateway.action_attempts t ORDER BY namespace, attempt`).rows {
				read = append(read, string(r[0]))
			}
		}
		return strings.Join(read, "\n")
	}
	before := rows()
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(20)) {
		t.Fatalf("the migration from version 19: %v %v", applied, err)
	}
	if after := rows(); after != before || strings.Count(after, "\n") != 5 {
		t.Fatalf("the migration changed the rows:\n%s\n%s", before, after)
	}
	if err := view.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	fingerprint := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 19", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}
