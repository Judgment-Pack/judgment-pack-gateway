package main

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Schema version 18 (#826): an index of gateway.entries by (scope, series,
// name), by which the reads of one scope's receipts -- an export's cut,
// gateway store retain's walk of a scope's receipts and its read of the
// digests their bytes spell -- read that scope's rows and no other's.

// Schema version 18 is migration 0018, which makes the index, and no
// earlier version names it. The definitions the start holds the schema to
// carry it, so a database where it is missing or made otherwise is refused
// at the start; the primary key stays. Retention's page of every series is
// keyed by the index's columns.
func TestSchemaVersionEighteenIndexesTheEntriesByScope(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 18 || set.versions[17].version != 18 || set.versions[17].name != "0018_entries_scope_index.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 18 as the entries' index by scope", len(set.versions))
	}
	for _, m := range set.versions[:17] {
		if bytes.Contains(m.sql, []byte("entries_scope_series_name_idx")) {
			t.Fatalf("%s names the entries' index by scope, which version 18 makes", m.name)
		}
	}
	for _, d := range []pgDefinition{
		{"entries", "index", "entries_scope_series_name_idx", `CREATE INDEX entries_scope_series_name_idx ON gateway.entries USING btree (scope, series, name)`},
		{"entries", "constraint", "entries_pkey", `PRIMARY KEY (series, name)`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
	if !strings.Contains(pgRetainPage, "(scope, series, name) > ($1, $2, $3) ORDER BY scope, series, name") {
		t.Fatalf("retention's page of every series is not keyed by the index's columns: %s", pgRetainPage)
	}
}

// Migration 0018 moves a database of schema version 17 to 18 with every
// instance stopped: this gateway refuses the database at 17 at its start;
// the migration changes no row and makes the index; and a gateway whose
// migrations end at 17 refuses the database at 18, migrating and starting
// alike, and changes nothing.
func TestAPostgresStoreAtSchemaSeventeenMigratesToTheEntriesScopeIndex(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 18 || set.versions[17].name != "0018_entries_scope_index.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 18 as the entries' index by scope", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:17], grants: pgGrantsOfVersion(t, set.grants, 17)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 17 {
		t.Fatalf("schema version 17: %v %v", applied, err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 17 and this gateway's is %d; apply the store's migrations", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 17: %v", err)
	}
	// recorded first, as a gateway records an identifier before it writes
	// a row of it
	pgRecordAsOwner(t, db, "scope-a", "scope-b")
	for _, scope := range []string{"scope-a", "scope-b"} {
		row := pgRowScope(scope)
		asOwnerIn(t, db, row, `INSERT INTO gateway.series (scope, name) VALUES ($1, $2)`, row, "series-of-"+scope)
		asOwnerIn(t, db, row, `INSERT INTO gateway.entries (scope, series, name, data) SELECT $1, $2, r::text, pg_catalog.convert_to('{"r":' || r::text || '}', 'UTF8')
			FROM pg_catalog.generate_series(0, 2) r`, row, "series-of-"+scope)
	}
	rows := func() string {
		t.Helper()
		var read []string
		for _, scope := range []string{"scope-a", "scope-b"} {
			for _, r := range asOwnerIn(t, db, pgRowScope(scope), `SELECT scope || ' ' || series || ' ' || name || ' ' || pg_catalog.encode(data, 'hex') FROM gateway.entries ORDER BY series, name`).rows {
				read = append(read, string(r[0]))
			}
		}
		return strings.Join(read, "\n")
	}
	before := rows()
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(18)) {
		t.Fatalf("the migration from version 17: %v %v", applied, err)
	}
	if after := rows(); after != before || strings.Count(after, "\n") != 5 {
		t.Fatalf("the migration changed the rows:\n%s\n%s", before, after)
	}
	if err := view.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	fingerprint := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 17", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}

// What the reads of one scope's receipts read, held to what
// docs/postgresql-store.md ("What one scope's reads grow with") says (#826):
// the export's cut of a scope's entries, gateway store retain's walk of a
// scope's receipts in pages and its read of the digests their bytes spell,
// each read for scope a, read as many rows and pages of gateway.entries,
// by the server's own counts, whether scope b holds as many receipts as a
// or ten times as many. On a table never analysed; and on one analysed
// while it held scope a's rows alone, so that its statistics show a as the
// whole table and the planner, left to them, reads b's rows for a. With
// session ids of no order, and with ids in the order the sessions were
// made, which the statistics then show the table to be in: the primary
// key then looks as cheap a way to a's rows as the scope's index.
func TestAPostgresReadsOfOneScopesReceiptsDoNotGrowWithAnothers(t *testing.T) {
	for _, analysed := range []bool{false, true} {
		for _, ordered := range []bool{false, true} {
			t.Run(fmt.Sprintf("analysed=%v,ordered=%v", analysed, ordered), func(t *testing.T) { pgScopeReadsSize(t, analysed, ordered) })
		}
	}
}

// scopeReadCost is what one read of scope a's receipts read of
// gateway.entries, by the server's counts, and the rows it answered.
type scopeReadCost struct {
	rows, pages, answered int64
}

func pgScopeReadsSize(t *testing.T, analysed, ordered bool) {
	const sessions, receipts = 10, 20
	db := newPgTestDB(t)
	db.migrate(t)
	db.asOwner(t, "ALTER TABLE gateway.entries SET (autovacuum_enabled = false)")
	page := retainPageRows
	retainPageRows = 16
	t.Cleanup(func() { retainPageRows = page })
	a, b := pgRowScope("scope-a"), pgRowScope("scope-b")
	pgRecordAsOwner(t, db, "scope-a", "scope-b")
	// the id of scope k's session s: the two scopes' sessions are mixed in
	// the primary key's order, a's and b's in turn where the ids are ordered
	id := `pg_catalog.md5($2::text || '-' || s::text)`
	if ordered {
		id = `pg_catalog.lpad((2 * s + $2::int8)::text, 8, '0')`
	}
	// seed gives scope k's sessions from up to to the receipts first to
	// last, of 1.9 KB each, in the order of their keys
	seed := func(row string, k, from, to, first, last int64) {
		t.Helper()
		if first == 0 {
			asOwnerIn(t, db, row, `INSERT INTO gateway.series (scope, name)
				SELECT $1, `+id+` FROM pg_catalog.generate_series($3::int8, $4::int8 - 1) s ORDER BY s`, row, k, from, to)
		}
		asOwnerIn(t, db, row, `INSERT INTO gateway.entries (scope, series, name, data)
			SELECT $1, `+id+`, r::text, pg_catalog.convert_to(pg_catalog.rpad('{"pad":"', 1900, 'x') || '"}', 'UTF8')
			FROM pg_catalog.generate_series($3::int8, $4::int8 - 1) s, pg_catalog.generate_series($5::int8, $6::int8 - 1) r
			ORDER BY s, r::text`, row, k, from, to, first, last)
	}
	// a payload of scope a no receipt spells: retention's second read reads
	// every receipt of a for it
	payload := "sha256:" + strings.Repeat("ab", 32)
	seed(a, 0, 0, sessions, 0, receipts)
	asOwnerIn(t, db, a, `INSERT INTO gateway.blobs (scope, name, data) VALUES ($1, $2, '\x00')`, a, payload)
	if analysed {
		db.asOwner(t, "ANALYZE gateway.entries")
	}
	seed(b, 1, 0, sessions, 0, receipts)

	// read runs fn in a transaction of scope a's view, on a connection of
	// its own, and holds what the server counts it read; the planner's
	// settings fn turns off are back on for the rest of the transaction
	read := func(fn func(tx pgTx) (int64, error)) scopeReadCost {
		t.Helper()
		rows0, pages0 := pgEntriesRead(t, db)
		k := mustPgKind(t, db)
		var answered int64
		err := k.ofRow(a).transact(pgRead, func(tx pgTx) error {
			var err error
			if answered, err = fn(tx); err != nil {
				return err
			}
			after, err := tx.exec(`SELECT pg_catalog.current_setting('enable_seqscan') || pg_catalog.current_setting('enable_bitmapscan') || pg_catalog.current_setting('enable_sort')`)
			if err != nil {
				return err
			}
			if got := string(after.rows[0][0]); got != "ononon" {
				t.Errorf("after the read, enable_seqscan, enable_bitmapscan and enable_sort are %q, want each on", got)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		k.close()
		rows1, pages1 := pgEntriesRead(t, db)
		return scopeReadCost{rows: rows1 - rows0, pages: pages1 - pages0, answered: answered}
	}
	reads := map[string]func(tx pgTx) (int64, error){
		"the cut's entries": func(tx pgTx) (int64, error) {
			rows, err := pgCutEntryNames(tx, a)
			return int64(len(rows.rows)), err
		},
		"retention's walk": func(tx pgTx) (int64, error) {
			n := int64(0)
			err := retainEachEntry(tx, a, "", func(string, string, []byte) { n++ })
			return n, err
		},
		"retention's payload scan": func(tx pgTx) (int64, error) {
			left, err := retainUnspelled(tx, func(string) error { return nil }, [][2]string{{a, payload}}, "")
			return int64(len(left)), err
		},
	}
	answers := map[string]int64{"the cut's entries": sessions * receipts, "retention's walk": sessions * receipts, "retention's payload scan": 1}
	measure := func(round string) map[string]scopeReadCost {
		t.Helper()
		costs := map[string]scopeReadCost{}
		for name, fn := range reads {
			c := read(fn)
			if c.answered != answers[name] {
				t.Fatalf("%s: %s answered %d, want %d", round, name, c.answered, answers[name])
			}
			t.Logf("%s: %s read %d rows and %d pages of gateway.entries", round, name, c.rows, c.pages)
			costs[name] = c
		}
		return costs
	}
	few := measure(fmt.Sprintf("scope b of %d receipts", sessions*receipts))
	seed(b, 1, 0, sessions, receipts, 10*receipts)
	many := measure(fmt.Sprintf("scope b of %d receipts", 10*sessions*receipts))
	for name := range reads {
		if few[name].rows < sessions*receipts {
			t.Fatalf("%s: the server counts %d rows of gateway.entries read for %d receipts: its statistics (track_counts) do not count what the test asks", name, few[name].rows, sessions*receipts)
		}
		if few[name].rows != many[name].rows || few[name].pages != many[name].pages {
			t.Errorf("%s of scope a read %d rows and %d pages of gateway.entries beside %d receipts of scope b, and %d rows and %d pages beside %d",
				name, few[name].rows, few[name].pages, sessions*receipts, many[name].rows, many[name].pages, 10*sessions*receipts)
		}
	}
}
