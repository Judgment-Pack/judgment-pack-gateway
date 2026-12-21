package main

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// pgStoppingMark is the stopping mark's columns of gateway.start_lease
// (schema version 15; ADR-0084, decision 3).
var pgStoppingMark = []string{"stopping_seconds", "stopping_since"}

// Schema version 15 is migration 0015, which adds the stopping mark to
// gateway.start_lease, and no earlier version names it. The definitions the
// start holds the schema to carry both columns, nullable and with no
// default, and their checks, so a database where one is missing or made
// otherwise is refused at the start.
func TestSchemaVersionFifteenAddsTheLeasesStoppingMark(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 15 || set.versions[14].version != 15 || set.versions[14].name != "0015_lease_stopping.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 15 as the stopping mark's", len(set.versions))
	}
	for _, m := range set.versions[:14] {
		if bytes.Contains(m.sql, []byte("stopping_")) {
			t.Fatalf("%s names the stopping mark, which version 15 adds", m.name)
		}
	}
	for _, d := range []pgDefinition{
		{"start_lease", "column", "stopping_seconds", `integer`},
		{"start_lease", "column", "stopping_since", `timestamp with time zone`},
		{"start_lease", "constraint", "start_lease_stopping_check", `CHECK (((stopping_since IS NULL) = (stopping_seconds IS NULL)))`},
		{"start_lease", "constraint", "start_lease_stopping_seconds_check", `CHECK ((stopping_seconds >= 0))`},
		{"start_lease", "constraint", "start_lease_stopping_since_check", `CHECK (isfinite(stopping_since))`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
}

// The take of a row of the lease writes each column the definitions give
// the row, the takeover of an expired row and a new row's take alike, and
// writes the stopping mark NULL (ADR-0084, decision 3): a row taken over
// never carries its last holder's mark, and a column added to the row is
// not left for a takeover to inherit.
func TestTheTakeOfALeaseRowWritesEachColumnAndNoStoppingMark(t *testing.T) {
	var columns []string
	for _, d := range pgDefinitions {
		if d.table == "start_lease" && d.kind == "column" {
			columns = append(columns, d.name)
		}
	}
	over := regexp.MustCompile(`(?s)UPDATE gateway\.start_lease l SET (.*?)\s+FROM old,`).FindStringSubmatch(pgStartLeaseTakeOver)
	fresh := regexp.MustCompile(`(?s)INSERT INTO gateway\.start_lease \(([^)]*)\)\s+SELECT (.*?) FROM \(SELECT`).FindStringSubmatch(pgStartLeaseTakeNew)
	if over == nil || fresh == nil {
		t.Fatal("the take's statements are not of the form the test reads")
	}
	takenOver := map[string]string{}
	for _, item := range strings.Split(over[1], ",") {
		column, value, ok := strings.Cut(strings.TrimSpace(item), " = ")
		if !ok {
			t.Fatalf("the takeover sets %q", item)
		}
		takenOver[column] = strings.TrimSpace(value)
	}
	names, values := strings.Split(fresh[1], ","), strings.Split(fresh[2], ",")
	if len(names) != len(values) {
		t.Fatalf("a new row's take names %d columns and %d values", len(names), len(values))
	}
	inserted := map[string]string{}
	for i, name := range names {
		inserted[strings.TrimSpace(name)] = strings.TrimSpace(values[i])
	}
	for _, take := range []struct {
		name    string
		written map[string]string
	}{{"the takeover of an expired row", takenOver}, {"a new row's take", inserted}} {
		for _, column := range columns {
			if _, ok := take.written[column]; !ok {
				t.Errorf("%s does not write the column %s of gateway.start_lease", take.name, column)
			}
		}
		for column := range take.written {
			if !slices.Contains(columns, column) {
				t.Errorf("%s writes %s, which the definitions the start holds do not give gateway.start_lease", take.name, column)
			}
		}
		for _, column := range pgStoppingMark {
			if value := take.written[column]; value != "NULL" {
				t.Errorf("%s writes %s as %q; a take writes no stopping mark", take.name, column, value)
			}
		}
	}
}

// Migration 0015 moves a database of schema version 14 to 15 with every
// instance stopped: a row of the lease from before holds no mark; the
// checks refuse half a mark, a time that is not finite and a negative
// bound; and a take writes no mark. The takeover of an expired row clears
// the mark its last holder left, a new row's take writes none, a renewal
// and a release leave the holder's own mark as it is, and the takeover of
// a released row clears it.
func TestAPostgresStoreAtSchemaFourteenMigratesToTheLeasesStoppingMark(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 15 || set.versions[14].name != "0015_lease_stopping.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 15 as the stopping mark's", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:14], grants: pgGrantsOfVersion(t, set.grants, 14)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 14 {
		t.Fatalf("schema version 14: %v %v", applied, err)
	}
	before := newTestLeaseHolder(t)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.start_lease (holder, several, key_id, authority, renewed, expires)
		SELECT $1, true, $2, 'gateway:test', n.now - interval '1 minute', n.now - interval '1 second' FROM (SELECT pg_catalog.clock_timestamp() AS now) n`,
		before, strings.Repeat("a", 32))
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(15)) {
		t.Fatalf("the migration from version 14: %v %v", applied, err)
	}
	// marks reads each row's holder and whether it holds no mark
	marks := func() map[string]bool {
		t.Helper()
		read := map[string]bool{}
		for _, row := range pgTestQuery(t, db.runtime, `SELECT holder, stopping_since IS NULL AND stopping_seconds IS NULL FROM gateway.start_lease`).rows {
			read[string(row[0])], _ = pgBool(row[1])
		}
		return read
	}
	if got := marks(); len(got) != 1 || !got[before] {
		t.Fatalf("a row from before reads %v", got)
	}
	for _, set := range []string{
		"stopping_since = pg_catalog.clock_timestamp()",
		"stopping_seconds = 60",
		"stopping_since = 'infinity', stopping_seconds = 60",
		"stopping_since = '-infinity', stopping_seconds = 60",
		"stopping_since = pg_catalog.clock_timestamp(), stopping_seconds = -1",
	} {
		if err := ownerStatementErr(t, db, pgNoScope, "UPDATE gateway.start_lease SET "+set); pgCode(err) != pgCheckViolation {
			t.Errorf("a lease row with %s: %v", set, err)
		}
	}
	mark := `UPDATE gateway.start_lease SET stopping_since = pg_catalog.clock_timestamp(), stopping_seconds = 1800 WHERE holder = $1`
	asOwnerIn(t, db, pgNoScope, mark, before)
	if got := marks(); got[before] {
		t.Fatal("the mark was not written")
	}
	_, leaseA := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if got := marks(); len(got) != 1 || !got[leaseA.holder] {
		t.Fatalf("the takeover of a marked row: %v", got)
	}
	_, leaseB := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if got := marks(); len(got) != 2 || !got[leaseA.holder] || !got[leaseB.holder] {
		t.Fatalf("a new row's take: %v", got)
	}
	asOwnerIn(t, db, pgNoScope, mark, leaseB.holder)
	if err := leaseB.renew(); err != nil {
		t.Fatal(err)
	}
	if err := leaseB.release(); err != nil {
		t.Fatal(err)
	}
	if got := marks(); len(got) != 2 || got[leaseB.holder] {
		t.Fatalf("a renewal and a release of a marked row: %v", got)
	}
	_, leaseC := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if got := marks(); len(got) != 2 || !got[leaseA.holder] || !got[leaseC.holder] {
		t.Fatalf("the takeover of a marked row released: %v", got)
	}
}
