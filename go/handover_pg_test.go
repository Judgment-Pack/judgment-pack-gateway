package main

import (
	"testing"
)

// An instance marks its own row once, by the database's clock, with its
// stop bound, fenced on the row: a second mark writes nothing, and so does
// a mark once the row has run out. The renewal and the release leave the
// mark as it is. (That a take of the row writes it NULL is
// TestTheTakeOfALeaseRowWritesEachColumnAndNoStoppingMark's.)
func TestAPostgresInstanceMarksItsOwnRowOnceByTheDatabasesClock(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, leaseA := severalKind(t, db, testSeed, pgStartLeasePeriod)
	mark := func(want bool) {
		t.Helper()
		if marked, err := leaseA.markStopping(90); err != nil || marked != want {
			t.Fatalf("the mark: %v %v, want %v", marked, err, want)
		}
	}
	mark(true)
	rows := asOwnerIn(t, db, pgNoScope, `SELECT stopping_seconds::int8, stopping_since <= pg_catalog.clock_timestamp() AND stopping_since > pg_catalog.clock_timestamp() - interval '1 minute'
		FROM gateway.start_lease WHERE holder = $1`, a.fence)
	if len(rows.rows) != 1 {
		t.Fatalf("the mark reads %v", rows.rows)
	}
	if seconds, ok := pgInt8(rows.rows[0][0]); !ok || seconds != 90 {
		t.Fatalf("the mark's seconds read %v", rows.rows[0][0])
	}
	if recent, ok := pgBool(rows.rows[0][1]); !ok || !recent {
		t.Fatalf("the mark's time is not the database's now: %v", rows.rows[0][1])
	}
	mark(false)
	if err := leaseA.renew(); err != nil {
		t.Fatal(err)
	}
	if err := leaseA.release(); err != nil {
		t.Fatal(err)
	}
	rows = asOwnerIn(t, db, pgNoScope, `SELECT stopping_seconds::int8 FROM gateway.start_lease WHERE holder = $1`, a.fence)
	if len(rows.rows) != 1 {
		t.Fatalf("the renewal or the release cleared the mark: %v", rows.rows)
	}
	if seconds, ok := pgInt8(rows.rows[0][0]); !ok || seconds != 90 {
		t.Fatalf("the renewal or the release cleared the mark: %v", rows.rows)
	}
	asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET stopping_since = NULL, stopping_seconds = NULL WHERE holder = $1`, a.fence)
	mark(false)
}

// A session whose holder's row is live and marked is answered
// seriesHandingOver by an instance with storage.handOver on, within
// stopping_since plus stopping_seconds, read as at most 1,800, plus the
// lease's period, by the database's clock; past it, before it, with the
// member off, or once the row has run out, as before.
func TestAPostgresSessionOfAMarkedHolderIsHandingOverWithinTheBound(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, leaseA := severalKind(t, db, testSeed, pgStartLeasePeriod)
	b, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	b.handOver = true
	if got, _, err := a.claimSeries("held-1", ""); err != nil || got != seriesHeldHere {
		t.Fatalf("a's claim: %v %v", got, err)
	}
	claim := func(name string, want seriesClaim) {
		t.Helper()
		if got, _, err := b.claimSeries("held-1", ""); err != nil || got != want {
			t.Fatalf("%s: the claim %v %v, want %v", name, got, err, want)
		}
		if got, _, err := b.seriesHolding("held-1"); err != nil || got != want {
			t.Fatalf("%s: the holding %v %v, want %v", name, got, err, want)
		}
	}
	claim("not marked", seriesHeldElsewhere)
	if marked, err := leaseA.markStopping(60); err != nil || !marked {
		t.Fatalf("the mark: %v %v", marked, err)
	}
	claim("marked", seriesHandingOver)
	b.handOver = false
	claim("the member off", seriesHeldElsewhere)
	b.handOver = true
	set := func(name, assignment string, want seriesClaim) {
		t.Helper()
		asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET `+assignment+` WHERE holder = $1`, a.fence)
		claim(name, want)
	}
	n := `pg_catalog.clock_timestamp()`
	set("within the bound and the period", `stopping_since = `+n+` - interval '85 seconds', stopping_seconds = 60`, seriesHandingOver)
	set("past the bound and the period", `stopping_since = `+n+` - interval '95 seconds', stopping_seconds = 60`, seriesHeldElsewhere)
	set("within the cap", `stopping_since = `+n+` - interval '1820 seconds', stopping_seconds = 100000`, seriesHandingOver)
	set("past the cap", `stopping_since = `+n+` - interval '1840 seconds', stopping_seconds = 100000`, seriesHeldElsewhere)
	set("a mark to come", `stopping_since = `+n+` + interval '1 hour', stopping_seconds = 60`, seriesHeldElsewhere)
	set("marked again", `stopping_since = `+n+`, stopping_seconds = 60`, seriesHandingOver)
	if err := leaseA.release(); err != nil {
		t.Fatal(err)
	}
	if got, _, err := b.seriesHolding("held-1"); err != nil || got == seriesHandingOver || got == seriesHeldElsewhere {
		t.Fatalf("a row run out, marked: %v %v", got, err)
	}
}
