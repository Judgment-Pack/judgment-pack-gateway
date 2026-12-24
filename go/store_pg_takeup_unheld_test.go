package main

import (
	"errors"
	"testing"
)

// A kind that holds no row of the start lease takes no series up: the
// holder's row it would write names that row, so the take-up is refused
// before the ended holder's writes are settled or any row is written, and
// the series stays as it was.
func TestAPostgresKindHoldingNoLeaseRowTakesNoSeriesUp(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	held, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if claim, _, err := held.claimSeries("s-ended", ""); err != nil || claim != seriesHeldHere {
		t.Fatalf("the series: %v %v", claim, err)
	}
	if rows := asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET expires = pg_catalog.clock_timestamp() WHERE holder = $1 RETURNING holder`, held.fence); len(rows.rows) != 1 {
		t.Fatalf("the holder's row was not ended: %v", rows.rows)
	}
	lease := func() string {
		rows := asOwnerIn(t, db, pgNoScope, `SELECT coalesce(pg_catalog.string_agg(l::text, E'\n' ORDER BY l::text), '') FROM gateway.start_lease l`)
		return string(rows.rows[0][0])
	}
	before := lease()

	unheld := db.open(t, nil)
	if unheld.fence != "" {
		t.Fatal("the kind holds a row of the start lease")
	}
	err := unheld.ofNoScope().transact(pgWriteCommitted, func(tx pgTx) error {
		h, err := pgReadSeriesHolding(tx, pgNoScope, "s-ended", unheld.fence)
		if err != nil || h == nil || h.holder != held.fence || h.live {
			t.Fatalf("the holding read: %+v %v", h, err)
		}
		_, _, err = unheld.takeUpUnheld(tx, pgNoScope, "s-ended", h)
		return err
	})
	if !errors.Is(err, errPgTakeUpUnheld) {
		t.Fatalf("the take-up by a kind holding no row: %v", err)
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT count(*)::text FROM gateway.series_holders`); string(rows.rows[0][0]) != "0" {
		t.Fatalf("a holder's row was written: %s", rows.rows[0][0])
	}
	if after := lease(); after != before {
		t.Fatalf("the ended holder's row changed:\nbefore %s\nafter  %s", before, after)
	}
}
