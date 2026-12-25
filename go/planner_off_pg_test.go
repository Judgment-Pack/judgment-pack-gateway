package main

// pgPlannerOff sets the planner settings it turns off back to the values
// the transaction had, not to the session's defaults (#827). Each test
// skips without a server.

import (
	"testing"
)

// In a transaction that turned enable_sort off itself, as a start's probes
// do (pgProbeByKey), and whose session turned enable_seqscan off, a read
// that turns enable_bitmapscan and enable_sort off holds both off for its
// own statements and leaves each as the transaction had it: enable_sort and
// enable_seqscan off, enable_bitmapscan on; and so for a read that turns
// enable_seqscan off.
func TestAPostgresThePlannerSettingsAreSetBackToTheTransactions(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	k := mustPgKind(t, db)
	settings := func(tx pgTx) string {
		t.Helper()
		rows, err := tx.exec(`SELECT pg_catalog.current_setting('enable_seqscan') || ',' || pg_catalog.current_setting('enable_bitmapscan') || ',' || pg_catalog.current_setting('enable_sort')`)
		if err != nil {
			t.Fatal(err)
		}
		return string(rows.rows[0][0])
	}
	for _, c := range []struct {
		name          string
		off           []string
		within, after string
	}{
		{"in index order", pgInIndexOrder, "off,off,off", "off,on,off"},
		{"no table scan", pgNoTableScan, "off,on,off", "off,on,off"},
	} {
		err := k.transact(pgRead, func(tx pgTx) error {
			// the session's setting, which RESET would not give back
			if _, err := tx.exec(`SET SESSION enable_seqscan = off`); err != nil {
				return err
			}
			if _, err := tx.exec(`SELECT pg_catalog.set_config('enable_sort', 'off', true)`); err != nil {
				return err
			}
			if before := settings(tx); before != "off,on,off" {
				t.Fatalf("%s: before the read the settings are %q", c.name, before)
			}
			var within string
			if err := pgPlannerOff(tx, c.off, func() error {
				within = settings(tx)
				return nil
			}); err != nil {
				return err
			}
			if within != c.within {
				t.Errorf("%s: within the read the settings are %q, want %q", c.name, within, c.within)
			}
			if after := settings(tx); after != c.after {
				t.Errorf("%s: after the read the settings are %q, want %q, as the transaction had them", c.name, after, c.after)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}
