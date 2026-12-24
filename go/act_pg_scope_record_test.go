package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// pgScopeActionRows is how many rows of the scope row the four scoped
// action tables and the series hold, each in its view, as the owner reads
// them.
func pgScopeActionRows(t *testing.T, db *pgTestDB, row string) string {
	t.Helper()
	held := ""
	for _, table := range append(append([]string(nil), pgScopedActionTables...), "series") {
		rows := asOwnerIn(t, db, row, `SELECT pg_catalog.count(*)::text FROM gateway.`+table+` WHERE scope = $1`, row)
		held += table + " " + string(rows.rows[0][0]) + "; "
	}
	return held
}

// Every write of a scope identifier's action rows -- a reservation, a
// closed reservation, a first scope, a delegated subject's first scope, an
// action's series, and each write of an entry: a dispatch claim, a close,
// a not-dispatched answer and an answer -- goes through a view of the scope
// that writes only once the instance recorded the identifier in
// gateway.scope_identifiers (inScope, heldToRecord). Before then each is
// refused and writes nothing, so every scoped action row is of a recorded
// identifier: what a store rotation and its pending check read, and what
// gateway store remove-scope removes.
func TestThePostgresKindRecordsAScopeBeforeEveryActionWriteOfIt(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, 5*time.Minute)
	b, _ := severalKind(t, db, testSeed, 5*time.Minute)
	j := conformJournal(t, pgActionSpace{k: a}, "scope-x")
	unrecorded := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, errScopeNotRecorded) {
			t.Errorf("%s of a scope not recorded: %v", what, err)
		}
	}
	key := testNamespace("key", "scope-x")
	_, err := j.reserveEntry(key, conformIdentity, nil)
	unrecorded("a reservation", err)
	unrecorded("a closed reservation", j.reserveClosed(testNamespace("closed", "scope-x"), conformIdentity, nil))
	unrecorded("a first scope", j.holdKeyIndex(conformFirst("subject-x")))
	unrecorded("a delegated subject's first scope", j.holdSubjectKey(testNamespace("subject", "scope-x"), conformScopeOf("root-x")))
	_, _, _, err = a.actionSeries("series-x", "scope-x", false, true)
	unrecorded("an action's series", err)
	x := pgRowScope("scope-x")
	none := "action_entries 0; action_records 0; action_attempts 0; action_key_index 0; series 0; "
	if got := pgScopeActionRows(t, db, x); got != none {
		t.Fatalf("a refused write left rows: %s", got)
	}

	// recorded by another instance, the entry is there; this one, which
	// has not recorded the identifier, reads it and writes none of it
	if err := b.recordScopes([]string{"scope-x"}); err != nil {
		t.Fatal(err)
	}
	conformEntry(t, conformJournal(t, pgActionSpace{k: b}, "scope-x"), key)
	e, err := j.openEntry(key, conformIdentity, nil)
	if err != nil {
		t.Fatalf("the entry, read where the identifier is not recorded: %v", err)
	}
	unrecorded("a dispatch claim", e.claimDispatchTaking(1, nil, "", nil))
	unrecorded("a close", e.closeDispatch(1))
	unrecorded("a not-dispatched answer", e.releaseDispatch(1, "the write program was never started"))
	unrecorded("an answer", e.recordAnswer("s-x", map[string]any{"receipt": map[string]any{"sessionId": "s-x", "callIndex": 0, "signature": strings.Repeat("e", 64)}}))
	// the entry another instance reserved, and nothing this one wrote
	if got := pgScopeActionRows(t, db, x); got != "action_entries 1; action_records 0; action_attempts 0; action_key_index 0; series 0; " {
		t.Fatalf("a refused entry write left rows: %s", got)
	}
}
