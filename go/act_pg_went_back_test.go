package main

// /act on the PostgreSQL kind where the instance finds the database went
// back after the action was admitted and before its dispatch is claimed
// (gateway #740, #822): the check just before the claim refuses the action,
// so nothing is claimed and nothing is sent.

import (
	"strings"
	"testing"
)

// pgAttemptRows is how many dispatch markers db holds.
func pgAttemptRows(t *testing.T, bed *pgActBed) string {
	t.Helper()
	rows := asOwnerIn(t, bed.db, pgNoScope, `SELECT pg_catalog.count(*)::text FROM gateway.action_attempts WHERE $1 = $1`, pgNoScope)
	return string(rows.rows[0][0])
}

// The database is found gone back between an action's admission, which
// passed, and the claim of its dispatch: the action is refused as every
// call is once the database went back, no dispatch marker is written and
// the write is not sent. Once the finding is cleared, the same key is sent
// once, at the same instance and, for another key, at another.
func TestAPostgresInstanceFoundGoneBackAfterAdmissionClaimsAndSendsNothing(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	same, other := strings.Repeat("4", 64), strings.Repeat("5", 64)
	want := gateStopped{several: a.g.claimer != nil, handOver: a.g.taker != nil}.Error()

	reached := 0
	pgActBeforeClaim = func() {
		reached++
		a.kind.wentBack.Store(true)
	}
	t.Cleanup(func() { pgActBeforeClaim = nil })
	markers := pgAttemptRows(t, bed)
	_, err := actionKeysAct(a.g, c, "back-after-admission", same)
	pgActBeforeClaim = nil
	if reached != 1 {
		t.Fatalf("the action reached the claim's check %d times", reached)
	}
	if err == nil || err.Error() != want {
		t.Fatalf("an action found gone back after its admission: %v", err)
	}
	if got := pgAttemptRows(t, bed); got != markers {
		t.Fatalf("a dispatch marker was claimed: %s rows before, %s after", markers, got)
	}
	wantSent(t, bed.root, same, 0)

	a.kind.wentBack.Store(false)
	if _, err := actionKeysAct(a.g, c, "after-same", same); err != nil {
		t.Fatalf("the key at the same instance: %v", err)
	}
	if _, err := actionKeysAct(b.g, c, "after-other", other); err != nil {
		t.Fatalf("the key at another instance: %v", err)
	}
	wantSent(t, bed.root, same, 1)
	wantSent(t, bed.root, other, 1)
}
