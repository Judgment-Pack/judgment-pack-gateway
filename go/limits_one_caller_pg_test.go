package main

import "testing"

// On the PostgreSQL kind under limits.shared, with two live instances, one
// identity holds one per-caller share of ceil(limit/2) on an instance, as
// itself and as a reservation sender alike (ADR-0057's amendment of
// 2026-12-27): the share is the instance's memory, and no caller key
// reaches a row.
func TestAPostgresSharedIdentityHoldsOneSplitShare(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	_, _ = severalKind(t, db, testSeed, pgStartLeasePeriod)
	l, _ := sharedOnKind(t, a, nil, oneSplitShareEntries())
	if got := l.shared.live.Load(); got != 2 {
		t.Fatalf("the instance counts %d live instances, want 2", got)
	}
	assertOneSplitShare(t, l, "scope-a")
}
