package main

// gateway store retain for a scheduler on the PostgreSQL kind (ADR-0048,
// amendment of 2026-12-22, §3; gateway #764).

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Two retains at once: the one holding the migration's lock runs, and the
// other, started while the first holds it, exits 3 at once, removes
// nothing and says no summary; the first removes its session, and its
// summary is its last line.
func TestAPostgresTwoRetainsAtOnceTheSecondExitsHeld(t *testing.T) {
	f := newBesideFixture(t)
	retain := pgRetainLater(t, f.db, f.config, f.retainConfig, f.pub, "s-a")
	type result struct {
		code           int
		stdout, stderr string
		took           time.Duration
	}
	var second *result
	calls := 0
	setHook(t, &retainSeriesHeld, func() error {
		if calls++; calls > 1 {
			return errors.New("a second retain held the sessions")
		}
		began := time.Now()
		code, stdout, stderr := retain()
		second = &result{code, stdout, stderr, time.Since(began)}
		return nil
	})
	code, stdout, stderr := retain()
	if second == nil || second.code != retainExitHeld || second.stdout != "" || second.took > 10*time.Second ||
		lastLine(second.stderr) != "store retain: "+errRetainLockHeld.Error()+"; nothing was removed" || strings.Contains(second.stderr, "summary") {
		t.Fatalf("the second retain: %+v", second)
	}
	if code != 0 || strings.Count(stdout, `"kind":"session-removal"`) != 1 ||
		lastLine(stderr) != "store retain: summary removed=1 receipts=1 payloads=1 kept=0 unacknowledged=0 window=0 scope=0 operator=0" {
		t.Fatalf("the first retain: %d %q %q", code, stdout, stderr)
	}
	if lines := strings.Count(pgRowsFile(t, f.db, "removal_records"), "\n"); lines != 1 {
		t.Fatalf("%d removal record(s) after the two retains", lines)
	}
	if session, payload := f.held(t, "s-a"); session || payload {
		t.Fatalf("after the two retains: s-a held %v, its payload held %v", session, payload)
	}
}
