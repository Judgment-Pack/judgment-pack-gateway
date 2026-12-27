package main

// gateway store retain for a scheduler on the PostgreSQL kind (ADR-0048,
// amendment of 2026-12-22, §3; gateway #764).

import (
	"bytes"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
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
		lastSaid(second.stderr) != "store retain: "+errRetainLockHeld.Error()+"; nothing was removed" || strings.Contains(second.stderr, "summary") {
		t.Fatalf("the second retain: %+v", second)
	}
	if code != 0 || strings.Count(stdout, `"kind":"session-removal"`) != 1 ||
		lastSaid(stderr) != "store retain: summary removed=1 receipts=1 payloads=1 kept=0 unacknowledged=0 window=0 scope=0 empty=0 operator=0 limit=1000 due=0 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0" {
		t.Fatalf("the first retain: %d %q %q", code, stdout, stderr)
	}
	if lines := strings.Count(pgRowsFile(t, f.db, "removal_records"), "\n"); lines != 1 {
		t.Fatalf("%d removal record(s) after the two retains", lines)
	}
	if session, payload := f.held(t, "s-a"); session || payload {
		t.Fatalf("after the two retains: s-a held %v, its payload held %v", session, payload)
	}
}

// --limit on the PostgreSQL kind: three acknowledged sessions, one a run,
// oldest first, each run exit 0 with the rest due, and a fourth run finds
// nothing; the three runs removed every session one run with no limit
// would.
func TestAPostgresStoreRetainLimitStopsAndResumes(t *testing.T) {
	f := newBesideFixture(t)
	for _, session := range []string{"s-b", "s-c"} {
		f.acquire(t, f.server, session)
		if code, got := post(t, f.server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, got)
		}
	}
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	var lines [][]byte
	var last time.Time
	// acknowledged in the order s-c, s-a, s-b: the runs take them so
	for i, session := range []string{"s-c", "s-a", "s-b"} {
		s := sealOf(t, filepath.Join(seals, "registry"), f.pub, session)
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
		lines = append(lines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Duration(i+1)*time.Hour))))
	}
	acks := writeAcks(t, lines...)
	connection := writeConnection(t, f.db.migrator)
	run := func() (int, string, string) {
		var out, errs bytes.Buffer
		code := cmdStoreRetainAt([]string{"--connection-file", connection, "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
			"--config", f.retainConfig, "--acknowledgments", acks, "--by", "operator-1", "--limit", "1", "--timeout", "60"},
			&out, &errs, fixedStamp(removalStamp), func() time.Time { return last.Add(31 * 24 * time.Hour) })
		return code, out.String(), errs.String()
	}
	var union []string
	for i, want := range []struct{ session, tail string }{{"s-c", "limit=1 due=2 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0"}, {"s-a", "limit=1 due=1 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0"}, {"s-b", "limit=1 due=0 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0"}, {"", "limit=1 due=0 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0"}} {
		code, stdout, stderr := run()
		got := removedSessions(stdout)
		if code != 0 || !retainSummaryForm.MatchString(lastSaid(stderr)) || !strings.HasSuffix(lastSaid(stderr), want.tail) ||
			(want.session == "" && len(got) != 0) || (want.session != "" && !slices.Equal(got, []string{want.session})) {
			t.Fatalf("run %d with --limit 1: %d %q %q", i+1, code, stdout, stderr)
		}
		union = append(union, got...)
	}
	slices.Sort(union)
	if !slices.Equal(union, []string{"s-a", "s-b", "s-c"}) {
		t.Fatalf("the limited runs removed %v", union)
	}
	for _, session := range union {
		if held, _ := f.held(t, session); held {
			t.Fatalf("after the runs, %s is held", session)
		}
	}
}
