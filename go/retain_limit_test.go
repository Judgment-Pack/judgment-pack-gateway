package main

// --limit on gateway retain and gateway store retain (ADR-0048, amendment
// of 2026-12-22, §3.6; gateway #764): a run removes at most so many
// sessions, oldest first, says what it left, and the next run takes up
// where it stopped.

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// removedSessions is the session ids of the records a run printed.
func removedSessions(stdout string) []string {
	var ids []string
	for _, m := range regexp.MustCompile(`"kind":"session-removal".*?"sessionId":"([^"]+)"`).FindAllStringSubmatch(stdout, -1) {
		ids = append(ids, m[1])
	}
	return ids
}

// --limit 1 removes one session a run, the oldest first, exit 0 with the
// rest counted as due; the runs that follow take up where it stopped, and
// what they removed together is what one run with no --limit removes from
// a store made alike.
func TestRetainLimitStopsResumesAndMatchesAnUnlimitedRun(t *testing.T) {
	acksOf := func(g *gatewayService) (string, time.Time) {
		a1 := sealOf(t, g.regPath, g.publicKey, "a1")
		b1 := sealOf(t, g.regPath, g.publicKey, "b1")
		// b1 acknowledged first, a1 an hour later: b1 is the older by
		// the later of the two times
		return writeAcks(t,
			retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, b1).Add(2*time.Hour))),
			retentionAckLine(retentionAckKey, "b1", b1.signature, b1.finalCount, stampOf(sealTime(t, b1).Add(time.Hour)))), sealTime(t, b1).Add(31 * 24 * time.Hour)
	}
	whole, wholeConfig := retainStore(t)
	acks, now := acksOf(whole)
	code, stdout, stderr := runRetain(wholeConfig, acks, now)
	unlimited := removedSessions(stdout)
	if code != 0 || len(unlimited) != 2 || !strings.HasSuffix(lastSaid(stderr), "limit=1000 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("a run with no --limit: %d %q %q", code, stdout, stderr)
	}

	g, config := retainStore(t)
	acks, now = acksOf(g)
	var union []string
	for i, want := range []struct {
		session string
		due     string
	}{{"b1", "due=1 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0"}, {"a1", "due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0"}, {"", "due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0"}} {
		code, stdout, stderr := runRetain(config, acks, now, "--limit", "1")
		got := removedSessions(stdout)
		if code != 0 || !retainSummaryForm.MatchString(lastSaid(stderr)) || !strings.HasSuffix(lastSaid(stderr), "limit=1 "+want.due) ||
			(want.session == "" && len(got) != 0) || (want.session != "" && !slices.Equal(got, []string{want.session})) {
			t.Fatalf("run %d with --limit 1: %d %q %q", i+1, code, stdout, stderr)
		}
		if stopped := strings.Contains(stderr, "retain: --limit 1 stopped this run: 1 more session(s) past retention under an acknowledgment are left for the next run\n"); stopped != strings.HasPrefix(want.due, "due=1 ") {
			t.Fatalf("run %d says it was stopped: %v: %q", i+1, stopped, stderr)
		}
		union = append(union, got...)
	}
	slices.Sort(union)
	slices.Sort(unlimited)
	if !slices.Equal(union, unlimited) {
		t.Fatalf("the limited runs removed %v, one run with no limit %v", union, unlimited)
	}

	for _, bad := range []string{"10001", "01", "00", "+5", "-1", "-0", "five", ""} {
		code, stdout, stderr := runRetain(config, acks, now, "--limit", bad)
		if code != 2 || stdout != "" || (bad != "" && !strings.Contains(stderr, "retain: --limit is a whole number of sessions from 1 to 10000, or 0 for no limit\n")) {
			t.Errorf("--limit %q: %d %q %q", bad, code, stdout, stderr)
		}
	}
}

// The order a limit takes in: a session recorded as removed already whose
// files are left first, then the oldest by the later of the seal's time and
// the acknowledgment's, then by session id.
func TestRetainLimitTakesTheOldestFirst(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c := retentionChoice{
		take:   map[string]string{"s1": "x", "s2": "x", "s3": "x", "s4": "x"},
		finish: map[string]string{"f9": "x"},
		since:  map[string]time.Time{"s1": base.Add(3 * time.Hour), "s2": base.Add(time.Hour), "s3": base.Add(2 * time.Hour), "s4": base.Add(time.Hour)},
	}
	c.limitTo(3)
	if len(c.finish) != 1 || len(c.take) != 2 || c.take["s2"] == "" || c.take["s4"] == "" || c.kept.due != 2 || c.kept.limit != 3 {
		t.Fatalf("--limit 3: %+v", c)
	}
	c = retentionChoice{take: map[string]string{"s1": "x"}, finish: map[string]string{}, since: map[string]time.Time{"s1": base}}
	if c.limitTo(1); len(c.take) != 1 || c.kept.due != 0 || len(c.notes) != 0 {
		t.Fatalf("a limit not reached: %+v", c)
	}
}
