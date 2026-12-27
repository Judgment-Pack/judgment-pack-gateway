package main

// gateway retain and gateway store retain for a scheduler (ADR-0048,
// amendment of 2026-12-22, §3; gateway #764): an exit status a run, the
// summary line last, and the notes of sessions kept counted past a cap.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// retainSummaryForm is the summary line's one form, as the guides state it.
var retainSummaryForm = regexp.MustCompile(`^(store )?retain: summary removed=\d+ receipts=\d+ payloads=\d+ kept=\d+ unacknowledged=\d+ window=\d+ scope=\d+ empty=\d+ operator=\d+ limit=\d+ due=\d+ deferred=\d+ group=\d+ read=(bounded|whole) unsettled=\d+ overdue=\d+ cleared=\d+$`)

// lastLine is the last line of what a command said.
func lastSaid(said string) string {
	lines := strings.Split(strings.TrimSuffix(said, "\n"), "\n")
	return lines[len(lines)-1]
}

// Each exit status gateway retain answers from a run: 2 for usage, 1 for a
// refusal with nothing removed and no summary, 0 for a removal and for a
// run with nothing to remove, each with its summary last; 3 is the
// registry held (retain_scheduled_unix_test.go), and 4 is not reached
// while acknowledgments come from a file (TestRetainExitStatusOfAnOutcome).
func TestRetainExitStatusesAndTheSummaryLine(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	now := sealTime(t, b1).Add(31 * 24 * time.Hour)
	acks := writeAcks(t,
		retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1).Add(time.Hour))),
		retentionAckLine(retentionAckKey, "b1", b1.signature, b1.finalCount, stampOf(sealTime(t, b1).Add(time.Hour))))

	if code, stdout, stderr := runRetain(config, acks, now, "--limits", "3"); code != 2 || stdout != "" || !strings.Contains(stderr, "usage: gateway retain") {
		t.Fatalf("a usage error: %d %q %q", code, stdout, stderr)
	}
	other := writeAcks(t, retentionAckLine(retentionAckKey, "a1", strings.Repeat("cd", 64), a1.finalCount, stampOf(sealTime(t, a1))))
	code, stdout, stderr := runRetain(config, other, now)
	if code != retainExitRefused || stdout != "" || lastSaid(strings.TrimSuffix(stderr, retainUnlockedLine())) != "retain: nothing was removed" || strings.Contains(stderr, "summary") {
		t.Fatalf("a refusal: %d %q %q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, removalsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused call kept records: %v", err)
	}

	code, stdout, stderr = runRetain(config, acks, now)
	removed := regexp.MustCompile(`retain: removed 2 session\(s\), holding (\d+) receipt\(s\), and (\d+) payload\(s\)\n`).FindStringSubmatch(stderr)
	if code != 0 || strings.Count(stdout, `"kind":"session-removal"`) != 2 || removed == nil {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	// p1, of no scope, is named by no acknowledgment
	want := fmt.Sprintf("retain: summary removed=2 receipts=%s payloads=%s kept=1 unacknowledged=1 window=0 scope=0 empty=0 operator=0 limit=1000 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0", removed[1], removed[2])
	if last := lastSaid(stderr); last != want || !retainSummaryForm.MatchString(last) || removed[1] != "4" {
		t.Fatalf("the summary: %q, want %q", last, want)
	}
	code, stdout, stderr = runRetain(config, acks, now)
	if code != 0 || stdout != "" || lastSaid(stderr) != "retain: summary removed=0 receipts=0 payloads=0 kept=1 unacknowledged=1 window=0 scope=0 empty=0 operator=0 limit=1000 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0" {
		t.Fatalf("a run with nothing left to remove: %d %q %q", code, stdout, stderr)
	}
}

// The status of each outcome: the lock held by another, on either kind, is
// 3 whatever its words; a refusal or any other failure 1; a session kept
// for a person 4, which no run reaches before the sink's kept lines; and
// the summary line's form, pinned.
func TestRetainExitStatusOfAnOutcome(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  removalOutcome
		err  error
		want int
	}{
		{"done", removalOutcome{removed: 3}, nil, 0},
		{"nothing to remove", removalOutcome{}, nil, 0},
		{"the registry held", removalOutcome{}, fmt.Errorf("%w; stop the gateway, then retain", errRegistryHeld), retainExitHeld},
		{"the migration's lock held", removalOutcome{}, fmt.Errorf("%w; nothing was removed", errRetainLockHeld), retainExitHeld},
		{"a failure", removalOutcome{}, errors.New("registry: unreadable"), retainExitRefused},
		{"a refusal", removalOutcome{refused: []string{"nothing was removed"}}, nil, retainExitRefused},
		{"a refusal beside a session kept", removalOutcome{refused: []string{"nothing was removed"}, counts: retainCounts{operator: 1}}, nil, retainExitRefused},
		{"a session kept for a person", removalOutcome{removed: 2, counts: retainCounts{operator: 1}}, nil, retainExitKept},
		{"a limit smaller than every citation group", removalOutcome{counts: retainCounts{limit: 1, deferred: 1, group: 2}}, nil, retainExitKept},
		{"a refusal beside a limit smaller than every group", removalOutcome{refused: []string{"nothing was removed"}, counts: retainCounts{group: 2}}, nil, retainExitRefused},
		{"sessions deferred, others removed", removalOutcome{removed: 1, counts: retainCounts{limit: 2, deferred: 1}}, nil, 0},
		{"sessions held back within 7 days of their due date", removalOutcome{removed: 1, counts: retainCounts{unsettled: 2}}, nil, 0},
		{"a session held back past 7 days", removalOutcome{removed: 1, counts: retainCounts{unsettled: 2, overdue: 1}}, nil, retainExitKept},
		{"every session held back, one past 7 days", removalOutcome{counts: retainCounts{unsettled: 1, overdue: 1}}, nil, retainExitKept},
		{"a refusal beside a session held back past 7 days", removalOutcome{refused: []string{"nothing was removed"}, counts: retainCounts{unsettled: 1, overdue: 1}}, nil, retainExitRefused},
	} {
		if got := retainExit(tc.out, tc.err); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	line := retainSummaryLine(5, retainCounts{receipts: 12, payloads: 3, unacknowledged: 7, window: 2, scope: 1, operator: 4, limit: 50, due: 6, deferred: 2, group: 0})
	if line != "summary removed=5 receipts=12 payloads=3 kept=14 unacknowledged=7 window=2 scope=1 empty=0 operator=4 limit=50 due=6 deferred=2 group=0 read=whole unsettled=0 overdue=0 cleared=0" || !retainSummaryForm.MatchString("retain: "+line) {
		t.Fatalf("the summary line: %q", line)
	}
	if line := retainSummaryLine(0, retainCounts{bounded: true}); !strings.HasSuffix(line, " group=0 read=bounded unsettled=0 overdue=0 cleared=0") || !retainSummaryForm.MatchString("store retain: "+line) {
		t.Fatalf("the summary line of a bounded read: %q", line)
	}
	// the sessions held back for action keys not settled (ADR-0097 §4):
	// the line up to read= is the line before them, byte for byte, and the
	// two members follow it, last; held sessions are in no other member
	held := retainCounts{receipts: 12, payloads: 3, unacknowledged: 7, window: 2, scope: 1, operator: 4, limit: 50, due: 6, deferred: 2}
	before := retainSummaryLine(5, held)
	held.unsettled, held.overdue = 3, 1
	line = retainSummaryLine(5, held)
	if line != strings.TrimSuffix(before, " unsettled=0 overdue=0 cleared=0")+" unsettled=3 overdue=1 cleared=0" || !strings.Contains(line, " kept=14 ") || !retainSummaryForm.MatchString("retain: "+line) {
		t.Fatalf("the summary line of a run that held sessions back: %q", line)
	}
}

// Past retainNoteCap sessions kept for one reason, a note counts the rest:
// a run's output does not grow with every session ever sealed, and the
// counts are whole.
func TestRetainNotesOfSessionsKeptPastTheCapAreCounted(t *testing.T) {
	sealedAt := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	walk := &registryWalk{seals: map[string]seal{}, conflicted: map[string]bool{}}
	var acks []retentionAck
	for i := 0; i < 25; i++ {
		walk.seals[fmt.Sprintf("u%02d", i)] = seal{signature: strings.Repeat("ab", 64), finalCount: 1, sealedAt: stampOf(sealedAt)}
	}
	for i := 0; i < 22; i++ {
		session := fmt.Sprintf("w%02d", i)
		walk.seals[session] = seal{signature: strings.Repeat("cd", 64), finalCount: 1, sealedAt: stampOf(sealedAt)}
		acks = append(acks, retentionAck{line: i + 1, sessionID: session, sealSignature: strings.Repeat("cd", 64), finalCount: 1, acknowledgedAt: sealedAt})
	}
	cfg := &retentionConfig{window: 7 * 24 * time.Hour, windowDays: 7}
	c := chooseRetained(acks, walk, cfg, sealedAt.Add(time.Hour), "",
		func(string, seal) (string, bool) { return "", false },
		func(string) retentionHold { return retentionHold{held: true, scope: "scope-a"} }, nil)
	if len(c.refused) != 0 || len(c.take) != 0 || c.kept != (retainCounts{unacknowledged: 25, window: 22}) {
		t.Fatalf("the choice: %+v", c)
	}
	var unnamed, window int
	for _, note := range c.notes {
		switch {
		case strings.HasSuffix(note, "is named by no acknowledgment; it is kept"):
			unnamed++
		case strings.Contains(note, "is within the retention window until"):
			window++
		}
	}
	if unnamed != retainNoteCap || window != retainNoteCap || len(c.notes) != 2*retainNoteCap+3 ||
		c.notes[len(c.notes)-3] != "2 more session(s) are within the retention window; they are kept, and not named here" ||
		c.notes[len(c.notes)-2] != "5 more session(s) are named by no acknowledgment; they are kept, and not named here" ||
		c.notes[len(c.notes)-1] != "kept 47 sealed session(s): 25 named by no acknowledgment, 22 within the retention window" {
		t.Fatalf("the notes: %q", c.notes)
	}
}
