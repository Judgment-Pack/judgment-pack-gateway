package main

// gateway retain --acknowledgments-kept (ADR-0048, amendment of 2026-12-22,
// §1.6 and §3.3): the lines the sink signed and the gateway kept, read back
// and checked again under the keys pinned now; a session whose kept line
// cannot be used is kept and named, the rest removed, and the call exits 4.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// keepLine keeps a line for the session as the serving process does.
func keepLine(t *testing.T, storeRoot, session string, line []byte) {
	t.Helper()
	if err := (fsRetentionAcks{storeRoot}).keep(session, bytes.TrimSuffix(line, []byte{'\n'})); err != nil {
		t.Fatal(err)
	}
}

// writeKept writes a file among the kept lines as the run-time login could:
// any name, any bytes.
func writeKept(t *testing.T, storeRoot, name string, data []byte) {
	t.Helper()
	dir := filepath.Join(storeRoot, retentionAcksDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func runRetainKept(config string, now time.Time, rest ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	args := append([]string{"--config", config, "--acknowledgments-kept", "--by", "operator-1"}, rest...)
	code := cmdRetainAt(args, &stdout, &stderr, fixedStamp(removalStamp), func() time.Time { return now })
	return code, stdout.String(), stderr.String()
}

// A kept line past the window removes its session, and the line with it;
// the summary names the SHA-256 of the line as a file's; a second run
// removes nothing.
func TestRetainRemovesBySinkLinesKept(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	line := retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1).Add(time.Hour)))
	keepLine(t, g.storeRoot, "a1", line)
	now := sealTime(t, a1).Add(31 * 24 * time.Hour)
	code, stdout, stderr := runRetainKept(config, now)
	summary := retentionSummary(1, "sha256:"+sha256Hex(line), []string{keyIDFor(retentionAckKey.Public().(ed25519.PublicKey))})
	if code != 0 || !strings.Contains(stdout, `"sessionId":"a1"`) || !strings.Contains(stderr, summary) || !retainSummaryForm.MatchString(lastSaid(stderr)) {
		t.Fatalf("retain: %d %q %q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, retentionAcksDir, "a1")); !os.IsNotExist(err) {
		t.Fatalf("the kept line outlived its session: %v", err)
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, "receipts", "a1")); !os.IsNotExist(err) {
		t.Fatalf("a1 is still there: %v", err)
	}
	if code, stdout, stderr := runRetainKept(config, now); code != 0 || stdout != "" {
		t.Fatalf("a second run: %d %q %q", code, stdout, stderr)
	}
}

// Every kept line that cannot be used keeps its session alone, named; the
// usable one is removed, and the call exits 4. Nothing a writer of the
// store's files can write -- a line under a key not pinned, one under the
// pinned key's id that does not verify, a line for another seal, a line
// copied under another session's name, bytes that are no line -- removes a
// session. A genuine line for a session of no scope identifier is no fault:
// that session is kept, counted under scope=, and not for a person.
func TestRetainKeepsAndNamesEachSessionWhoseKeptLineCannotBeUsed(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	p1 := sealOf(t, g.regPath, g.publicKey, "p1")
	at := func(s seal) string { return stampOf(sealTime(t, s).Add(time.Hour)) }
	good := retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, at(a1))
	keepLine(t, g.storeRoot, "a1", good)
	// b1: under a key no configuration pins, then the same relabelled with
	// the pinned key's id
	writeKept(t, g.storeRoot, "b1", relabelledAck(t, retentionAckLine(otherAckKey, "b1", b1.signature, b1.finalCount, at(b1)), otherAckKey, retentionAckKey))
	// p1: genuine, of no scope identifier
	keepLine(t, g.storeRoot, "p1", retentionAckLine(retentionAckKey, "p1", p1.signature, p1.finalCount, at(p1)))
	// a genuine line copied under a name that is not its session's, and
	// bytes that are no line
	writeKept(t, g.storeRoot, "c9", good)
	writeKept(t, g.storeRoot, "zz", []byte("not a line"))
	now := sealTime(t, p1).Add(31 * 24 * time.Hour)
	code, stdout, stderr := runRetainKept(config, now)
	for _, want := range []string{
		"the acknowledgment kept for session b1 does not verify under retention.acknowledgedBy, key " + keyIDFor(retentionAckKey.Public().(ed25519.PublicKey)) + "; the session is kept",
		"session p1 is of no scope identifier; it goes only with its whole store, and is kept",
		"the acknowledgment kept as c9 names another session than the one it is kept under; the session is kept",
		"the acknowledgment kept as zz is not one line and a line feed; the session is kept",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("not named: %q\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, "kept for session p1") {
		t.Errorf("the session of no scope was kept for a person:\n%s", stderr)
	}
	if code != retainExitKept || len(removedSessions(stdout)) != 1 || removedSessions(stdout)[0] != "a1" || !strings.Contains(lastSaid(stderr), " scope=1 empty=0 operator=3 ") {
		t.Fatalf("retain: %d %q %q", code, stdout, stderr)
	}
	for _, session := range []string{"b1", "p1"} {
		if _, err := os.Stat(filepath.Join(g.storeRoot, "receipts", session)); err != nil {
			t.Fatalf("%s was removed: %v", session, err)
		}
	}
}

// A scheduled run over a store whose every sealed session has a kept line,
// as the sink answers every seal: the session of no scope identifier, which
// retention never removes, is kept under scope= with no warning, and the
// run exits 0 with the scoped session past the window removed. The same
// session named by a line of a file still refuses the call.
func TestAScheduledRunKeepsASessionOfNoScopeUnderItsKeptLineWithoutAWarning(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	p1 := sealOf(t, g.regPath, g.publicKey, "p1")
	at := func(s seal) string { return stampOf(sealTime(t, s).Add(time.Hour)) }
	keepLine(t, g.storeRoot, "a1", retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, at(a1)))
	pLine := retentionAckLine(retentionAckKey, "p1", p1.signature, p1.finalCount, at(p1))
	keepLine(t, g.storeRoot, "p1", pLine)
	now := sealTime(t, p1).Add(31 * 24 * time.Hour)
	// the first run removes a1; the next, scheduled, removes nothing, and
	// neither warns
	for run, want := range []string{"a1", ""} {
		code, stdout, stderr := runRetainKept(config, now)
		if code != 0 || strings.Join(removedSessions(stdout), ",") != want || strings.Contains(stderr, "the session is kept") ||
			!strings.Contains(stderr, "session p1 is of no scope identifier; it goes only with its whole store, and is kept") ||
			!strings.Contains(lastSaid(stderr), " scope=1 empty=0 operator=0 ") {
			t.Fatalf("run %d: %d %q %q", run+1, code, stdout, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, "receipts", "a1")); !os.IsNotExist(err) {
		t.Fatalf("a1 is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, "receipts", "p1")); err != nil {
		t.Fatalf("p1 was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, retentionAcksDir, "p1")); err != nil {
		t.Fatalf("p1's kept line was removed: %v", err)
	}
	// a line of the operator's file naming it refuses the call, as before
	code, stdout, stderr := runRetainKept(config, now, "--acknowledgments", writeAcks(t, pLine))
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, "acknowledgment line 1 names session p1, which is of no scope identifier; it goes only with its whole store") {
		t.Fatalf("a file naming p1: %d %q %q", code, stdout, stderr)
	}
}

// A line for another seal of the session -- one replayed from an earlier
// seal, or from another store -- keeps the session, named.
func TestRetainKeepsASessionWhoseKeptLineNamesAnotherSeal(t *testing.T) {
	g, config := retainStore(t)
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	keepLine(t, g.storeRoot, "b1", retentionAckLine(retentionAckKey, "b1", strings.Repeat("ab", 64), b1.finalCount, stampOf(sealTime(t, b1))))
	code, stdout, stderr := runRetainKept(config, sealTime(t, b1).Add(31*24*time.Hour))
	if code != retainExitKept || stdout != "" || !strings.Contains(stderr, "the acknowledgment kept for session b1 names it under another seal than the store holds; the session is kept") {
		t.Fatalf("retain: %d %q %q", code, stdout, stderr)
	}
}

// A key dropped from retention.acknowledgedBy leaves its kept lines
// unusable: the session is kept and named, and nothing is removed under a
// key no longer pinned.
func TestRetainKeepsASessionWhoseKeptLineIsUnderAKeyNoLongerPinned(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	keepLine(t, g.storeRoot, "a1", retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1))))
	text := readFile(t, config)
	pinned := hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey))
	rotated := strings.Replace(text, pinned, hex.EncodeToString(otherAckKey.Public().(ed25519.PublicKey)), 1)
	if err := os.WriteFile(config, []byte(rotated), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runRetainKept(config, sealTime(t, a1).Add(31*24*time.Hour))
	if code != retainExitKept || stdout != "" || !strings.Contains(stderr, "the acknowledgment kept for session a1 names a key that retention.acknowledgedBy does not list; the session is kept") {
		t.Fatalf("retain: %d %q %q", code, stdout, stderr)
	}
}

// With a file beside the kept lines, a session the file names is taken from
// the file, and a fault of the file still refuses the whole call.
func TestRetainWithAFileAndKeptLines(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	// the kept line of a1 is under a key not pinned; the file's verifies
	writeKept(t, g.storeRoot, "a1", retentionAckLine(otherAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1))))
	keepLine(t, g.storeRoot, "b1", retentionAckLine(retentionAckKey, "b1", b1.signature, b1.finalCount, stampOf(sealTime(t, b1))))
	now := sealTime(t, b1).Add(31 * 24 * time.Hour)
	bad := writeAcks(t, retentionAckLine(retentionAckKey, "a1", strings.Repeat("ab", 64), a1.finalCount, stampOf(sealTime(t, a1))))
	if code, stdout, stderr := runRetainKept(config, now, "--acknowledgments", bad); code != retainExitRefused || stdout != "" || !strings.Contains(stderr, "acknowledgment line 1 names session a1 under another seal than the store holds") {
		t.Fatalf("a file's fault: %d %q %q", code, stdout, stderr)
	}
	file := retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1)))
	code, stdout, stderr := runRetainKept(config, now, "--acknowledgments", writeAcks(t, file))
	if got := removedSessions(stdout); code != 0 || len(got) != 2 || strings.Contains(stderr, "kept for session a1") {
		t.Fatalf("a file and kept lines: %d %q %q", code, stdout, stderr)
	}
}

// --acknowledgments-kept is a flag of no value, given once; one of it and
// --acknowledgments is needed.
func TestRetainKeptFlagUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--config", "c", "--by", "operator-1"},
		{"--config", "c", "--acknowledgments-kept", "--acknowledgments-kept", "--by", "operator-1"},
	} {
		var stdout, stderr bytes.Buffer
		if code := cmdRetainAt(args, &stdout, &stderr, fixedStamp(removalStamp), time.Now); code != 2 {
			t.Errorf("%v: %d %q", args, code, stderr.String())
		}
	}
	if o, msg := parseRetain([]string{"--acknowledgments-kept", "--config", "c", "--by", "operator-1"}); msg != "ok" || !o.kept || o.acks != "" {
		t.Fatalf("the flag alone: %+v %q", o, msg)
	}
}

// A kept line was held at delivery to no more than 300 seconds past the
// serving gateway's clock (retentionAckClockTolerance): one stamped up to
// that far past retain's clock is not due yet, its session kept within the
// window, not for a person, with no exit 4; one stamped past it keeps its
// session for a person, named, and the call exits 4.
func TestRetainReadsAKeptLineStampedWithinTheClockToleranceAsNotYetDue(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	now := sealTime(t, a1).Add(time.Hour)
	if sb := sealTime(t, b1).Add(time.Hour); sb.After(now) {
		now = sb
	}
	keepLine(t, g.storeRoot, "a1", retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(now.Add(retentionAckClockTolerance))))
	code, stdout, stderr := runRetainKept(config, now)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "session a1 is within the retention window until ") || strings.Contains(stderr, "the session is kept") ||
		!strings.Contains(lastSaid(stderr), " window=1 scope=0 empty=0 operator=0 ") {
		t.Fatalf("a line %s past the clock: %d %q %q", retentionAckClockTolerance, code, stdout, stderr)
	}
	keepLine(t, g.storeRoot, "b1", retentionAckLine(retentionAckKey, "b1", b1.signature, b1.finalCount, stampOf(now.Add(retentionAckClockTolerance+time.Second))))
	code, stdout, stderr = runRetainKept(config, now)
	if code != retainExitKept || stdout != "" ||
		!strings.Contains(stderr, "the acknowledgment kept for session b1 names it at a time later than this command's clock; the session is kept") ||
		!strings.Contains(lastSaid(stderr), " window=1 scope=0 empty=0 operator=1 ") {
		t.Fatalf("a line a second past the tolerance: %d %q %q", code, stdout, stderr)
	}
}
