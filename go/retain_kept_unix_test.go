//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Kept files a writer of the store named and filled with control
// characters: each note quotes the name bounded and escaped, and none of
// the bytes reaches stderr as written; past retainNoteCap the notes stop,
// one line counting the rest, and the counts stay exact. The usable line's
// session is removed, and the call exits 4.
func TestRetainBoundsAndEscapesWhatAKeptFileSays(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	keepLine(t, g.storeRoot, "a1", retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1))))
	forged := "\x1b[2J\x1b]0;forged\x07\r\nretain: summary removed=99 " + strings.Repeat("n", 200)
	writeKept(t, g.storeRoot, forged, []byte("{\"sessionId\":\"\x1b[31m\"}\x1b[0m\n"))
	for i := range retainNoteCap + 2 {
		writeKept(t, g.storeRoot, fmt.Sprintf("zz%02d\x1b", i), []byte("\x07not a line\x1b"))
	}
	code, stdout, stderr := runRetainKept(config, sealTime(t, a1).Add(31*24*time.Hour))
	escaped := printable(boundedText(forged, keptNameBound))
	if code != retainExitKept || len(removedSessions(stdout)) != 1 || removedSessions(stdout)[0] != "a1" ||
		!strings.Contains(stderr, "the acknowledgment kept as "+escaped+" is not canonical JSON; the session is kept") ||
		!strings.Contains(stderr, "3 more session(s) are of a kept acknowledgment that cannot be used; they are kept, and not named here") ||
		!strings.Contains(lastSaid(stderr), " operator=23 ") || strings.Count(stderr, "; the session is kept") != retainNoteCap {
		t.Fatalf("retain: %d %q %q", code, stdout, stderr)
	}
	for _, b := range []byte(strings.ReplaceAll(stderr, "\n", "")) {
		if b < 0x20 || b == 0x7f {
			t.Fatalf("a control character reached stderr: %q", stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, retentionAcksDir, forged)); err != nil {
		t.Fatalf("the forged file: %v", err)
	}
}
