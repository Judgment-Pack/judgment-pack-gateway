//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// gateway retain while another holds the registry's lock -- a serving
// gateway, a rotation, another retain -- exits 3 at once, nothing done and
// no summary; once the lock is let go, the next run removes.
func TestRetainExitsHeldWhileTheRegistryIsHeld(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	acks := writeAcks(t, retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1))))
	now := sealTime(t, a1).Add(31 * 24 * time.Hour)
	held, err := lockRegistry(g.regPath)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	code, stdout, stderr := runRetain(config, acks, now)
	if code != retainExitHeld || stdout != "" || time.Since(began) > 10*time.Second ||
		!strings.HasPrefix(lastLine(stderr), "retain: "+errRegistryHeld.Error()) || !strings.HasSuffix(stderr, "; stop the gateway, then retain\n") || strings.Contains(stderr, "summary") {
		t.Fatalf("beside a holder of the registry: %d %q %q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, "receipts", "a1")); err != nil {
		t.Fatalf("a1 after the run beside the holder: %v", err)
	}
	held.Close()
	if code, stdout, stderr = runRetain(config, acks, now); code != 0 || strings.Count(stdout, `"kind":"session-removal"`) != 1 || !retainSummaryForm.MatchString(lastLine(stderr)) {
		t.Fatalf("once the lock is let go: %d %q %q", code, stdout, stderr)
	}
}
