//go:build unix

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// A compaction that retires the key's answered entry leaves the take: the
// key, made again, is a new reservation and the record is not its own.
func TestCompactionLeavesATakeInPlace(t *testing.T) {
	h := newRecordUseHarness(t, singleUsePolicy)
	digest := h.record(t)
	a := useKey(1)
	out, err := h.act(h.g, digest, "s-1", a, nil)
	useAnswered(t, "the first write", out, err)
	take := readFile(t, filepath.Join(h.root, "store", "actions", recordUseDirectory, recordUseID("tickets", "query", digest)))
	report, err := compactAt(filepath.Join(h.root, "store"), filepath.Join(t.TempDir(), "archive"), 0, farFuture)
	if err != nil || !strings.Contains(report, "1 retired") || strings.Contains(report, "kept "+recordUseDirectory) {
		t.Fatalf("the compaction: %v\n%s", err, report)
	}
	if after := readFile(t, filepath.Join(h.root, "store", "actions", recordUseDirectory, recordUseID("tickets", "query", digest))); after != take {
		t.Fatal("the compaction changed the take")
	}
	_, err = h.act(h.service(t), digest, "s-2", a, nil)
	useRefused(t, "the key after its entry was retired", err, usedRefusal)
	wantSent(t, h.root, a, 1)
}
