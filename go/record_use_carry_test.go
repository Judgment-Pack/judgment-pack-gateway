package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A store rotation carries every take into the new store: the record stays
// taken there, and a rerun over takes already carried holds them to the
// same bytes.
func TestAStoreRotationCarriesTheTakes(t *testing.T) {
	h := newRecordUseHarness(t, singleUsePolicy)
	digest := h.record(t)
	out, err := h.act(h.g, digest, "s-1", useKey(1), nil)
	useAnswered(t, "the first write", out, err)
	id := recordUseID("tickets", "query", digest)
	take := readFile(t, filepath.Join(h.root, "store", "actions", recordUseDirectory, id))
	dir := t.TempDir()
	newStore, newRegistry := filepath.Join(dir, "store"), filepath.Join(dir, "registry.jsonl")
	if code, stdout, stderr := rotateOn(t, h.g, writeSeedFile(t, t.TempDir(), testSeed), newStore, newRegistry, "2026-11-19T00:00:01Z"); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if got := readFile(t, filepath.Join(newStore, "actions", recordUseDirectory, id)); got != take {
		t.Fatalf("the new store's take is %q, was %q", got, take)
	}
	use := &recordUse{id: id}
	useRefused(t, "the record in the new store", use.holdUnusedIn(fsActionSpace{root: newStore}, nil), usedRefusal)
	// a rerun finds the takes carried, and refuses a take of other bytes
	if err := newStoreFree(newStore, filepath.Join(dir, "absent.jsonl")); err != nil {
		t.Fatalf("a new store holding only the takes carried: %v", err)
	}
	if err := carryRecordTakes(h.g.storeRoot, newStore); err != nil {
		t.Fatalf("carried again: %v", err)
	}
	path := filepath.Join(newStore, "actions", recordUseDirectory, id)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"useVersion":"1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := carryRecordTakes(h.g.storeRoot, newStore); err == nil || !strings.Contains(err.Error(), "other bytes") {
		t.Fatalf("a take of other bytes in the new store: %v", err)
	}
}
