package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// faultyBlobs is a blob space whose every read meets err.
type faultyBlobs struct {
	blobSpace
	err error
}

func (b faultyBlobs) getBlob(string) ([]byte, error) { return nil, b.err }

// A retained capture the store could not be read for is not called missing
// (#688): the start and a re-read say the store's fault, and nothing says
// to capture it again. One the store does not hold, or one past its bound,
// is missing as before; either way nothing is accepted.
func TestARetainedCaptureThatCannotBeReadIsNotCalledMissing(t *testing.T) {
	p := &descriptorProvenance{snapshot: digestOf("a snapshot"), statement: digestOf("a statement"), binding: "tickets@sha256:" + strings.Repeat("ab", 32)}
	sources := map[string]sourceSpec{"tickets/live": {descriptorProvenance: p}}
	g := &gatewayService{authority: "gateway:test", keyWalk: func() ([]reachedKey, error) { return nil, nil }}
	hold := func(err error) error {
		return g.holdRetainedCaptures(sources, func(string) (*store, error) { return &store{artifacts: faultyBlobs{err: err}}, nil })
	}
	dropped := storeFailure(faultUnreadable, "blob", errors.New("the connection was dropped"))
	err := hold(dropped)
	if err == nil || !errors.Is(err, dropped) || !strings.Contains(err.Error(), "could not be read from the store's rows of no scope: ") ||
		strings.Contains(err.Error(), "descriptor-provenance-missing") || strings.Contains(err.Error(), "connect --replace") {
		t.Fatalf("a fault: %v", err)
	}
	for _, absent := range []error{storeFailure(faultAbsent, "blob", nil), errDescriptorArtifactBound} {
		if err := hold(absent); err == nil || !strings.Contains(err.Error(), "descriptor-provenance-missing: ") || !strings.Contains(err.Error(), "gateway connect --replace of platform tickets") {
			t.Fatalf("%v: %v", absent, err)
		}
	}

	// the filesystem kind's repin reads the store directory: an artifact
	// that is there and is not a regular file is a fault, one that is not
	// there is missing
	root := t.TempDir()
	g.store = &store{root: root}
	if err := os.MkdirAll(filepath.Join(root, "artifacts", strings.TrimPrefix(p.snapshot, "sha256:")), 0o700); err != nil {
		t.Fatal(err)
	}
	err = g.holdRepinnedCaptures(sources, nil)
	if err == nil || !strings.Contains(err.Error(), "could not be read from the store directory: ") || strings.Contains(err.Error(), "connect --replace") {
		t.Fatalf("a directory where the snapshot is: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(root, "artifacts")); err != nil {
		t.Fatal(err)
	}
	if err := g.holdRepinnedCaptures(sources, nil); err == nil || !strings.Contains(err.Error(), "descriptor-provenance-missing: ") || !strings.Contains(err.Error(), "gateway connect --replace") {
		t.Fatalf("no snapshot: %v", err)
	}
}

// A rotation while serving drops the provenance keys kept (#688): the next
// check walks the registry again and reaches the new key, so a statement
// gateway connect --replace signs under it is not refused until a restart.
func TestARotationWhileServingDropsTheProvenanceKeysKept(t *testing.T) {
	standInKeyService(t)
	g, _, _ := ksService(t, nil)
	before, err := g.provenanceKeys()
	if err != nil || len(before) == 0 {
		t.Fatalf("before: %v %v", before, err)
	}
	one := keyIDFor(ksKey("one").Public().(ed25519.PublicKey))
	g.rereadConfig = func() (engineConfig, error) {
		return engineConfig{signingKeyVersion: ksVersion1, signingPublicKey: hex.EncodeToString(ksKey("one").Public().(ed25519.PublicKey))}, nil
	}
	if _, err := g.rotateOnHangup(ksStamper); err != nil {
		t.Fatal(err)
	}
	after, err := g.provenanceKeys()
	if err != nil || len(after) != len(before)+1 || after[len(after)-1].keyID != one {
		t.Fatalf("after the rotation: %d keys before, %d after, %v", len(before), len(after), err)
	}
}
