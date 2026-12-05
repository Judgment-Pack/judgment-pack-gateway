package main

// ADR-0071: a descriptor capture retained in a kind's blobs, read again at
// the start of a gateway over the kind and at each acquisition, and carried
// by an export. The PostgreSQL kind's own tests, which run against a
// database, are in descriptor_capture_pg_test.go; these hold the same
// checks over the in-memory kind and the filesystem kind, with no server.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureEnvelope is an MCP adapter's envelope a helper source prints: a
// local capture, which names no endpoint.
const captureEnvelope = `{"result":{"n":1},"acquisition":{"adapter":{"name":"fixture","version":"1","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"endpoint":null,"statement":null,"snapshot":null,"peerIdentity":null,"schema":null,"upstreamToken":null,"observedAt":"2026-10-29T00:00:00Z"}}`

// captureSource is tickets/live, an MCP source of scope with p's provenance.
func captureSource(p descriptorProvenance, scope string) map[string]sourceSpec {
	return map[string]sourceSpec{"tickets/live": {argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", descriptorProvenance: &p, scope: scope}}
}

// A gateway over a kind other than the filesystem one at a path starts only
// where each source's retained capture is in the kind and verifies: a
// missing snapshot or statement, either one's bytes changed, and a
// statement another key signed each refuse the start, naming the source,
// the check and the recapture. An acquisition then carries the provenance.
func TestAGatewayOverAKindHoldsItsRetainedCaptureAtTheStart(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	t.Setenv(envSourceEnvelope, captureEnvelope)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, seedBytes)).Seed()
	for _, tc := range []struct{ name, want string }{
		{"whole", ""},
		{"no snapshot", "descriptor-provenance-missing"},
		{"no statement", "descriptor-provenance-missing"},
		{"a changed snapshot", "descriptor-provenance-mismatch"},
		{"a changed statement", "descriptor-provenance-mismatch"},
		{"a statement another key signed", "descriptor-provenance-mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind := newMemoryKind(nil)
			seed := testSeed
			if tc.name == "a statement another key signed" {
				seed = other
			}
			p, err := newStoreOn("", kind.artifacts(), kind.receipts(), seed, "gateway:test").retainDescriptorCapture([]byte(goodSnapshot), "live")
			if err != nil {
				t.Fatal(err)
			}
			kind.mu.Lock()
			switch tc.name {
			case "no snapshot":
				delete(kind.blobData, p.snapshot)
			case "no statement":
				delete(kind.blobData, p.statement)
			case "a changed snapshot":
				kind.blobData[p.snapshot] = append(copyBytes(kind.blobData[p.snapshot]), ' ')
			case "a changed statement":
				kind.blobData[p.statement] = append(copyBytes(kind.blobData[p.statement]), ' ')
			}
			kind.mu.Unlock()
			g, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, ""))
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), "source tickets/live: "+tc.want+": ") || !strings.Contains(err.Error(), "gateway connect --replace of platform tickets") {
					t.Fatalf("the start: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := g.acquire("capture-1", "tickets/live", newObject(), nil)
			if err != nil {
				t.Fatal(err)
			}
			provenance := out["receipt"].(map[string]any)["acquisition"].(map[string]any)["descriptorProvenance"].(map[string]any)
			if provenance["snapshot"] != p.snapshot || provenance["statement"] != p.statement {
				t.Fatalf("the receipt's provenance: %v", provenance)
			}
			// a capture removed while the gateway serves refuses the next
			// acquisition before its source runs, as on the filesystem kind
			kind.mu.Lock()
			delete(kind.blobData, p.statement)
			kind.mu.Unlock()
			started := g.started.Load()
			if _, err := g.acquire("capture-2", "tickets/live", newObject(), nil); err == nil || !strings.Contains(err.Error(), "descriptor-provenance-missing") {
				t.Fatalf("an acquisition without its statement: %v", err)
			}
			if g.started.Load() != started {
				t.Fatal("the source ran without its retained statement")
			}
		})
	}
}

// A capture read from a kind's blobs is held to the bounds the filesystem
// kind reads it under: a statement past its bound is not read.
func TestABlobDescriptorReaderHoldsTheBound(t *testing.T) {
	kind := newMemoryKind(nil)
	name, err := kind.artifacts().putBlob(bytes.Repeat([]byte("a"), maxDescriptorStatementBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	read := blobDescriptorReader(kind.artifacts())
	if _, err := read(name, maxDescriptorStatementBytes); err == nil {
		t.Fatal("a statement past its bound was read")
	}
	if data, err := read(name, maxDescriptorStatementBytes+1); err != nil || len(data) != maxDescriptorStatementBytes+1 {
		t.Fatalf("%d %v", len(data), err)
	}
}

// exportRoundTrip exports the store config names to a directory and checks
// the export: no finding, and the capture's snapshot and statement among
// its artifacts.
func exportRoundTrip(t *testing.T, config string, p descriptorProvenance) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "export")
	var stdout, stderr bytes.Buffer
	if code := cmdExport([]string{"--config", config, "--out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("export: exit %d: %s", code, stderr.String())
	}
	for _, pin := range []string{p.snapshot, p.statement} {
		if _, err := os.Stat(filepath.Join(out, "store", "artifacts", strings.TrimPrefix(pin, "sha256:"))); err != nil {
			t.Fatalf("the export does not carry %s: %v", pin, err)
		}
	}
	stdout.Reset()
	if code := cmdExport([]string{"--check", out}, &stdout, &stderr); code != 0 || stdout.String() != `{"findings":[],"ok":true}`+"\n" {
		t.Fatalf("check: exit %d: %s %s", code, stdout.String(), stderr.String())
	}
}

// An export of a filesystem store holding a retained capture and a receipt
// that names it round-trips: the check reads the provenance from the
// export's artifacts, as it does on the PostgreSQL kind's export.
func TestAnExportOfAFilesystemStoreHoldingACaptureRoundTrips(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	t.Setenv(envSourceEnvelope, captureEnvelope)
	dir := tempDirAt(t, 0o700)
	seedPath := filepath.Join(dir, "gateway.seed")
	if err := os.WriteFile(seedPath, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "decisions"), 0o700); err != nil {
		t.Fatal(err)
	}
	text := `{"engineVersion":"1","authority":"gateway:test","seed":"` + abs(t, seedPath) + `","store":"` + abs(t, dir, "store") + `","registry":"` + abs(t, dir, "registry.jsonl") + `",` +
		`"decisionRecords":"` + abs(t, dir, "decisions") + `","listen":"127.0.0.1:8787","catalog":"` + abs(t, dir, "catalog") + `","platforms":{}}`
	config := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseEngineConfig([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	p, err := retainConnectedCapture(cfg, "", []byte(goodSnapshot), "live")
	if err != nil {
		t.Fatal(err)
	}
	g, err := newGatewayService(cfg.store, testSeed, cfg.authority, cfg.registry, captureSource(p, ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.acquire("capture-fs", "tickets/live", newObject(), nil); err != nil {
		t.Fatal(err)
	}
	exportRoundTrip(t, config, p)
}
