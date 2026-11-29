package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A sink that fails in the last quarter of the window does not make each
// receipt admit a key: the one admission written is delivered again, after
// a pause, outside the ring's lock, while the current key signs; once
// acknowledged, that key joins the ring.
func TestASinkFailureNearTheWindowEndRetriesOneAdmissionAfterAPause(t *testing.T) {
	root := t.TempDir()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, _ := testRing(t, root, clock, time.Hour)
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	first := ring.keys[0]
	var ids []string
	lockFree, failing := true, true
	ring.deliver = func(record *vObject) error {
		if ring.mu.TryLock() {
			ring.mu.Unlock()
		} else {
			lockFree = false
		}
		id, _ := record.get("admittedKeyId")
		ids = append(ids, string(id.(vString)))
		if failing {
			return errAdmissionNotAcknowledged
		}
		return nil
	}
	t0 := first.notAfter.Add(-10 * time.Minute)
	clock.at = t0
	for i := 0; i < 5; i++ {
		if k, err := ring.keyFor(t0); err != nil || k != first.key {
			t.Fatalf("the current key signs while the next is not acknowledged: %v", err)
		}
	}
	if len(ids) != 1 || len(admissionLines(t, root)) != 2 || ring.pending == nil {
		t.Fatalf("one admission written and tried, then a pause: %d tries, %d lines", len(ids), len(admissionLines(t, root)))
	}
	clock.at = t0.Add(time.Second)
	if _, err := ring.keyFor(clock.at); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[1] != ids[0] || len(admissionLines(t, root)) != 2 {
		t.Fatalf("after the pause the same admission is delivered again: %v, %d lines", ids, len(admissionLines(t, root)))
	}
	failing = false
	clock.at = t0.Add(2 * time.Second)
	if _, err := ring.keyFor(clock.at); err != nil || len(ids) != 2 {
		t.Fatalf("the pause doubles: %v, %d tries", err, len(ids))
	}
	clock.at = t0.Add(3 * time.Second)
	k, err := ring.keyFor(clock.at)
	if err != nil || len(ids) != 3 || len(ring.keys) != 2 || ring.keys[1].key.keyID != ids[0] || k != ring.keys[1].key || ring.pending != nil {
		t.Fatalf("the acknowledged key joins the ring: %v, %v", err, ids)
	}
	if !lockFree {
		t.Fatal("the sink was asked while the ring's lock was held")
	}
}

// An export by scope attributes receipts a short-lived key signed through
// the admissions, and carries them: before, it refused every such receipt
// as failing the signed orders.
func TestAnExportByScopeAttributesReceiptsOfAnAdmittedKey(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	t.Setenv(envSourceEchoStdin, "1")
	root := t.TempDir()
	g, err := newGatewayService(filepath.Join(root, "store"), testSeed, "gateway:test", filepath.Join(root, "registry.jsonl"),
		map[string]sourceSpec{"a": {argv: []string{os.Args[0]}, env: helperEnv, scope: testScope}})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.startReceiptKeys(3600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(g.handler())
	for _, q := range []string{"one", "two"} {
		body := `{"session":"a1","source":"a","scope":` + jsonText(t, testScope) + `,"arguments":{"q":"` + q + `"}}`
		if code, out := post(t, server, "/acquire", body); code != http.StatusOK {
			t.Fatalf("acquire: %d %v", code, out)
		}
	}
	server.Close()
	if !strings.Contains(readFile(t, filepath.Join(g.storeRoot, "receipts", "a1", "0.json")), `"keyId":"`+g.store.receiptKeys.keys[0].key.keyID+`"`) {
		t.Fatal("the scope's receipt is not the admitted key's")
	}
	pub := g.publicKey
	in := exportInputs{authority: g.authority, keyID: keyIDFor(pub), publicKey: pub,
		kind: newFsKind(fsLayout{store: g.storeRoot, registry: g.regPath}), storeRoot: g.storeRoot, scope: testScope}
	out := filepath.Join(t.TempDir(), "export")
	if _, err := writeExport(in, out); err != nil {
		t.Fatalf("an export by scope of an admitted key's receipts: %v", err)
	}
	if readFile(t, filepath.Join(out, "store", admissionsFile)) != readFile(t, filepath.Join(g.storeRoot, admissionsFile)) {
		t.Fatal("the export does not carry the admissions")
	}
}
