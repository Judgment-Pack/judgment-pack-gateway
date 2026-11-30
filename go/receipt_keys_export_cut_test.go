package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An export by scope carries the admissions of the keys its receipts name
// and no other (ADR-0068 §6): a key admitted after the scope's receipts,
// which signed none of them, is left out, while the whole store's export
// carries both.
func TestAnExportByScopeCarriesOnlyTheAdmissionsItsReceiptsName(t *testing.T) {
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
	body := `{"session":"a1","source":"a","scope":` + jsonText(t, testScope) + `,"arguments":{"q":"one"}}`
	if code, out := post(t, server, "/acquire", body); code != http.StatusOK {
		t.Fatalf("acquire: %d %v", code, out)
	}
	server.Close()
	ring := g.store.receiptKeys
	used := ring.keys[0].key.keyID
	ring.mu.Lock()
	err = ring.renew(ring.now(), false)
	ring.mu.Unlock()
	if err != nil || len(ring.keys) != 2 {
		t.Fatalf("a second admission: %v", err)
	}
	unused := ring.keys[1].key.keyID
	store := readFile(t, filepath.Join(g.storeRoot, admissionsFile))
	if !strings.Contains(store, `"admittedKeyId":"`+unused+`"`) {
		t.Fatal("the store holds no admission of the second key")
	}
	pub := g.publicKey
	export := func(scope string) string {
		in := exportInputs{authority: g.authority, keyID: keyIDFor(pub), publicKey: pub,
			kind: newFsKind(fsLayout{store: g.storeRoot, registry: g.regPath}), storeRoot: g.storeRoot, scope: scope}
		out := filepath.Join(t.TempDir(), "export")
		if _, err := writeExport(in, out); err != nil {
			t.Fatalf("export (scope %q): %v", scope, err)
		}
		return readFile(t, filepath.Join(out, "store", admissionsFile))
	}
	cut := export(testScope)
	if !strings.Contains(cut, `"admittedKeyId":"`+used+`"`) || strings.Contains(cut, `"admittedKeyId":"`+unused+`"`) {
		t.Fatalf("the cut's admissions are not those its receipts name:\n%s", cut)
	}
	if !bytes.HasPrefix([]byte(store), []byte(cut)) || strings.Count(cut, "\n") != 1 {
		t.Fatalf("the cut's admission is not the store's line byte for byte:\n%s", cut)
	}
	if whole := export(""); whole != store {
		t.Fatal("the whole store's export does not carry every admission")
	}
}
