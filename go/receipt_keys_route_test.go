package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A gateway that admits no receipt key has no admission route: the bare
// path and a key id under it answer 404, not the mux's redirect to the
// subtree. With a ring the route answers an admission's line.
func TestTheAdmissionRouteIsRegisteredOnlyWithARing(t *testing.T) {
	get := func(g *gatewayService, path string) (int, string) {
		rec := httptest.NewRecorder()
		g.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code, rec.Body.String()
	}
	st, err := newStore(t.TempDir(), testSeed, "gateway:test")
	if err != nil {
		t.Fatal(err)
	}
	none := &gatewayService{store: st, storeRoot: st.root}
	for _, path := range []string{strings.TrimSuffix(admissionRoute, "/"), admissionRoute, admissionRoute + strings.Repeat("0", 32)} {
		if code, _ := get(none, path); code != http.StatusNotFound {
			t.Fatalf("no ring, %s: %d, not 404", path, code)
		}
	}
	root := t.TempDir()
	st, err = newStore(root, testSeed, "gateway:test")
	if err != nil {
		t.Fatal(err)
	}
	g := &gatewayService{store: st, storeRoot: root}
	if err := g.startReceiptKeys(3600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.closeReceiptKeys)
	k := g.store.receiptKeys.keys[0]
	if code, body := get(g, admissionRoute+k.key.keyID); code != http.StatusOK || body != string(k.line) {
		t.Fatalf("a ring's admission route: %d %s", code, body)
	}
}
