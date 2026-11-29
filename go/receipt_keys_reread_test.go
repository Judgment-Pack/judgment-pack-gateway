package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A scope a platform re-read adds signs through the instance's one ring
// (ADR-0068 §8), as every scope opened at the start does: its receipts are
// the admitted key's, never the key-service key's while the posture says
// receipt-keys.
func TestAPostgresPlatformRereadAddsAScopeThatSignsThroughTheRing(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA), "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	if err := h.g.startReceiptKeys(3600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.g.closeReceiptKeys)
	ring := h.g.store.receiptKeys
	h.write(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta), 0 removed") {
		t.Fatalf("stderr: %q\n%s", said, h.said.String())
	}
	served := h.g.served.Load()
	if served == nil || len(served.scoped) < 2 {
		t.Fatal("the re-read swapped in no scope it added")
	}
	for scope, st := range served.scoped {
		if st.receiptKeys != ring {
			t.Fatalf("scope %s signs through no ring, or another", scope)
		}
	}
	code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b", "beta/history", callerScopeB), "b")
	if code != http.StatusOK {
		t.Fatalf("B's caller on beta: %d %s", code, out)
	}
	if admitted := ring.keys[len(ring.keys)-1].key.keyID; !strings.Contains(out, `"keyId":"`+admitted+`"`) || strings.Contains(out, `"keyId":"`+h.g.store.keyID+`"`) {
		t.Fatalf("the added scope's receipt is not the admitted key's (%s): %s", admitted, out)
	}
}
