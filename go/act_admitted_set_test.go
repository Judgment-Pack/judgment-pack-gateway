package main

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// /act is held to the set its request was admitted under, as /acquire is
// (ADR-0064 §6): its reach step, every step of the ladder and its
// read-back read that set, whatever a re-read swapped in since. Removed: an
// action admitted while tickets-b was served runs, and its read-back reads
// tickets-b/live, though the set in force no longer has either. Added: an
// action admitted before tickets-b was served is answered as by a gateway
// that never served it, though the set in force has it.
func TestAnActionRunsAgainstTheSetItWasAdmittedUnder(t *testing.T) {
	for _, removal := range []bool{true, false} {
		name := map[bool]string{true: "removal", false: "add"}[removal]
		t.Run(name, func(t *testing.T) {
			h := actScopeSetup(t)
			actionKeysMode(t, h.root, "write", "drop")
			with := h.g.sources
			without := maps.Clone(with)
			delete(without, "tickets-b/write")
			delete(without, "tickets-b/live")
			admitted, inForce := with, without
			if !removal {
				admitted, inForce = without, with
			}
			h.g.served.Store(&servedSet{sources: inForce, scoped: h.g.scoped, limits: h.g.limits})
			handler := h.g.handler()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := context.WithValue(r.Context(), admittedSetKey{}, admittedSet{set: &servedSet{sources: admitted}})
				handler.ServeHTTP(w, r.WithContext(ctx))
			}))
			t.Cleanup(server.Close)
			key := strings.Repeat("e", 64)
			code, out := authed(t, server, "/act", h.body("act-straddle", "tickets-b", scopeB, key, h.decisionB, h.cite("b-read", h.scopedSig)), h.tokenB)
			if !removal {
				if code != http.StatusForbidden || out["refusedAt"] != "scope-identifier" {
					t.Fatalf("an action admitted before its platform was added: %d %v", code, out)
				}
				return
			}
			if code != http.StatusOK {
				t.Fatalf("an action admitted before its platform was removed: %d %v", code, out)
			}
			reconciliation, _ := out["reconciliation"].(map[string]any)
			read, _ := reconciliation["receipt"].(map[string]any)
			if read["scope"] != callerScopeB || read["sessionId"] != "act-straddle" {
				t.Fatalf("the read-back is not of the admitted set's live source: %v", out)
			}
		})
	}
}
