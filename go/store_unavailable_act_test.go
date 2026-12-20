//go:build unix

package main

import (
	"net/http"
	"strings"
	"testing"
)

// The same answer on /act, where the label is read at the session step and
// that step's refusals are 400 naming the step: a store fault there is not
// one of them.
func TestAStoreThatCannotReadALabelIsAnsweredUnavailableOnAct(t *testing.T) {
	h := actScopeSetup(t)
	h.g.labels = failingLabels{fsLabels{root: h.g.storeRoot}, storeFailure(faultUnreadable, "label", &pgTransportError{"the server closed the connection"})}
	body := h.dryRunBody("act-b", "tickets-b", scopeB, strings.Repeat("a", 64), h.decisionB, h.cite("b-read", h.scopedSig), "")
	status, header, out := postFull(t, h.server, "/act", body, h.tokenB)
	if status != http.StatusServiceUnavailable || out["code"] != codeStoreUnavailable || header.Get("Retry-After") != "1" || out["refusedAt"] != nil {
		t.Fatalf("/act: %d %v Retry-After %q, want 503 %s with Retry-After 1 and no step", status, out, header.Get("Retry-After"), codeStoreUnavailable)
	}
}
