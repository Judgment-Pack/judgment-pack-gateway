package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestHTTPBatchCallerBudgetBeforeSource(t *testing.T) {
	for _, who := range []string{"a", "all"} {
		t.Run(who, func(t *testing.T) {
			entry := limitEntry{scope: limitValues{inFlight: 4}, perCaller: &limitValues{inFlight: 2}}
			h := limitsSetup(t, &limitsConfig{beforeScope: 64, scopes: map[string]limitEntry{callerScopeA: entry}})
			spec := h.g.sources["scoped-a"]
			spec.shape = "http"
			spec.requestBatchProfile = "graph-v1"
			spec.requestMethods = []string{"GET"}
			spec.requestPaths = []string{"/v1.0/users"}
			h.g.sources["scoped-a"] = spec
			before := h.stored(t)
			body := strings.Replace(acquireBodyFor("over-budget", "scoped-a", callerScopeA), `{"q":"acme"}`, `{"requests":[{"id":"1","method":"GET","path":"/v1.0/users"},{"id":"2","method":"GET","path":"/v1.0/users"},{"id":"3","method":"GET","path":"/v1.0/users"}]}`, 1)
			status, header, text := h.post(t, "/acquire", body, who)
			var answer struct{ Limit string }
			if status != http.StatusTooManyRequests || header.Get("Retry-After") != "1" || json.Unmarshal([]byte(text), &answer) != nil || answer.Limit != limitCallerInFlight {
				t.Fatalf("per-caller refusal: %d %s", status, text)
			}
			if h.g.started.Load() != 0 || h.stored(t) != before || sessionHeld(h.g, "over-budget") {
				t.Fatal("over-budget batch reached source or store")
			}
			assertLimitNothingHeld(t, h.g.limiter)
		})
	}
}

func TestHTTPBatchRollsBackExtraSharedCharges(t *testing.T) {
	clock := &fakeLimitClock{}
	l := sharedLimiter(t, clock.clock(), map[string]limitEntry{"s": rateOf(6000, 40)})
	rates := &fakeSharedRates{live: 1}
	l.shareOn(rates, 1)
	release := make(chan struct{})
	rates.mu.Lock()
	rates.block = release
	rates.mu.Unlock()
	defer close(release)
	p, refusal := limitAdmit(l, "s", nil)
	if refusal != nil {
		t.Fatal(refusal)
	}
	defer p.release()
	// The scope starts with ten credits. Block refill so the last read
	// cannot fit, then confirm that only the outer admission was spent.
	if err := p.holdWork(nil, 10); err == nil {
		t.Fatal("batch exceeded shared lease")
	}
	if n := l.scopes["s"].shared.tokens.Load(); n != 9 {
		t.Fatalf("credits after refusal = %d, want 9", n)
	}
	if err := p.holdWork(nil, 9); err != nil {
		t.Fatal(err)
	}
	if n := l.scopes["s"].shared.tokens.Load(); n != 0 {
		t.Fatalf("credits after admission = %d, want 0", n)
	}
}
