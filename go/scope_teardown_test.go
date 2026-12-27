package main

import (
	"io"
	"slices"
	"testing"
	"time"
)

// An instance that finds a scope removed from the store tears down what it
// holds of it once its last session is dropped (ADR-0095 §6): the scope's
// limiter, its part of the shared count (refilled no more), its refusal
// journal, whose entries waiting to be written and every later one are
// written nowhere, and the tokens of its sources. Another scope's are as
// they were.
func TestTheTeardownOfAScopeRemovedFromTheStoreLeavesNothingOfIt(t *testing.T) {
	cfg := refusalLimits()
	h := limitsSetup(t, cfg)
	g := h.g
	g.limiter.shared = newSharedCount(g.limiter, cfg.entries(limitScopeKeys(g.sources)))
	t.Cleanup(g.limiter.stopShared)
	j, err := newRefusalJournals(&refusalJournalConfig{maxBytes: refusalDefaultCap}, limitScopeKeys(g.sources), refusalFS{root: g.storeRoot}, g.store.signing.key, g.provenanceKeys, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for key, s := range j.scopes {
		if held := g.limiter.scopes[key]; held != nil {
			held.journal = s
		}
	}
	g.refusals = j
	keyA, keyB := limitScopeKey(callerScopeA), limitScopeKey(callerScopeB)
	a, b := g.limiter.scopeOf(keyA), g.limiter.scopeOf(keyB)
	if a == nil || b == nil || a.shared == nil || a.journal == nil || b.journal == nil {
		t.Fatal("the limiter's scopes are not set up")
	}
	g.tokens.mu.Lock()
	if g.tokens.entries == nil {
		g.tokens.entries = map[tokenKey]*tokenEntry{}
	}
	g.tokens.entries[tokenKey{source: "scoped-a", scope: callerScopeA}] = &tokenEntry{}
	g.tokens.entries[tokenKey{source: "scoped-b", scope: callerScopeB}] = &tokenEntry{}
	g.tokens.mu.Unlock()
	// an entry of each scope waiting to be written
	j.handOff(a.journal, "/seal", refusalNote{reason: "session"}, 404, unitCaller(), nil, time.Now())
	j.handOff(b.journal, "/seal", refusalNote{reason: "session"}, 404, unitCaller(), nil, time.Now())

	torn := make(chan string, 1)
	g.afterStoreRemovedTornDown = func(scope string) { torn <- scope }
	g.tearDownStoreRemoved(callerScopeA)
	if got := <-torn; got != callerScopeA {
		t.Fatalf("tore down %q", got)
	}
	j.handOff(a.journal, "/seal", refusalNote{reason: "session"}, 404, unitCaller(), nil, time.Now())
	j.round()
	j.writeTally(a.journal, time.Now())

	if g.limiter.scopeOf(keyA) != nil || g.limiter.scopeOf(keyB) != b {
		t.Fatal("the limiter's scopes after the teardown")
	}
	if !a.shared.gone.Load() || slices.Contains(g.limiter.shared.scopesNow(), a.shared) || b.shared.gone.Load() || !slices.Contains(g.limiter.shared.scopesNow(), b.shared) {
		t.Fatal("the shared count's scopes after the teardown")
	}
	j.orderMu.Lock()
	_, heldA := j.scopes[keyA]
	_, heldB := j.scopes[keyB]
	inOrder := slices.Contains(j.order, a.journal)
	j.orderMu.Unlock()
	if heldA || inOrder || !heldB {
		t.Fatalf("the refusal journals after the teardown: A %v %v, B %v", heldA, inOrder, heldB)
	}
	if got := refusalBodies(t, g.storeRoot, keyA); len(got) != 0 {
		t.Fatalf("%d entries of the removed scope written", len(got))
	}
	if got := refusalBodies(t, g.storeRoot, keyB); len(got) != 1 {
		t.Fatalf("%d entries of the other scope written", len(got))
	}
	g.tokens.mu.Lock()
	_, tokenA := g.tokens.entries[tokenKey{source: "scoped-a", scope: callerScopeA}]
	_, tokenB := g.tokens.entries[tokenKey{source: "scoped-b", scope: callerScopeB}]
	g.tokens.mu.Unlock()
	if tokenA || !tokenB {
		t.Fatalf("the tokens after the teardown: A %v, B %v", tokenA, tokenB)
	}
}
