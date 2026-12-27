package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// An instance serving a scope that gateway store remove-scope removes beside
// it tears down what it holds of the scope once it meets the removal
// (ADR-0095 §6), whichever write meets it first: a call of a session of
// the scope, or the shared count's lease of the scope's rate, with no call
// in flight. (A seal by its label, from labelsVersion, reads the label the
// removal took and writes nothing: the next call meets it.) Its limiter scope, its share of the shared
// rate (refilled no more), its refusal journal and its sources' tokens are
// gone from the instance; a later call of the scope makes none of them
// again, and nothing of the scope is written to the store after it: no
// refusal journal record, no refusal journal key, no row of the rate.
// The other scope's are as they were.
func TestAPostgresAnInstanceTearsDownAScopeRemovedBesideItByEachWriteThatMeetsIt(t *testing.T) {
	for _, meets := range []string{"call", "seal", "shared rate"} {
		t.Run(meets, func(t *testing.T) {
			db := newPgTestDB(t)
			db.migrate(t)
			f, dir := rereadPgFixture(t, db)
			path := filepath.Join(dir, "engine.json")
			limits := rereadPgLimits(callerScopeA, callerScopeB) + `,"refusalJournal":{}`
			if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), limits, "alpha", "beta")), 0o600); err != nil {
				t.Fatal(err)
			}
			h, _ := f.pgInstance(t, path)
			g := h.g
			// the several-instances mode mints each session's id
			opened := map[string]string{}
			for scope, open := range map[string]string{callerScopeA: acquireBodyFor("s-a", "alpha/history", callerScopeA), callerScopeB: acquireBodyFor("s-b", "beta/history", callerScopeB)} {
				code, out := h.raw(http.MethodPost, "/acquire", open, "all")
				var got struct {
					Receipt struct {
						SessionID string `json:"sessionId"`
					} `json:"receipt"`
				}
				if code != http.StatusOK || json.Unmarshal([]byte(out), &got) != nil || got.Receipt.SessionID == "" {
					t.Fatalf("%s: %d %s", open, code, out)
				}
				opened[scope] = got.Receipt.SessionID
			}
			sessionA, sessionB := opened[callerScopeA], opened[callerScopeB]
			keyA, keyB := limitScopeKey(callerScopeA), limitScopeKey(callerScopeB)
			a, b := g.limiter.scopeOf(keyA), g.limiter.scopeOf(keyB)
			if a == nil || b == nil || a.shared == nil || b.shared == nil || a.journal == nil || b.journal == nil || g.refusals == nil {
				t.Fatal("the instance does not hold both scopes' limiter, shared rate and refusal journal")
			}
			// a cached token of each scope's sources
			sources := g.sources
			if set := g.served.Load(); set != nil {
				sources = set.sources
			}
			tokensOf := func() (ofA, ofB int) {
				g.tokens.mu.Lock()
				defer g.tokens.mu.Unlock()
				for k := range g.tokens.entries {
					switch k.scope {
					case callerScopeA:
						ofA++
					case callerScopeB:
						ofB++
					}
				}
				return ofA, ofB
			}
			g.tokens.mu.Lock()
			if g.tokens.entries == nil {
				g.tokens.entries = map[tokenKey]*tokenEntry{}
			}
			for name, spec := range sources {
				if spec.scope == callerScopeA || spec.scope == callerScopeB {
					g.tokens.entries[tokenKey{source: name, scope: spec.scope}] = &tokenEntry{}
				}
			}
			g.tokens.mu.Unlock()
			if ofA, ofB := tokensOf(); ofA == 0 || ofB == 0 {
				t.Fatalf("the tokens cached: %d of A, %d of B", ofA, ofB)
			}
			recordsB, secretsB := pgJournalRowsOf(t, db, callerScopeB)
			rateRows := func(scope string) int {
				return len(asOwnerIn(t, db, pgRowScope(scope), `SELECT 1 FROM gateway.limit_rates WHERE scope = $1`, pgRowScope(scope)).rows)
			}
			if secretsB != 1 || rateRows(callerScopeA) != 1 || rateRows(callerScopeB) != 1 {
				t.Fatalf("before: B's refusal journal key %d, the rate rows %d and %d", secretsB, rateRows(callerScopeA), rateRows(callerScopeB))
			}
			torn := make(chan string, 8)
			g.afterStoreRemovedTornDown = func(scope string) {
				select {
				case torn <- scope:
				default:
				}
			}

			seed := filepath.Join(t.TempDir(), "gateway.seed")
			if err := os.WriteFile(seed, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := runStoreRemoveScope("--connection-file", writeConnection(t, db.migrator), "--owner", db.roles.owner, "--runtime", db.roles.runtime,
				"--seed", seed, "--scope", callerScopeA, "--by", "operator-1", "--timeout", "60")
			if code != 0 || !strings.Contains(stderr, "the gateway instances live at the removal") {
				t.Fatalf("the removal beside the instance: %d %q", code, stderr)
			}
			if g.removals.removedFromStore(callerScopeA) {
				t.Fatal("the instance learned of the removal before any write met it")
			}
			switch meets {
			case "call":
				if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor(sessionA, "alpha/history", callerScopeA), "all"); code == http.StatusOK {
					t.Fatalf("the call that met the removal: %d %s", code, out)
				}
			case "seal":
				// from labelsVersion a seal names its session by its label,
				// read in the store, where the removal took it: the seal is
				// answered as for a label not there, nothing is written, and
				// the instance has not met the removal; its next call does
				code, out := h.raw(http.MethodPost, "/seal", `{"session":"s-a","scope":"`+callerScopeA+`"}`, "a")
				if code != http.StatusBadRequest || !strings.Contains(out, "no such session: s-a") || g.removals.removedFromStore(callerScopeA) {
					t.Fatalf("the seal by its label after the removal: %d %s", code, out)
				}
				// (the seal spent the scope's batch: a call meanwhile may be
				// answered the rate's limit until the refill, which meets the
				// removal too)
				until := time.Now().Add(10 * time.Second)
				for !g.removals.removedFromStore(callerScopeA) && time.Now().Before(until) {
					if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor(sessionA, "alpha/history", callerScopeA), "all"); code == http.StatusOK {
						t.Fatalf("the call after the seal: %d %s", code, out)
					}
					time.Sleep(20 * time.Millisecond)
				}
			case "shared rate":
				// the scope's batch spent: the refill leases the rate, finds
				// its row gone, and makes it again, which its key refuses
				until := time.Now().Add(10 * time.Second)
				for !g.removals.removedFromStore(callerScopeA) && time.Now().Before(until) {
					_ = chargeOnce(g.limiter, callerScopeA)
					time.Sleep(5 * time.Millisecond)
				}
			}
			if !g.removals.removedFromStore(callerScopeA) {
				t.Fatalf("the %s did not meet the removal", meets)
			}
			select {
			case scope := <-torn:
				if scope != callerScopeA {
					t.Fatalf("tore down %q", scope)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the scope was not torn down")
			}

			// later calls of the scope, then the journals written out
			for _, call := range []struct{ path, body string }{
				{"/acquire", acquireBodyFor(sessionA, "alpha/history", callerScopeA)},
				{"/acquire", acquireBodyFor("s-a2", "alpha/history", callerScopeA)},
				{"/seal", `{"session":"` + sessionA + `"}`},
			} {
				if code, out := h.raw(http.MethodPost, call.path, call.body, "all"); code == http.StatusOK {
					t.Fatalf("%s %s after the teardown: %d %s", call.path, call.body, code, out)
				}
			}
			_ = chargeOnce(g.limiter, callerScopeA)
			g.refusals.round()

			if g.limiter.scopeOf(keyA) != nil || g.limiter.scopeOf(keyB) != b {
				t.Fatal("the limiter's scopes after the teardown")
			}
			if !a.shared.gone.Load() || slices.Contains(g.limiter.shared.scopesNow(), a.shared) || b.shared.gone.Load() || !slices.Contains(g.limiter.shared.scopesNow(), b.shared) {
				t.Fatal("the shared count's scopes after the teardown")
			}
			j := g.refusals
			j.orderMu.Lock()
			_, heldA := j.scopes[keyA]
			heldB := j.scopes[keyB] == b.journal
			inOrderA := slices.Contains(j.order, a.journal)
			j.orderMu.Unlock()
			if heldA || inOrderA || !heldB {
				t.Fatalf("the refusal journals after the teardown: A %v %v, B %v", heldA, inOrderA, heldB)
			}
			if ofA, ofB := tokensOf(); ofA != 0 || ofB == 0 {
				t.Fatalf("the tokens after the teardown: %d of A, %d of B", ofA, ofB)
			}
			wantNoRowOf(t, db, callerScopeA)
			if rateRows(callerScopeA) != 0 {
				t.Fatal("a row of the removed scope's rate was made again")
			}
			if r, s := pgJournalRowsOf(t, db, callerScopeB); r < recordsB || s != secretsB || rateRows(callerScopeB) != 1 {
				t.Fatalf("the other scope's journal and rate: %d records (%d before), %d keys, %d rate rows", r, recordsB, s, rateRows(callerScopeB))
			}
			if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor(sessionB, "beta/history", callerScopeB), "all"); code != http.StatusOK {
				t.Fatalf("the other scope after the teardown: %d %s", code, out)
			}
		})
	}
}

// A seal of a session held by an instance of a configuration before
// labelsVersion names the session by its id and appends its line: the
// append finds the scope's row gone, and the instance meets the removal
// there, with no call in flight, dropping the scope's sessions and tearing
// down its sources' tokens. The other scope's are as they were.
func TestAPostgresAnInstanceTearsDownAScopeRemovedBesideItWhenASealMeetsIt(t *testing.T) {
	b := newBesideBed(t)
	for _, c := range []struct{ session, scope string }{{"t-a", "scope-a"}, {"t-b", "scope-b"}} {
		if code, _, out, _ := b.call(t, c.session, c.scope); code != http.StatusOK {
			t.Fatalf("%s: %d %v", c.session, code, out)
		}
	}
	g := b.started.service
	g.tokens.mu.Lock()
	if g.tokens.entries == nil {
		g.tokens.entries = map[tokenKey]*tokenEntry{}
	}
	g.tokens.entries[tokenKey{source: "screening-a", scope: "scope-a"}] = &tokenEntry{}
	g.tokens.entries[tokenKey{source: "screening-b", scope: "scope-b"}] = &tokenEntry{}
	g.tokens.mu.Unlock()
	torn := make(chan string, 8)
	g.afterStoreRemovedTornDown = func(scope string) {
		select {
		case torn <- scope:
		default:
		}
	}
	if code, _, stderr := b.remove("scope-a"); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	if code, out := post(t, b.server, "/seal", `{"session":"t-a"}`); code == http.StatusOK || g.removals.removedFromStore("scope-a") == false {
		t.Fatalf("the seal that met the removal: %d %v", code, out)
	}
	select {
	case scope := <-torn:
		if scope != "scope-a" {
			t.Fatalf("tore down %q", scope)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the scope was not torn down")
	}
	g.mu.Lock()
	_, heldA := g.sessions["t-a"]
	_, heldB := g.sessions["t-b"]
	g.mu.Unlock()
	g.tokens.mu.Lock()
	_, tokenA := g.tokens.entries[tokenKey{source: "screening-a", scope: "scope-a"}]
	_, tokenB := g.tokens.entries[tokenKey{source: "screening-b", scope: "scope-b"}]
	g.tokens.mu.Unlock()
	if heldA || !heldB || tokenA || !tokenB {
		t.Fatalf("after the teardown: sessions A %v B %v, tokens A %v B %v", heldA, heldB, tokenA, tokenB)
	}
	wantNoRowOf(t, b.db, "scope-a")
	if code, _, out, _ := b.call(t, "t-b", "scope-b"); code != http.StatusOK {
		t.Fatalf("the other scope after the teardown: %d %v", code, out)
	}
}
