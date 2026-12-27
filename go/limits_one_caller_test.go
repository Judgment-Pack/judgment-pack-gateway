package main

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// One identity has one per-caller share in a scope, whichever step charges
// it (gateway #619; ADR-0057's amendment of 2026-12-27): the operator's
// direct /act and its /act as a reservation sender (SPEC.md §11.8) spend the
// same bucket, whether its token reaches the scope alone (step 3a, before
// the body) or several scopes (step 8a, once step 8 holds the scope). The
// second request, in either order and by either token, is refused
// caller-rate, and leaves the scope's own bucket and slots as they were.
func TestLimitsOneIdentityHasOneShareInAScopeWhicheverStepChargesIt(t *testing.T) {
	type send struct {
		reservation bool
		several     bool
	}
	for _, tc := range []struct {
		name          string
		first, second send
	}{
		{"direct of one scope, then a reservation sender of several", send{false, false}, send{true, true}},
		{"direct of several, then a reservation sender of several", send{false, true}, send{true, true}},
		{"a reservation sender of several, then direct of one scope", send{true, true}, send{false, false}},
		{"a reservation sender of several, then direct of several", send{true, true}, send{false, true}},
		{"a reservation sender of one scope, then one of several", send{true, false}, send{true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := delegationKey(9)
			b, _ := newScopedSenderHarness(t, key)
			b.server = limitsOn(t, b.g, &limitsConfig{beforeScope: 64, scopes: map[string]limitEntry{
				testScope: {scope: limitValues{requestsPerMinute: 600, burst: 100}, perCaller: &limitValues{requestsPerMinute: 60, burst: 1}},
			}})
			l := b.g.limiter
			reservation := b.reservationOf(testSub(), rootAgent)
			one := scopedToken(t, b.delegationHarness, testOperator, testScope)
			several := scopedToken(t, b.delegationHarness, testOperator, testScope, scopeOtherID)
			post := func(s send, session string, n int) senderAnswer {
				token, extra, actionKey := one, "", delegationKey(10+n)
				if s.several {
					token = several
				}
				if s.reservation {
					extra, actionKey = reservation, key
				}
				return postSenderRaw(t, b.delegationHarness, b.body(session, "tickets-a", jsonText(t, testScope), actionKey, extra), token)
			}
			first := post(tc.first, "s-op-1", 1)
			if first.status == http.StatusTooManyRequests {
				t.Fatalf("the first request: %d %s", first.status, first.body)
			}
			if n := len(l.scopes[testScope].callers); n != 1 {
				t.Fatalf("after the first request the scope counts %d callers, want 1", n)
			}
			before, journal, counted := scopeState(l, testScope), actionsTreeDigest(t, b.g.storeRoot), b.host.counted()
			second := post(tc.second, "s-op-2", 2)
			if second.status != http.StatusTooManyRequests || second.header.Get("Retry-After") != "1" || limitBodyOf(t, second.body) != limitCallerRate || !strings.Contains(second.body, `"refusedAt":"limit"`) {
				t.Fatalf("the second request of the same identity: %d %q %s, want its one share's caller-rate refusal", second.status, second.header.Get("Retry-After"), second.body)
			}
			if got := scopeState(l, testScope); got != before {
				t.Fatalf("the refused request moved the scope's own state: %s, was %s", got, before)
			}
			if actionsTreeDigest(t, b.g.storeRoot) != journal || b.host.counted() != counted {
				t.Fatal("the refused request changed the journal or counted a call at the issuing host")
			}
			if n := len(l.scopes[testScope].callers); n != 1 {
				t.Fatalf("the scope counts %d callers for one identity, want 1", n)
			}
			assertLimitNothingHeld(t, l)
		})
	}
}

// The key of each identity (ADR-0057's amendment of 2026-12-27): a
// reservation sender of each kind is keyed as its own token's direct
// requests are, never as the reservation's subject; principals that differ
// only in issuer, only in subject, or in case or whitespace -- none of which
// the identity or the sender table folds -- are apart; and an actor is in a
// namespace of its own, apart from its subject and from a token principal
// of the same two strings.
func TestLimitsTheCallerKeyIsOneForEachIdentity(t *testing.T) {
	const issuer = "https://login.example"
	direct := func(iss, sub string) *caller { return &caller{issuer: iss, subject: sub} }
	reserving := func(kind, iss, sub string) *caller {
		// the caller /act makes of a reservation sender: the reservation's
		// sub beside the sender's own token
		return &caller{issuer: issuer, subject: "approver-7", delegated: &delegatedSender{kind: kind, issuer: iss, subject: sub}}
	}
	actor := func(host, agent string) *caller {
		return &caller{issuer: issuer, subject: "approver-7", delegated: &delegatedSender{kind: "actor", issuer: host, subject: agent}}
	}
	key := func(who *caller) limitCallerKey { return *limitCallerOfRequest(who) }
	for _, kind := range []string{"subject", "host", "operator"} {
		if key(reserving(kind, issuer, "operator:on-call")) != key(direct(issuer, "operator:on-call")) {
			t.Fatalf("a reservation sender (%s) is keyed apart from its own token's direct requests", kind)
		}
	}
	if key(reserving("operator", issuer, "operator:on-call")) == key(direct(issuer, "approver-7")) {
		t.Fatal("a reservation sender is keyed as the reservation's subject, and spends its share")
	}
	apart := []struct {
		name string
		a, b *caller
	}{
		{"only the issuer", direct(issuer, "operator:on-call"), direct("https://login.example/", "operator:on-call")},
		{"only the subject", direct(issuer, "operator:on-call"), direct(issuer, "operator:on-duty")},
		{"case", direct(issuer, "operator:on-call"), direct(issuer, "Operator:on-call")},
		{"whitespace", direct(issuer, "operator:on-call"), direct(issuer, "operator:on-call ")},
		{"a sender, only the subject", reserving("host", issuer, "service:desk"), reserving("operator", issuer, "operator:on-call")},
		{"a sender, case", reserving("operator", issuer, "operator:on-call"), direct(issuer, "OPERATOR:ON-CALL")},
		{"an actor and a token principal of the same strings", actor("desk", "agent-1"), direct("desk", "agent-1")},
		{"an actor and its subject", actor("desk", "approver-7"), direct(issuer, "approver-7")},
		{"two actors of one subject", actor("desk", "agent-1"), actor("desk", "agent-2")},
		{"one agent of two hosts", actor("desk", "agent-1"), actor("desk-2", "agent-1")},
	}
	for _, tc := range apart {
		if key(tc.a) == key(tc.b) {
			t.Fatalf("%s: two principals share one key", tc.name)
		}
	}
	if limitCallerOfRequest(nil) != nil {
		t.Fatal("a request with no identity has a caller key")
	}
}

// The same identity in two scopes has a share in each: spending its share
// in one, as itself or as a reservation sender, leaves the other's whole;
// two identities in one scope each have their own.
func TestLimitsTheSameIdentityInTwoScopesHasTwoShares(t *testing.T) {
	share := limitEntry{scope: limitValues{requestsPerMinute: 600, burst: 100}, perCaller: &limitValues{requestsPerMinute: 60, burst: 1}}
	l := mustLimiter(t, (&fakeLimitClock{}).clock(), 64, map[string]limitEntry{"scope-a": share, "scope-b": share})
	const issuer = "https://login.example"
	direct := &caller{issuer: issuer, subject: "operator:on-call"}
	sender := &caller{issuer: issuer, subject: "approver-7", delegated: &delegatedSender{kind: "operator", issuer: issuer, subject: "operator:on-call"}}
	other := &caller{issuer: issuer, subject: "operator:on-duty"}
	charge := func(who *caller, scope string) error {
		p, refused := l.enter()
		if refused != nil {
			t.Fatal(refused)
		}
		defer p.release()
		return p.charge(limitCallerOfRequest(who), scope)
	}
	var refused *limitRefusal
	for _, step := range []struct {
		who     *caller
		scope   string
		refused bool
	}{
		{direct, "scope-a", false}, {sender, "scope-a", true},
		{sender, "scope-b", false}, {direct, "scope-b", true},
		{other, "scope-a", false}, {other, "scope-b", false},
	} {
		err := charge(step.who, step.scope)
		switch {
		case step.refused && (!errors.As(err, &refused) || refused.limit != limitCallerRate):
			t.Fatalf("%s in %s: %v, want caller-rate", step.who.subject, step.scope, err)
		case !step.refused && err != nil:
			t.Fatalf("%s in %s: %v, want its own share", step.who.subject, step.scope, err)
		}
	}
	assertLimitNothingHeld(t, l)
}

// Under limits.shared (ADR-0061) each instance holds a caller's limits at
// ceil(limit/N), in its own memory: one identity holds one such share, as
// itself and as a reservation sender alike.
func TestLimitsSharedOneIdentityHoldsOneSplitShare(t *testing.T) {
	l := sharedLimiter(t, (&fakeLimitClock{}).clock(), oneSplitShareEntries())
	l.shareOn(&fakeSharedRates{live: 2}, 2)
	assertOneSplitShare(t, l, "scope-a")
}

// oneSplitShareEntries is one scope whose callers each have {2, 2, 2},
// within a scope that never refuses first.
func oneSplitShareEntries() map[string]limitEntry {
	return map[string]limitEntry{"scope-a": {scope: limitValues{requestsPerMinute: 6000, burst: 40, inFlight: 40}, perCaller: &limitValues{requestsPerMinute: 2, burst: 2, inFlight: 2}}}
}

// assertOneSplitShare holds one identity, split over two instances at
// perCaller {2, 2, 2}, to one share of ceil(limit/2) in scope: its direct
// request held in flight leaves its reservation sender no slot, and, given
// back, the one request of its bucket spent leaves it no request.
func assertOneSplitShare(t *testing.T, l *requestLimiter, scope string) {
	t.Helper()
	const issuer = "https://login.example"
	direct := &caller{issuer: issuer, subject: "operator:on-call"}
	sender := &caller{issuer: issuer, subject: "approver-7", delegated: &delegatedSender{kind: "operator", issuer: issuer, subject: "operator:on-call"}}
	held, _ := l.enter()
	if err := held.charge(limitCallerOfRequest(direct), scope); err != nil {
		t.Fatalf("the identity's first request: %v", err)
	}
	var refused *limitRefusal
	p, _ := l.enter()
	if err := p.charge(limitCallerOfRequest(sender), scope); !errors.As(err, &refused) || refused.limit != limitCallerInFlight {
		t.Fatalf("its reservation sender while its direct request is in flight: %v, want caller-in-flight at ceil(2/2)", err)
	}
	p.release()
	held.release()
	p, _ = l.enter()
	if err := p.charge(limitCallerOfRequest(sender), scope); !errors.As(err, &refused) || refused.limit != limitCallerRate {
		t.Fatalf("its reservation sender after its direct request: %v, want caller-rate at ceil(2/2)", err)
	}
	p.release()
	assertLimitNothingHeld(t, l)
}

// /posture says what one per-caller share is wherever a scope of the report
// counts callers, judged over that report's scopes alone, and nothing where
// none does: that line reads as before, byte for byte.
func TestLimitsPostureSaysWhatOnePerCallerShareIs(t *testing.T) {
	sources := map[string]sourceSpec{"a": {scope: callerScopeA}, "b": {scope: callerScopeB}}
	withShare := &limitsConfig{beforeScope: 64, scopes: map[string]limitEntry{
		callerScopeA: {scope: limitValues{requestsPerMinute: 60, burst: 6, inFlight: 3}, perCaller: &limitValues{requestsPerMinute: 6, burst: 1}},
		callerScopeB: {scope: limitValues{requestsPerMinute: 60, burst: 6, inFlight: 3}},
	}}
	reason := func(cfg *limitsConfig, sources map[string]sourceSpec) string {
		lines := requestLimitsLines(postureInput{limits: cfg, sources: sources, callerScopes: "checked"})
		if len(lines) != 1 {
			t.Fatalf("posture: %+v", lines)
		}
		return lines[0].reason
	}
	want := "2 of the 2 scopes this gateway serves have a request rate and an in-flight cap, and callers are held to their scopes; " + limitsPerCallerShare + "; the gateway-wide cap holds 64 requests before their scope; " + limitsPerInstance
	if got := reason(withShare, sources); got != want {
		t.Fatalf("with perCaller:\n got %s\nwant %s", got, want)
	}
	// a report of B alone, which has no perCaller, reads as without it
	onlyB := map[string]sourceSpec{"b": {scope: callerScopeB}}
	if got := reason(withShare, onlyB); strings.Contains(got, "perCaller") || got != "1 of the 1 scopes this gateway serves have a request rate and an in-flight cap, and callers are held to their scopes; the gateway-wide cap holds 64 requests before their scope; "+limitsPerInstance {
		t.Fatalf("a report of a scope without perCaller: %s", got)
	}
}
