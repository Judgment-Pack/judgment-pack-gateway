package main

// A reservation sender's per-caller share is charged before its standing is
// read from the issuing host (gateway #862; ADR-0057's amendment of
// 2026-12-27, decision 3): a request over the share sends nothing to the
// host.

import (
	"net/http"
	"strings"
	"testing"
)

// standingReadHarness is a scoped sender's harness whose subject's token
// reaches both scopes, so that it is charged at step 8a, under a per-caller
// share of one request; post sends the subject's reservation request
// session n with a token of both scopes.
func standingReadHarness(t *testing.T) (*boundActHarness, *requestLimiter, func(n int) senderAnswer) {
	t.Helper()
	key := delegationKey(9)
	b, _ := newScopedSenderHarness(t, key)
	b.g.identity.callers.entries[testSubjectSub] = callerEntry{grants: map[string]bool{testScope: true, scopeOtherID: true, unscopedMarker: true}}
	b.server = limitsOn(t, b.g, &limitsConfig{beforeScope: 64, scopes: map[string]limitEntry{
		testScope: {scope: limitValues{requestsPerMinute: 600, burst: 100}, perCaller: &limitValues{requestsPerMinute: 60, burst: 1}},
	}})
	reservation := b.reservationOf(testSub(), rootAgent)
	several := scopedToken(t, b.delegationHarness, testSubjectSub, testScope, scopeOtherID)
	return b, b.g.limiter, func(n int) senderAnswer {
		return postSenderRaw(t, b.delegationHarness, b.body("s-sub-"+string(rune('0'+n)), "tickets-a", jsonText(t, testScope), key, reservation), several)
	}
}

// The subject as a reservation sender with a token of several scopes,
// over its share: refused caller-rate at the limit step, and the issuing
// host is read no more than it was, nor the scope's own state moved; the
// first request read the standing once. Nothing is held in flight after
// either.
func TestLimitsAReservationSenderOverItsShareReadsNoStanding(t *testing.T) {
	b, l, post := standingReadHarness(t)
	reads := b.host.readCount()
	if first := post(1); first.status != http.StatusOK {
		t.Fatalf("the first request: %d %s", first.status, first.body)
	}
	if b.host.readCount() == reads {
		t.Fatal("the first request read no standing")
	}
	assertLimitNothingHeld(t, l)
	before, reads := scopeState(l, testScope), b.host.readCount()
	second := post(2)
	if second.status != http.StatusTooManyRequests || limitBodyOf(t, second.body) != limitCallerRate || !strings.Contains(second.body, `"refusedAt":"limit"`) {
		t.Fatalf("the second request: %d %s, want caller-rate", second.status, second.body)
	}
	if got := b.host.readCount(); got != reads {
		t.Fatalf("the refused request read the issuing host %d time(s)", got-reads)
	}
	if got := scopeState(l, testScope); got != before {
		t.Fatalf("the refused request moved the scope's own state: %s, was %s", got, before)
	}
	if n := len(l.scopes[testScope].callers); n != 1 {
		t.Fatalf("the scope counts %d callers, want 1", n)
	}
	assertLimitNothingHeld(t, l)
}

// A request charged before the standing read and then refused for its
// standing keeps its charge, as a request charged at step 3a does whatever
// refuses it after: the share it spent is spent, and the next request is
// refused caller-rate with no read. It is charged once: a request the
// standing admits spends one request of the share, not two, so a share of
// one serves it.
func TestLimitsAStandingRefusedAfterTheChargeKeepsIt(t *testing.T) {
	b, l, post := standingReadHarness(t)
	b.host.setAnswer(func(body map[string]any) (int, string) {
		if _, standing := body["standing"]; standing {
			return http.StatusOK, `{"standing":"removed"}`
		}
		return http.StatusOK, `{}`
	})
	if first := post(1); first.status != http.StatusForbidden || !strings.Contains(first.body, refusalKeyUnauthenticated) {
		t.Fatalf("a removed subject: %d %s", first.status, first.body)
	}
	assertLimitNothingHeld(t, l)
	b.host.setAnswer(nil)
	reads := b.host.readCount()
	if second := post(2); second.status != http.StatusTooManyRequests || limitBodyOf(t, second.body) != limitCallerRate {
		t.Fatalf("after a refused standing: %d %s, want caller-rate", second.status, second.body)
	}
	if b.host.readCount() != reads {
		t.Fatal("the refused request read the issuing host")
	}
	assertLimitNothingHeld(t, l)
}
