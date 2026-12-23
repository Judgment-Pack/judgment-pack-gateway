package main

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// inFlightLimits is a limits member: the gateway-wide cap before, beta's
// scope's inFlight b, and the entries more adds to scopes.
func inFlightLimits(before, b int, more string) string {
	return fmt.Sprintf(`,"limits":{"beforeScope":{"inFlight":%d},"scopes":{"%s":{"inFlight":%d}%s}}`, before, callerScopeB, b, more)
}

// plainCall is a call to beta/history as B's caller that runs straight
// through.
func (h *rereadRig) plainCall(session string) (int, string) {
	body := `{"session":"` + session + `","source":"beta/history","scope":"` + callerScopeB + `","arguments":"plain"}`
	return h.raw(http.MethodPost, "/acquire", body, "b")
}

// From engine version 68 a re-read changes a scope's in-flight cap and the
// gateway-wide cap in its swap (gateway #772). A cap lowered below the
// calls in flight ends none of them: each is answered as before, and a new
// call is refused 429 scope-in-flight until enough have ended. A cap raised
// admits at once. The re-read is journaled as every re-read is, applied,
// naming the file's digest.
func TestARereadChangesInFlightCapsWithCallsInFlight(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "68", f.text(t, "68", rereadCallers(), inFlightLimits(64, 2, ""), "alpha", "beta"))
	s := h.g.limiter.scopeOf(callerScopeB)
	if s == nil || s.most.Load() != 2 {
		t.Fatal("beta's scope has no cap of 2")
	}
	held1, release1 := h.holdCall(t, "s-one")
	held2, release2 := h.holdCall(t, "s-two")
	h.write(f.text(t, "68", rereadCallers(), inFlightLimits(32, 1, ""), "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 0 removed; the request limits' in-flight values changed; the configuration in force has SHA-256 ") {
		t.Fatalf("stderr: %q", said)
	}
	if h.g.limiter.scopeOf(callerScopeB) != s || s.most.Load() != 1 || s.held.Load() != 2 || h.g.limiter.beforeMost.Load() != 32 {
		t.Fatalf("after the re-read: cap %d, held %d, gateway-wide cap %d", s.most.Load(), s.held.Load(), h.g.limiter.beforeMost.Load())
	}
	bodies := h.operatorBodies()
	last := bodies[len(bodies)-1]
	if rereadMember(last, "outcome") != `"applied"` || rereadMember(last, "added") != `[]` || rereadMember(last, "removed") != `[]` {
		t.Fatalf("the journal's entry: %s", canon(last))
	}
	if got := len(canon(last)); got > 4096 {
		t.Fatalf("the entry is %d bytes", got)
	}
	refused := func(when string) {
		t.Helper()
		code, body := h.plainCall("s-new")
		if code != http.StatusTooManyRequests || !strings.Contains(body, `"limit":"scope-in-flight"`) {
			t.Fatalf("%s: %d %s", when, code, body)
		}
	}
	refused("two in flight under a cap of 1")
	release1()
	if code := <-held1; code != http.StatusOK {
		t.Fatalf("the first call in flight: %d", code)
	}
	refused("one in flight under a cap of 1")
	release2()
	if code := <-held2; code != http.StatusOK {
		t.Fatalf("the second call in flight: %d", code)
	}
	if code, body := h.plainCall("s-new"); code != http.StatusOK {
		t.Fatalf("none in flight under a cap of 1: %d %s", code, body)
	}
	// raised: two at once are admitted again
	h.write(f.text(t, "68", rereadCallers(), inFlightLimits(32, 2, ""), "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "the request limits' in-flight values changed") {
		t.Fatalf("stderr: %q", said)
	}
	held3, release3 := h.holdCall(t, "s-three")
	held4, release4 := h.holdCall(t, "s-four")
	release3()
	release4()
	if a, b := <-held3, <-held4; a != http.StatusOK || b != http.StatusOK {
		t.Fatalf("under the raised cap: %d %d", a, b)
	}
	if s.held.Load() != 0 {
		t.Fatalf("held after every call: %d", s.held.Load())
	}
}

// A change of limits other than an in-flight value -- a rate, perCaller, a
// cap set where there was none -- refuses the whole re-read as before, and
// nothing changes: no cap, no source.
func TestARereadRefusesALimitChangeOtherThanInFlight(t *testing.T) {
	f := newRereadFixture(t)
	for _, c := range []struct{ name, limits, member string }{
		{"a rate added", strings.Replace(inFlightLimits(32, 1, ""), `{"inFlight":1}`, `{"inFlight":1,"requestsPerMinute":60,"burst":5}`, 1), "limits.scopes"},
		{"perCaller added", strings.Replace(inFlightLimits(32, 1, ""), `{"inFlight":1}`, `{"inFlight":1,"perCaller":{"inFlight":1}}`, 1), "limits.scopes"},
		{"a default added", strings.Replace(inFlightLimits(32, 1, ""), `"scopes"`, `"default":{"inFlight":3},"scopes"`, 1), "limits.default"},
		{"a cap added to an entry of none", inFlightLimits(32, 1, `,"`+callerScopeA+`":{"requestsPerMinute":60,"burst":5,"inFlight":2}`), "limits.scopes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			more := ""
			if c.name == "a cap added to an entry of none" {
				more = `,"` + callerScopeA + `":{"requestsPerMinute":60,"burst":5}`
			}
			h := f.rig(t, "68", f.text(t, "68", rereadCallers(), inFlightLimits(64, 2, more), "alpha", "beta"))
			h.write(f.text(t, "68", rereadCallers(), c.limits, "alpha", "beta"))
			rereadHeldRefused(t, h, h.reread(), "member "+c.member+" changed", reasonOutside, "alpha/history,beta/history")
			if s := h.g.limiter.scopeOf(callerScopeB); s.most.Load() != 2 || h.g.limiter.beforeMost.Load() != 64 {
				t.Fatalf("a refused re-read changed a cap: %d, %d", s.most.Load(), h.g.limiter.beforeMost.Load())
			}
		})
	}
}

// Below engine version 68 an in-flight value changed refuses the re-read
// exactly as before.
func TestAnInFlightChangeBelowVersion68IsRefused(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "67", f.text(t, "67", rereadCallers(), inFlightLimits(64, 2, ""), "alpha", "beta"))
	h.write(f.text(t, "67", rereadCallers(), inFlightLimits(64, 1, ""), "alpha", "beta"))
	rereadHeldRefused(t, h, h.reread(), "member limits.scopes changed", reasonOutside, "alpha/history,beta/history")
	h.write(f.text(t, "67", rereadCallers(), inFlightLimits(32, 2, ""), "alpha", "beta"))
	rereadHeldRefused(t, h, h.reread(), "member limits.beforeScope changed", reasonOutside, "alpha/history,beta/history")
	if h.g.limiter.scopeOf(callerScopeB).most.Load() != 2 || h.g.limiter.beforeMost.Load() != 64 {
		t.Fatal("a refused re-read changed a cap")
	}
}

// The operator's case: a scope added with its entry, and the cap of a
// scope that stays lowered, in one re-read.
func TestAnInFlightChangeBesideAnAddedPlatform(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "68", f.text(t, "68", rereadCallers(), inFlightLimits(64, 2, ""), "alpha", "beta"))
	h.write(f.text(t, "68", rereadCallers(), inFlightLimits(64, 1, `,"`+limitsScopeC+`":{"inFlight":3}`), "alpha", "beta", "gamma"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (gamma), 0 removed; the request limits' in-flight values changed") {
		t.Fatalf("stderr: %q", said)
	}
	if b, c := h.g.limiter.scopeOf(callerScopeB), h.g.limiter.scopeOf(limitsScopeC); b.most.Load() != 1 || c == nil || c.most.Load() != 3 {
		t.Fatal("the caps after the re-read")
	}
	bodies := h.operatorBodies()
	if last := bodies[len(bodies)-1]; rereadMember(last, "outcome") != `"applied"` || !strings.Contains(rereadMember(last, "added"), `"gamma"`) {
		t.Fatalf("the journal's entry: %s", canon(last))
	}
}

// A scope added with its limits entry and no cap of the scopes in force
// changed says no in-flight change: the added scope's entry is the
// platform's addition, outside the comparison (limitsWithout).
func TestAnAddedScopesEntryAloneIsNoInFlightChange(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "68", f.text(t, "68", rereadCallers(), inFlightLimits(64, 2, ""), "alpha", "beta"))
	h.write(f.text(t, "68", rereadCallers(), inFlightLimits(64, 2, `,"`+limitsScopeC+`":{"inFlight":3}`), "alpha", "beta", "gamma"))
	said := h.reread()
	if !strings.Contains(said, "reread: applied: 1 platforms added (gamma), 0 removed; the configuration in force has SHA-256 ") || strings.Contains(said, "in-flight") {
		t.Fatalf("stderr: %q", said)
	}
	if c := h.g.limiter.scopeOf(limitsScopeC); c == nil || c.most.Load() != 3 {
		t.Fatal("the added scope's cap")
	}
}

// A signing key and an in-flight value changed in one file are one change
// too many: from engine version 63 every re-read holds an admission
// (assignReloadAdmission), so the rotation's own refusal of anything else
// changed applies, and neither the key nor a cap changes. (A re-read with
// no admission, below version 63, changes no in-flight value: below 68 the
// limits are compared whole.)
func TestARereadRefusesARotationBesideAnInFlightChange(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "68", f.text(t, "68", rereadCallers(), inFlightLimits(64, 2, ""), "alpha", "beta"))
	if h.g.reread.admission == nil {
		t.Fatal("a version-68 re-read holds no admission")
	}
	key := `,"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + hex.EncodeToString(make([]byte, 32)) + `"`
	h.write(f.text(t, "68", rereadCallers(), inFlightLimits(32, 1, "")+key, "alpha", "beta"))
	rereadHeldRefused(t, h, h.reread(), "signing key rotation requires an otherwise unchanged configuration", reasonOneChange, "alpha/history,beta/history")
	if s := h.g.limiter.scopeOf(callerScopeB); s.most.Load() != 2 || h.g.limiter.beforeMost.Load() != 64 {
		t.Fatalf("a refused re-read changed a cap: %d, %d", s.most.Load(), h.g.limiter.beforeMost.Load())
	}
}

// The comparison itself: what limitsInFlightBlind leaves out, apart and
// under limits.shared, where only the gateway-wide cap, each instance's
// own, may change.
func TestLimitsInFlightBlind(t *testing.T) {
	limits := func(text string) value {
		v, err := parseJSON([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	base := `{"beforeScope":{"inFlight":64},"default":{"inFlight":4,"perCaller":{"inFlight":2}},"scopes":{"s":{"requestsPerMinute":60,"burst":5,"inFlight":8}}`
	for _, c := range []struct {
		name, text string
		shared     bool
		want       string
	}{
		{"caps changed", `{"beforeScope":{"inFlight":32},"default":{"inFlight":1,"perCaller":{"inFlight":1}},"scopes":{"s":{"requestsPerMinute":60,"burst":5,"inFlight":1}}`, false, "limits.default"},
		{"caps changed, perCaller kept", `{"default":{"inFlight":1,"perCaller":{"inFlight":2}},"scopes":{"s":{"requestsPerMinute":60,"burst":5,"inFlight":1}}`, false, ""},
		{"a rate changed", `{"beforeScope":{"inFlight":64},"default":{"inFlight":4,"perCaller":{"inFlight":2}},"scopes":{"s":{"requestsPerMinute":61,"burst":5,"inFlight":8}}`, false, "limits.scopes"},
		{"a cap taken away", `{"beforeScope":{"inFlight":64},"default":{"inFlight":4,"perCaller":{"inFlight":2}},"scopes":{"s":{"requestsPerMinute":60,"burst":5}}`, false, "limits.scopes"},
		{"shared: a scope's cap changed", `{"beforeScope":{"inFlight":64},"default":{"inFlight":4,"perCaller":{"inFlight":2}},"scopes":{"s":{"requestsPerMinute":60,"burst":5,"inFlight":9}}`, true, "limits.scopes"},
		{"shared: the gateway-wide cap changed", `{"beforeScope":{"inFlight":2},"default":{"inFlight":4,"perCaller":{"inFlight":2}},"scopes":{"s":{"requestsPerMinute":60,"burst":5,"inFlight":8}}`, true, ""},
	} {
		a := limitsInFlightBlind(limits(base+`}`), c.shared)
		b := limitsInFlightBlind(limits(c.text+`}`), c.shared)
		if got := outsideDifference("limits", a, b, nil, nil); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
