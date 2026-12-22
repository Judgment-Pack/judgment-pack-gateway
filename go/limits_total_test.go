package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// totalLimits is a limits member: the total cap total (none at 0), and
// beta's scope's inFlight b.
func totalLimits(total, b int) string {
	member := ""
	if total > 0 {
		member = fmt.Sprintf(`"total":{"inFlight":%d},`, total)
	}
	return fmt.Sprintf(`,"limits":{%s"scopes":{"%s":{"inFlight":%d}}}`, member, callerScopeB, b)
}

// holdAlpha is a call to alpha/history as A's caller, held at its source
// until released, as holdCall holds one of beta's.
func (h *rereadRig) holdAlpha(t *testing.T, session string) (chan int, func()) {
	t.Helper()
	barrier := t.TempDir()
	held := make(chan int, 1)
	go func() {
		body := `{"session":"` + session + `","source":"alpha/history","scope":"` + callerScopeA + `","arguments":` + string(canon(barrierArg(barrier))) + `}`
		code, _ := h.raw(http.MethodPost, "/acquire", body, "a")
		held <- code
	}()
	release := func() { _ = os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600) }
	t.Cleanup(release)
	awaitFileWithin(t, filepath.Join(barrier, startedFile))
	return held, release
}

// alphaCall is a call to alpha/history as A's caller that runs straight
// through.
func (h *rereadRig) alphaCall(session string) (int, string) {
	body := `{"session":"` + session + `","source":"alpha/history","scope":"` + callerScopeA + `","arguments":"plain"}`
	return h.raw(http.MethodPost, "/acquire", body, "a")
}

const totalRefusalBody = `{"code":"limit_reached","error":"limit: the gateway has as many requests in flight in all as it is allowed; send it again after Retry-After","limit":"total-in-flight"}`

// limits.total at load: {"inFlight": n}, 1 to 65536, a member of engine
// version 68, refused by name below it; the limiter is made with it.
func TestLimitsTotalAtLoad(t *testing.T) {
	scopes := map[string]bool{"east-ledger": true}
	c, err := parseLimitsConfig(mustParseJSON(t, `{"total":{"inFlight":12}}`), scopes, true)
	if err != nil || c.total != 12 || c.beforeScope != defaultBeforeScope {
		t.Fatalf("a total alone: %+v %v", c, err)
	}
	for _, text := range []string{`{"total":{"inFlight":0}}`, `{"total":{"inFlight":65537}}`, `{"total":12}`, `{"total":{}}`, `{"total":{"inFlight":2,"burst":1}}`, `{"total":{"inFlight":"2"}}`} {
		if _, err := parseLimitsConfig(mustParseJSON(t, text), scopes, true); err != errLimitsTotal {
			t.Fatalf("%s: %v", text, err)
		}
	}
	if c, err := parseLimitsConfig(mustParseJSON(t, `{"total":{"inFlight":65536}}`), scopes, true); err != nil || c.total != 65536 {
		t.Fatalf("the largest total: %v", err)
	}
	f := newRereadFixture(t)
	for _, version := range []string{"67", "53"} {
		_, err := parseEngineConfig([]byte(f.text(t, version, rereadCallers(), totalLimits(8, 2), "alpha", "beta")))
		if err == nil || err.Error() != "engine configuration: limits.total is a version-68 member; engineVersion "+version+" has no limits.total" {
			t.Fatalf("version %s: %v", version, err)
		}
	}
	cfg, err := parseEngineConfig([]byte(f.text(t, "68", rereadCallers(), totalLimits(8, 2), "alpha", "beta")))
	if err != nil || cfg.limits.total != 8 {
		t.Fatalf("version 68: %v", err)
	}
	l, err := limiterFor(cfg.limits, map[string]sourceSpec{"beta/history": {scope: callerScopeB}})
	if err != nil || l.totalMost.Load() != 8 {
		t.Fatalf("the limiter: %v", err)
	}
	cfg, _ = parseEngineConfig([]byte(f.text(t, "68", rereadCallers(), totalLimits(0, 2), "alpha", "beta")))
	if l, _ := limiterFor(cfg.limits, nil); l.totalMost.Load() != 0 {
		t.Fatal("a total where none is given")
	}
	r := limitFull(limitTotalInFlight)
	if payload, _ := json.Marshal(r.body()); r.retryAfter != 1 || string(payload) != totalRefusalBody {
		t.Fatalf("the refusal: %s", payload)
	}
}

// The total counts every request from its arrival to its answer, one
// charged to a scope or to none, refuses at arrival over the cap, before
// the gateway-wide cap and holding nothing, and is given back whatever the
// answer: a request a scope refuses, or the gateway-wide cap.
func TestTheTotalCountsEveryRequestFromArrivalToAnswer(t *testing.T) {
	l, err := newRequestLimiter((&fakeLimitClock{}).clock(), 8, map[string]limitEntry{"east": {scope: limitValues{inFlight: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	l.totalMost.Store(2)
	a, r := l.enter()
	if r != nil {
		t.Fatal(r)
	}
	b, r := l.enter() // never charged: a route of no scope
	if r != nil {
		t.Fatal(r)
	}
	c, r := l.enter()
	if r == nil || r.limit != limitTotalInFlight || l.unauthenticatedRefusals() != 1 || l.beforeHeld.Load() != 2 || l.totalHeld.Load() != 2 {
		t.Fatalf("over the total: %v, %d before, %d in all", r, l.beforeHeld.Load(), l.totalHeld.Load())
	}
	if err := c.charge(nil, "east"); err != r {
		t.Fatalf("the refused pass charged: %v", err)
	}
	c.release()
	if l.scopeOf("east").held.Load() != 0 || l.totalHeld.Load() != 2 {
		t.Fatal("a request the total refused was counted")
	}
	if err := a.charge(nil, "east"); err != nil || l.beforeHeld.Load() != 1 || l.totalHeld.Load() != 2 {
		t.Fatalf("charged: %v, %d before, %d in all", err, l.beforeHeld.Load(), l.totalHeld.Load())
	}
	b.leaveBefore()
	if l.totalHeld.Load() != 2 {
		t.Fatal("the total was given back with the gateway-wide slot")
	}
	b.release()
	d, _ := l.enter()
	if err := d.charge(nil, "east"); err == nil || err.(*limitRefusal).limit != limitScopeInFlight {
		t.Fatalf("east full: %v", err)
	}
	d.release()
	d.release()
	if l.totalHeld.Load() != 1 {
		t.Fatalf("after a scope's refusal: %d in all", l.totalHeld.Load())
	}
	// the gateway-wide cap full, with no total set: the place taken in
	// the total is given back at once
	l.totalMost.Store(0)
	l.beforeMost.Store(0)
	if _, r := l.enter(); r == nil || r.limit != limitGatewayInFlight || l.totalHeld.Load() != 1 {
		t.Fatalf("at the gateway-wide cap: %v, %d in all", r, l.totalHeld.Load())
	}
	a.release()
	if l.totalHeld.Load() != 0 || l.beforeHeld.Load() != 0 {
		t.Fatalf("after every answer: %d in all, %d before", l.totalHeld.Load(), l.beforeHeld.Load())
	}
}

// Over HTTP, at engine version 68: the total holds every request in flight
// of every scope, and a request of no scope is refused 429 total-in-flight
// with its fixed body, /act's too, before its token is read. A request a
// scope refuses, one refused by its route and one whose source fails each
// give their place back.
func TestATotalInFlightCapOverHTTP(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "68", f.text(t, "68", rereadCallers(), totalLimits(2, 1), "alpha", "beta"))
	l := h.g.limiter
	heldB, releaseB := h.holdCall(t, "s-one")
	inAll := func(n int64, after string) {
		t.Helper()
		waitUntil(t, fmt.Sprintf("%d in flight in all after %s", n, after), func() bool { return l.totalHeld.Load() == n })
	}
	inAll(1, "the held call")
	if code, body := h.plainCall("s-two"); code != http.StatusTooManyRequests || !strings.Contains(body, `"limit":"scope-in-flight"`) {
		t.Fatalf("beta full: %d %s", code, body)
	}
	inAll(1, "a scope's refusal")
	if code, _ := h.raw(http.MethodPost, "/acquire", `{"session":"not flat/","source":"alpha/history","scope":"`+callerScopeA+`","arguments":"plain"}`, "a"); code != http.StatusBadRequest {
		t.Fatalf("a session not flat: %d", code)
	}
	inAll(1, "a refusal by the route")
	t.Setenv(envSourceExit, "3")
	if code, _ := h.alphaCall("s-fails"); code == http.StatusOK {
		t.Fatal("the failing source answered 200")
	}
	os.Unsetenv(envSourceExit)
	inAll(1, "a source's failure")
	heldA, releaseA := h.holdAlpha(t, "s-alpha")
	unauthenticated := l.unauthenticatedRefusals()
	for _, route := range []struct{ method, path, body string }{
		{http.MethodGet, "/registry", ""},
		{http.MethodGet, "/posture", ""},
		{http.MethodPost, "/act", `{}`},
		{http.MethodPost, "/acquire", `{"session":"s-three","source":"alpha/history","scope":"` + callerScopeA + `","arguments":"plain"}`},
	} {
		if code, body := h.raw(route.method, route.path, route.body, "all"); code != http.StatusTooManyRequests || body != totalRefusalBody {
			t.Fatalf("%s at the total: %d %s", route.path, code, body)
		}
	}
	if got := l.unauthenticatedRefusals() - unauthenticated; got != 4 {
		t.Fatalf("%d refusals counted as unauthenticated", got)
	}
	releaseB()
	releaseA()
	if <-heldB != http.StatusOK || <-heldA != http.StatusOK {
		t.Fatal("a held call failed")
	}
	inAll(0, "every answer")
	if code, body := h.plainCall("s-four"); code != http.StatusOK {
		t.Fatalf("after: %d %s", code, body)
	}
}

// A re-read at version 68 sets the total, beside a platform it adds,
// counting the requests already in flight; lowers it under them without
// ending any; and clears it.
func TestARereadSetsLowersAndClearsTheTotal(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "68", f.text(t, "68", rereadCallers(), totalLimits(0, 4), "alpha", "beta"))
	l := h.g.limiter
	held1, release1 := h.holdCall(t, "s-one")
	held2, release2 := h.holdCall(t, "s-two")
	h.write(f.text(t, "68", rereadCallers(), totalLimits(3, 4), "alpha", "beta", "gamma"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (gamma), 0 removed; the request limits' in-flight values changed") {
		t.Fatalf("stderr: %q", said)
	}
	if l.totalMost.Load() != 3 || l.totalHeld.Load() != 2 {
		t.Fatalf("set: cap %d, %d in all", l.totalMost.Load(), l.totalHeld.Load())
	}
	h.write(f.text(t, "68", rereadCallers(), totalLimits(1, 4), "alpha", "beta", "gamma"))
	if said := h.reread(); !strings.Contains(said, "the request limits' in-flight values changed") {
		t.Fatalf("stderr: %q", said)
	}
	bodies := h.operatorBodies()
	if last := bodies[len(bodies)-1]; rereadMember(last, "outcome") != `"applied"` {
		t.Fatalf("the journal's entry: %s", canon(last))
	}
	if code, body := h.alphaCall("s-new"); code != http.StatusTooManyRequests || body != totalRefusalBody {
		t.Fatalf("two in flight under a total of 1: %d %s", code, body)
	}
	release1()
	if <-held1 != http.StatusOK {
		t.Fatal("the first call in flight")
	}
	waitUntil(t, "one in flight", func() bool { return l.totalHeld.Load() == 1 })
	if code, _ := h.alphaCall("s-new"); code != http.StatusTooManyRequests {
		t.Fatalf("one in flight under a total of 1: %d", code)
	}
	h.write(f.text(t, "68", rereadCallers(), totalLimits(0, 4), "alpha", "beta", "gamma"))
	if said := h.reread(); !strings.Contains(said, "the request limits' in-flight values changed") || l.totalMost.Load() != 0 {
		t.Fatalf("cleared: %q, cap %d", said, l.totalMost.Load())
	}
	if code, body := h.alphaCall("s-new"); code != http.StatusOK {
		t.Fatalf("no total: %d %s", code, body)
	}
	release2()
	if <-held2 != http.StatusOK {
		t.Fatal("the second call in flight")
	}
	waitUntil(t, "none in flight", func() bool { return l.totalHeld.Load() == 0 })
}

// The posture line names the total where it is set, and is as before
// where it is not.
func TestThePostureLineNamesTheTotal(t *testing.T) {
	in := postureInput{limits: &limitsConfig{beforeScope: 1024, total: 64, scopes: map[string]limitEntry{}}, sources: map[string]sourceSpec{"a/history": {scope: "east"}}}
	lines := requestLimitsLines(in)
	if len(lines) != 1 || !strings.Contains(lines[0].reason, "the gateway-wide cap holds 1024 requests before their scope; the total cap holds 64 requests in flight in all, of every scope and of none, on this instance alone; ") {
		t.Fatalf("with a total: %+v", lines)
	}
	in.limits.total = 0
	if lines := requestLimitsLines(in); strings.Contains(lines[0].reason, "total") {
		t.Fatalf("without: %+v", lines)
	}
}
