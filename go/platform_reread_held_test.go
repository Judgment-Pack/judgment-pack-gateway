package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The users and scopes a removal holds until its teardown ends (ADR-0064
// §5, §6). Every name, user and scope identifier is synthetic.

// rereadHeldRefused is a re-read refused for reason, saying wantSaid on
// stderr, with the sources served still names and the journal's last entry
// refused with that reason.
func rereadHeldRefused(t *testing.T, h *rereadRig, said, wantSaid, reason, names string) {
	t.Helper()
	if !strings.Contains(said, "reread: refused: "+reason) || !strings.Contains(said, wantSaid) || !strings.Contains(said, "nothing was changed") {
		t.Fatalf("stderr: %q, want %q", said, wantSaid)
	}
	if h.sourceNames() != names {
		t.Fatalf("the sources after the refusal: %s, want %s", h.sourceNames(), names)
	}
	bodies := h.operatorBodies()
	last := bodies[len(bodies)-1]
	if rereadMember(last, "outcome") != `"refused"` || rereadMember(last, "reason") != `"`+reason+`"` {
		t.Fatalf("the journal's entry: %s", canon(last))
	}
}

// holdCall starts a call to beta/history as B's caller that runs until the
// answer's release is called, and answers its status on the channel.
func (h *rereadRig) holdCall(t *testing.T, session string) (chan int, func()) {
	t.Helper()
	barrier := t.TempDir()
	held := make(chan int, 1)
	go func() {
		body := `{"session":"` + session + `","source":"beta/history","scope":"` + callerScopeB + `","arguments":` + string(canon(barrierArg(barrier))) + `}`
		code, _ := h.raw(http.MethodPost, "/acquire", body, "b")
		held <- code
	}()
	release := func() { _ = os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600) }
	t.Cleanup(release)
	awaitFileWithin(t, filepath.Join(barrier, startedFile))
	return held, release
}

// An added platform whose user resolves to the user of a platform the same
// re-read removes is refused, naming the added platform, and nothing
// changes: the removed platform's calls may still run as that user.
func TestAPlatformRereadRefusesARemovedPlatformsUserInTheSameReread(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), "", "alpha", "beta"))
	h.users["engine-gamma"] = h.users["engine-beta"]
	h.write(f.text(t, "53", rereadCallers(), "", "alpha", "gamma"))
	rereadHeldRefused(t, h, h.reread(), "platform gamma: user engine-gamma is platform beta's", reasonUserHeld, "alpha/history,beta/history")
	if h.g.served.Load() != nil {
		t.Fatal("the refused re-read swapped a set in")
	}
}

// An added platform whose user resolves to the user of a platform an
// earlier re-read removed, while a call to it still runs, is refused, and
// nothing changes; once the teardown has ended the same file applies.
func TestAPlatformRereadRefusesAPendingTeardownsUser(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), "", "alpha", "beta"))
	held, release := h.holdCall(t, "s-held")
	h.write(f.text(t, "53", rereadCallers(), "", "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	h.users["engine-gamma"] = h.users["engine-beta"]
	added := f.text(t, "53", rereadCallers(), "", "alpha", "gamma")
	h.write(added)
	rereadHeldRefused(t, h, h.reread(), "platform gamma: user engine-gamma is platform beta's", reasonUserHeld, "alpha/history")
	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call in flight: %d", code)
	}
	h.r.teardowns.Wait()
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (gamma), 0 removed") {
		t.Fatalf("stderr once the teardown ended: %q", said)
	}
}

// The users a removal holds are its platforms' users and grant.users, as
// the start holds them: an added platform's user may be neither, and its
// grant.user may not be a removed platform's user, though it may be its
// grant.user, as two platforms' grants may share one at a start.
func TestARemovalHoldsItsPlatformsUsersAndGrantUsers(t *testing.T) {
	beta := platformConfig{name: "beta", user: "engine-beta", uid: 2002, grant: &platformGrant{user: "custody-b", uid: 3002}}
	gamma := func(uid int, grant *platformGrant) platformConfig {
		return platformConfig{name: "gamma", user: "engine-gamma", uid: uid, grant: grant}
	}
	pendingRemoval := &platformReread{pending: map[*rereadTeardown]bool{{platforms: []platformConfig{beta}}: true}}
	for _, c := range []struct {
		name    string
		r       *platformReread
		d       rereadDiff
		refused string
	}{
		{"user is the removed user", &platformReread{}, rereadDiff{removed: []platformConfig{beta}, added: []platformConfig{gamma(2002, nil)}}, "platform gamma: user engine-gamma is platform beta's"},
		{"user is the removed grant.user", &platformReread{}, rereadDiff{removed: []platformConfig{beta}, added: []platformConfig{gamma(3002, nil)}}, "platform gamma: user engine-gamma is platform beta's"},
		{"grant.user is the removed user", &platformReread{}, rereadDiff{removed: []platformConfig{beta}, added: []platformConfig{gamma(2003, &platformGrant{user: "custody-c", uid: 2002})}}, "platform gamma: grant.user custody-c is platform beta's"},
		{"grant.user is the removed grant.user", &platformReread{}, rereadDiff{removed: []platformConfig{beta}, added: []platformConfig{gamma(2003, &platformGrant{user: "custody-b", uid: 3002})}}, ""},
		{"user is a pending teardown's user", pendingRemoval, rereadDiff{added: []platformConfig{gamma(2002, nil)}}, "platform gamma: user engine-gamma is platform beta's"},
		{"user of its own", pendingRemoval, rereadDiff{added: []platformConfig{gamma(2003, nil)}}, ""},
	} {
		out := c.r.heldUsers(c.d)
		switch {
		case c.refused == "" && out != nil:
			t.Errorf("%s: refused: %v", c.name, out)
		case c.refused != "" && (out == nil || out.reason != reasonUserHeld || !strings.Contains(out.detail, c.refused)):
			t.Errorf("%s: %v, want %q", c.name, out, c.refused)
		}
	}
}

// An added platform of a scope an earlier re-read removed, while a call to
// it still runs, is refused, and nothing changes: the scope's limiter scope
// and refusal journal are still the removed ones. Once the teardown has
// ended the same file applies, and the scope has one refusal journal.
func TestAPlatformRereadRefusesAScopeWhoseTeardownIsPending(t *testing.T) {
	f := newRereadFixture(t)
	f.entries["epsilon"] = platformJSONFor(t, "epsilon", "postgres@"+digestOf(rereadBinding), "engine-epsilon", `,"scope":"`+callerScopeB+`"`, "history")
	f.users["engine-epsilon"] = 2100
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	j := rereadJournals(t, h)
	journalOf := func() *refusalScope {
		j.orderMu.Lock()
		defer j.orderMu.Unlock()
		return j.scopes[callerScopeB]
	}
	limiterOf := h.g.limiter.scopeOf(callerScopeB)
	held, release := h.holdCall(t, "s-held")
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	removed := journalOf()
	if removed == nil {
		t.Fatal("the removed scope's refusal journal left the walk while a call to it ran")
	}
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "epsilon"))
	rereadHeldRefused(t, h, h.reread(), "platform epsilon: its scope was removed by a re-read whose teardown has not ended", reasonScopeHeld, "alpha/history")
	if h.g.limiter.scopeOf(callerScopeB) != limiterOf || journalOf() != removed {
		t.Fatal("the refused re-read set the scope up again")
	}
	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call in flight: %d", code)
	}
	h.r.teardowns.Wait()
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (epsilon), 0 removed") {
		t.Fatalf("stderr once the teardown ended: %q", said)
	}
	if s := h.g.limiter.scopeOf(callerScopeB); s == nil || s.journal == nil || s.journal == removed || journalOf() != s.journal {
		t.Fatal("the scope added again has not one refusal journal of its own")
	}
}

// pendingTeardowns is the number of removals whose teardown has not ended.
func (h *rereadRig) pendingTeardowns() int {
	h.r.pendingMu.Lock()
	defer h.r.pendingMu.Unlock()
	return len(h.r.pending)
}

// A removal's teardown waits for a call admitted two swaps before it, not
// only for those of the set its own swap replaced (gateway #652): a call
// to beta admitted under the start's set still runs through two re-reads
// that add a platform each and a third that removes beta, and beta's
// teardown is pending until the call ends.
func TestARemovalsTeardownWaitsForACallAdmittedSwapsEarlier(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), "", "alpha", "beta"))
	held, release := h.holdCall(t, "s-earlier")
	for _, step := range []struct {
		platforms []string
		said      string
	}{
		{[]string{"alpha", "beta", "gamma"}, "reread: applied: 1 platforms added (gamma), 0 removed"},
		{[]string{"alpha", "beta", "gamma", "delta"}, "reread: applied: 1 platforms added (delta), 0 removed"},
		{[]string{"alpha", "gamma", "delta"}, "reread: applied: 0 platforms added, 1 removed (beta)"},
	} {
		h.write(f.text(t, "53", rereadCallers(), "", step.platforms...))
		if said := h.reread(); !strings.Contains(said, step.said) {
			t.Fatalf("stderr: %q, want %q", said, step.said)
		}
	}
	// the teardown would run at once were it waiting on the third swap's
	// replaced set alone, which no call was admitted under
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if h.pendingTeardowns() == 0 {
			t.Fatal("beta's teardown ended while a call admitted two swaps earlier still runs")
		}
		time.Sleep(10 * time.Millisecond)
	}
	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call in flight: %d", code)
	}
	h.r.teardowns.Wait()
	if n := h.pendingTeardowns(); n != 0 {
		t.Fatalf("%d teardowns pending once the call ended", n)
	}
}

// A removed scope's limiter scope is torn down once the calls admitted
// before the swap have ended, not at the swap (ADR-0064 §6): while a call
// to beta runs, beta's limiter scope is the one it was charged to, counting
// it, and it leaves the limiter with the teardown.
func TestARemovedScopesLimiterStaysUntilItsCallsEnd(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	before := h.g.limiter.scopeOf(callerScopeB)
	if before == nil {
		t.Fatal("beta's scope is not limited")
	}
	held, release := h.holdCall(t, "s-held")
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	if s := h.g.limiter.scopeOf(callerScopeB); s != before || s.held.Load() != 1 {
		t.Fatalf("beta's limiter scope while its call runs: %p (was %p), held %d", s, before, before.held.Load())
	}
	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call in flight: %d", code)
	}
	h.r.teardowns.Wait()
	if h.g.limiter.scopeOf(callerScopeB) != nil || before.held.Load() != 0 {
		t.Fatalf("beta's limiter scope after its teardown: %p, held %d", h.g.limiter.scopeOf(callerScopeB), before.held.Load())
	}
	if h.g.limiter.scopeOf(callerScopeA) == nil {
		t.Fatal("alpha's scope left the limiter")
	}
}

// A removed scope's teardown holds its scope and its platform's user until
// the scope's refusal journal has retired, however long the journal's
// writer takes, not for a bounded wait: a writer that never settles it
// (here stopped, as one stuck on its store would not) keeps the hold, and
// an added platform of the scope is refused, past the time the refusal
// journal's own drain allows.
func TestARemovedScopesTeardownHoldsUntilItsRefusalJournalRetires(t *testing.T) {
	f := newRereadFixture(t)
	f.entries["epsilon"] = platformJSONFor(t, "epsilon", "postgres@"+digestOf(rereadBinding), "engine-epsilon", `,"scope":"`+callerScopeB+`"`, "history")
	f.users["engine-epsilon"] = 2100
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	j := rereadJournals(t, h)
	ctx, cancel := context.WithCancel(context.Background())
	h.r.ctx = ctx
	t.Cleanup(func() {
		cancel()
		h.r.teardowns.Wait()
	})
	j.stop()
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	time.Sleep(refusalDrainWithin + 2*time.Second)
	if n := h.pendingTeardowns(); n != 1 {
		t.Fatalf("the teardown ended before its refusal journal retired: %d pending", n)
	}
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "epsilon"))
	rereadHeldRefused(t, h, h.reread(), "platform epsilon: its scope was removed by a re-read whose teardown has not ended", reasonScopeHeld, "alpha/history")
}

// A writer that does not retire a removed scope's refusal journal is said
// once on stderr, rereadJournalStuckAfter after the calls admitted before
// the swap ended, while the teardown still holds (gateway #660): one line,
// naming the journal and the removed platform and no path, however long
// the writer stays stuck; the hold stays, and a gateway that stops says
// nothing more.
func TestAStuckRefusalJournalWriterIsSaidOnce(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	j := rereadJournals(t, h)
	stuckAfter := rereadJournalStuckAfter
	rereadJournalStuckAfter = 50 * time.Millisecond
	t.Cleanup(func() { rereadJournalStuckAfter = stuckAfter })
	ctx, cancel := context.WithCancel(context.Background())
	h.r.ctx = ctx
	t.Cleanup(func() {
		cancel()
		h.r.teardowns.Wait()
	})
	// stopped, as a writer stuck on its store would never settle the scope
	j.stop()
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	const line = "reread: teardown: the refusal journal "
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(h.said.String(), line) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// ten times the wait more: a line said again would be here
	time.Sleep(10 * rereadJournalStuckAfter)
	said := h.said.String()
	if n := strings.Count(said, line); n != 1 {
		t.Fatalf("the stuck writer is said %d times, want once: %q", n, said)
	}
	want := line + refusalJournalName(callerScopeB) + " of a removed scope has not retired 50ms after the calls admitted before the swap ended; the removed platforms (beta) and their scopes stay held until it retires or the gateway stops\n"
	if !strings.Contains(said, want) {
		t.Fatalf("stderr: %q, want %q", said, want)
	}
	if strings.Contains(said, h.g.storeRoot) {
		t.Fatalf("the line names the store's path: %q", said)
	}
	if n := h.pendingTeardowns(); n != 1 {
		t.Fatalf("the teardown ended though its refusal journal has not retired: %d pending", n)
	}
	cancel()
	h.r.teardowns.Wait()
	if n := strings.Count(h.said.String(), line); n != 1 {
		t.Fatalf("a gateway that stops said the stuck writer again: %d lines", n)
	}
}

// A swap that falls between heldHandler's load of the flights in force and
// its count on them leaves the request counted on flights already retired,
// whose teardown may have run: the request is counted again on the flights
// in force and served their set, the set the swap put in, not the set it
// replaced.
func TestARequestCountedOnReplacedFlightsIsAdmittedUnderTheSetInForce(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), "", "alpha", "beta"))
	replaced := h.r.flights.Load()
	h.write(f.text(t, "53", rereadCallers(), "", "alpha"))
	swaps := 0
	h.r.admitting = func() {
		if swaps++; swaps == 1 {
			if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
				t.Errorf("stderr: %q", said)
			}
		}
	}
	var served *servedSet
	handler := h.r.heldHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		set, _ := req.Context().Value(admittedSetKey{}).(admittedSet)
		served = set.set
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/posture", nil))
	h.r.admitting = nil
	inForce := h.r.flights.Load()
	if inForce == replaced || swaps != 2 {
		t.Fatalf("the swap did not fall in the window: %d loads", swaps)
	}
	if served != inForce.set || served == replaced.set {
		t.Fatal("the request was served the set the swap replaced")
	}
	if _, stillServed := served.sources["beta/history"]; stillServed {
		t.Fatal("the request admitted after the swap reaches the removed platform")
	}
	if n := replaced.n.Load(); n != 0 {
		t.Fatalf("the replaced flights still count %d requests", n)
	}
}
