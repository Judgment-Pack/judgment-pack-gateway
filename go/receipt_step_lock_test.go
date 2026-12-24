package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The receipt step holds its session's lock throughout and the service's
// lock only to read the chain head and to publish the next (ADR-0087).
// These tests pause a stamp in its durable part (beforeStamp, which runs
// once the service's lock is let go) and act on the instance meanwhile.

// stepWait bounds every wait for something that must happen: far above
// what it takes, and never reached by a test that passes.
const stepWait = 15 * time.Second

// pausedStamp pauses the first stamp that reaches g.beforeStamp until
// release is closed. Set before any acquisition runs.
type pausedStamp struct {
	first           atomic.Bool
	paused, release chan struct{}
}

func pauseFirstStamp(g *gatewayService) *pausedStamp {
	p := &pausedStamp{paused: make(chan struct{}), release: make(chan struct{})}
	g.beforeStamp = func() {
		if p.first.CompareAndSwap(false, true) {
			close(p.paused)
			<-p.release
		}
	}
	return p
}

func (p *pausedStamp) wait(t *testing.T) {
	t.Helper()
	select {
	case <-p.paused:
	case <-time.After(stepWait):
		t.Fatal("the first stamp did not reach its durable part")
	}
}

// acquireAsync runs one acquisition and answers its receipt's callIndex, or
// the error.
type stampedCall struct {
	index int64
	sig   string
	prev  any
	err   error
}

func acquireAsync(g *gatewayService, session, source string) <-chan stampedCall {
	done := make(chan stampedCall, 1)
	go func() {
		out, err := g.acquire(session, source, vString("x"), nil)
		if err != nil {
			done <- stampedCall{err: err}
			return
		}
		r, _ := out["receipt"].(map[string]any)
		i, _ := r["callIndex"].(float64)
		s, _ := r["signature"].(string)
		done <- stampedCall{index: int64(i), sig: s, prev: r["prevSignature"]}
	}()
	return done
}

func await(t *testing.T, what string, c <-chan stampedCall) stampedCall {
	t.Helper()
	select {
	case got := <-c:
		return got
	case <-time.After(stepWait):
		t.Fatalf("%s did not finish", what)
	}
	return stampedCall{}
}

// pgService is a gateway on a fresh PostgreSQL database with a pool of
// connections; skipped where no test database is configured.
func pgService(t testing.TB, connections int) (*gatewayService, *pgKind) {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: connections})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kind.close)
	kind.instance = instanceFor(&storageSpec{}, testSeed, "gateway:test", engineVersion)
	if err := kind.registry().createLog(); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envSourceHelper, "1")
	g, err := newGatewayServiceOn(kind, testSeed, "gateway:test", map[string]sourceSpec{"screening": {argv: []string{os.Args[0]}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	return g, kind
}

// On every configuration the service's lock was held across the durable
// part before ADR-0087 -- a kind other than the filesystem's, a sink, a
// key service's signer, short-lived receipt keys -- a second session's acquisition is stamped while
// the first's is paused in its durable part, and /posture's timings show it:
// the receipt step of the first spans the whole second acquisition, and no
// acquisition waited for the service's lock as long.
func TestReceiptStepsOfTwoSessionsOverlapOnEveryConfiguration(t *testing.T) {
	for _, c := range []struct {
		name   string
		source string
		make   func(t *testing.T) *gatewayService
	}{
		{"memory kind", "screening", func(t *testing.T) *gatewayService { g, _, _ := followsService(t); return g }},
		{"sink", "kept", func(t *testing.T) *gatewayService {
			_, sink := newStandInSink(t)
			g, _, _ := sinkService(t, sink.URL, false)
			return g
		}},
		{"key service signer", "screening", func(t *testing.T) *gatewayService {
			standInKeyService(t)
			g, _, _ := ksService(t, mustKeyServiceSigner(t, ksVersion1))
			return g
		}},
		{"postgresql kind", "screening", func(t *testing.T) *gatewayService { g, _ := pgService(t, 4); return g }},
		{"receipt keys", "screening", func(t *testing.T) *gatewayService {
			standInKeyService(t)
			g, _, _ := ksService(t, mustKeyServiceSigner(t, ksVersion1))
			if err := g.startReceiptKeys(3600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.closeReceiptKeys)
			return g
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := c.make(t)
			p := pauseFirstStamp(g)
			a := acquireAsync(g, "overlap-a", c.source)
			p.wait(t)
			if got := await(t, "the second session's acquisition, while the first is in its durable part", acquireAsync(g, "overlap-b", c.source)); got.err != nil || got.index != 0 {
				t.Fatalf("the second session: %+v", got)
			}
			close(p.release)
			if got := await(t, "the first", a); got.err != nil || got.index != 0 {
				t.Fatalf("the first session: %+v", got)
			}
			timings := readTimings(t, g)
			step, wait := timings.histogram(t, "receiptStep"), timings.histogram(t, "serviceLockWait")
			if step.Count != 2 || wait.Count != 2 || wait.MaxMicros >= step.MaxMicros || timings.ServiceLock.LongestWaitMicros >= step.MaxMicros {
				t.Fatalf("receipt step %+v, lock wait %+v, gauges %+v", step, wait, timings.ServiceLock)
			}
			t.Logf("receipt step max %dus, lock wait max %dus", step.MaxMicros, wait.MaxMicros)
		})
	}
}

// Two acquisitions into one session are stamped one after the other: the
// second waits for the session's lock while the first is in its durable
// part, and takes the next index, chained to the first.
func TestTwoAcquisitionsIntoOneSessionStampOneAfterTheOther(t *testing.T) {
	g, _, _ := followsService(t)
	p := pauseFirstStamp(g)
	a := acquireAsync(g, "one", "screening")
	p.wait(t)
	b := acquireAsync(g, "one", "screening")
	waitUntil(t, "the second acquisition to wait for the session's lock", func() bool {
		g.receiptLocks.mu.Lock()
		defer g.receiptLocks.mu.Unlock()
		k := g.receiptLocks.held["one"]
		return k != nil && k.users == 2
	})
	select {
	case got := <-b:
		t.Fatalf("the second acquisition into the session finished while the first was in its durable part: %+v", got)
	default:
	}
	close(p.release)
	first, second := await(t, "the first", a), await(t, "the second", b)
	if first.err != nil || second.err != nil || first.index != 0 || second.index != 1 || second.prev != first.sig {
		t.Fatalf("first %+v, second %+v", first, second)
	}
	if _, err := g.sealSession("one"); err != nil {
		t.Fatal(err)
	}
}

// A seal of a session whose stamp is in its durable part is refused as it
// is today (in flight); a seal of another session proceeds meanwhile, as do
// a release of another reservation of the session (which keeps it), a
// hand-over at a stop (which skips it), and a second admission into it.
func TestASessionMidStampIsRefusedOrSkippedAndOthersProceed(t *testing.T) {
	g, _, _ := followsService(t)
	mustAcquire(t, g, "b")
	mustAcquire(t, g, "a")
	p := pauseFirstStamp(g)
	a := acquireAsync(g, "a", "screening")
	p.wait(t)

	if _, err := g.sealSession("a"); err == nil || !strings.Contains(err.Error(), "in flight") {
		t.Fatalf("a seal of the session mid-stamp: %v", err)
	}
	sealed := make(chan error, 1)
	go func() { _, err := g.sealSession("b"); sealed <- err }()
	select {
	case err := <-sealed:
		if err != nil {
			t.Fatalf("a seal of another session: %v", err)
		}
	case <-time.After(stepWait):
		t.Fatal("a seal of another session waited for the stamp's durable part")
	}
	// another reservation of the session admitted and released: the
	// session stays, the stamp's reservation still held
	if err := g.admit("a", ""); err != nil {
		t.Fatal(err)
	}
	g.release("a")
	g.mu.Lock()
	state, held := g.sessions["a"]
	inFlight, index := state.inFlight, state.index
	g.mu.Unlock()
	if !held || inFlight != 1 || index != 1 {
		t.Fatalf("the session mid-stamp after a release: held %v, in flight %d, index %d", held, inFlight, index)
	}
	// a hand-over chooses no session with a call in flight
	handed, open := g.handOverSessions("holder", time.Now().Add(stepWait), nowStamp, io.Discard)
	g.mu.Lock()
	chosen := state.handedOver
	g.mu.Unlock()
	if handed != 0 || open != 1 || chosen {
		t.Fatalf("a hand-over while a stamp is in its durable part: handed %d, open %d, chosen %v", handed, open, chosen)
	}
	close(p.release)
	if got := await(t, "the stamp", a); got.err != nil || got.index != 1 {
		t.Fatalf("the stamp: %+v", got)
	}
	mustSeal(t, g, "a")
}

// An action's admission into a session whose first receipt is in its
// durable part does not wait for it, and the session ends as it would have
// serially: the receipt at index 0, the session this process's own.
func TestAnActionsAdmissionIntoASessionMidStamp(t *testing.T) {
	standInKeyService(t)
	g, _, _ := ksService(t, mustKeyServiceSigner(t, ksVersion1))
	p := pauseFirstStamp(g)
	a := acquireAsync(g, "acting", "screening")
	p.wait(t)
	admitted := make(chan error, 1)
	go func() { admitted <- g.admitAction("acting", "") }()
	select {
	case err := <-admitted:
		if err != nil {
			t.Fatalf("an action's admission into a session mid-stamp: %v", err)
		}
	case <-time.After(stepWait):
		t.Fatal("an action's admission waited for another call's durable part")
	}
	g.release("acting")
	close(p.release)
	if got := await(t, "the stamp", a); got.err != nil || got.index != 0 {
		t.Fatalf("the stamp: %+v", got)
	}
	g.mu.Lock()
	created := g.sessions["acting"].created
	g.mu.Unlock()
	if !created {
		t.Fatal("the session is not this process's own after the stamp")
	}
	mustSeal(t, g, "acting")
}

// actionReadied is a gateway on the filesystem's kind, with a local seed
// and no sink, readied for one action into session: it cites a receipt of
// another session, so session is new until something is minted in it.
type actionReadied struct {
	g      *gatewayService
	server *httptest.Server
	token  string
	body   string
}

func newActionReadied(t *testing.T, session string) actionReadied {
	t.Helper()
	service, server := testService(t)
	env, _ := goodEnvelope()
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	service.sources["boards/write"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv,
		tools: []string{"wit_work_item_comment_write"}, shape: "mcp", endpoint: "https://boards.example"}
	service.decisionRecords = t.TempDir()
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	service.identity = &id
	token := issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
	code, first := authed(t, server, "/acquire", `{"session":"cited","source":"screening","arguments":{"q":"example"}}`, token)
	if code != http.StatusOK {
		t.Fatalf("acquire: %d %v", code, first)
	}
	signature := first["receipt"].(map[string]any)["signature"].(string)
	cite := `{"sessionId":"cited","callIndex":0,"signature":"` + signature + `"}`
	line := `{"kind":"evaluation","cites":[` + cite + `]}`
	if err := os.WriteFile(filepath.Join(service.decisionRecords, "evaluations.jsonl"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"session":"` + session + `","platform":"boards","tool":"wit_work_item_comment_write","arguments":{"action":"add","workItemId":42,"text":"approved"},` +
		`"decision":{"recordDigest":"sha256:` + hexOf([]byte(line)) + `","packDigest":"sha256:` + strings.Repeat("b", 64) + `"},"cites":[` + cite + `]}`
	return actionReadied{g: service, server: server, token: token, body: body}
}

// act posts the action and answers its receipt, or what came instead.
func (a actionReadied) act() <-chan map[string]any {
	done := make(chan map[string]any, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, a.server.URL+"/act", strings.NewReader(a.body))
		if err != nil {
			done <- map[string]any{"err": err.Error()}
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+a.token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- map[string]any{"err": err.Error()}
			return
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode != http.StatusOK {
			out = map[string]any{"code": resp.StatusCode, "body": out}
		}
		done <- out
	}()
	return done
}

// waitForSessionLock waits until a second call waits for the session's
// lock, failing at once if the action ended instead.
func waitForSessionLock(t *testing.T, g *gatewayService, session string, acted <-chan map[string]any) {
	t.Helper()
	waitUntil(t, "the action to wait for the session's lock", func() bool {
		if len(acted) > 0 {
			return true
		}
		g.receiptLocks.mu.Lock()
		defer g.receiptLocks.mu.Unlock()
		k := g.receiptLocks.held[session]
		return k != nil && k.users == 2
	})
	if len(acted) > 0 {
		t.Fatalf("the action into a session whose stamp made its directory ended before that stamp: %v", <-acted)
	}
}

// pauseAfterSeriesMade pauses the first stamp that makes a session's
// directory, before its receipt is written, running planted first.
func pauseAfterSeriesMade(g *gatewayService, planted func()) *pausedStamp {
	p := &pausedStamp{paused: make(chan struct{}), release: make(chan struct{})}
	g.afterSeriesMade = func() {
		if p.first.CompareAndSwap(false, true) {
			if planted != nil {
				planted()
			}
			close(p.paused)
			<-p.release
		}
	}
	return p
}

func receiptOf(body map[string]any) (int64, string, any) {
	r, _ := body["receipt"].(map[string]any)
	i, ok := r["callIndex"].(float64)
	if !ok {
		return -1, "", nil
	}
	s, _ := r["signature"].(string)
	return int64(i), s, r["prevSignature"]
}

// An action into a session whose first stamp has made its directory and not
// yet written its receipt -- the directory there, created not yet set -- is
// admitted, not refused as a session that predates this start: the
// directory is this process's own, as it was when the service's lock was
// held across the stamp. The session's lock orders the two receipts, and
// they are chained at indexes 0 and 1.
func TestAnActionIntoASessionItsOwnStampMadeIsAdmittedMidStamp(t *testing.T) {
	a := newActionReadied(t, "acting")
	p := pauseAfterSeriesMade(a.g, nil)
	acquired := acquireAsync(a.g, "acting", "screening")
	p.wait(t)
	if _, err := os.Lstat(filepath.Join(a.g.storeRoot, "receipts", "acting")); err != nil {
		t.Fatalf("the stamp paused without the session's directory: %v", err)
	}
	a.g.mu.Lock()
	created := a.g.sessions["acting"].created
	a.g.mu.Unlock()
	if created {
		t.Fatal("the session is marked created before its receipt is published")
	}
	acted := a.act()
	waitForSessionLock(t, a.g, "acting", acted)
	close(p.release)
	got := await(t, "the acquisition", acquired)
	var body map[string]any
	select {
	case body = <-acted:
	case <-time.After(stepWait):
		t.Fatal("the action did not finish")
	}
	if got.err != nil {
		t.Fatalf("the acquisition: %v", got.err)
	}
	actIndex, actSig, actPrev := receiptOf(body)
	if actIndex < 0 {
		t.Fatalf("the action: %v", body)
	}
	switch {
	case got.index == 0 && actIndex == 1 && actPrev == got.sig:
	case actIndex == 0 && got.index == 1 && got.prev == actSig:
	default:
		t.Fatalf("not one chain: acquisition %+v, action index %d prev %v", got, actIndex, actPrev)
	}
	a.g.mu.Lock()
	state := a.g.sessions["acting"]
	created, index := state.created, state.index
	a.g.mu.Unlock()
	if !created || index != 2 {
		t.Fatalf("after both: created %v, index %d", created, index)
	}
	mustSeal(t, a.g, "acting")
}

// The stamp that made the session's directory fails before its receipt is
// written, an action admitted meanwhile waiting for the session's lock: the
// session ends as it would have with the action admitted first -- the
// action's receipt at index 0, the session this process's own -- and the
// acquisition answers its failure.
func TestAnActionWaitingOnAStampThatFailsAfterMakingTheSession(t *testing.T) {
	a := newActionReadied(t, "acting")
	blocking := filepath.Join(a.g.storeRoot, "receipts", "acting", "0.json")
	// a file at index 0 fails the stamp's exclusive write of its receipt
	p := pauseAfterSeriesMade(a.g, func() {
		if err := os.WriteFile(blocking, []byte("{}"), 0o600); err != nil {
			panic(err)
		}
	})
	var cleared atomic.Bool
	a.g.beforeActStamp = func() {
		if cleared.CompareAndSwap(false, true) {
			if err := os.Remove(blocking); err != nil {
				panic(err)
			}
		}
	}
	acquired := acquireAsync(a.g, "acting", "screening")
	p.wait(t)
	acted := a.act()
	waitForSessionLock(t, a.g, "acting", acted)
	close(p.release)
	if got := await(t, "the acquisition", acquired); got.err == nil {
		t.Fatalf("the acquisition whose write failed: %+v", got)
	}
	var body map[string]any
	select {
	case body = <-acted:
	case <-time.After(stepWait):
		t.Fatal("the action did not finish")
	}
	actIndex, actSig, actPrev := receiptOf(body)
	if actIndex != 0 || actPrev != nil {
		t.Fatalf("the action: %v", body)
	}
	stored, err := os.ReadFile(blocking)
	if err != nil || !strings.Contains(string(stored), actSig) {
		t.Fatalf("index 0 is not the action's receipt: %v %s", err, stored)
	}
	a.g.mu.Lock()
	state := a.g.sessions["acting"]
	created, index, made := state.created, state.index, state.seriesMade.Load()
	a.g.mu.Unlock()
	if !created || index != 1 || made {
		t.Fatalf("after the failure and the action: created %v, index %d, series made %v", created, index, made)
	}
	mustSeal(t, a.g, "acting")
}

// A directory this process did not make stays refused while a stamp of its
// own into the session is in flight: an acquisition paused in its durable
// part, no receipt published, does not make an action's admission take
// the directory for this process's own -- at the session step or at
// admission, before the stamp and after it.
func TestAnActionIntoAPredatingSessionMidStampIsRefused(t *testing.T) {
	g, _ := testService(t)
	if err := os.MkdirAll(filepath.Join(g.storeRoot, "receipts", "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := pauseFirstStamp(g)
	acquired := acquireAsync(g, "old", "screening")
	p.wait(t)
	if reason := g.sessionOpen("old", ""); !strings.Contains(reason, "predates this start") {
		t.Fatalf("the session step mid-stamp: %q", reason)
	}
	if err := g.admitAction("old", ""); err == nil || !strings.Contains(err.Error(), "predates this start") {
		t.Fatalf("an action's admission mid-stamp: %v", err)
	}
	close(p.release)
	if got := await(t, "the stamp", acquired); got.err != nil || got.index != 0 {
		t.Fatalf("the stamp: %+v", got)
	}
	if err := g.admitAction("old", ""); err == nil || !strings.Contains(err.Error(), "predates this start") {
		t.Fatalf("an action's admission after the stamp: %v", err)
	}
}

// A stop's drain waits for a stamp in its durable part, which is not cut:
// the gate closes at once, and its channel only once the stamp ends.
func TestAStopDrainsAStampInItsDurablePart(t *testing.T) {
	g, _, _ := followsService(t)
	p := pauseFirstStamp(g)
	a := acquireAsync(g, "stopping", "screening")
	p.wait(t)
	closed := make(chan (<-chan struct{}), 1)
	go func() { drained, _ := g.closeForStop(1); closed <- drained }()
	var drained <-chan struct{}
	select {
	case drained = <-closed:
	case <-time.After(stepWait):
		t.Fatal("the stop's close waited for the stamp's durable part")
	}
	select {
	case <-drained:
		t.Fatal("the drain ended while a stamp was in its durable part")
	default:
	}
	close(p.release)
	if got := await(t, "the stamp", a); got.err != nil || got.index != 0 {
		t.Fatalf("the stamp drained: %+v", got)
	}
	select {
	case <-drained:
	case <-time.After(stepWait):
		t.Fatal("the drain did not end after the stamp")
	}
}

// A store that fails between the holds leaves the session as a failed
// write always did -- no index taken, marked for no hand-over record under
// the service's lock taken again, both locks let go -- and the next
// acquisition into it is stamped at the same index. A panic between the
// holds leaves no lock held either.
func TestAStampFailingBetweenTheHoldsLeavesNoLockHeld(t *testing.T) {
	g, memory, _ := followsService(t)
	mustAcquire(t, g, "failing")
	var broke atomic.Bool
	reached, proceed := make(chan struct{}), make(chan struct{})
	g.beforeStamp = func() {
		if broke.CompareAndSwap(false, true) {
			memory.mu.Lock()
			memory.broken = true
			memory.mu.Unlock()
			close(reached)
			<-proceed
		}
	}
	failing := acquireAsync(g, "failing", "screening")
	select {
	case <-reached:
	case <-time.After(stepWait):
		t.Fatal("the stamp did not reach its durable part")
	}
	g.mu.Lock()
	state := g.sessions["failing"]
	close(proceed)
	// the failure is marked only once the service's lock is taken again
	waitUntil(t, "the failed stamp to wait for the service's lock", func() bool { return g.timings.lockWaiting.Load() == 1 })
	marked := state.stampFailed
	g.mu.Unlock()
	if marked {
		t.Fatal("the failure was marked without the service's lock")
	}
	if got := await(t, "a stamp into a store that fails", failing); got.err == nil {
		t.Fatal("a stamp into a broken store succeeded")
	}
	requireNoLockHeld(t, g, "failing")
	g.mu.Lock()
	failed, index, created := state.stampFailed, state.index, state.created
	g.mu.Unlock()
	if !failed || index != 1 || !created {
		t.Fatalf("after the failure: failed %v, index %d, created %v", failed, index, created)
	}
	memory.mu.Lock()
	memory.broken = false
	memory.mu.Unlock()
	if got := await(t, "the next acquisition", acquireAsync(g, "failing", "screening")); got.err != nil || got.index != 1 {
		t.Fatalf("the next acquisition after the failure: %+v", got)
	}
	mustSeal(t, g, "failing")
}

func TestAPanicBetweenTheHoldsLeavesNoLockHeld(t *testing.T) {
	g, _, _ := followsService(t)
	var once atomic.Bool
	g.beforeStamp = func() {
		if once.CompareAndSwap(false, true) {
			panic("between the holds")
		}
	}
	recovered := make(chan any, 1)
	go func() {
		defer func() { recovered <- recover() }()
		_, _ = g.acquire("panicking", "screening", vString("x"), nil)
	}()
	select {
	case r := <-recovered:
		if r == nil {
			t.Fatal("no panic")
		}
	case <-time.After(stepWait):
		t.Fatal("the acquisition did not end")
	}
	requireNoLockHeld(t, g, "panicking")
	if got := await(t, "the next acquisition", acquireAsync(g, "panicking", "screening")); got.err != nil || got.index != 0 {
		t.Fatalf("the next acquisition after a panic: %+v", got)
	}
}

// timingsNow is /posture's timings, for a benchmark.
func timingsNow(tb testing.TB, g *gatewayService) timingsOf {
	tb.Helper()
	var out timingsOf
	if err := json.Unmarshal(canon(g.timingsPosture()), &out); err != nil {
		tb.Fatal(err)
	}
	return out
}

// requireNoLockHeld: the service's lock is free, and the session's.
func requireNoLockHeld(t *testing.T, g *gatewayService, session string) {
	t.Helper()
	if !g.mu.TryLock() {
		t.Fatal("the service's lock is held after the call ended")
	}
	g.mu.Unlock()
	g.receiptLocks.mu.Lock()
	k := g.receiptLocks.held[session]
	g.receiptLocks.mu.Unlock()
	if k != nil {
		t.Fatalf("the session's lock has %d users after the call ended", k.users)
	}
}

// With a sink, sessions stamped concurrently, several calls into each at
// once, deliver each session's receipts in index order, every one.
func TestSinkDeliveriesStayInOrderPerSessionUnderConcurrency(t *testing.T) {
	sink, server := newStandInSink(t)
	g, _, _ := sinkService(t, server.URL, false)
	const sessions, callers, calls = 4, 2, 3
	var wg sync.WaitGroup
	errs := make(chan error, sessions*callers*calls)
	for s := range sessions {
		for range callers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range calls {
					if _, err := g.acquire(fmt.Sprintf("sunk-%d", s), "kept", vString("x"), nil); err != nil {
						errs <- err
					}
				}
			}()
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	sink.mu.Lock()
	bodies := append([][]byte(nil), sink.got...)
	sink.mu.Unlock()
	next := map[string]int{}
	for _, body := range bodies {
		d, _ := readDelivery(t, body)
		id, _ := d.Receipt["sessionId"].(string)
		i, _ := d.Receipt["callIndex"].(float64)
		switch {
		case int(i) == next[id]:
			next[id]++
		case int(i) > next[id]:
			t.Fatalf("session %s: index %v delivered before %d", id, i, next[id])
		}
	}
	if len(next) != sessions {
		t.Fatalf("deliveries of %d sessions", len(next))
	}
	for id, n := range next {
		if n != callers*calls {
			t.Fatalf("session %s: %d delivered", id, n)
		}
	}
}

// On the PostgreSQL kind, N sessions stamped concurrently are N chains the
// verifier accepts, each sealed at its count: every receipt checks.
func TestConcurrentSessionsOnThePostgreSQLKindAreValidChains(t *testing.T) {
	g, kind := pgService(t, 4)
	const sessions, calls = 8, 3
	var wg sync.WaitGroup
	errs := make(chan error, sessions*calls)
	for s := range sessions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range calls {
				if _, err := g.acquire(fmt.Sprintf("chain-%d", s), "screening", vString("x"), nil); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for s := range sessions {
		mustSeal(t, g, fmt.Sprintf("chain-%d", s))
	}
	out := filepath.Join(t.TempDir(), "export")
	if _, err := writeExport(exportInputs{authority: "gateway:test", keyID: g.store.keyID, kind: kind}, out); err != nil {
		t.Fatal(err)
	}
	requireExportChecks(t, out)
	if ok, counts := statuses(t, filepath.Join(out, "store"), filepath.Join(out, "registry")); !ok || counts["ok"] != sessions*calls {
		t.Fatalf("the export: ok=%v %v", ok, counts)
	}
}

// /act's receipt step takes the acquisition's shape: an action into one
// session is stamped while another session's action is paused in its
// durable part, and each receipt is at its session's next index.
func TestActStampsOfTwoSessionsOverlap(t *testing.T) {
	service, server := testService(t)
	env, _ := goodEnvelope()
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	service.sources["boards/write"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv,
		tools: []string{"wit_work_item_comment_write"}, shape: "mcp", endpoint: "https://boards.example"}
	service.decisionRecords = t.TempDir()
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	service.identity = &id
	token := issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
	var lines []string
	bodies := map[string]string{}
	for _, session := range []string{"act-a", "act-b"} {
		code, first := authed(t, server, "/acquire", `{"session":"`+session+`","source":"screening","arguments":{"q":"example"}}`, token)
		if code != http.StatusOK {
			t.Fatalf("acquire: %d %v", code, first)
		}
		signature := first["receipt"].(map[string]any)["signature"].(string)
		cite := `{"sessionId":"` + session + `","callIndex":0,"signature":"` + signature + `"}`
		line := `{"kind":"evaluation","cites":[` + cite + `]}`
		lines = append(lines, line)
		bodies[session] = `{"session":"` + session + `","platform":"boards","tool":"wit_work_item_comment_write","arguments":{"action":"add","workItemId":42,"text":"approved"},` +
			`"decision":{"recordDigest":"sha256:` + hexOf([]byte(line)) + `","packDigest":"sha256:` + strings.Repeat("b", 64) + `"},"cites":[` + cite + `]}`
	}
	if err := os.WriteFile(filepath.Join(service.decisionRecords, "evaluations.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var first atomic.Bool
	paused, release := make(chan struct{}), make(chan struct{})
	service.beforeActStamp = func() {
		if first.CompareAndSwap(false, true) {
			close(paused)
			<-release
		}
	}
	act := func(session string) <-chan map[string]any {
		done := make(chan map[string]any, 1)
		go func() {
			code, body := authed(t, server, "/act", bodies[session], token)
			if code != http.StatusOK {
				body = map[string]any{"code": code, "body": body}
			}
			done <- body
		}()
		return done
	}
	index := func(body map[string]any) any {
		r, _ := body["receipt"].(map[string]any)
		return r["callIndex"]
	}
	a := act("act-a")
	select {
	case <-paused:
	case <-time.After(stepWait):
		t.Fatal("the first action did not reach its durable part")
	}
	select {
	case b := <-act("act-b"):
		if index(b) != float64(1) {
			t.Fatalf("the second session's action: %v", b)
		}
	case <-time.After(stepWait):
		t.Fatal("an action into another session waited for the first's durable part")
	}
	close(release)
	if got := <-a; index(got) != float64(1) {
		t.Fatalf("the first session's action: %v", got)
	}
	raw, _ := json.Marshal(readTimings(t, service).ServiceLock)
	t.Logf("service lock: %s", raw)
}

// BenchmarkReceiptStepAcrossSessions is #770's measurement: N sessions at
// once on the PostgreSQL kind, 25 acquisitions each, read back from
// /posture's timings. It runs only with -bench and a test database:
//
//	go test -run '^$' -bench ReceiptStepAcrossSessions -benchtime 1x .
func BenchmarkReceiptStepAcrossSessions(b *testing.B) {
	const rounds = 25
	for _, pool := range []int{4, 16} {
		for _, n := range []int{1, 4, 16} {
			b.Run(fmt.Sprintf("pool%d_n%d", pool, n), func(b *testing.B) {
				g, _ := pgService(b, pool)
				if _, err := g.acquire(fmt.Sprintf("warm-%d-%d", pool, n), "screening", vString("x"), nil); err != nil {
					b.Fatal(err)
				}
				before := timingsNow(b, g)
				b.ResetTimer()
				start := time.Now()
				for range b.N {
					var wg sync.WaitGroup
					errs := make(chan error, n*rounds)
					for i := range n {
						wg.Add(1)
						go func() {
							defer wg.Done()
							for range rounds {
								if _, err := g.acquire(fmt.Sprintf("m-%d-%d-%d", pool, n, i), "screening", vString("x"), nil); err != nil {
									errs <- err
									return
								}
							}
						}()
					}
					wg.Wait()
					close(errs)
					for err := range errs {
						b.Fatal(err)
					}
				}
				wall := time.Since(start)
				b.StopTimer()
				after := timingsNow(b, g)
				mean := func(name string) (float64, float64) {
					x, y := after.histogram(b, name), before.histogram(b, name)
					if c := x.Count - y.Count; c > 0 {
						return float64(x.SumMicros-y.SumMicros) / float64(c) / 1000, float64(x.MaxMicros) / 1000
					}
					return 0, float64(x.MaxMicros) / 1000
				}
				calls := float64(n * rounds * b.N)
				step, _ := mean("receiptStep")
				lock, lockMax := mean("serviceLockWait")
				conn, _ := mean("receiptConnectionWait")
				total, _ := mean("total")
				b.ReportMetric(calls/wall.Seconds(), "calls/s")
				b.ReportMetric(step, "step-ms")
				b.ReportMetric(lock, "lockwait-ms")
				b.ReportMetric(lockMax, "lockwait-max-ms")
				b.ReportMetric(conn, "connwait-ms")
				b.ReportMetric(total, "total-ms")
			})
		}
	}
}
