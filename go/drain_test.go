package main

// The drain of a stopping instance and GET /ready (ADR-0084, decision 6):
// storage.drainSeconds, the gate's drain state and the readiness route. The
// instance's side of the stop is exercised on a service of the filesystem
// kind, since the drain reads the sessions the service holds in memory and
// nothing of the store.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A version-65 configuration's storage names its drain: an integer from 0 to
// 600, in the several-instances mode alone (ADR-0084, decision 1). The
// member is refused by name at an earlier version and in the one-instance
// mode, whatever its value; without it the stop is the stop as it was.
func TestTheStorageMemberTakesItsDrainFromVersion65InSeveralAlone(t *testing.T) {
	file := abs(t, t.TempDir(), "connection")
	byFile := `"connection":{"file":"` + file + `"}`
	at := func(version, storage string) string {
		return strings.Replace(storageConfig(t, storage, ``, ``), `"engineVersion":"24"`, `"engineVersion":"`+version+`"`, 1)
	}
	several := `{"kind":"postgresql",` + byFile + `,"instances":"several"`
	for _, tc := range []struct {
		storage string
		want    time.Duration
	}{
		{several + `}`, 0},
		{several + `,"drainSeconds":0}`, 0},
		{several + `,"drainSeconds":90}`, 90 * time.Second},
		{several + `,"drainSeconds":600}`, 600 * time.Second},
		{several + `,"startWaitSeconds":60,"operationSeconds":20,"drainSeconds":30}`, 30 * time.Second},
	} {
		cfg, err := parseEngineConfig([]byte(at("65", tc.storage)))
		if err != nil {
			t.Fatalf("%s: %v", tc.storage, err)
		}
		if cfg.storage.drain != tc.want {
			t.Fatalf("%s: the drain is %s, want %s", tc.storage, cfg.storage.drain, tc.want)
		}
	}
	for _, tc := range []struct{ name, config, want string }{
		{"version 64", at("64", several+`,"drainSeconds":30}`),
			"engine configuration: storage.drainSeconds is a version-65 member; engineVersion 64 has no storage.drainSeconds"},
		{"without instances", at("65", `{"kind":"postgresql",`+byFile+`,"drainSeconds":30}`),
			`engine configuration: storage.drainSeconds is for storage.instances "several"`},
		{"one instance", at("65", `{"kind":"postgresql",`+byFile+`,"instances":"one","drainSeconds":30}`),
			`engine configuration: storage.drainSeconds is for storage.instances "several"`},
		{"one instance, none", at("65", `{"kind":"postgresql",`+byFile+`,"instances":"one","drainSeconds":0}`),
			`engine configuration: storage.drainSeconds is for storage.instances "several"`},
		{"negative", at("65", several+`,"drainSeconds":-1}`),
			"engine configuration: storage.drainSeconds -1 is outside 0 to 600"},
		{"too long", at("65", several+`,"drainSeconds":601}`),
			"engine configuration: storage.drainSeconds 601 is outside 0 to 600"},
		{"past any duration", at("65", several+`,"drainSeconds":9007199254740991}`),
			"engine configuration: storage.drainSeconds 9007199254740991 is outside 0 to 600"},
		{"a string", at("65", several+`,"drainSeconds":"30"}`),
			"engine configuration: storage.drainSeconds must be an integer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseEngineConfig([]byte(tc.config))
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// The stop of a service on the filesystem kind and of one of the
// one-instance mode never holds a drain: only the several-instances mode's
// configuration sets storage.drainSeconds, and the stop is handed the drain
// from it alone.
func TestTheStopIsHandedTheDrainOfItsConfigurationAlone(t *testing.T) {
	cfg, err := parseEngineConfig([]byte(strings.Replace(storageConfig(t,
		`{"kind":"postgresql","connection":{"file":"`+abs(t, t.TempDir(), "connection")+`"},"instances":"several","drainSeconds":45}`, ``, ``),
		`"engineVersion":"24"`, `"engineVersion":"65"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.storage.drain; got != 45*time.Second {
		t.Fatalf("the drain is %s", got)
	}
	if cfg.storage.operation != pgDefaultOperation {
		t.Fatalf("the drain moved the operation's bound to %s", cfg.storage.operation)
	}
}

// --- the instance's drain ---------------------------------------------------

// stopAfter sends the stop signal of a service that drains for hold, with
// the acquisitions in flight given five seconds; done closes when the stop
// is over, and said is what it said, read after.
func stopAfter(g *gatewayService, hold time.Duration) (signal context.CancelFunc, done <-chan struct{}, said *bytes.Buffer) {
	stopped, signal := context.WithCancel(context.Background())
	said = &bytes.Buffer{}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		g.drainOnStop(serveStop{stopped: stopped, drain: 5 * time.Second, hold: hold, retryAfter: 7, said: said})
	}()
	return signal, finished, said
}

// readyService is testService with GET /ready served, as from engine
// configuration version 65: the handler is built after the route is on.
func readyService(t *testing.T) (*gatewayService, *httptest.Server) {
	t.Helper()
	g, _ := testService(t)
	g.ready = true
	// version 65 is past version 56: a refusal answer carries its code
	g.answerCodes = true
	server := httptest.NewServer(g.handler())
	t.Cleanup(server.Close)
	return g, server
}

func acquireInto(t *testing.T, server *httptest.Server, session string) (int, http.Header, map[string]any) {
	t.Helper()
	resp, err := http.Post(server.URL+"/acquire", "application/json",
		strings.NewReader(`{"session":"`+session+`","source":"screening","arguments":{"q":"a"}}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, resp.Header, body
}

func readyOf(t *testing.T, server *httptest.Server) (int, http.Header, map[string]any) {
	t.Helper()
	resp, err := http.Get(server.URL + "/ready")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, resp.Header, body
}

// waitNotReady waits for the stop signal to reach the service: /ready
// answers 503 from it on.
func waitNotReady(t *testing.T, server *httptest.Server) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if status, _, _ := readyOf(t, server); status == http.StatusServiceUnavailable {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the stop signal never made /ready answer 503")
}

func requireStopping(t *testing.T, what string, status int, header http.Header, body map[string]any) {
	t.Helper()
	if status != http.StatusServiceUnavailable || body["code"] != codeInstanceStopping || header.Get("Retry-After") != "7" {
		t.Fatalf("%s: %d %v, Retry-After %q; want 503 instance_stopping with Retry-After 7", what, status, body, header.Get("Retry-After"))
	}
	if text, _ := body["error"].(string); !strings.Contains(text, "nothing was admitted") {
		t.Fatalf("%s: the refusal does not say nothing was admitted: %v", what, body)
	}
}

// From the first stop signal a draining instance serves a call and a seal
// into a session it holds open, refuses a call into any other as the stop
// refuses it (503 instance_stopping, Retry-After, nothing admitted), and ends
// its drain as soon as it holds no open session, long before its bound.
func TestADrainServesHeldSessionsRefusesNewOnesAndEndsOnceNoneIsOpen(t *testing.T) {
	g, server := readyService(t)
	for _, session := range []string{"held-1", "held-2"} {
		if status, _, body := acquireInto(t, server, session); status != http.StatusOK {
			t.Fatalf("%s: %d %v", session, status, body)
		}
	}
	began := time.Now()
	signal, done, said := stopAfter(g, time.Minute)
	signal()
	waitNotReady(t, server)

	if status, _, body := acquireInto(t, server, "held-1"); status != http.StatusOK {
		t.Fatalf("a session the instance holds open is served during the drain: %d %v", status, body)
	}
	status, header, body := acquireInto(t, server, "brand-new")
	requireStopping(t, "a new session", status, header, body)
	// nothing of the refused session was recorded: it is not held, and a
	// seal of it is answered as for a session the instance never held
	g.mu.Lock()
	_, recorded := g.sessions["brand-new"]
	g.mu.Unlock()
	if recorded {
		t.Fatal("the refused session was recorded as held")
	}
	if status, body := post(t, server, "/seal", `{"session":"held-1"}`); status != http.StatusOK {
		t.Fatalf("a seal of a held session is served during the drain: %d %v", status, body)
	}
	// a sealed session is no longer held open
	status, header, body = acquireInto(t, server, "held-1")
	requireStopping(t, "a call into a sealed session", status, header, body)
	select {
	case <-done:
		t.Fatal("the drain ended while a session was still open")
	case <-time.After(300 * time.Millisecond):
	}
	if status, _, body := acquireInto(t, server, "held-2"); status != http.StatusOK {
		t.Fatalf("the other held session is still served: %d %v", status, body)
	}

	if status, body := post(t, server, "/seal", `{"session":"held-2"}`); status != http.StatusOK {
		t.Fatalf("the last seal: %d %v", status, body)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the drain did not end once no session was open")
	}
	if took := time.Since(began); took > 30*time.Second {
		t.Fatalf("the stop took %s, past what an early end allows of a one-minute drain", took)
	}
	if !strings.Contains(said.String(), "the drain ended: no session is held open") {
		t.Fatalf("the stop did not say how the drain ended: %q", said.String())
	}
	// the stop of today follows: the gate is closed for it
	status, header, body = acquireInto(t, server, "held-2")
	requireStopping(t, "after the drain", status, header, body)
	g.mu.Lock()
	closed, draining := g.gate.closed, g.draining
	g.mu.Unlock()
	if !closed || draining {
		t.Fatalf("after the drain the gate is closed %v and draining %v", closed, draining)
	}
}

// A drain ends at its bound where a session stays open, and the stop of
// today follows: the session is left open, the gate closes, and nothing is
// served after.
func TestADrainEndsAtItsBoundWhereASessionStaysOpen(t *testing.T) {
	g, server := readyService(t)
	if status, _, body := acquireInto(t, server, "stays-open"); status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	hold := 600 * time.Millisecond
	began := time.Now()
	signal, done, said := stopAfter(g, hold)
	signal()
	waitNotReady(t, server)
	if status, _, body := acquireInto(t, server, "stays-open"); status != http.StatusOK && time.Since(began) < hold/2 {
		t.Fatalf("the held session is served during the bound: %d %v", status, body)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the drain outlasted its bound")
	}
	if took := time.Since(began); took < hold {
		t.Fatalf("the stop ended after %s, before the drain's bound of %s", took, hold)
	}
	if !strings.Contains(said.String(), "the drain ended at its bound of 600ms with 1 sessions still open") {
		t.Fatalf("the stop did not say the drain ended at its bound: %q", said.String())
	}
	status, header, body := acquireInto(t, server, "stays-open")
	requireStopping(t, "after the bound", status, header, body)
}

// An instance that holds no open session ends the drain at once, whatever
// its bound.
func TestADrainOfAnInstanceHoldingNothingEndsAtOnce(t *testing.T) {
	g, server := readyService(t)
	signal, done, said := stopAfter(g, 10*time.Minute)
	signal()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("an instance holding nothing drained")
	}
	if !strings.Contains(said.String(), "no session is held open") {
		t.Fatalf("%q", said.String())
	}
	status, header, body := acquireInto(t, server, "late")
	requireStopping(t, "after the stop", status, header, body)
}

// With no drain (storage.drainSeconds 0 or absent) the stop is as it was:
// from the signal the gate is closed, a session the instance holds is
// refused as any other, and no drain is said.
func TestAStopWithNoDrainClosesTheGateAtTheSignal(t *testing.T) {
	g, server := readyService(t)
	if status, _, body := acquireInto(t, server, "held"); status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	signal, done, said := stopAfter(g, 0)
	signal()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the stop did not end")
	}
	status, header, body := acquireInto(t, server, "held")
	requireStopping(t, "a held session with no drain", status, header, body)
	if text := said.String(); strings.Contains(text, "draining") || !strings.Contains(text, "stop: admitting nothing more") {
		t.Fatalf("the stop with no drain said %q", text)
	}
	g.mu.Lock()
	draining := g.draining
	g.mu.Unlock()
	if draining {
		t.Fatal("a stop with no drain drained")
	}
}

// A maintenance closure during the drain closes everything, held sessions
// among it, and SIGUSR2's reopening does not reopen admission while the
// instance stops (serve.go, openAdmission).
func TestAMaintenanceClosureDuringTheDrainClosesEverything(t *testing.T) {
	g, server := readyService(t)
	if status, _, body := acquireInto(t, server, "held"); status != http.StatusOK {
		t.Fatalf("%d %v", status, body)
	}
	signal, done, _ := stopAfter(g, time.Minute)
	signal()
	waitNotReady(t, server)
	if status, _, body := acquireInto(t, server, "held"); status != http.StatusOK {
		t.Fatalf("a held session during the drain: %d %v", status, body)
	}
	g.closeAdmission()
	status, header, body := acquireInto(t, server, "held")
	requireStopping(t, "a held session after the closure", status, header, body)
	g.openAdmission()
	status, header, body = acquireInto(t, server, "held")
	requireStopping(t, "after a reopening during the stop", status, header, body)
	// the drain goes on to its end all the same: seal-free, it ends with
	// the bound, which this test does not wait for
	g.cancel()
	<-done
}

// --- GET /ready -------------------------------------------------------------

// GET /ready: 200 {"ready":true} while serving with admission open; 503
// instance_stopping with Retry-After from the stop signal on, drain or not;
// 503 admission_closed with no Retry-After while closed for maintenance; the
// stop first where both hold. It is open: a gateway that holds every other
// route to a token answers it with none. HEAD answers as GET, every other
// method and path as before, and a gateway of an earlier version serves no
// such route.
func TestReadyAnswersEachStateOfTheInstance(t *testing.T) {
	g, server := readyService(t)
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	g.identity = &id

	// a route that needs a token refuses the request, so the open route's
	// answer below is the route's own
	if status, _ := post(t, server, "/acquire", `{"session":"s","source":"screening","arguments":{}}`); status != http.StatusUnauthorized {
		t.Fatalf("/acquire with no token: %d", status)
	}
	status, header, body := readyOf(t, server)
	if status != http.StatusOK || body["ready"] != true || len(body) != 1 || header.Get("Retry-After") != "" {
		t.Fatalf("serving: %d %v Retry-After %q", status, body, header.Get("Retry-After"))
	}
	if header.Get("Content-Type") != "application/json" {
		t.Fatalf("the content type is %q", header.Get("Content-Type"))
	}

	// HEAD answers as GET, with no body; a method that is neither is not
	// the route's, and answers as an unknown route does
	req, _ := http.NewRequest(http.MethodHead, server.URL+"/ready", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(rest) != 0 {
		t.Fatalf("HEAD: %d with %d bytes", resp.StatusCode, len(rest))
	}
	if status, _ := post(t, server, "/ready", `{}`); status == http.StatusOK || status == http.StatusServiceUnavailable {
		t.Fatalf("POST /ready is the route's: %d", status)
	}
	if resp, err := http.Get(server.URL + "/ready/other"); err != nil || resp.StatusCode == http.StatusOK {
		t.Fatalf("a path below /ready is the route's: %v %v", resp, err)
	}

	g.closeAdmission()
	status, header, body = readyOf(t, server)
	if status != http.StatusServiceUnavailable || body["code"] != codeAdmissionClosed || header.Get("Retry-After") != "" || body["error"] == nil {
		t.Fatalf("closed for maintenance: %d %v Retry-After %q", status, body, header.Get("Retry-After"))
	}
	g.openAdmission()
	if status, _, body := readyOf(t, server); status != http.StatusOK {
		t.Fatalf("reopened: %d %v", status, body)
	}

	g.closeAdmission()
	g.closeForStop(7)
	status, header, body = readyOf(t, server)
	if status != http.StatusServiceUnavailable || body["code"] != codeInstanceStopping || header.Get("Retry-After") != "7" || body["error"] == nil {
		t.Fatalf("stopping, closed too: %d %v Retry-After %q", status, body, header.Get("Retry-After"))
	}
	for key := range body {
		if key != "code" && key != "error" {
			t.Fatalf("the answer names %q", key)
		}
	}
}

func TestReadyIsNotServedBelowItsVersionAndSaysADrainIsStopping(t *testing.T) {
	g, earlier := testService(t)
	// an earlier version serves no such route, as before
	if status, _, _ := readyOf(t, earlier); status != http.StatusNotFound {
		t.Fatalf("a gateway of an earlier version answers /ready %d", status)
	}
	g, server := readyService(t)
	g.beginDrain(5)
	status, header, body := readyOf(t, server)
	if status != http.StatusServiceUnavailable || body["code"] != codeInstanceStopping || header.Get("Retry-After") != "5" {
		t.Fatalf("draining: %d %v Retry-After %q", status, body, header.Get("Retry-After"))
	}
}

// The route is outside the request limits: a probe the gateway-wide cap
// turned away would take a serving instance out of rotation.
func TestReadyIsNotCountedAgainstTheRequestLimits(t *testing.T) {
	g, _ := testService(t)
	g.ready = true
	limiter, err := newRequestLimiter((&fakeLimitClock{}).clock(), 1, map[string]limitEntry{})
	if err != nil {
		t.Fatal(err)
	}
	g.limiter = limiter
	server := httptest.NewServer(g.handler())
	defer server.Close()
	pass, refused := limiter.enter()
	if refused != nil {
		t.Fatalf("the cap's own slot: %v", refused)
	}
	defer pass.release()
	if status, _ := post(t, server, "/seal", `{"session":"x"}`); status != http.StatusTooManyRequests {
		t.Fatalf("the cap is not full: %d", status)
	}
	if status, _, body := readyOf(t, server); status != http.StatusOK {
		t.Fatalf("a full cap turned the probe away: %d %v", status, body)
	}
}

// An instance that waits for the start lease answers every route 503
// not_serving, /ready among them: a router sends it nothing.
func TestAWaitingInstanceAnswersReadyNotServing(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	front := serveWaiting(l, 2*time.Second, nil, true)
	defer func() { front.handOver().Close() }()
	resp, err := http.Get("http://" + l.Addr().String() + "/ready")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != http.StatusServiceUnavailable || body["code"] != codeNotServing || resp.Header.Get("Retry-After") != strconv.Itoa(retryAfterOf(2*time.Second)) {
		t.Fatalf("waiting: %d %v Retry-After %q", resp.StatusCode, body, resp.Header.Get("Retry-After"))
	}
}

// --- the last seal of a drain ----------------------------------------------

// slowSealSink is a sealSinkService whose sink holds the seal's delivery,
// the second it is sent (the session's one receipt is the first), until
// released or until the sender gives up. arrived closes when the seal
// reaches it; release lets it be acknowledged.
func slowSealSink(t *testing.T) (sink *standInSink, g *gatewayService, server *httptest.Server, arrived <-chan struct{}, release func()) {
	t.Helper()
	sink, g, server, _ = sealSinkService(t)
	g.forwarder.attemptTimeout = 20 * time.Second
	reached, let := make(chan struct{}), make(chan struct{})
	var reachedOnce, letOnce sync.Once
	release = func() { letOnce.Do(func() { close(let) }) }
	t.Cleanup(release)
	sink.setAnswer(func(n int, digest string, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			reachedOnce.Do(func() { close(reached) })
			select {
			case <-let:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = io.WriteString(w, `{"acknowledged":"`+digest+`"}`)
	})
	return sink, g, server, reached, release
}

// sealAsync sends /seal and gives back its answer when it comes.
func sealAsync(server *httptest.Server, session string) <-chan sealAnswer {
	answered := make(chan sealAnswer, 1)
	go func() {
		resp, err := http.Post(server.URL+"/seal", "application/json", strings.NewReader(`{"session":"`+session+`"}`))
		if err != nil {
			answered <- sealAnswer{err: err}
			return
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		answered <- sealAnswer{status: resp.StatusCode, body: body}
	}()
	return answered
}

// waitDraining waits for the stop signal to reach the service's drain.
func waitDraining(t *testing.T, g *gatewayService) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		draining := g.draining
		g.mu.Unlock()
		if draining {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the stop signal never started the drain")
}

type sealAnswer struct {
	status int
	body   map[string]any
	err    error
}

// The last seal of a drain: its session is sealed in the registry, so no
// session is held open, while the seal is still on its way to the receipt
// sink, outside the gateway's lock and under the service's lifetime, which
// the stop ends. The drain does not end under it, and nor does the stop: the
// caller is answered the seal, forwarded, and not the seal's fixed refusal
// for a seal the registry holds already.
func TestTheLastSealOfADrainIsForwardedBeforeTheStopEndsTheLifetime(t *testing.T) {
	sink, g, server, arrived, release := slowSealSink(t)
	acquireOK(t, server, "last", "a0")
	answered := sealAsync(server, "last")
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the seal never reached the sink")
	}

	signal, done, said := stopAfter(g, time.Minute)
	signal()
	waitDraining(t, g)
	// the session is sealed: no session is held open, and the seal is not
	// yet acknowledged; several polls of the drain pass over it
	if open, _ := g.drainWork(); open != 0 {
		t.Fatalf("%d sessions are held open under the seal", open)
	}
	select {
	case <-done:
		t.Fatalf("the stop ended while the last seal was on its way to the sink: %s", said.String())
	case got := <-answered:
		t.Fatalf("the seal was answered before the sink acknowledged it: %d %v %v", got.status, got.body, got.err)
	case <-time.After(6 * drainPollEvery):
	}

	release()
	got := <-answered
	if got.err != nil || got.status != http.StatusOK || got.body["sessionId"] != "last" || got.body["finalCount"] != float64(1) {
		t.Fatalf("the last seal of the drain: %d %v %v", got.status, got.body, got.err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("the stop did not end once the seal was answered: %s", said.String())
	}
	if seals, _ := sealsSince(t, sink, 0); len(seals) != 1 {
		t.Fatalf("the sink was sent %d seals, want 1", len(seals))
	}
	if pending := markedPending(t, fsSealForwarding{g.storeRoot}); len(pending) != 0 {
		t.Fatalf("the seal is still marked pending forwarding: %v", pending)
	}
	if !strings.Contains(said.String(), "the drain ended: no session is held open") {
		t.Fatalf("the stop did not say how the drain ended: %q", said.String())
	}
}

// The wait for the last seal is bounded by the drain's bound: a sink that
// does not answer cannot keep the instance from stopping. The drain ends at
// its bound, the stop follows, and the seal, which the registry holds and
// the store marks, is refused with its fixed sentence, as at any stop, to be
// delivered by the seal asked again.
func TestTheDrainBoundEndsADrainWhoseLastSealIsStuck(t *testing.T) {
	sink, g, server, arrived, _ := slowSealSink(t)
	acquireOK(t, server, "stuck", "a0")
	answered := sealAsync(server, "stuck")
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("the seal never reached the sink")
	}
	signal, done, said := stopAfter(g, 400*time.Millisecond)
	signal()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("a seal the sink does not answer kept the drain past its bound: %s", said.String())
	}
	got := <-answered
	if got.err != nil {
		t.Fatal(got.err)
	}
	refusedSealUnforwarded(t, "the stuck seal", got.status, got.body)
	if pending := markedPending(t, fsSealForwarding{g.storeRoot}); len(pending) != 1 || pending[0] != "stuck" {
		t.Fatalf("the stuck seal is not marked pending: %v", pending)
	}
	if !strings.Contains(said.String(), "the drain ended at its bound of 400ms") {
		t.Fatalf("the stop did not say the drain ended at its bound: %q", said.String())
	}
	_ = sink
}
