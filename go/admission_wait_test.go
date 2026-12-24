package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// storage.connectionWaitSeconds is a version-68 member from 1 to one less
// than storage.operationSeconds, refused by name below it (gateway #772).
func TestConnectionWaitSecondsAtLoad(t *testing.T) {
	at := func(version, storage string) string {
		return strings.Replace(storageConfig(t, storage, ``, ``), `"engineVersion":"24"`, `"engineVersion":"`+version+`"`, 1)
	}
	pg := strings.TrimSuffix(storageByFile(t), `}`)
	for _, tc := range []struct {
		storage string
		want    time.Duration
	}{
		{pg + `}`, 0},
		{pg + `,"connectionWaitSeconds":1}`, time.Second},
		{pg + `,"operationSeconds":5,"connectionWaitSeconds":4}`, 4 * time.Second},
	} {
		cfg, err := parseEngineConfig([]byte(at("68", tc.storage)))
		if err != nil {
			t.Fatalf("%s: %v", tc.storage, err)
		}
		if cfg.storage.connectionWait != tc.want {
			t.Fatalf("%s: %s, want %s", tc.storage, cfg.storage.connectionWait, tc.want)
		}
	}
	for _, tc := range []struct{ name, config, want string }{
		{"version 67", at("67", pg+`,"connectionWaitSeconds":2}`),
			"engine configuration: storage.connectionWaitSeconds is a version-68 member; engineVersion 67 has no storage.connectionWaitSeconds"},
		{"zero", at("68", pg+`,"connectionWaitSeconds":0}`),
			"engine configuration: storage.connectionWaitSeconds 0 is outside 1 to 29, one less than storage.operationSeconds"},
		{"the operation's own", at("68", pg+`,"operationSeconds":5,"connectionWaitSeconds":5}`),
			"engine configuration: storage.connectionWaitSeconds 5 is outside 1 to 4, one less than storage.operationSeconds"},
		{"past the operation", at("68", pg+`,"operationSeconds":5,"connectionWaitSeconds":6}`),
			"engine configuration: storage.connectionWaitSeconds 6 is outside 1 to 4, one less than storage.operationSeconds"},
		{"an operation of one second", at("68", pg+`,"operationSeconds":1,"connectionWaitSeconds":1}`),
			"engine configuration: storage.connectionWaitSeconds is for a storage.operationSeconds of 2 or more: the wait is shorter than the operation"},
		{"a string", at("68", pg+`,"connectionWaitSeconds":"2"}`),
			"engine configuration: storage.connectionWaitSeconds must be an integer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseEngineConfig([]byte(tc.config))
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// boundedWaitGateway is a service on a migrated database whose pool has one
// connection, of one source "screening" of no scope, in the
// several-instances mode where several is set; hold holds the pool's
// connection in a paused transaction until the release it answers.
func boundedWaitGateway(t *testing.T, several bool) (g *gatewayService, kind *pgKind, hold func() (release func())) {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kind.close)
	kind.instance = instanceFor(&storageSpec{several: several}, testSeed, "gateway:test", engineVersion)
	if several {
		// a renewal far past the test: the lease sends nothing while it runs
		pgTakeForTest(t, kind, pgStartLeasePeriod, time.Hour)
	}
	if err := kind.registry().createLog(); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envSourceHelper, "1")
	g, err = newGatewayServiceOn(kind, testSeed, "gateway:test", map[string]sourceSpec{"screening": {argv: []string{os.Args[0]}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	if several != (g.claimer != nil) {
		t.Fatalf("the service claims series: %v, in the several-instances mode: %v", g.claimer != nil, several)
	}
	hold = func() (release func()) {
		holding, done, held := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() { held <- kind.transact(pgRead, func(pgTx) error { close(holding); <-done; return nil }) }()
		<-holding
		return func() {
			close(done)
			if err := <-held; err != nil {
				t.Error(err)
			}
		}
	}
	return g, kind, hold
}

// On the PostgreSQL kind with a pool of one connection held by a paused
// transaction, a call into a new session waits storage.connectionWaitSeconds
// and is answered store_unavailable, its sentence its own, with nothing run
// or written for it; the session is usable once the connection is free,
// /posture counts the refusal, and a wait inside a receipt step longer than
// the bound is not cut short.
func TestABoundedConnectionWaitRefusesBeforeAnythingRuns(t *testing.T) {
	g, kind, hold := boundedWaitGateway(t, false)
	if _, given := g.timingsPosture().get("acquisitions"); !given {
		t.Fatal("no acquisitions member")
	}
	acq, _ := g.timingsPosture().get("acquisitions")
	if _, counted := acq.(*vObject).get("connectionWaitRefusals"); counted {
		t.Fatal("the counter is given without the member")
	}
	const bound = time.Second
	g.admissionWait = bound
	release := hold()
	asked := time.Now()
	_, err := g.acquire("bounded-1", "screening", vString("x"), nil)
	waited := time.Since(asked)
	release()
	if !isStoreUnavailable(err) || !strings.Contains(err.Error(), connectionWaitSentence) {
		t.Fatalf("the call: %v", err)
	}
	if waited < bound || waited > bound+5*time.Second {
		t.Fatalf("answered after %s, the bound %s", waited, bound)
	}
	// nothing written for it, and nothing held
	if entries, err := g.store.receipts.listEntries("bounded-1"); err == nil && len(entries) > 0 {
		t.Fatalf("receipts of the refused call: %v", entries)
	}
	if _, held := g.sessions["bounded-1"]; held {
		t.Fatal("the refused call's session is held")
	}
	if _, err := g.acquire("bounded-1", "screening", vString("x"), nil); err != nil {
		t.Fatalf("the session after the connection came free: %v", err)
	}
	acq, _ = g.timingsPosture().get("acquisitions")
	n, _ := acq.(*vObject).get("connectionWaitRefusals")
	if n != vInt(1) {
		t.Fatalf("connectionWaitRefusals: %v", n)
	}
	// a receipt step's wait keeps the operation's deadline: the connection
	// held past the bound while the step waits for it
	var first atomic.Bool
	stepHeld := make(chan func(), 1)
	g.beforeStamp = func() {
		if first.CompareAndSwap(false, true) {
			stepHeld <- hold()
		}
	}
	done := make(chan error, 1)
	go func() { _, err := g.acquire("bounded-2", "screening", vString("x"), nil); done <- err }()
	waitUntil(t, "the receipt step to wait for the connection", func() bool { return kind.pool.times.waiting.Load() == 1 })
	time.Sleep(bound + 500*time.Millisecond)
	(<-stepHeld)()
	if err := <-done; err != nil {
		t.Fatalf("a receipt step that waited past the bound: %v", err)
	}
	got := readTimings(t, g)
	var refusals int64
	if err := json.Unmarshal(got.Acquisitions["connectionWaitRefusals"], &refusals); err != nil || refusals != 1 {
		t.Fatalf("connectionWaitRefusals after the receipt step: %d %v", refusals, err)
	}
}

// A registry read refused at storage.connectionWaitSeconds is never another
// request's answer: a read that keeps the operation's deadline, waiting for
// the registry's reading while the bounded one is refused, reads again
// itself and is answered once the connection comes free, not refused.
func TestABoundedRegistryReadsRefusalIsNotShared(t *testing.T) {
	g, _, hold := boundedWaitGateway(t, false)
	const bound = time.Second
	g.admissionWait = bound
	release := hold()
	// both questions asked while the reading is held: the bounded one first
	// in line for it, the other behind it, asked before its read begins
	g.registryReading.lock(time.Time{})
	bounded, full := make(chan error, 1), make(chan string, 1)
	go func() { _, err := g.sealedElsewhereWaiting("shared-1", nil, true); bounded <- err }()
	time.Sleep(200 * time.Millisecond)
	go func() { full <- g.sealedElsewhere("shared-1", nil) }()
	time.Sleep(200 * time.Millisecond)
	g.registryReading.unlock()
	if err := <-bounded; !isStoreUnavailable(err) || !strings.Contains(err.Error(), connectionWaitSentence) {
		release()
		t.Fatalf("the bounded read: %v", err)
	}
	select {
	case refusal := <-full:
		release()
		t.Fatalf("the unbounded read answered while the connection was held: %q", refusal)
	case <-time.After(bound + 500*time.Millisecond):
	}
	release()
	if refusal := <-full; refusal != "" {
		t.Fatalf("the unbounded read after the connection came free: %q", refusal)
	}
}

// A bounded registry read behind another question's read of the registry
// waits for the reading within its bound, one deadline with its wait for a
// connection: behind a held reading it is refused at its bound, counted in
// connectionWaitRefusals; let in part-way, with the pool's connection held,
// its read waits only what is left of the same bound.
func TestABoundedConnectionWaitCoversTheWaitForTheRegistryReading(t *testing.T) {
	g, _, hold := boundedWaitGateway(t, false)
	const bound = 2 * time.Second
	g.admissionWait = bound
	refusals := func() value {
		t.Helper()
		acq, _ := g.timingsPosture().get("acquisitions")
		n, _ := acq.(*vObject).get("connectionWaitRefusals")
		return n
	}
	g.registryReading.lock(time.Time{})
	asked := time.Now()
	_, err := g.sealedElsewhereWaiting("reading-1", nil, true)
	waited := time.Since(asked)
	if !isStoreUnavailable(err) || !strings.Contains(err.Error(), connectionWaitSentence) {
		g.registryReading.unlock()
		t.Fatalf("the bounded read behind a held reading: %v", err)
	}
	if waited < bound || waited > bound+time.Second {
		g.registryReading.unlock()
		t.Fatalf("refused after %s, the bound %s", waited, bound)
	}
	if n := refusals(); n != vInt(1) {
		g.registryReading.unlock()
		t.Fatalf("connectionWaitRefusals: %v", n)
	}
	// the reading let go after three quarters of the bound, the connection
	// still held: refused at the one bound, not a bound after the reading
	release := hold()
	defer release()
	letGo := time.AfterFunc(bound*3/4, g.registryReading.unlock)
	defer letGo.Stop()
	asked = time.Now()
	_, err = g.sealedElsewhereWaiting("reading-2", nil, true)
	waited = time.Since(asked)
	if !isStoreUnavailable(err) || !strings.Contains(err.Error(), connectionWaitSentence) {
		t.Fatalf("the bounded read let in part-way: %v", err)
	}
	if waited < bound || waited > bound+bound/2 {
		t.Fatalf("the bounded read let in part-way refused after %s, the bound %s", waited, bound)
	}
	if n := refusals(); n != vInt(2) {
		t.Fatalf("connectionWaitRefusals: %v", n)
	}
}

// With instances "several", an acquisition's claim of its series and a
// seal's registry read wait storage.connectionWaitSeconds and are answered
// 503 store_unavailable with Retry-After, with nothing reserved, claimed or
// written; the session is usable once the connection is free.
func TestABoundedConnectionWaitOnTheClaimAndTheSeal(t *testing.T) {
	g, _, hold := boundedWaitGateway(t, true)
	const bound = time.Second
	g.admissionWait = bound
	server := httptest.NewServer(g.handler())
	t.Cleanup(server.Close)
	refusedAtTheBound := func(what string, status int, header http.Header, out map[string]any) {
		t.Helper()
		if status != http.StatusServiceUnavailable || out["code"] != codeStoreUnavailable || header.Get("Retry-After") != "1" || out["error"] != connectionWaitSentence {
			t.Fatalf("%s: %d %v Retry-After %q", what, status, out, header.Get("Retry-After"))
		}
	}
	unclaimed := func(what, session string) {
		t.Helper()
		g.mu.Lock()
		_, held := g.sessions[session]
		g.mu.Unlock()
		if held {
			t.Fatalf("%s: the session is held", what)
		}
		if claim, holder, err := g.claimer.seriesHolding(session); err != nil || claim != seriesNone {
			t.Fatalf("%s: the series: %v %q %v", what, claim, holder, err)
		}
		if sealed, err := g.registrySeals(session); err != nil || sealed {
			t.Fatalf("%s: sealed in the registry: %v %v", what, sealed, err)
		}
	}
	// the claim: the registry read done, the connection held before admission
	var first atomic.Bool
	stepHeld := make(chan func(), 1)
	g.beforeReadAdmit = func() {
		if first.CompareAndSwap(false, true) {
			stepHeld <- hold()
		}
	}
	acquire := `{"session":"claim-1","source":"screening","arguments":"x"}`
	asked := time.Now()
	status, header, out := postFull(t, server, "/acquire", acquire, "")
	waited := time.Since(asked)
	(<-stepHeld)()
	refusedAtTheBound("the claim", status, header, out)
	if waited < bound || waited > bound+5*time.Second {
		t.Fatalf("the claim answered after %s, the bound %s", waited, bound)
	}
	unclaimed("the claim", "claim-1")
	if status, _, out := postFull(t, server, "/acquire", acquire, ""); status != http.StatusOK {
		t.Fatalf("the session after the connection came free: %d %v", status, out)
	}
	if claim, holder, err := g.claimer.seriesHolding("claim-1"); err != nil || claim == seriesNone || holder != "" {
		t.Fatalf("the series after the acquisition: %v %q %v", claim, holder, err)
	}
	// the seal: its registry read for a session this instance does not hold
	release := hold()
	status, header, out = postFull(t, server, "/seal", `{"session":"seal-1"}`, "")
	release()
	refusedAtTheBound("the seal", status, header, out)
	unclaimed("the seal", "seal-1")
	if status, _, out := postFull(t, server, "/acquire", `{"session":"seal-1","source":"screening","arguments":"x"}`, ""); status != http.StatusOK {
		t.Fatalf("the session after the refused seal: %d %v", status, out)
	}
	if status, _, out := postFull(t, server, "/seal", `{"session":"seal-1"}`, ""); status != http.StatusOK {
		t.Fatalf("the seal after the connection came free: %d %v", status, out)
	}
}

// The start's line where the limits, or none, let more requests be in
// flight than the pool has connections, and none where they do not.
func TestPoolCeilingStartLine(t *testing.T) {
	sources := map[string]sourceSpec{"a/history": {scope: "east"}, "b/history": {scope: "west"}}
	pg := &storageSpec{connections: 16, operation: 30 * time.Second}
	capped := &limitsConfig{beforeScope: 4, scopes: map[string]limitEntry{"east": {scope: limitValues{inFlight: 6}}, "west": {scope: limitValues{inFlight: 6}}}}
	if line := poolCeilingStartLine("68", nil, nil, sources); line != "" {
		t.Fatalf("the filesystem kind: %q", line)
	}
	if line := poolCeilingStartLine("68", pg, capped, sources); line != "" {
		t.Fatalf("a ceiling of 16 under 16 connections: %q", line)
	}
	if line := poolCeilingStartLine("68", pg, nil, sources); line != "store: no request limit bounds the requests in flight (limits), and the pool has 16 connections (storage.connections): a request that finds none free waits for one up to storage.operationSeconds" {
		t.Fatalf("no limits: %q", line)
	}
	capped.beforeScope = 1024
	want := "store: the request limits let up to 1036 requests be in flight at once (limits.beforeScope 1024 and the served scopes' inFlight 12), more than the pool's 16 connections (storage.connections): a request that finds none free waits for one up to storage.connectionWaitSeconds before it has run anything, and storage.operationSeconds after"
	if line := poolCeilingStartLine("68", &storageSpec{connections: 16, connectionWait: time.Second}, capped, sources); line != want {
		t.Fatalf("a ceiling of 1036: %q", line)
	}
	if line := poolCeilingStartLine("67", &storageSpec{connections: 2}, nil, sources); line != "" {
		t.Fatalf("below version 68: %q", line)
	}
	capped.total = 40
	if line := poolCeilingStartLine("68", pg, capped, sources); line != "store: the request limits let up to 40 requests be in flight at once (limits.total), more than the pool's 16 connections (storage.connections): a request that finds none free waits for one up to storage.operationSeconds" {
		t.Fatalf("a total of 40: %q", line)
	}
	capped.total = 16
	if line := poolCeilingStartLine("68", pg, capped, sources); line != "" {
		t.Fatalf("a total of 16 under 16 connections: %q", line)
	}
	capped.total = 0
	delete(capped.scopes, "west")
	if line := poolCeilingStartLine("68", pg, capped, sources); !strings.HasPrefix(line, "store: a served scope with no inFlight leaves the requests in flight unbounded (limits)") {
		t.Fatalf("a scope of no cap: %q", line)
	}
}
