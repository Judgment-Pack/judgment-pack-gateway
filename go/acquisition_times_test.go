package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A histogram's buckets each hold their own interval, a bound's own value
// in the bucket it bounds; count, sum and max follow every observation.
func TestDurationHistogramBucketsSumAndMax(t *testing.T) {
	var h durationHistogram
	for _, d := range []time.Duration{0, 10 * time.Millisecond, 10*time.Millisecond + time.Microsecond, 50 * time.Millisecond,
		250 * time.Millisecond, time.Second, 5 * time.Second, 5*time.Second + time.Microsecond, -time.Second} {
		h.observe(d)
	}
	got := string(canon(h.value()))
	want := `{"buckets":[3,2,1,1,1,1],"count":9,"maxMicros":5000001,"sumMicros":11320002}`
	if got != want {
		t.Fatalf("histogram:\n got %s\nwant %s", got, want)
	}
}

// An acquisition refused before its admission adds nothing; one admitted
// adds each stage it reached, and only those.
func TestAcquisitionTimingsObserveOnlyWhatRan(t *testing.T) {
	var a acquisitionTimings
	a.observe(newAcquisitionTimes())
	if a.total.count.Load() != 0 {
		t.Fatal("an acquisition refused before admission was counted")
	}
	r := newAcquisitionTimes()
	r.admitted = true
	r.serviceLockWait = 3 * time.Millisecond
	r.source, r.sourceRan = 40*time.Millisecond, true
	a.observe(r)
	for name, n := range map[string]int64{"total": a.total.count.Load(), "serviceLockWait": a.serviceLockWait.count.Load(), "source": a.source.count.Load(),
		"tokenStep": a.tokenStep.count.Load(), "signing": a.signing.count.Load(), "receiptStep": a.receiptStep.count.Load(), "sessionLockWait": a.sessionLockWait.count.Load()} {
		want := int64(0)
		if name == "total" || name == "serviceLockWait" || name == "source" {
			want = 1
		}
		if n != want {
			t.Errorf("%s counted %d, want %d", name, n, want)
		}
	}
	if us := a.source.sumMicros.Load(); us != 40000 {
		t.Errorf("source sum %d µs", us)
	}
	// a nil recorder takes nothing: a transaction or signature outside an
	// acquisition's receipt step
	var none *acquisitionTimes
	none.transaction(time.Second, time.Second)
	none.signedIn(time.Second)
}

// timingsOf reads /posture's timings member as a reader decodes it.
type timingsOf struct {
	BucketBoundsMs []int64 `json:"bucketBoundsMs"`
	Acquisitions   map[string]json.RawMessage
	ServiceLock    struct{ Waiting, LongestWaitMicros int64 } `json:"serviceLock"`
	Pool           *struct {
		Size, InUse, Waiting, LongestWaitMicros int64
		Transactions                            map[string]histogramOf
	}
}

type histogramOf struct {
	Count, SumMicros, MaxMicros int64
	Buckets                     []int64
}

func (t timingsOf) histogram(tb testing.TB, name string) histogramOf {
	tb.Helper()
	var h histogramOf
	if err := json.Unmarshal(t.Acquisitions[name], &h); err != nil || len(h.Buckets) != 6 {
		tb.Fatalf("%s: %v %s", name, err, t.Acquisitions[name])
	}
	return h
}

func readTimings(t *testing.T, g *gatewayService) timingsOf {
	t.Helper()
	var out timingsOf
	if err := json.Unmarshal(canon(g.timingsPosture()), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A slow source's time is under source, not under the receipt step or the
// store: the filesystem kind has no pool, and /posture says nothing of one.
func TestAcquisitionTimesASlowSourceIsTheSources(t *testing.T) {
	g, server := testService(t)
	const hold = 120 * time.Millisecond
	dir := t.TempDir()
	done := make(chan error, 1)
	go func() {
		_, err := g.acquire("slow-1", "screening", vString(barrierArgPrefix+dir), nil)
		done <- err
	}()
	waitForFile(t, filepath.Join(dir, startedFile))
	time.Sleep(hold)
	if err := os.WriteFile(filepath.Join(dir, releaseFile), []byte("go\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got := readTimings(t, g)
	source, step, wait := got.histogram(t, "source"), got.histogram(t, "receiptStep"), got.histogram(t, "receiptConnectionWait")
	total, signing := got.histogram(t, "total"), got.histogram(t, "signing")
	if source.Count != 1 || source.MaxMicros < hold.Microseconds() {
		t.Fatalf("source: %+v", source)
	}
	// the filesystem kind runs no transaction, so its receipt step adds
	// nothing to the PostgreSQL kind's connection wait (#774)
	if step.Count != 1 || source.SumMicros+step.SumMicros > total.SumMicros || wait.Count != 0 || got.histogram(t, "receiptStatements").Count != 0 || signing.Count != 1 {
		t.Fatalf("the source's time counted elsewhere: step %+v wait %+v signing %+v", step, wait, signing)
	}
	if total.Count != 1 || total.MaxMicros < source.MaxMicros {
		t.Fatalf("total %+v below source %+v", total, source)
	}
	if got.histogram(t, "tokenStep").Count != 0 || got.Pool != nil {
		t.Fatalf("a token step or a pool where there is none: %+v", got)
	}
	// /posture answers it to the caller that reaches every source
	code, raw := postRawWith(t, server, "/posture", ``, "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"timings":{"acquisitions":{`) || strings.Contains(string(raw), `"pool":{`) {
		t.Fatalf("/posture: %d %s", code, raw)
	}
}

// An acquisition waiting for the service's lock while something else holds
// it -- a seal's registry append, or a new session's admission reading the
// store, which still hold it across their own I/O; here the test -- shows
// the wait under serviceLockWait and in the lock's gauges. (A receipt step
// no longer holds it across its durable part, ADR-0087.) Since that change
// no receipt step contends for the service's lock long enough to be seen,
// so the test holds the lock itself to exercise the gauge.
func TestAcquisitionTimesAWaitForTheServicesLock(t *testing.T) {
	g, _, _ := followsService(t)
	const hold = 120 * time.Millisecond
	acquire := func(id string) <-chan error {
		done := make(chan error, 1)
		go func() { _, err := g.acquire(id, "screening", vString("x"), nil); done <- err }()
		return done
	}
	a := acquire("lock-a")
	waitUntil(t, "the first acquisition", func() bool { return readTimings(t, g).histogram(t, "total").Count == 1 })
	g.mu.Lock()
	b := acquire("lock-b")
	waitUntil(t, "the second acquisition to wait for the lock", func() bool { return g.timings.lockWaiting.Load() == 1 })
	if w := readTimings(t, g).ServiceLock.Waiting; w != 1 {
		t.Fatalf("waiting now: %d", w)
	}
	time.Sleep(hold)
	g.mu.Unlock()
	for _, done := range []<-chan error{a, b} {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	got := readTimings(t, g)
	lock := got.histogram(t, "serviceLockWait")
	if lock.Count != 2 || lock.MaxMicros < hold.Microseconds() || got.ServiceLock.Waiting != 0 || got.ServiceLock.LongestWaitMicros < hold.Microseconds() {
		t.Fatalf("lock wait %+v, gauges %+v", lock, got.ServiceLock)
	}
	// the parts are disjoint: what is under the lock's wait is not also
	// under the source or the session's lock
	source, chain, total := got.histogram(t, "source"), got.histogram(t, "sessionLockWait"), got.histogram(t, "total")
	if source.SumMicros+chain.SumMicros+lock.SumMicros > total.SumMicros {
		t.Fatalf("the lock's wait counted twice: source %+v session %+v lock %+v total %+v", source, chain, lock, total)
	}
	if got.Pool != nil {
		t.Fatal("a pool line for a kind without a pool")
	}
}

// A caller held to scope identifiers reads no timings: they are of every
// scope's acquisitions together (ADR-0041); the installation's caller does.
func TestAcquisitionTimesAreReadOnlyByACallerOfEverySource(t *testing.T) {
	callers := callerScopes{entries: map[string]callerEntry{
		subjectA:       {grants: map[string]bool{callerScopeA: true}},
		"installation": {installation: true},
	}}
	_, server, issuer := callerScopesService(t, callers)
	_, scoped := postRawWith(t, server, "/posture", ``, tokenFor(t, issuer, subjectA, []any{callerScopeA}))
	_, every := postRawWith(t, server, "/posture", ``, tokenFor(t, issuer, "installation", nil))
	if strings.Contains(string(scoped), "timings") || !strings.Contains(string(every), `"timings":`) {
		t.Fatalf("scoped %s\nevery %s", scoped, every)
	}
}

// On the PostgreSQL kind with a pool of one connection held by another
// transaction during the receipt step, the step's wait is under its
// connection wait, and the gauges say one request waits while it is held
// and the longest wait is at least the hold.
func TestAcquisitionTimesAPooledConnectionWait(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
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
	const hold = 150 * time.Millisecond
	var first atomic.Bool
	holding, release, held := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	g.beforeStamp = func() {
		if !first.CompareAndSwap(false, true) {
			return
		}
		go func() {
			held <- kind.transact(pgRead, func(pgTx) error { close(holding); <-release; return nil })
		}()
		<-holding
	}
	done := make(chan error, 1)
	go func() { _, err := g.acquire("pool-1", "screening", vString("x"), nil); done <- err }()
	waitUntil(t, "the receipt step to wait for the connection", func() bool { return kind.pool.times.waiting.Load() == 1 })
	now := readTimings(t, g)
	if now.Pool == nil || now.Pool.Size != 1 || now.Pool.InUse != 1 || now.Pool.Waiting != 1 {
		t.Fatalf("pool while held: %+v", now.Pool)
	}
	time.Sleep(hold)
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got := readTimings(t, g)
	wait, stmts := got.histogram(t, "receiptConnectionWait"), got.histogram(t, "receiptStatements")
	if wait.Count != 1 || wait.SumMicros < hold.Microseconds() || stmts.Count != 1 || stmts.SumMicros >= wait.SumMicros {
		t.Fatalf("receipt step: wait %+v statements %+v", wait, stmts)
	}
	var transactions int64
	if err := json.Unmarshal(got.Acquisitions["receiptTransactions"], &transactions); err != nil || transactions < 2 {
		t.Fatalf("receipt transactions: %d %v", transactions, err)
	}
	// the wait is inside the receipt step alone, which is disjoint from the
	// source and the waits for the locks
	source, step, total := got.histogram(t, "source"), got.histogram(t, "receiptStep"), got.histogram(t, "total")
	if step.SumMicros < wait.SumMicros+stmts.SumMicros || source.SumMicros+step.SumMicros > total.SumMicros {
		t.Fatalf("the connection's wait counted elsewhere: source %+v step %+v total %+v", source, step, total)
	}
	t.Logf("timings: %s", canon(g.timingsPosture()))
	p := got.Pool
	if p == nil || p.Waiting != 0 || p.InUse != 0 || p.LongestWaitMicros < hold.Microseconds() ||
		p.Transactions["connectionWait"].MaxMicros < hold.Microseconds() || p.Transactions["statements"].Count == 0 {
		t.Fatalf("pool after: %+v", p)
	}
}

// The gate holds for every caller but one of every source: a caller of the
// sources of no scope identifier alone reads no timings, and nor does a
// delegated request, which never reaches every source, even under the
// installation's subject; under "unchecked" every caller reads them, with
// a claim or without.
func TestAcquisitionTimesGateEachKindOfCaller(t *testing.T) {
	callers := callerScopes{entries: map[string]callerEntry{
		"unscoped":     unscopedEntry,
		"installation": {installation: true},
	}}
	service, server, issuer := callerScopesService(t, callers)
	if _, raw := postRawWith(t, server, "/posture", ``, tokenFor(t, issuer, "unscoped", nil)); strings.Contains(string(raw), "timings") || !strings.Contains(string(raw), "protections") {
		t.Fatalf("an unscoped-only caller: %s", raw)
	}
	for _, sender := range []*delegatedSender{{kind: "actor"}, {kind: "subject"}, {kind: "host", scopeID: callerScopeA}} {
		who := &caller{issuer: service.identity.issuer, subject: "installation", delegated: sender}
		if reach := service.reachOf(who); reach.every {
			t.Fatalf("a delegated %s request reaches every source: %+v", sender.kind, reach)
		}
	}
	_, unchecked, other := callerScopesService(t, callerScopes{unchecked: true})
	for _, claim := range []any{nil, []any{callerScopeA}} {
		if _, raw := postRawWith(t, unchecked, "/posture", ``, tokenFor(t, other, subjectA, claim)); !strings.Contains(string(raw), `"timings":`) {
			t.Fatalf("unchecked, claim %v: %s", claim, raw)
		}
	}
}

// The pool's waiting gauge is back at zero after a wait that passed its
// bound and after a transaction asked of a closed pool.
func TestThePoolsWaitingGaugeAfterATimeoutAndAClosedPool(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	closeKind := func() { once.Do(kind.close) }
	t.Cleanup(closeKind)
	holding, release, held := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		held <- kind.transact(pgRead, func(pgTx) error { close(holding); <-release; return nil })
	}()
	<-holding
	if err := kind.waitingAtMost(50*time.Millisecond).transact(pgRead, func(pgTx) error { return nil }); !errors.Is(err, errConnectionWaitPassed) {
		t.Fatalf("a wait past its bound: %v", err)
	}
	if w := kind.pool.times.waiting.Load(); w != 0 {
		t.Fatalf("waiting after the bound passed: %d", w)
	}
	close(release)
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	closeKind()
	if err := kind.transact(pgRead, func(pgTx) error { return nil }); err == nil {
		t.Fatal("a closed pool handed out a connection")
	}
	if w := kind.pool.times.waiting.Load(); w != 0 {
		t.Fatalf("waiting after a closed pool: %d", w)
	}
}
