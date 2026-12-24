package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stopPgConfig is takeupPgConfig at engine version 69, with storage members
// more (a leading comma) after handOver.
func stopPgConfig(t *testing.T, db *pgTestDB, dir, name, more string) (string, engineConfig) {
	t.Helper()
	path, _ := takeupPgConfig(t, db, dir, name)
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text = bytes.Replace(text, []byte(`{"engineVersion":"66"`), []byte(`{"engineVersion":"`+handOverFirstVersion+`"`), 1)
	text = bytes.Replace(text, []byte(`"handOver":true`), []byte(`"handOver":true`+more), 1)
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseEngineConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if !handsOverAtTheSignal(cfg) {
		t.Fatal("the configuration does not hand over at the stop signal")
	}
	return path, cfg
}

// stopPgAtSignal runs s's stop as runOnKind wires it from engine version
// 69, said on said; signal sends the stop signal, and done closes once the
// stop has ended serving.
func stopPgAtSignal(s *kindStart, cfg engineConfig, said io.Writer) (signal context.CancelFunc, stopped context.Context, done <-chan struct{}) {
	s.handing = s.stopHandOverFor(cfg.storage.operation, said)
	bound := int64((cfg.storage.drain + 2*cfg.storage.operation) / time.Second)
	stopped, signal = context.WithCancel(context.Background())
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		s.service.drainOnStop(serveStop{stopped: stopped, drain: cfg.storage.operation, hold: cfg.storage.drain, retryAfter: 7,
			said: said, mark: func() { s.markAtStop(bound, said) }, handOver: s.handing})
	}()
	return signal, stopped, finished
}

// postAsync posts body to server's path from another goroutine and sends
// the answer's status, 0 where the request failed.
func postAsync(server *httptest.Server, path, body string) <-chan int {
	status := make(chan int, 1)
	go func() {
		resp, err := http.Post(server.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			status <- 0
			return
		}
		resp.Body.Close()
		status <- resp.StatusCode
	}()
	return status
}

// An instance's stop ends right after its first pass, as a grace too short
// for more ends it: its two sessions with nothing in flight are handed over
// already, at their counts and heads. Another instance answers a call into
// one session_handing_over while the stopped instance's row lives, then
// takes one up at a call, its first receipt at the record's count chained
// from its head, and the other at a seal. The export verifies ok, each
// session one chain, observed handed-over.
func TestAPostgresStopEndedAfterItsFirstPassLeavesItsIdleSessionsHandedOver(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := stopPgConfig(t, db, dir, "engine.json", "")
	var saidA, saidB bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &saidA)
	b, serverB := takeupPgInstance(t, cfg, &saidB)
	b.service.handOverRetryAfter = 7
	stopB := sync.OnceFunc(func() { serverB.Close(); b.stop(&saidB) })
	t.Cleanup(stopB)
	t1 := takeupPgAcquire(t, serverA, `{"session":"t-1","source":"plain","arguments":{"q":"x"}}`)
	takeupPgAcquire(t, serverA, `{"session":"t-1","source":"plain","arguments":{"q":"y"}}`)
	t2 := takeupPgAcquire(t, serverA, `{"session":"t-2","source":"screening-a","scope":"scope-a","arguments":{"q":"x"}}`)
	heads := sealOpenPgHeads(t, db, map[string]string{t1: "", t2: "scope-a"})

	first := make(chan struct{})
	a.service.afterFirstHandOver = func() {
		close(first)
		runtime.Goexit()
	}
	var said syncBuffer
	signal, _, _ := stopPgAtSignal(a, cfg, &said)
	signal()
	<-first
	killInstance(a, serverA)
	if !strings.Contains(said.String(), "stop: 2 sessions with nothing in flight handed over by a hand-over record at the stop signal; 0 other sessions") {
		t.Fatalf("a's stop: %s", said.String())
	}
	got := handedOverIn(t, []byte(pgRegistryText(t, db)))
	if len(got) != 2 || got[t1].count != 2 || got[t1].head != heads[t1].head || got[t2].count != 1 || got[t2].head != heads[t2].head {
		t.Fatalf("the records: %+v", got)
	}

	// a's row lives, marked: the session is being handed over
	if code, answer := post(t, serverB, "/acquire", `{"session":"t-1","source":"plain","arguments":{"q":"z"}}`); code != http.StatusServiceUnavailable || answer["code"] != sessionHandingOverCode {
		t.Fatalf("a call while the holder's row lives: %d %v", code, answer)
	}
	if rows := asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET expires = pg_catalog.clock_timestamp() WHERE holder = $1 RETURNING holder`, a.kind.fence); len(rows.rows) != 1 {
		t.Fatalf("a's row was not ended: %v", rows.rows)
	}
	if code, answer := post(t, serverB, "/acquire", `{"session":"t-1","source":"plain","arguments":{"q":"z"}}`); code != http.StatusOK {
		t.Fatalf("a call into a session handed over: %d %v\n%s", code, answer, saidB.String())
	}
	rows := asOwnerIn(t, db, pgNoScope, `SELECT data FROM gateway.entries WHERE scope = 'none' AND series = $1 AND name = '2'`, t1)
	if len(rows.rows) != 1 || !bytes.Contains(rows.rows[0][0], []byte(`"callIndex":2`)) || !bytes.Contains(rows.rows[0][0], []byte(`"prevSignature":"`+heads[t1].head+`"`)) {
		t.Fatalf("the receipt after the take-up: %s", rows.rows)
	}
	if code, answer := post(t, serverB, "/seal", `{"session":"t-2","scope":"scope-a"}`); code != http.StatusOK {
		t.Fatalf("a seal of a session handed over: %d %v", code, answer)
	}
	if code, answer := post(t, serverB, "/seal", `{"session":"t-1"}`); code != http.StatusOK {
		t.Fatalf("the seal of the session taken up: %d %v", code, answer)
	}
	walk, err := engineWalk([]byte(pgRegistryText(t, db)), edKey(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)))
	if err != nil || walk.seals[t1].finalCount != 3 || walk.seals[t2].finalCount != 1 {
		t.Fatalf("the registry: %v %+v", err, walk.seals)
	}
	stopB()

	t.Chdir(dir)
	verdict := sealOpenPgVerdict(t, dir, config, "export")
	if !bytes.Contains(verdict, []byte(`"ok":true`)) || bytes.Count(verdict, []byte(`"observation":`)) != 2 ||
		bytes.Count(verdict, []byte(`"observation":"handed-over"`)) != 2 {
		t.Fatalf("the export's verdict: %s", verdict)
	}
}

// A draining instance's first pass hands over its idle session and not the
// one whose call is in its receipt step; a call into, and a seal of, the
// session handed over are answered as the stop answers, and the store
// holds no receipt more and the registry no seal. The busy call ends with
// its receipt, and its session is handed over at its count then, before
// the drain ends. Once the stop released the lease, another instance takes
// both up, and the export verifies ok.
func TestAPostgresStopHandsOverABusySessionOnlyOnceItsReceiptStepEnded(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := stopPgConfig(t, db, dir, "engine.json", `,"drainSeconds":30`)
	if cfg.storage.drain != 30*time.Second {
		t.Fatalf("the drain: %s", cfg.storage.drain)
	}
	var saidA, saidB bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &saidA)
	b, serverB := takeupPgInstance(t, cfg, &saidB)
	stopB := sync.OnceFunc(func() { serverB.Close(); b.stop(&saidB) })
	t.Cleanup(stopB)
	t1 := takeupPgAcquire(t, serverA, `{"session":"t-1","source":"plain","arguments":{"q":"x"}}`)
	t2 := takeupPgAcquire(t, serverA, `{"session":"t-2","source":"plain","arguments":{"q":"x"}}`)

	// the first receipt step from here waits in its durable part; every
	// later one goes on
	arrived := make(chan struct{})
	proceed := make(chan struct{})
	var hooked atomic.Bool
	a.service.beforeStamp = func() {
		if hooked.CompareAndSwap(false, true) {
			close(arrived)
			<-proceed
		}
	}
	busy := postAsync(serverA, "/acquire", `{"session":"t-2","source":"plain","arguments":{"q":"y"}}`)
	<-arrived
	first := make(chan struct{})
	a.service.afterFirstHandOver = func() { close(first) }
	var said syncBuffer
	signal, stopped, done := stopPgAtSignal(a, cfg, &said)
	signal()
	<-first
	if got := handedOverIn(t, []byte(pgRegistryText(t, db))); len(got) != 1 || got[t1].count != 1 {
		t.Fatalf("the first pass, a receipt step of t-2 running: %+v\n%s", got, said.String())
	}
	registry := pgRegistryText(t, db)
	if code, answer := post(t, serverA, "/acquire", `{"session":"t-1","source":"plain","arguments":{"q":"y"}}`); code != http.StatusServiceUnavailable || answer["code"] != codeInstanceStopping {
		t.Fatalf("a call into the session handed over, at its holder: %d %v", code, answer)
	}
	if code, answer := post(t, serverA, "/seal", `{"session":"t-1"}`); code != http.StatusServiceUnavailable || answer["code"] != codeInstanceStopping {
		t.Fatalf("a seal of the session handed over, at its holder: %d %v", code, answer)
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT name FROM gateway.entries WHERE scope = 'none' AND series = $1`, t1); len(rows.rows) != 1 {
		t.Fatalf("the store holds %d receipts of the session handed over", len(rows.rows))
	}
	if pgRegistryText(t, db) != registry {
		t.Fatal("the registry changed after the session was handed over")
	}
	close(proceed)
	if code := <-busy; code != http.StatusOK {
		t.Fatalf("the busy call: %d", code)
	}
	<-done
	heads := sealOpenPgHeads(t, db, map[string]string{t1: "", t2: ""})
	got := handedOverIn(t, []byte(pgRegistryText(t, db)))
	if len(got) != 2 || got[t2].count != 2 || got[t2].head != heads[t2].head {
		t.Fatalf("the records once the busy call ended: %+v\n%s", got, said.String())
	}
	if !strings.Contains(said.String(), "stop: 1 more sessions handed over by a hand-over record") || !strings.Contains(said.String(), "stop: the drain ended: no session is held open") {
		t.Fatalf("a's stop: %s", said.String())
	}
	serverA.Close()
	a.afterServing(true, 0, stopped, cfg.storage.operation, &said)
	a.stop(&saidA)
	if !strings.HasSuffix(said.String(), "stop: 2 sessions handed over by a hand-over record; 0 left open, to be sealed after the interruption\n") {
		t.Fatalf("a's stop: %s", said.String())
	}

	if code, answer := post(t, serverB, "/acquire", `{"session":"t-2","source":"plain","arguments":{"q":"z"}}`); code != http.StatusOK {
		t.Fatalf("a call into the busy session handed over: %d %v\n%s", code, answer, saidB.String())
	}
	rows := asOwnerIn(t, db, pgNoScope, `SELECT data FROM gateway.entries WHERE scope = 'none' AND series = $1 AND name = '2'`, t2)
	if len(rows.rows) != 1 || !bytes.Contains(rows.rows[0][0], []byte(`"prevSignature":"`+heads[t2].head+`"`)) {
		t.Fatalf("the receipt after the take-up: %s", rows.rows)
	}
	for _, session := range []string{"t-1", "t-2"} {
		if code, answer := post(t, serverB, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("the seal of %s: %d %v", session, code, answer)
		}
	}
	walk, err := engineWalk([]byte(pgRegistryText(t, db)), edKey(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)))
	if err != nil || walk.seals[t1].finalCount != 1 || walk.seals[t2].finalCount != 3 {
		t.Fatalf("the registry: %v %+v", err, walk.seals)
	}
	stopB()

	t.Chdir(dir)
	verdict := sealOpenPgVerdict(t, dir, config, "export")
	if !bytes.Contains(verdict, []byte(`"ok":true`)) || bytes.Count(verdict, []byte(`"observation":"handed-over"`)) != 2 {
		t.Fatalf("the export's verdict: %s", verdict)
	}
}

// answerWithin is the status ch sends, failing t where none comes within a
// minute: a request held behind the stop's hand-over never answers.
func answerWithin(t *testing.T, ch <-chan int, what string) int {
	t.Helper()
	select {
	case code := <-ch:
		return code
	case <-time.After(time.Minute):
		t.Fatalf("%s did not answer", what)
		return 0
	}
}

// An early pass whose append waits for the registry's append lock, which
// another transaction holds, past its own bound commits nothing and does
// not end the writing: its session, its record signed, stays chosen, is
// refused, and is never signed again; the session busy meanwhile is handed
// over by the last pass, once the busy call has ended.
func TestAPostgresEarlyPassWhoseAppendRanOutOfItsBoundLeavesTheLastPassToRun(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := stopPgConfig(t, db, dir, "engine.json", "")
	var saidA bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &saidA)
	stopA := sync.OnceFunc(func() { serverA.Close(); a.stop(&saidA) })
	t.Cleanup(stopA)
	t1 := takeupPgAcquire(t, serverA, `{"session":"t-1","source":"plain","arguments":{"q":"x"}}`)
	t2 := takeupPgAcquire(t, serverA, `{"session":"t-2","source":"plain","arguments":{"q":"x"}}`)
	arrived := make(chan struct{})
	proceed := make(chan struct{})
	release := sync.OnceFunc(func() { close(proceed) })
	t.Cleanup(release)
	var hooked atomic.Bool
	a.service.beforeStamp = func() {
		if hooked.CompareAndSwap(false, true) {
			close(arrived)
			<-proceed
		}
	}
	busy := postAsync(serverA, "/acquire", `{"session":"t-2","source":"plain","arguments":{"q":"y"}}`)
	<-arrived

	lock := db.runtimeConn(t)
	if err := lock.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := lock.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgLogAppendLock)); err != nil {
		t.Fatal(err)
	}
	var said syncBuffer
	a.handing = a.stopHandOverFor(cfg.storage.operation, &said)
	a.handing.floor = 0
	a.handing.begin(a.service, 0)
	a.handing.first(a.service, time.Now().Add(500*time.Millisecond))
	if err := lock.script("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if got := handedOverIn(t, []byte(pgRegistryText(t, db))); len(got) != 0 {
		t.Fatalf("an append past its bound: %+v", got)
	}
	if strings.Contains(said.String(), "no more hand-over records") ||
		!strings.Contains(said.String(), "stop: session "+t1+" is left open, to be sealed after the interruption: its hand-over record was signed and not appended within its pass's bound") {
		t.Fatalf("the early pass said: %s", said.String())
	}
	if code, answer := post(t, serverA, "/acquire", `{"session":"t-1","source":"plain","arguments":{"q":"y"}}`); code == http.StatusOK {
		t.Fatalf("a call into the session whose record was signed: %d %v", code, answer)
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT name FROM gateway.entries WHERE scope = 'none' AND series = $1`, t1); len(rows.rows) != 1 {
		t.Fatalf("the store holds %d receipts of the session chosen", len(rows.rows))
	}
	release()
	if code := <-busy; code != http.StatusOK {
		t.Fatalf("the busy call: %d", code)
	}
	serverA.Close()
	stopped, signal := context.WithCancel(context.Background())
	signal()
	a.afterServing(true, 0, stopped, cfg.storage.operation, &said)
	got := handedOverIn(t, []byte(pgRegistryText(t, db)))
	if len(got) != 1 || got[t2].count != 2 {
		t.Fatalf("the last pass: %+v\n%s", got, said.String())
	}
	if !strings.HasSuffix(said.String(), "stop: 1 sessions handed over by a hand-over record; 1 left open, to be sealed after the interruption\n") {
		t.Fatalf("a's stop: %s", said.String())
	}
	stopA()
}

// While an early pass signs its records -- held here before a record is
// signed -- the instance's own seal of another session it holds, and a
// call into a new session, are served: the pass holds the registry
// writer's switching hold, which a seal takes under the service's lock,
// only for its judged append.
func TestAPostgresSealAndCallAreServedWhileAnEarlyPassSignsItsRecords(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := stopPgConfig(t, db, dir, "engine.json", "")
	var saidA bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &saidA)
	stopA := sync.OnceFunc(func() { serverA.Close(); a.stop(&saidA) })
	t.Cleanup(stopA)
	t1 := takeupPgAcquire(t, serverA, `{"session":"t-1","source":"plain","arguments":{"q":"x"}}`)
	arrived := make(chan struct{})
	proceed := make(chan struct{})
	release := sync.OnceFunc(func() { close(proceed) })
	t.Cleanup(release)
	var hooked atomic.Bool
	a.service.beforeHandoverSigned = func(string) {
		if hooked.CompareAndSwap(false, true) {
			close(arrived)
			<-proceed
		}
	}
	var said syncBuffer
	h := a.stopHandOverFor(cfg.storage.operation, &said)
	h.begin(a.service, 0)
	passed := make(chan struct{})
	go func() {
		defer close(passed)
		h.first(a.service, time.Time{})
	}()
	<-arrived
	if code := answerWithin(t, postAsync(serverA, "/acquire", `{"session":"t-2","source":"plain","arguments":{"q":"x"}}`), "a call into a new session"); code != http.StatusOK {
		t.Fatalf("a call into a new session: %d", code)
	}
	sealed := postAsync(serverA, "/seal", `{"session":"t-2"}`)
	again := postAsync(serverA, "/acquire", `{"session":"t-3","source":"plain","arguments":{"q":"x"}}`)
	if code := answerWithin(t, sealed, "the seal"); code != http.StatusOK {
		t.Fatalf("the seal of a session held, during the pass: %d", code)
	}
	if code := answerWithin(t, again, "a call"); code != http.StatusOK {
		t.Fatalf("a call into another session, during the pass: %d", code)
	}
	release()
	<-passed
	// the pass hands over t-1, and t-3 in its batch after; never the
	// session sealed
	registry := []byte(pgRegistryText(t, db))
	got := handedOverIn(t, registry)
	if got[t1].count != 1 {
		t.Fatalf("the pass: %+v\n%s", got, said.String())
	}
	walk, err := engineWalk(registry, edKey(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)))
	if err != nil || len(walk.seals) != 1 {
		t.Fatalf("the registry: %v %+v", err, walk.seals)
	}
	for id := range walk.seals {
		if _, handed := got[id]; handed || id == t1 {
			t.Fatalf("the session sealed was handed over: %+v", got)
		}
	}
	stopA()
}
