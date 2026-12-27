package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// memJudgedLog is a log several writers append to, in memory: build reads
// it, and the append lands, under the log's lock, as pgLog's do under the
// registry's append lock. fail, where set, fails the append after build, as
// a fence that no longer holds fails it. hold, where set, runs after build;
// failAfter, where set, lands the append and then fails it, as a commit
// whose answer was lost does.
type memJudgedLog struct {
	mu        sync.Mutex
	data      []byte
	fail      error
	hold      func()
	failAfter error
	appends   int
}

func (l *memJudgedLog) appendRecord(data []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.data = append(l.data, data...)
	return len(data), nil
}

func (l *memJudgedLog) createLog() error { return nil }

func (l *memJudgedLog) readLog(from int64) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.readLocked(from)
}

func (l *memJudgedLog) readLocked(from int64) ([]byte, error) {
	if from < 0 || from > int64(len(l.data)) {
		return nil, pgRefused("read-log", "the cursor is not within the log")
	}
	return bytes.Clone(l.data[from:]), nil
}

func (l *memJudgedLog) appendJudged(_ []judgedSession, build func(read func(from int64) ([]byte, error)) ([]byte, error)) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	data, err := build(l.readLocked)
	if err != nil {
		return 0, err
	}
	if l.hold != nil {
		l.hold()
	}
	if l.fail != nil {
		return 0, l.fail
	}
	l.data = append(l.data, data...)
	l.appends++
	if l.failAfter != nil {
		return len(data), l.failAfter
	}
	return len(data), nil
}

func (l *memJudgedLog) bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.data)
}

// handoverWriter is a registry writer over a judged log in memory holding
// registry, signing by seed.
func handoverWriter(t *testing.T, seed, registry []byte) (*memJudgedLog, *registryWriter) {
	t.Helper()
	log := &memJudgedLog{data: registry}
	w, err := newRegistryWriterOnWith(log, "registry", seed, newSignerHolder(newSeedSigner(seed)), func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	return log, w
}

const (
	stopHolder = "instance-0123456789abcdef0123456789abcdef"
	stopStamp  = "2026-12-21T00:00:00Z"
)

// The engine's hand-over record is the corpus's, byte for byte: the record
// of handover-sealed-after-interruption, which verify-ts loads in its corpus
// test, is what the engine writes for that session at that count, holder and
// time. The Go verifier, in process, loads it: before the seal the session is
// open and handed over; gateway seal-open, unchanged, seals it after the
// interruption at the record's count, and the store then verifies ok, with
// the observations handed-over and sealed-after-interruption, and fails
// --ordinary-seals-only by the finding handed-over.
func TestTheEnginesHandOverRecordIsOneBothVerifiersLoad(t *testing.T) {
	vec, storeRoot, registry, sealLine := sealOpenVector(t, "handover-sealed-after-interruption")
	recordLine, _, _ := strings.Cut(vec.Registry, "\n")
	seed := corpusSeed(t)
	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	head, ok := topLevelSignature([]byte(readFile(t, storeRoot+"/receipts/s1/2.json")))
	if !ok {
		t.Fatal("receipt 2 carries no signature")
	}
	log, w := handoverWriter(t, seed, nil)
	ids, err := w.appendHandovers([]handoverOut{{sessionID: "s1", count: 3, head: head}}, func(key *signingKey, out handoverOut) (*vObject, error) {
		return handoverRecord(key, out, handoverHolders["A"], "2026-07-31T00:00:00Z")
	}, nil, func(id string, why error) { t.Fatalf("%s left: %v", id, why) }, time.Now().Add(time.Minute))
	if err != nil || !slices.Equal(ids, []string{"s1"}) {
		t.Fatalf("the append: %v %v", ids, err)
	}
	if got := string(log.bytes()); got != recordLine+"\n" {
		t.Fatalf("the engine wrote\n%s\nnot the corpus's\n%s", got, recordLine)
	}
	if err := os.WriteFile(registry, log.bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	verdict := func(ordinary bool) string {
		t.Helper()
		verify := verifyWithRegistry
		if ordinary {
			verify = func(root, reg, authority string, key []byte) (*report, error) {
				return verifyOrdinarySealsOnly(root, reg, authority, "", key)
			}
		}
		rep, err := verify(storeRoot, registry, vec.Authority, public)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := rep.marshal()
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	before := verdict(false)
	for _, want := range []string{`"ok":false`, `"status":"unregistered-session"`, `{"callIndex":2,"observation":"handed-over","sessionId":"s1"}`} {
		if !strings.Contains(before, want) {
			t.Fatalf("before the seal the verdict does not carry %s:\n%s", want, before)
		}
	}
	seedPath := writeSeedFile(t, t.TempDir(), seed)
	var stdout, stderr bytes.Buffer
	code := cmdSealOpenAt([]string{"--store", storeRoot, "--seed", seedPath, "--registry", registry, "--authority", vec.Authority, "--no-sink", "--session", "s1"},
		&stdout, &stderr, fixedStamp("2026-07-31T00:00:01Z"))
	if code != 0 || stdout.String() != sealLine+"\n" {
		t.Fatalf("seal-open over the record: exit %d\nstdout %q\nstderr %q", code, stdout.String(), stderr.String())
	}
	if got := readFile(t, registry); got != vec.Registry {
		t.Fatalf("the registry is\n%s\nnot\n%s", got, vec.Registry)
	}
	after := verdict(false)
	for _, want := range []string{`"ok":true`, `{"callIndex":2,"observation":"handed-over","sessionId":"s1"}`, `{"callIndex":2,"observation":"sealed-after-interruption","sessionId":"s1"}`} {
		if !strings.Contains(after, want) {
			t.Fatalf("after the seal the verdict does not carry %s:\n%s", want, after)
		}
	}
	if ordinary := verdict(true); !strings.Contains(ordinary, `"ok":false`) || !strings.Contains(ordinary, `"status":"handed-over"`) {
		t.Fatalf("--ordinary-seals-only:\n%s", ordinary)
	}
}

// stoppingSessions is a service holding one session of each kind the stop
// meets, over a registry in memory: two it hands over, of no scope and of a
// scope, and seven it may not.
func stoppingSessions(t *testing.T) (*gatewayService, *memJudgedLog) {
	t.Helper()
	log, w := handoverWriter(t, testSeed, nil)
	head := strings.Repeat("ab", 64)
	salt := strings.Repeat("cd", 32)
	unacknowledged := newForwardQueue()
	unacknowledged.add(heldReceipt{index: 0, body: []byte("{}"), digest: "sha256:" + strings.Repeat("0", 64)})
	g := &gatewayService{registry: w, sessions: map[string]*sessionState{
		"s-whole":          {index: 2, prev: head},
		"s-scoped":         {index: 1, prev: head, scope: "team-a", scopeSalt: salt},
		"s-in-flight":      {index: 1, prev: head, inFlight: 1},
		"s-sealed":         {index: 1, prev: head, sealed: true},
		"s-unacknowledged": {index: 1, prev: head, forward: unacknowledged},
		"s-held-seal":      {index: 1, prev: head, forwardedSeal: newObject()},
		"s-no-receipt":     {index: 0},
		"s-stamp-failed":   {index: 1, prev: head, stampFailed: true},
		"s-scope-no-salt":  {index: 1, prev: head, scope: "team-a"},
	}}
	return g, log
}

// handedOverIn is the sessions the registry's records hand over, as the
// gateway's own walk loads them, by session: each one's count.
func handedOverIn(t *testing.T, data []byte) map[string]handoverLine {
	t.Helper()
	return handedOverUnder(t, data, newSigningKey(newSeedSigner(testSeed)).held())
}

// handedOverUnder is handedOverIn for a registry whose key is own.
func handedOverUnder(t *testing.T, data []byte, own heldKey) map[string]handoverLine {
	t.Helper()
	walk, err := engineWalk(data, own)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]handoverLine{}
	for _, h := range walk.handovers {
		if _, twice := out[h.sessionID]; twice || h.takeup {
			t.Fatalf("the registry hands %s over twice, or takes it up", h.sessionID)
		}
		out[h.sessionID] = h
	}
	return out
}

// A clean stop writes a record for each session it holds open with a
// receipt, nothing in flight, no failed write, no seal held and every
// receipt acknowledged, and for no other; each loads, with its count, head
// and scope digest; it says how many it handed over and left open; a
// session it handed over is neither minted into nor sealed; and a second
// pass writes no record twice.
func TestAStopHandsOverOnlyTheSessionsItMay(t *testing.T) {
	g, log := stoppingSessions(t)
	var said bytes.Buffer
	handed, open := g.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said)
	if handed != 2 || open != 8 || said.String() != "stop: 2 sessions handed over by a hand-over record; 6 left open, to be sealed after the interruption\n" {
		t.Fatalf("handed %d of %d open: %q", handed, open, said.String())
	}
	got := handedOverIn(t, log.bytes())
	if len(got) != 2 || got["s-whole"].count != 2 || got["s-scoped"].count != 1 || got["s-whole"].head != strings.Repeat("ab", 64) {
		t.Fatalf("the records: %+v", got)
	}
	if got["s-whole"].scopeDigest != "" || got["s-scoped"].scopeDigest != saltedScopeDigest("s-scoped", "team-a", strings.Repeat("cd", 32)) {
		t.Fatalf("the scope digests: %+v", got)
	}
	if got["s-whole"].holderDigest != handoverHolderDigest(stopHolder, "s-whole") {
		t.Fatalf("the holder digest: %+v", got["s-whole"])
	}
	if log.appends != 1 {
		t.Fatalf("%d appends for two records, not one batch", log.appends)
	}
	if err := g.admit("s-whole", ""); err == nil {
		t.Fatal("a session handed over was admitted into")
	}
	if err := g.admit("s-in-flight", ""); err != nil {
		t.Fatalf("a session left open is refused: %v", err)
	}
	said.Reset()
	if handed, _ := g.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said); handed != 0 || log.appends != 1 {
		t.Fatalf("a second pass handed %d over: %q", handed, said.String())
	}
	// another process holding the same sessions in memory, over the same
	// registry: the append's judge refuses the batch, so no session is
	// handed over twice
	again, _ := stoppingSessions(t)
	again.registry = g.registry
	said.Reset()
	if handed, _ := again.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said); handed != 0 || log.appends != 1 ||
		!strings.Contains(said.String(), errHandoverNamed.Error()) {
		t.Fatalf("a registry naming the sessions already: handed %d: %q", handed, said.String())
	}
}

// No record where the append fails (a fence that no longer holds, a lost
// lease), of a session the registry seals already, or where the stop's
// bound has passed: the sessions are left open, and stderr says so. The
// batch's other sessions are handed over beside one the registry seals.
func TestNoRecordIsWrittenWhereTheAppendFailsOrTheRegistryNamesTheSession(t *testing.T) {
	g, log := stoppingSessions(t)
	log.fail = fmt.Errorf("%w: the fence", errStartLeaseLost)
	var said bytes.Buffer
	if handed, _ := g.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said); handed != 0 || len(log.bytes()) != 0 ||
		!strings.Contains(said.String(), "start-lease-lost: the fence") || !strings.Contains(said.String(), "0 sessions handed over by a hand-over record; 8 left open") {
		t.Fatalf("a failed append: handed %d, %q", handed, said.String())
	}

	g, log = stoppingSessions(t)
	if _, err := g.registry.seal("s-whole", 2, stopStamp); err != nil {
		t.Fatal(err)
	}
	sealed := log.bytes()
	said.Reset()
	if handed, _ := g.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said); handed != 1 || !bytes.HasPrefix(log.bytes(), sealed) ||
		strings.Count(said.String(), "stop: session s-whole is left open, to be sealed after the interruption: "+errHandoverNamed.Error()) != 1 {
		t.Fatalf("a session the registry seals: handed %d, %q", handed, said.String())
	}
	if got := handedOverIn(t, log.bytes()); len(got) != 1 || got["s-scoped"].sessionID != "s-scoped" {
		t.Fatalf("the records beside a session the registry seals: %+v", got)
	}

	g, log = stoppingSessions(t)
	said.Reset()
	if handed, _ := g.handOverSessions(stopHolder, time.Now().Add(-time.Second), func() string { return stopStamp }, &said); handed != 0 || len(log.bytes()) != 0 {
		t.Fatalf("past the bound: handed %d, %q", handed, said.String())
	}
}

// A session the registry seals already is left out of its batch's append,
// and named once; the batch's other sessions, and every batch after it, are
// handed over.
func TestASessionTheRegistrySealsLeavesTheOtherBatchesHandedOver(t *testing.T) {
	log, w := handoverWriter(t, testSeed, nil)
	head := strings.Repeat("ab", 64)
	g := &gatewayService{registry: w, sessions: map[string]*sessionState{}}
	for i := range 2*handoverBatch + 2 {
		g.sessions[fmt.Sprintf("s-%03d", i)] = &sessionState{index: 1, prev: head}
	}
	if _, err := w.seal("s-001", 1, stopStamp); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	handed, open := g.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said)
	got := handedOverIn(t, log.bytes())
	if handed != 2*handoverBatch+1 || open != 2*handoverBatch+2 || len(got) != handed || got["s-001"].sessionID != "" || log.appends != 4 ||
		strings.Count(said.String(), "stop: session s-001 is left open") != 1 ||
		!strings.Contains(said.String(), fmt.Sprintf("stop: %d sessions handed over by a hand-over record; 1 left open", handed)) {
		t.Fatalf("handed %d of %d, %d records, %d appends: %q", handed, open, len(got), log.appends, said.String())
	}
}

// The records are written only at the end of a clean stop with
// storage.handOver on, while the lease's renewal still runs: not with the
// member off, not after a stop that failed or that no signal began, and
// not once the renewal has ended, which reports a lost lease.
func TestTheRecordsAreWrittenOnlyAfterACleanStopWithTheLeaseHeld(t *testing.T) {
	signalled, signal := context.WithCancel(context.Background())
	signal()
	ended := make(chan struct{})
	close(ended)
	for _, tc := range []struct {
		name    string
		on      bool
		code    int
		stopped context.Context
		renewed chan struct{}
		want    int
	}{
		{"a clean stop", true, 0, signalled, make(chan struct{}), 2},
		{"the member off", false, 0, signalled, make(chan struct{}), 0},
		{"a stop that failed", true, 1, signalled, make(chan struct{}), 0},
		{"no stop signal", true, 0, context.Background(), make(chan struct{}), 0},
		{"the lease lost", true, 0, signalled, ended, 0},
	} {
		g, log := stoppingSessions(t)
		s := &kindStart{kind: &pgKind{fence: stopHolder}, service: g, renewed: tc.renewed}
		var said bytes.Buffer
		s.afterServing(tc.on, tc.code, tc.stopped, time.Minute, &said)
		if got := len(handedOverIn(t, log.bytes())); got != tc.want {
			t.Fatalf("%s: %d records: %q", tc.name, got, said.String())
		}
		if tc.name == "the lease lost" && !strings.Contains(said.String(), "no hand-over record is written: the start lease's renewal has ended") {
			t.Fatalf("%s: %q", tc.name, said.String())
		}
	}
}

// With receiptSink.seals each record goes to the sink first, as the "3"
// envelope of kind session-handover, and is appended only once the sink
// acknowledges it by its digest; a record the sink does not acknowledge is
// not appended, and its session is left open.
func TestARecordIsAppendedOnlyOnceTheSinkAcknowledgesIt(t *testing.T) {
	for _, acknowledge := range []bool{true, false} {
		var mu sync.Mutex
		var kinds []string
		sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var envelope struct {
				DeliveryVersion string          `json:"deliveryVersion"`
				Kind            string          `json:"kind"`
				Digest          string          `json:"digest"`
				Handover        json.RawMessage `json:"handover"`
			}
			_ = json.Unmarshal(body, &envelope)
			mu.Lock()
			kinds = append(kinds, envelope.DeliveryVersion+" "+envelope.Kind)
			mu.Unlock()
			if envelope.Digest != sinkDeliveryV3Digest(sinkKindHandover, envelope.Handover) {
				http.Error(w, "digest", http.StatusBadRequest)
				return
			}
			if !acknowledge {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, `{"acknowledged":"`+envelope.Digest+`"}`)
		}))
		g, log := stoppingSessions(t)
		g.forwarder = newReceiptForwarder(&receiptSinkSpec{url: sink.URL, seals: true, deliveryV3: true})
		g.forwarder.backoff = nil
		var said bytes.Buffer
		handed, _ := g.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said)
		sink.Close()
		want := 0
		if acknowledge {
			want = 2
		}
		if handed != want || len(handedOverIn(t, log.bytes())) != want {
			t.Fatalf("acknowledged %v: handed %d: %q", acknowledge, handed, said.String())
		}
		mu.Lock()
		if len(kinds) < 2 || kinds[0] != "3 session-handover" {
			t.Fatalf("acknowledged %v: the sink was sent %q", acknowledge, kinds)
		}
		mu.Unlock()
	}
}

// heldByClaimer is a kind whose every session is held as claim says, by
// another instance.
type heldByClaimer struct{ claim seriesClaim }

func (c heldByClaimer) claimsSeries() bool   { return true }
func (c heldByClaimer) instanceName() string { return stopHolder }
func (c heldByClaimer) claimSeries(string, string) (seriesClaim, string, error) {
	return c.claim, "instance-" + strings.Repeat("e", 32), nil
}
func (c heldByClaimer) seriesHolding(string) (seriesClaim, string, error) {
	return c.claim, "instance-" + strings.Repeat("e", 32), nil
}

// A call and a seal into a session whose holder is live and marked within
// its bound are answered 503 session_handing_over, with Retry-After the
// renewal interval and no instance named, before the source runs; one whose
// holder is live and not marked, 409 session_held_elsewhere as before.
func TestASessionWhoseHolderIsStoppingIsAnsweredHandingOver(t *testing.T) {
	for _, tc := range []struct {
		on, marked bool
		want       seriesClaim
	}{{true, true, seriesHandingOver}, {true, false, seriesHeldElsewhere}, {false, true, seriesHeldElsewhere}, {false, false, seriesHeldElsewhere}} {
		held := &pgSeriesHolding{elsewhere: "instance-" + strings.Repeat("a", 32), elsewhereMarked: tc.marked}
		if got := (&pgKind{handOver: tc.on}).heldElsewhere(held); got != tc.want {
			t.Fatalf("the member %v, marked %v: %v", tc.on, tc.marked, got)
		}
	}
	for _, tc := range []struct {
		claim    seriesClaim
		status   int
		code     string
		retry    string
		instance bool
	}{
		{seriesHandingOver, http.StatusServiceUnavailable, sessionHandingOverCode, "7", false},
		{seriesHeldElsewhere, http.StatusConflict, sessionHeldElsewhereCode, "", true},
	} {
		g, server := readyService(t)
		g.claimer = heldByClaimer{tc.claim}
		g.handOverRetryAfter = 7
		status, header, body := acquireInto(t, server, "s-held")
		if status != tc.status || body["code"] != tc.code || header.Get("Retry-After") != tc.retry || (header.Get(instanceHeader) != "") != tc.instance {
			t.Fatalf("acquire, %v: %d %v %v", tc.claim, status, header, body)
		}
		resp, err := http.Post(server.URL+"/seal", "application/json", strings.NewReader(`{"session":"s-held"}`))
		if err != nil {
			t.Fatal(err)
		}
		var sealed map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&sealed)
		resp.Body.Close()
		if resp.StatusCode != tc.status || sealed["code"] != tc.code || resp.Header.Get("Retry-After") != tc.retry {
			t.Fatalf("seal, %v: %d %v %v", tc.claim, resp.StatusCode, resp.Header, sealed)
		}
		g.mu.Lock()
		_, held := g.sessions["s-held"]
		g.mu.Unlock()
		if held {
			t.Fatalf("%v: the refused session is held", tc.claim)
		}
	}
}

// The mark counts by the database's clock alone, within stopping_since
// plus stopping_seconds read as at most the largest stop bound a
// configuration allows, plus the lease's period, and never from a time to
// come; the mark is written once, fenced, and never cleared by its holder.
func TestTheStoppingMarksBoundIsTheDatabasesAndCapped(t *testing.T) {
	if pgStoppingSecondsCap != 1800 {
		t.Fatalf("the cap is %d", pgStoppingSecondsCap)
	}
	for _, want := range []string{
		fmt.Sprintf("LEAST(l.stopping_seconds, %d) + %d", pgStoppingSecondsCap, int(pgStartLeasePeriod/time.Second)),
		"l.expires > n.now AND l.stopping_since <= n.now",
		"(SELECT pg_catalog.clock_timestamp() AS now) n",
	} {
		if !strings.Contains(pgSeriesHolder, want) {
			t.Errorf("pgSeriesHolder does not read %q", want)
		}
	}
	for _, want := range []string{"FOR NO KEY UPDATE", "stopping_since = n.now", "n.expires > n.now + $3::interval", "l.stopping_since IS NULL"} {
		if !strings.Contains(pgStartLeaseMarkStopping, want) {
			t.Errorf("pgStartLeaseMarkStopping does not read %q", want)
		}
	}
	if strings.Contains(pgStartLeaseMarkStopping, "NULL,") || strings.Contains(pgStartLeaseRenew, "stopping_") || strings.Contains(pgStartLeaseRelease, "stopping_") {
		t.Error("a statement of the holder clears its mark")
	}
}

// storage.handOver is true or false, from version 66, with instances
// "several" alone, and beside a sink that takes seals only under delivery
// "3".
func TestTheStorageMemberTakesHandOverFromVersion66InSeveralAlone(t *testing.T) {
	file := abs(t, t.TempDir(), "connection")
	byFile := `"connection":{"file":"` + file + `"}`
	at := func(version, storage string) string {
		return strings.Replace(storageConfig(t, storage, ``, ``), `"engineVersion":"24"`, `"engineVersion":"`+version+`"`, 1)
	}
	several := `{"kind":"postgresql",` + byFile + `,"instances":"several"`
	for storage, want := range map[string]bool{several + `}`: false, several + `,"handOver":false}`: false, several + `,"handOver":true}`: true, several + `,"handOver":true,"drainSeconds":30}`: true} {
		cfg, err := parseEngineConfig([]byte(at(handOverVersion, storage)))
		if err != nil || cfg.storage.handOver != want {
			t.Fatalf("%s: %v", storage, err)
		}
	}
	for _, tc := range []struct{ name, config, want string }{
		{"version 65", at("65", several+`,"handOver":true}`), "engine configuration: storage.handOver is a version-66 member; engineVersion 65 has no storage.handOver"},
		{"without instances", at("66", `{"kind":"postgresql",`+byFile+`,"handOver":true}`), `engine configuration: storage.handOver is for storage.instances "several"`},
		{"one instance", at("66", `{"kind":"postgresql",`+byFile+`,"instances":"one","handOver":false}`), `engine configuration: storage.handOver is for storage.instances "several"`},
		{"not a boolean", at("66", several+`,"handOver":"yes"}`), "engine configuration: storage.handOver is true or false"},
	} {
		if _, err := parseEngineConfig([]byte(tc.config)); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
	cfg := &engineConfig{storage: &storageSpec{handOver: true, several: true}, receiptSink: &receiptSinkSpec{seals: true}}
	if err := storageRefusals(cfg); err == nil || !strings.Contains(err.Error(), `deliveryVersion "3"`) {
		t.Fatalf("a delivery-2 seal sink: %v", err)
	}
	for _, sink := range []*receiptSinkSpec{nil, {}, {seals: true, deliveryV3: true}} {
		cfg.receiptSink = sink
		if err := storageRefusals(cfg); err != nil {
			t.Fatalf("%+v: %v", sink, err)
		}
	}
	if errors.Is(nil, errHandoverNamed) {
		t.Fatal("unreachable")
	}
}

// stoppingUnder is stoppingSessions over a registry whose seals k signs.
func stoppingUnder(t *testing.T, k signer) (*gatewayService, *memJudgedLog) {
	t.Helper()
	g, _ := stoppingSessions(t)
	log := &memJudgedLog{}
	w, err := newRegistryWriterOnWith(log, "registry", testSeed, newSignerHolder(k), func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	g.registry = w
	return g, log
}

// A key service that signs seals signs the hand-over records although the
// service's lifetime, from which its signings derive, ended with serving,
// and a failure that ending latched does not answer them: with an Ed25519
// and a P-256 key version, each record loads in the shared walk under the
// key, alg where the key is P-256. The lifetime the records are given ends
// with them, so the service signs nothing after the stop.
func TestAKeyServiceSignsTheHandOverRecordsAfterServingHasEnded(t *testing.T) {
	standInKeyService(t)
	for _, k := range []*keyServiceSigner{mustKeyServiceSigner(t, ksVersion1), mustP256Signer(t, ksP256One)} {
		// bindLifetime, then the cancel that ends serving, as at a stop
		life, end := context.WithCancel(context.Background())
		k.bindLife(life)
		end()
		if _, err := k.sign([]byte("a signing the stop cut")); err == nil {
			t.Fatalf("%s: a signing after the lifetime ended", k.algorithm())
		}
		g, log := stoppingUnder(t, k)
		var said bytes.Buffer
		handed, _ := g.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said)
		got := handedOverUnder(t, log.bytes(), newSigningKey(k).held())
		if handed != 2 || len(got) != 2 || got["s-whole"].count != 2 {
			t.Fatalf("%s: handed %d, the records %+v: %q", k.algorithm(), handed, got, said.String())
		}
		if alg := strings.Contains(string(log.bytes()), `"alg":"ES256"`); alg != (k.algorithm() == algES256) {
			t.Fatalf("%s: the records' alg: %s", k.algorithm(), log.bytes())
		}
		if _, err := k.sign([]byte("after the records")); err == nil {
			t.Fatalf("%s: the key service signs after the stop's records", k.algorithm())
		}
	}
}

// stalledSigner is a signer whose signings derive from a lifetime, as a
// key service's do, and never answer before it ends.
type stalledSigner struct {
	signer
	mu   sync.Mutex
	life context.Context
}

func (s *stalledSigner) bindLife(ctx context.Context) {
	s.mu.Lock()
	s.life = ctx
	s.mu.Unlock()
}

func (s *stalledSigner) sign([]byte) ([]byte, error) {
	s.mu.Lock()
	life := s.life
	s.mu.Unlock()
	<-life.Done()
	return nil, life.Err()
}

// A record the signer refuses, or does not sign within the records' bound,
// is not written: its session is left open, stderr names it and why, and
// the stop ends at the bound.
func TestARecordNotSignedIsNotWrittenAndItsSessionIsSaidToBeLeftOpen(t *testing.T) {
	standIn := standInKeyService(t)
	standIn.set(func(s *keyServiceStandIn) { s.signStatus = http.StatusForbidden })
	g, log := stoppingUnder(t, mustKeyServiceSigner(t, ksVersion1))
	var said bytes.Buffer
	handed, _ := g.handOverSessions(stopHolder, time.Now().Add(time.Minute), func() string { return stopStamp }, &said)
	for _, want := range []string{
		"stop: session s-scoped is left open, to be sealed after the interruption: its hand-over record could not be signed: ",
		"stop: session s-whole is left open, to be sealed after the interruption: its hand-over record could not be signed: ",
		"stop: 0 sessions handed over by a hand-over record; 8 left open",
	} {
		if !strings.Contains(said.String(), want) {
			t.Fatalf("a refused signing: handed %d, stderr does not say %q:\n%s", handed, want, said.String())
		}
	}
	if handed != 0 || len(log.bytes()) != 0 {
		t.Fatalf("a refused signing: handed %d: %s", handed, log.bytes())
	}

	g, log = stoppingUnder(t, &stalledSigner{signer: newSeedSigner(testSeed)})
	said.Reset()
	began := time.Now()
	handed, _ = g.handOverSessions(stopHolder, time.Now().Add(200*time.Millisecond), func() string { return stopStamp }, &said)
	if handed != 0 || len(log.bytes()) != 0 || time.Since(began) > 5*time.Second ||
		!strings.Contains(said.String(), "stop: session s-whole is left open, to be sealed after the interruption: its hand-over record could not be signed: context deadline exceeded") {
		t.Fatalf("a signing past the bound: handed %d in %s:\n%s", handed, time.Since(began), said.String())
	}
}
