package main

// A hand-over at a stop, on the PostgreSQL kind from engine version 69,
// with an action in flight (ADR-0084, decision 3): the session an action
// was admitted into, which holds a receipt already, is not handed over
// while the action's write runs, and is once the write has answered.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pgHandOverActBed is a version 69 bed that hands over at the stop signal:
// pgVersionBed's configuration with storage.handOver on.
func pgHandOverActBed(t *testing.T) *pgVersionBed {
	t.Helper()
	bed := newPgVersionBed(t, handOverFirstVersion)
	path := filepath.Join(bed.dir, "engine.json")
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text = bytes.Replace(text, []byte(`{"engineVersion":"26"`), []byte(`{"engineVersion":"`+handOverFirstVersion+`"`), 1)
	text = bytes.Replace(text, []byte(`"instances":"several"`), []byte(`"instances":"several","handOver":true`), 1)
	platform := platformJSON(t, "tickets", "tickets@sha256:"+strings.Repeat("b", 64), "gw-tickets", `,"write":true`)
	text = bytes.Replace(text, []byte(`"platforms":{}`), []byte(`"platforms":{`+platform+`}`), 1)
	cfg, err := parseEngineConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if !handsOverAtTheSignal(cfg) {
		t.Fatal("the configuration does not hand over at the stop signal")
	}
	bed.cfg = cfg
	return bed
}

// An action admitted into a session this instance holds open with a
// receipt, its write still running, keeps the session out of the stop's
// first pass: the registry holds no record of it and it is not chosen.
// Once the write answered, a later pass hands the session over at its
// count, which now holds the action's receipt, with that receipt's
// signature as its head.
func TestAPostgresStopDoesNotHandOverASessionWithAnActionInFlight(t *testing.T) {
	bed := pgHandOverActBed(t)
	a := bed.start(t)
	g := a.service
	// the cited read is made in the session the label read names, which
	// holds its receipt; the action goes into that session by its label
	call := bed.prepare(t, g)
	var cites []struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(call.Cites, &cites); err != nil || len(cites) != 1 {
		t.Fatalf("the citation: %v", err)
	}
	session := cites[0].SessionID
	key := strings.Repeat("6", 64)

	// the write waits, in flight, until the release file is in the rendezvous
	actionKeysMode(t, bed.root, "write", "rendezvous")
	type answered struct {
		out map[string]any
		err error
	}
	acted := make(chan answered, 1)
	go func() {
		out, err := actionKeysAct(g, call, "read", key)
		acted <- answered{out, err}
	}()
	waitFor(t, filepath.Join(bed.root, "rendezvous", key))
	g.mu.Lock()
	state := g.sessions[session]
	inFlight, index := state.inFlight, state.index
	g.mu.Unlock()
	if inFlight != 1 || index != 1 {
		t.Fatalf("the session with the action in flight: %d in flight, %d receipts", inFlight, index)
	}

	var said syncBuffer
	h := a.stopHandOverFor(bed.cfg.storage.operation, &said)
	h.begin(g, 0)
	h.first(g, time.Time{})
	if got := handedOverIn(t, []byte(pgRegistryText(t, bed.db))); len(got) != 0 {
		t.Fatalf("a session with an action in flight was handed over: %+v", got)
	}
	if !strings.Contains(said.String(), "stop: 0 sessions with nothing in flight handed over") {
		t.Fatalf("the first pass said: %s", said.String())
	}
	if chosenIn(g, session) {
		t.Fatal("the session with an action in flight was chosen")
	}

	if err := os.WriteFile(filepath.Join(bed.root, "rendezvous", "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var done answered
	select {
	case done = <-acted:
	case <-time.After(time.Minute):
		t.Fatal("the action did not answer")
	}
	if done.err != nil {
		t.Fatalf("the action: %v", done.err)
	}
	receipt, ok := done.out["receipt"].(map[string]any)
	if !ok || receipt["sessionId"] != session || receipt["callIndex"] != float64(1) {
		t.Fatalf("the action's receipt: %v", done.out)
	}
	h.more(g, time.Time{})
	got := handedOverIn(t, []byte(pgRegistryText(t, bed.db)))
	if len(got) != 1 || got[session].count != 2 {
		t.Fatalf("once the write answered: %+v\n%s", got, said.String())
	}
	if signature, _ := receipt["signature"].(string); got[session].head != signature {
		t.Fatalf("the record's head is not the action's receipt's signature: %s", got[session].head)
	}
}
