package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An action's session on the PostgreSQL kind where a request refused after
// admission left its series behind, empty and held by the instance that
// admitted it (ADR-0086, "Slice 4, as built"): at another instance the same
// request is answered as an acquisition into the session is, 409
// session_held_elsewhere naming the holder, while the holder's row is live;
// it acts once at the holder, or at another instance once that row has
// ended, which takes the series up by claimSeries' rule (ADR-0084). A series
// holding a receipt is never taken up, and two instances taking one empty
// series up leave one holder.

// pgActSessionHeld is whether err is the 409 of a session another live
// instance holds, its sentence exactly and naming holder.
func pgActSessionHeld(err error, session, holder string) bool {
	var held sessionHeldElsewhere
	return errors.As(err, &held) && held.holder == holder && err.Error() == fmt.Sprintf(refusalHeldElsewhere, session)
}

// pgActSeries is the series' latest holder (its own holder where no turn was
// taken up), the turns taken up, and the receipts it holds.
func pgActSeries(t *testing.T, bed *pgActBed, session string) (string, int, int) {
	t.Helper()
	rows := asOwnerIn(t, bed.db, pgNoScope, `SELECT
		COALESCE((SELECT h.holder FROM gateway.series_holders h WHERE h.series = $1 ORDER BY h.turn DESC LIMIT 1), s.holder),
		(SELECT pg_catalog.count(*)::int8 FROM gateway.series_holders h WHERE h.series = $1),
		(SELECT pg_catalog.count(*)::int8 FROM gateway.entries e WHERE e.series = $1)
		FROM gateway.series s WHERE s.name = $1`, session)
	if len(rows.rows) != 1 {
		t.Fatalf("series %s: %d rows", session, len(rows.rows))
	}
	// the result columns are binary: the counts are int8, read as such
	r := rows.rows[0]
	turns, okTurns := pgInt8(r[1])
	receipts, okReceipts := pgInt8(r[2])
	if !okTurns || !okReceipts {
		t.Fatalf("series %s: counts %x %x are not int8", session, r[1], r[2])
	}
	return string(r[0]), int(turns), int(receipts)
}

// pgActUninstalled makes in's write program one that is not installed, so
// a write is answered action-not-dispatched after its admission and its
// claim; the answer puts the program back.
func pgActUninstalled(bed *pgActBed, in *pgActInstance) func() {
	write := in.g.sources["tickets/write"]
	missing := write
	missing.argv = append([]string{filepath.Join(bed.root, "not-installed", "adapter-mcp")}, write.argv[1:]...)
	in.g.sources["tickets/write"] = missing
	return func() { in.g.sources["tickets/write"] = write }
}

// pgActLeftEmpty sends a write of key into session through in with its
// program not installed: refused after its admission, it leaves the
// session's series empty and held by in.
func pgActLeftEmpty(t *testing.T, bed *pgActBed, in *pgActInstance, c actionKeysCall, session, key string) {
	t.Helper()
	restore := pgActUninstalled(bed, in)
	_, err := actionKeysAct(in.g, c, session, key)
	restore()
	if !strings.Contains(keyRefusal(err), "action-not-dispatched") {
		t.Fatalf("the write was not refused after its admission: %v", err)
	}
	if holder, turns, receipts := pgActSeries(t, bed, session); holder != in.kind.fence || turns != 0 || receipts != 0 {
		t.Fatalf("the refused write's series: holder %s, %d turns, %d receipts", holder, turns, receipts)
	}
}

// A write that lost its dispatch claim to another instance's is answered
// 409 action_held_elsewhere there, after its admission, and leaves its
// session's series empty and held. The same request, in the same session,
// at the other instance is answered 409 session_held_elsewhere in the form
// an acquisition's is, naming the holder in Gateway-Instance and running no
// program; once the first write answered, the holder answers it from the
// first result, and so does the other instance once the holder's row ended.
// The key is sent once.
func TestTwoPostgresInstancesPointARetryAfterALostClaimToItsSessionsHolder(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	token := issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
	servers := map[*pgActInstance]*httptest.Server{}
	for _, in := range []*pgActInstance{a, b} {
		in.g.identity = &id
		in.g.answerCodes = true
		server := httptest.NewServer(in.g.handler())
		t.Cleanup(server.Close)
		servers[in] = server
	}
	key := strings.Repeat("f", 64)
	actionKeysMode(t, bed.root, "write", "rendezvous")
	type answer struct {
		code int
		body map[string]any
	}
	first := make(chan answer, 1)
	inFlight := filepath.Join(bed.root, "rendezvous", key)
	// a's write, its key read and nothing found, waits before its admission
	// until b's write of the key has claimed its dispatch and is in flight
	fired := false
	a.g.beforeAdmit = func() {
		if fired {
			return
		}
		fired = true
		go func() {
			code, body, _ := pgActPost(t, servers[b], token, c, "won-b", key)
			first <- answer{code, body}
		}()
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if _, err := os.Stat(inFlight); err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Error("the other instance's write never reached its target")
				return
			}
		}
	}
	code, body, header := pgActPost(t, servers[a], token, c, "lost-a", key)
	if code != http.StatusConflict || body["error"] != refusalActionHeldElsewhere || body["code"] != codeActionHeldElsewhere || header.Get("Retry-After") != "10" {
		t.Fatalf("the write that lost its claim: %d %v", code, body)
	}
	if holder, turns, receipts := pgActSeries(t, bed, "lost-a"); holder != a.kind.fence || turns != 0 || receipts != 0 {
		t.Fatalf("the lost write's series: holder %s, %d turns, %d receipts", holder, turns, receipts)
	}

	started := b.g.started.Load()
	code, body, header = pgActPost(t, servers[b], token, c, "lost-a", key)
	if code != http.StatusConflict || len(body) != 2 || body["error"] != fmt.Sprintf(refusalHeldElsewhere, "lost-a") ||
		body["code"] != sessionHeldElsewhereCode || header.Get(instanceHeader) != a.kind.fence {
		t.Fatalf("the same request at the other instance: %d %v, Gateway-Instance %q", code, body, header.Get(instanceHeader))
	}
	if b.g.started.Load() != started {
		t.Fatal("the other instance ran a program")
	}
	if holder, turns, _ := pgActSeries(t, bed, "lost-a"); holder != a.kind.fence || turns != 0 {
		t.Fatalf("the series was taken from its live holder: %s, %d turns", holder, turns)
	}

	if err := os.WriteFile(filepath.Join(bed.root, "rendezvous", "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	won := <-first
	if won.code != http.StatusOK {
		t.Fatalf("the write that won its claim: %d %v", won.code, won.body)
	}
	code, again, _ := pgActPost(t, servers[a], token, c, "lost-a", key)
	if code != http.StatusOK || fmt.Sprint(again["receipt"]) != fmt.Sprint(won.body["receipt"]) {
		t.Fatalf("the holder did not answer from the first result: %d %v", code, again)
	}
	bed.end(t, a)
	code, again, _ = pgActPost(t, servers[b], token, c, "lost-a", key)
	if code != http.StatusOK || fmt.Sprint(again["receipt"]) != fmt.Sprint(won.body["receipt"]) {
		t.Fatalf("the other instance, the holder's row ended, did not answer from the first result: %d %v", code, again)
	}
	wantSent(t, bed.root, key, 1)
}

// A write refused after its admission (its program not installed:
// action-not-dispatched) is answered at another instance, in the same
// session, 409 session_held_elsewhere naming the holder while the holder's
// row is live; once its program is there it acts once at the holder, or at
// the other instance once the holder's row ended, which takes the series up
// at its next turn.
func TestAPostgresWriteRefusedAfterItsAdmissionActsOnceAtItsSessionsHolderOrAfterIt(t *testing.T) {
	for _, where := range []string{"at the holder", "after the holder"} {
		t.Run(where, func(t *testing.T) {
			bed := newPgActBed(t, nil)
			a, b := bed.instance(t), bed.instance(t)
			c := actionKeysPrepare(t, a.g, bed.root)
			key := strings.Repeat("4", 64)
			pgActLeftEmpty(t, bed, a, c, "refused", key)
			started := b.g.started.Load()
			if _, err := actionKeysAct(b.g, c, "refused", key); !pgActSessionHeld(err, "refused", a.kind.fence) {
				t.Fatalf("the other instance, the holder's row live: %v", err)
			}
			if b.g.started.Load() != started {
				t.Fatal("the other instance ran a program")
			}
			wantSent(t, bed.root, key, 0)
			at, want := a, a.kind.fence
			if where == "after the holder" {
				bed.end(t, a)
				at, want = b, b.kind.fence
			}
			out, err := actionKeysAct(at.g, c, "refused", key)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprint(out["receipt"].(map[string]any)["sessionId"]); got != "refused" {
				t.Fatalf("the action was minted into %s", got)
			}
			if again, err := actionKeysAct(at.g, c, "refused", key); err != nil || fmt.Sprint(again["receipt"]) != fmt.Sprint(out["receipt"]) {
				t.Fatalf("the retry: %v", err)
			}
			wantSent(t, bed.root, key, 1)
			holder, turns, receipts := pgActSeries(t, bed, "refused")
			if holder != want || receipts != 1 || (where == "after the holder") != (turns == 1) {
				t.Fatalf("the series: holder %s, %d turns, %d receipts", holder, turns, receipts)
			}
		})
	}
}

// An instance that ends after its write was sent, before its receipt,
// leaves its session's series empty: the same request in the same session
// is answered session_held_elsewhere at another instance while the holder's
// row is live, and once it ended is read back there, in that session taken
// up, and never sent again. The session then holds what a request finding
// a marker without its answer mints on either kind: the uncertain action
// receipt, then the read-back's receipt citing it (ADR-0086, decision 2;
// docs/design/action-reconciliation.md), both of the instance that took
// the session up.
func TestAKilledPostgresInstanceLeavesItsSessionToBeTakenUpAndItsKeyReadBack(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	key := strings.Repeat("5", 64)
	pgActCrashed(t, a, c, "crashed", key, "after-dispatch")
	wantSent(t, bed.root, key, 1)
	held := a.kind.fence
	if _, err := actionKeysAct(b.g, c, "crashed", key); !pgActSessionHeld(err, "crashed", held) {
		t.Fatalf("the other instance, the holder's row live: %v", err)
	}
	// the ended instance wrote nothing into the session, nor did the refusal
	if holder, turns, receipts := pgActSeries(t, bed, "crashed"); holder != held || turns != 0 || receipts != 0 {
		t.Fatalf("the series before it was taken up: holder %s, %d turns, %d receipts", holder, turns, receipts)
	}
	bed.end(t, a)
	reads := bed.reads()
	out, err := actionKeysAct(b.g, c, "crashed", key)
	if err != nil {
		t.Fatalf("the other instance, the holder's row ended: %v", err)
	}
	if bed.reads() == reads {
		t.Fatal("the key was not read back")
	}
	wantSent(t, bed.root, key, 1)
	action, _ := out["action"].(map[string]any)
	actionReceipt, _ := action["receipt"].(map[string]any)
	actionResult, _ := action["result"].(map[string]any)
	claims, _ := actionReceipt["action"].(map[string]any)
	delivery, _ := claims["delivery"].(map[string]any)
	if actionReceipt["sessionId"] != "crashed" || fmt.Sprint(actionReceipt["callIndex"]) != "0" || actionResult["outcome"] != "uncertain" ||
		delivery["outcome"] != "uncertain" || delivery["key"] != key {
		t.Fatalf("the action receipt is not the uncertain one at index 0: %v", action)
	}
	read, _ := out["reconciliation"].(map[string]any)
	readBack, _ := read["receipt"].(map[string]any)
	acquisition, _ := readBack["acquisition"].(map[string]any)
	member, _ := acquisition["reconciliation"].(map[string]any)
	cited, _ := member["action"].(map[string]any)
	if readBack["sessionId"] != "crashed" || fmt.Sprint(readBack["callIndex"]) != "1" ||
		member["key"] != key || cited["signature"] == nil || cited["signature"] != actionReceipt["signature"] {
		t.Fatalf("the read-back's receipt is not at index 1 citing the action: %v", readBack)
	}
	// one chain: the action receipt opens the session, and the read-back's
	// follows it
	if actionReceipt["prevSignature"] != nil || readBack["prevSignature"] != actionReceipt["signature"] {
		t.Fatalf("the session's receipts are not one chain: the action's prevSignature %v, the read-back's %v", actionReceipt["prevSignature"], readBack["prevSignature"])
	}
	if holder, turns, receipts := pgActSeries(t, bed, "crashed"); holder != b.kind.fence || turns != 1 || receipts != 2 {
		t.Fatalf("the series: holder %s, %d turns, %d receipts", holder, turns, receipts)
	}
}

// A series holding a receipt is no action's but its maker's in the run that
// made it: another instance refuses an action into it in the sentence of a
// session this engine did not mint, whether its holder's row is live or
// ended, and sends nothing.
func TestAPostgresSeriesHoldingAReceiptIsNotTakenUpByAnAction(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	if _, err := actionKeysAct(a.g, c, "kept", strings.Repeat("6", 64)); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("7", 64)
	for _, ended := range []bool{false, true} {
		if ended {
			bed.end(t, a)
		}
		var refused actRefusal
		if _, err := actionKeysAct(b.g, c, "kept", other); !errors.As(err, &refused) || refused.step != "session" || refused.reason != refusalActionNotMinted("kept") {
			t.Fatalf("the holder's row ended %v: %v", ended, err)
		}
	}
	wantSent(t, bed.root, other, 0)
	if holder, turns, receipts := pgActSeries(t, bed, "kept"); holder != a.kind.fence || turns != 0 || receipts != 1 {
		t.Fatalf("the series: holder %s, %d turns, %d receipts", holder, turns, receipts)
	}
}

// Two instances admit an action each into one empty series whose holder's
// row has ended, at once: one takes it up and acts, and the other is
// answered session_held_elsewhere naming it, and sends nothing.
func TestTwoPostgresInstancesTakeOneEmptySeriesUpOnce(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b, d := bed.instance(t), bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	pgActLeftEmpty(t, bed, a, c, "shared", strings.Repeat("8", 64))
	bed.end(t, a)
	// each waits before its admission until the other is there too
	arrived := map[*pgActInstance]chan struct{}{b: make(chan struct{}), d: make(chan struct{})}
	for in, peer := range map[*pgActInstance]*pgActInstance{b: d, d: b} {
		fired := false
		in.g.beforeAdmit = func() {
			if fired {
				return
			}
			fired = true
			close(arrived[in])
			select {
			case <-arrived[peer]:
			case <-time.After(20 * time.Second):
			}
		}
	}
	keys := map[*pgActInstance]string{b: strings.Repeat("9", 64), d: strings.Repeat("a", 64)}
	errs := map[*pgActInstance]chan error{b: make(chan error, 1), d: make(chan error, 1)}
	for _, in := range []*pgActInstance{b, d} {
		go func(in *pgActInstance) {
			_, err := actionKeysAct(in.g, c, "shared", keys[in])
			errs[in] <- err
		}(in)
	}
	got := map[*pgActInstance]error{b: <-errs[b], d: <-errs[d]}
	var winner, loser *pgActInstance
	switch {
	case got[b] == nil && got[d] != nil:
		winner, loser = b, d
	case got[d] == nil && got[b] != nil:
		winner, loser = d, b
	default:
		t.Fatalf("not one taker: %v, %v", got[b], got[d])
	}
	if !pgActSessionHeld(got[loser], "shared", winner.kind.fence) {
		t.Fatalf("the instance that did not take the series up: %v", got[loser])
	}
	wantSent(t, bed.root, keys[winner], 1)
	wantSent(t, bed.root, keys[loser], 0)
	if holder, turns, receipts := pgActSeries(t, bed, "shared"); holder != winner.kind.fence || turns != 1 || receipts != 1 {
		t.Fatalf("the series: holder %s, %d turns, %d receipts", holder, turns, receipts)
	}
}

// A write under a label refused after its admission leaves the label
// recorded, naming the minted session, and that session's series empty:
// the same request under the label resolves to the same session at another
// instance, answered session_held_elsewhere while the holder's row is live,
// and acts once there into that session once the row ended.
func TestAPostgresLabelledWriteRefusedAfterItsAdmissionResolvesToItsSessionElsewhere(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	a.g.labels, b.g.labels = pgLabels{k: a.kind}, pgLabels{k: b.kind}
	key := strings.Repeat("b", 64)
	restore := pgActUninstalled(bed, a)
	_, err := actionKeysAct(a.g, c, "labelled", key)
	restore()
	if !strings.Contains(keyRefusal(err), "action-not-dispatched") {
		t.Fatalf("the labelled write was not refused after its admission: %v", err)
	}
	minted, err := b.g.labels.labelSession("", "labelled")
	if err != nil || !mintedSessionPattern.MatchString(minted) {
		t.Fatalf("the label names %q: %v", minted, err)
	}
	if _, err := actionKeysAct(b.g, c, "labelled", key); !pgActSessionHeld(err, minted, a.kind.fence) {
		t.Fatalf("the other instance, the holder's row live: %v", err)
	}
	bed.end(t, a)
	out, err := actionKeysAct(b.g, c, "labelled", key)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(out["receipt"].(map[string]any)["sessionId"]); got != minted {
		t.Fatalf("the labelled write was minted into %s, not %s", got, minted)
	}
	wantSent(t, bed.root, key, 1)
	if holder, turns, receipts := pgActSeries(t, bed, minted); holder != b.kind.fence || turns != 1 || receipts != 1 {
		t.Fatalf("the series: holder %s, %d turns, %d receipts", holder, turns, receipts)
	}
}
