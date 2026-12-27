package main

// --limit closed under citation (ADR-0048, amendment §3.6): a session the
// limit's cut takes that a session past retention it leaves cites is
// deferred with its citer, never refused for it; a citer not past
// retention refuses the whole call as before; a cut every session of which
// is deferred removes nothing and exits 4 naming the least --limit that
// takes one; and --limit 0 is the run with no limit.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// plantCitation writes, as receipt index of session citer, an action
// receipt of testScope signed under the test seed whose action cites
// receipt 0 of session cited: the corpus's action receipt, moved.
func plantCitation(t *testing.T, g *gatewayService, citer string, index int, cited string) {
	t.Helper()
	signatureOf := func(rel string) string {
		var r struct{ Signature string }
		if err := json.Unmarshal([]byte(readFile(t, filepath.Join(g.storeRoot, rel))), &r); err != nil || r.Signature == "" {
			t.Fatalf("%s: %v", rel, err)
		}
		return r.Signature
	}
	v, err := parseJSON([]byte(readStoreVector(t, "v3-action-remote-transport-valid").Files["receipts/s2/1.json"]))
	if err != nil {
		t.Fatal(err)
	}
	obj := v.(*vObject)
	actionV, _ := obj.get("action")
	action := actionV.(*vObject)
	cites, err := parseJSON([]byte(`[{"callIndex":0,"sessionId":"` + cited + `","signature":"` + signatureOf("receipts/"+cited+"/0.json") + `"}]`))
	if err != nil {
		t.Fatal(err)
	}
	action.set("cites", cites)
	obj.set("sessionId", vString(citer))
	obj.set("callIndex", vInt(index))
	obj.set("prevSignature", vString(signatureOf("receipts/"+citer+"/"+strconv.Itoa(index-1)+".json")))
	obj.set("authority", vString("gateway:test"))
	obj.set("keyId", vString(g.keyID))
	obj.set("scope", vString(testScope))
	unsigned := newObject()
	for name, member := range obj.byName {
		if name != "signature" {
			unsigned.set(name, member)
		}
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(testSeed), append([]byte(receiptContext3), canon(unsigned)...))
	unsigned.set("signature", vString(hex.EncodeToString(sig)))
	writeStoreFile(t, g, "receipts/"+citer+"/"+strconv.Itoa(index)+".json", string(canon(unsigned)))
}

// closureStore is retainStore with a3, a sealed session of testScope,
// besides a1 and a2, sealed too, and a3 holding a receipt citing a2; the
// acknowledgments of the three, a1 the oldest and a3 the latest, and a
// clock past the window of each.
func closureStore(t *testing.T) (g *gatewayService, config, acks string, now time.Time) {
	t.Helper()
	g, config = retainStore(t, [3]string{"a3", "a", "third"})
	server := httptest.NewServer(g.handler())
	for _, session := range []string{"a2", "a3"} {
		if code, out := post(t, server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, out)
		}
	}
	server.Close()
	plantCitation(t, g, "a3", 1, "a2")
	var lines [][]byte
	var last time.Time
	for i, session := range []string{"a1", "a2", "a3"} {
		s := sealOf(t, g.regPath, g.publicKey, session)
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
		lines = append(lines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Duration(i+1)*time.Hour))))
	}
	return g, config, writeAcks(t, lines...), last.Add(31 * 24 * time.Hour)
}

// The cut falls between a2, cited, and a3, its citer, both past
// retention: the run removes a1 and defers a2, exit 0, counted; a run of
// --limit 1 after it takes a2 alone, which a3 cites, so removes nothing
// and exits 4 naming --limit 2; --limit 0 then removes the pair; and what
// the runs removed is what one run with no limit removes from a store made
// alike, which --limit 0 removes too.
func TestRetainLimitDefersACitedSessionWithItsCiter(t *testing.T) {
	g, config, acks, now := closureStore(t)
	if hold := fsRetentionHoldOf(t, g, "a3"); hold.why != "" || hold.scope != testScope {
		t.Fatalf("the planted citation leaves a3 %+v", hold)
	}
	code, stdout, stderr := runRetain(config, acks, now, "--limit", "2")
	if got := removedSessions(stdout); code != 0 || !slices.Equal(got, []string{"a1"}) ||
		!strings.HasSuffix(lastSaid(stderr), "limit=2 due=1 deferred=1 group=0 read=whole unsettled=0 overdue=0 cleared=0") || !retainSummaryForm.MatchString(lastSaid(stderr)) ||
		!strings.Contains(stderr, "retain: 1 session(s) --limit 2 took are cited by a session past retention it left, directly or through another; they are left with it for a later run\n") {
		t.Fatalf("the first run, --limit 2: %d %q %q", code, stdout, stderr)
	}
	union := removedSessions(stdout)

	code, stdout, stderr = runRetain(config, acks, now, "--limit", "1")
	if code != retainExitKept || stdout != "" || !strings.HasSuffix(lastSaid(stderr), "removed=0 receipts=0 payloads=0 kept=2 unacknowledged=2 window=0 scope=0 empty=0 operator=0 limit=1 due=1 deferred=1 group=2 read=whole unsettled=0 overdue=0 cleared=0") ||
		!strings.Contains(stderr, "retain: --limit 1 is smaller than every group of sessions past retention that cite one another: each session it took is cited by one it left, directly or through another; --limit 2 takes the first group, or --limit 0 every session; nothing was removed\n") {
		t.Fatalf("a run of --limit 1 on the pair: %d %q %q", code, stdout, stderr)
	}
	for _, session := range []string{"a2", "a3"} {
		if hold := fsRetentionHoldOf(t, g, session); !hold.held {
			t.Fatalf("a run that removed nothing removed %s", session)
		}
	}

	code, stdout, stderr = runRetain(config, acks, now, "--limit", "0")
	if code != 0 || !strings.HasSuffix(lastSaid(stderr), "limit=0 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("--limit 0 on the pair: %d %q %q", code, stdout, stderr)
	}
	union = append(union, removedSessions(stdout)...)

	_, wholeConfig, wholeAcks, wholeNow := closureStore(t)
	code, stdout, stderr = runRetain(wholeConfig, wholeAcks, wholeNow)
	unlimited := removedSessions(stdout)
	if code != 0 || !strings.HasSuffix(lastSaid(stderr), "limit=1000 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("a run with no --limit: %d %q %q", code, stdout, stderr)
	}
	_, zeroConfig, zeroAcks, zeroNow := closureStore(t)
	code, stdout, stderr = runRetain(zeroConfig, zeroAcks, zeroNow, "--limit", "0")
	zero := removedSessions(stdout)
	if code != 0 || !strings.HasSuffix(lastSaid(stderr), "limit=0 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("a first run of --limit 0: %d %q %q", code, stdout, stderr)
	}
	for _, removed := range [][]string{union, unlimited, zero} {
		slices.Sort(removed)
	}
	if !slices.Equal(union, unlimited) || !slices.Equal(zero, unlimited) || !slices.Equal(unlimited, []string{"a1", "a2", "a3"}) {
		t.Fatalf("the limited runs removed %v, --limit 0 %v, one run with no limit %v", union, zero, unlimited)
	}
}

// A receipt of a session not past retention that cites a session the
// limit's cut took refuses the whole call, by today's sentence, though a
// session past retention the cut left cites it too and would defer it:
// only a citer due in the same call defers, and the store is as it was.
func TestRetainLimitRefusesACitationFromASessionNotDue(t *testing.T) {
	g, config, acks, now := closureStore(t)
	action := readStoreVector(t, "v3-action-remote-transport-valid").Files["receipts/s2/1.json"]
	planted := strings.Replace(action, `"sessionId":"s2","signature"`, `"sessionId":"a2","signature"`, 1)
	writeStoreFile(t, g, "receipts/c/1.json", strings.ReplaceAll(planted, vectorKeyID(t, action), g.keyID))
	tree, registry := retainTree(t, g)
	code, stdout, stderr := runRetain(config, acks, now, "--limit", "2")
	if code != retainExitRefused || stdout != "" || strings.Contains(stderr, "summary") ||
		!strings.Contains(stderr, "retain: receipt c/1 cites receipt a2/0, of session a2, which the call would remove; its citation would no longer resolve\n") ||
		lastSaid(strings.TrimSuffix(stderr, retainUnlockedLine())) != "retain: nothing was removed" {
		t.Fatalf("a citer not due: %d %q %q", code, stdout, stderr)
	}
	requireRetainUnchanged(t, g, tree, registry)
}

// fsRetentionHoldOf is what the store holds of session, read as retain
// reads it.
func fsRetentionHoldOf(t *testing.T, g *gatewayService, session string) retentionHold {
	t.Helper()
	walk := walkRegistry([]byte(readFile(t, g.regPath)), g.publicKey)
	records, _, err := readRecords(g.storeRoot, walk.keys)
	if err != nil {
		t.Fatal(err)
	}
	all, err := readStoreReceipts(g.storeRoot, "gateway:test", walk.keys, &retention{removals: records.artifacts, sessions: records.sessions})
	if err != nil {
		t.Fatal(err)
	}
	var held []*storedReceipt
	for _, s := range all {
		if s.sessionID == session {
			held = append(held, s)
		}
	}
	sessions, err := listSessions(g.storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	return fsRetentionHold(slices.Contains(sessions, session), held)
}
