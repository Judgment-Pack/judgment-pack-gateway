package main

// --limit closed under citation (ADR-0048, amendment §3.6), the cases
// retain_limit_closure_test.go leaves: a chain the cut falls inside,
// deferred through every step; a whole cut deferred whose least --limit
// lies past limit+1; a citation by a reconciliation's action; a citer of
// another scope identifier, due and not; and two sessions that cite each
// other, inside the cut and across it.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// plantCite writes, as the next receipt of session citer, a receipt of
// citer's scope identifier signed under the test seed that cites receipt 0
// of session cited: through its action's cites where form is "cites" (the
// corpus's action receipt, moved), through its reconciliation's action
// where form is "reconciliation" (the corpus's read-back, moved).
func plantCite(t *testing.T, g *gatewayService, citer, cited, form string) {
	t.Helper()
	signatureOf := func(rel string) string {
		var r struct{ Signature string }
		if err := json.Unmarshal([]byte(readFile(t, filepath.Join(g.storeRoot, rel))), &r); err != nil || r.Signature == "" {
			t.Fatalf("%s: %v", rel, err)
		}
		return r.Signature
	}
	entries, err := os.ReadDir(filepath.Join(g.storeRoot, "receipts", citer))
	if err != nil {
		t.Fatal(err)
	}
	index := len(entries)
	first, err := parseJSON([]byte(readFile(t, filepath.Join(g.storeRoot, "receipts", citer, "0.json"))))
	if err != nil {
		t.Fatal(err)
	}
	scope, scoped := memberString(first.(*vObject), "scope")
	salt, salted := memberString(first.(*vObject), "scopeSalt")
	if !scoped {
		t.Fatalf("session %s is of no scope identifier", citer)
	}
	cite, err := parseJSON([]byte(`{"callIndex":0,"sessionId":"` + cited + `","signature":"` + signatureOf("receipts/"+cited+"/0.json") + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	var obj *vObject
	switch form {
	case "cites":
		v, err := parseJSON([]byte(readStoreVector(t, "v3-action-remote-transport-valid").Files["receipts/s2/1.json"]))
		if err != nil {
			t.Fatal(err)
		}
		obj = v.(*vObject)
		actionV, _ := obj.get("action")
		actionV.(*vObject).set("cites", vArray{cite})
	case "reconciliation":
		v, err := parseJSON([]byte(readStoreVector(t, "v3-readback-scope-same").Files["receipts/s6/2.json"]))
		if err != nil {
			t.Fatal(err)
		}
		obj = v.(*vObject)
		acquisitionV, _ := obj.get("acquisition")
		reconciliationV, _ := acquisitionV.(*vObject).get("reconciliation")
		reconciliationV.(*vObject).set("action", cite)
	default:
		t.Fatalf("no citation form %q", form)
	}
	obj.set("sessionId", vString(citer))
	obj.set("callIndex", vInt(index))
	obj.set("prevSignature", vString(signatureOf("receipts/"+citer+"/"+strconv.Itoa(index-1)+".json")))
	obj.set("authority", vString("gateway:test"))
	obj.set("keyId", vString(g.keyID))
	obj.set("scope", vString(scope))
	unsigned := newObject()
	for name, member := range obj.byName {
		if name != "signature" && name != "scopeSalt" {
			unsigned.set(name, member)
		}
	}
	if salted {
		unsigned.set("scopeSalt", vString(salt))
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(testSeed), append([]byte(receiptContext3), canon(unsigned)...))
	unsigned.set("signature", vString(hex.EncodeToString(sig)))
	writeStoreFile(t, g, "receipts/"+citer+"/"+strconv.Itoa(index)+".json", string(canon(unsigned)))
}

// citingStore is retainStore with each of sessions, acquired through the
// source its pair names ("a", of testScope, or "b", of otherScope), and
// sealed; each of cites, {citer, cited, form}, planted (plantCite); and an
// acknowledgment of each session of acked, the first the oldest, with a
// clock past the window of each.
func citingStore(t *testing.T, sessions [][2]string, acked []string, cites ...[3]string) (g *gatewayService, config, acks string, now time.Time) {
	t.Helper()
	var extra [][3]string
	for _, s := range sessions {
		extra = append(extra, [3]string{s[0], s[1], "q-" + s[0]})
	}
	g, config = retainStore(t, extra...)
	server := httptest.NewServer(g.handler())
	for _, s := range sessions {
		if code, out := post(t, server, "/seal", `{"session":"`+s[0]+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", s[0], code, out)
		}
	}
	server.Close()
	for _, c := range cites {
		plantCite(t, g, c[0], c[1], c[2])
	}
	var lines [][]byte
	var last time.Time
	for i, session := range acked {
		s := sealOf(t, g.regPath, g.publicKey, session)
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
		lines = append(lines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Duration(i+1)*time.Hour))))
	}
	return g, config, writeAcks(t, lines...), last.Add(31 * 24 * time.Hour)
}

// sortedEqual is whether a and b hold the same sessions, in any order.
func sortedEqual(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// chainStore: a1 and u2, of no citation, the oldest; then c1; c2 citing
// c1; c3 citing c2.
func chainStore(t *testing.T) (*gatewayService, string, string, time.Time) {
	return citingStore(t, [][2]string{{"u2", "a"}, {"c1", "a"}, {"c2", "a"}, {"c3", "a"}},
		[]string{"a1", "u2", "c1", "c2", "c3"}, [3]string{"c2", "c1", "cites"}, [3]string{"c3", "c2", "cites"})
}

// The cut falls between c2 and c3 of the chain c1 <- c2 <- c3: c3, left,
// defers c2, and c2, deferred, defers c1, which nothing the cut left cites
// directly; a1 and u2 go, exit 0, deferred=2. A run whose limit takes the
// three removes them, and so does --limit 0; what the runs removed is what
// one run with no limit removes.
func TestRetainLimitDefersAChainThroughEveryStep(t *testing.T) {
	g, config, acks, now := chainStore(t)
	code, stdout, stderr := runRetain(config, acks, now, "--limit", "4")
	union := removedSessions(stdout)
	if code != 0 || !sortedEqual(union, []string{"a1", "u2"}) || !strings.HasSuffix(lastSaid(stderr), "limit=4 due=1 deferred=2 group=0 read=whole unsettled=0 overdue=0 cleared=0") ||
		!strings.Contains(stderr, "retain: 2 session(s) --limit 4 took are cited by a session past retention it left, directly or through another; they are left with it for a later run\n") {
		t.Fatalf("the first run, --limit 4: %d %q %q", code, stdout, stderr)
	}
	for _, session := range []string{"c1", "c2", "c3"} {
		if hold := fsRetentionHoldOf(t, g, session); !hold.held {
			t.Fatalf("the first run removed %s", session)
		}
	}
	code, stdout, stderr = runRetain(config, acks, now, "--limit", "3")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"c1", "c2", "c3"}) || !strings.HasSuffix(lastSaid(stderr), "limit=3 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("a run of --limit 3 on the chain: %d %q %q", code, stdout, stderr)
	}
	union = append(union, removedSessions(stdout)...)

	_, zeroConfig, zeroAcks, zeroNow := chainStore(t)
	if code, stdout, stderr = runRetain(zeroConfig, zeroAcks, zeroNow, "--limit", "4"); code != 0 || !sortedEqual(removedSessions(stdout), []string{"a1", "u2"}) {
		t.Fatalf("the first run, --limit 4, again: %d %q %q", code, stdout, stderr)
	}
	if code, stdout, stderr = runRetain(zeroConfig, zeroAcks, zeroNow, "--limit", "0"); code != 0 || !sortedEqual(removedSessions(stdout), []string{"c1", "c2", "c3"}) ||
		!strings.HasSuffix(lastSaid(stderr), "limit=0 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("--limit 0 on the chain: %d %q %q", code, stdout, stderr)
	}

	_, wholeConfig, wholeAcks, wholeNow := chainStore(t)
	code, stdout, stderr = runRetain(wholeConfig, wholeAcks, wholeNow)
	if unlimited := removedSessions(stdout); code != 0 || !sortedEqual(union, unlimited) || !sortedEqual(unlimited, []string{"a1", "u2", "c1", "c2", "c3"}) {
		t.Fatalf("the limited runs removed %v, one run with no limit %d %q %q", union, code, stdout, stderr)
	}
}

// d1 <- d2 <- d3 <- d4, the oldest, and a1 after them: --limit 1 takes
// d1, which d2 cites, so removes nothing and exits 4 naming --limit 4,
// the least whose cut keeps a session; --limit 3 still does; --limit 4
// removes the chain and leaves a1.
func TestRetainLimitNamesTheLeastLimitPastTheNext(t *testing.T) {
	g, config, acks, now := citingStore(t, [][2]string{{"d1", "a"}, {"d2", "a"}, {"d3", "a"}, {"d4", "a"}},
		[]string{"d1", "d2", "d3", "d4", "a1"}, [3]string{"d2", "d1", "cites"}, [3]string{"d3", "d2", "cites"}, [3]string{"d4", "d3", "cites"})
	tree, registry := retainTree(t, g)
	for _, limit := range []string{"1", "3"} {
		code, stdout, stderr := runRetain(config, acks, now, "--limit", limit)
		due := map[string]string{"1": "4", "3": "2"}[limit]
		if code != retainExitKept || stdout != "" || !strings.HasSuffix(lastSaid(stderr), "limit="+limit+" due="+due+" deferred="+limit+" group=4 read=whole unsettled=0 overdue=0 cleared=0") ||
			!strings.Contains(stderr, "retain: --limit "+limit+" is smaller than every group of sessions past retention that cite one another: each session it took is cited by one it left, directly or through another; --limit 4 takes the first group, or --limit 0 every session; nothing was removed\n") {
			t.Fatalf("a run of --limit %s on the chain: %d %q %q", limit, code, stdout, stderr)
		}
		requireRetainUnchanged(t, g, tree, registry)
	}
	code, stdout, stderr := runRetain(config, acks, now, "--limit", "4")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"d1", "d2", "d3", "d4"}) || !strings.HasSuffix(lastSaid(stderr), "limit=4 due=1 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the run of the --limit named: %d %q %q", code, stdout, stderr)
	}
	if hold := fsRetentionHoldOf(t, g, "a1"); !hold.held {
		t.Fatal("the run of --limit 4 removed a1")
	}
}

// A read-back's reconciliation names an action receipt as cites do: r2's,
// naming receipt 0 of r1, defers r1 when the cut falls between the two,
// and --limit 0 then removes the pair.
func TestRetainLimitDefersASessionAReconciliationCites(t *testing.T) {
	g, config, acks, now := citingStore(t, [][2]string{{"r1", "a"}, {"r2", "a"}}, []string{"a1", "r1", "r2"}, [3]string{"r2", "r1", "reconciliation"})
	if hold := fsRetentionHoldOf(t, g, "r2"); hold.why != "" || hold.scope != testScope {
		t.Fatalf("the planted read-back leaves r2 %+v", hold)
	}
	code, stdout, stderr := runRetain(config, acks, now, "--limit", "2")
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"a1"}) || !strings.HasSuffix(lastSaid(stderr), "limit=2 due=1 deferred=1 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the first run, --limit 2: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = runRetain(config, acks, now, "--limit", "0")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"r1", "r2"}) || !strings.HasSuffix(lastSaid(stderr), "limit=0 due=0 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("--limit 0 on the pair: %d %q %q", code, stdout, stderr)
	}
}

// y1, of otherScope, cites x1, of testScope, and both are past retention:
// the cut between them defers x1 as a citer of its own scope would. Under
// --scope testScope, y1 is kept, not due, and its citation refuses the
// whole call by today's sentence.
func TestRetainLimitDefersForACiterOfAnotherScope(t *testing.T) {
	store := func() (*gatewayService, string, string, time.Time) {
		return citingStore(t, [][2]string{{"x1", "a"}, {"y1", "b"}}, []string{"a1", "x1", "y1"}, [3]string{"y1", "x1", "cites"})
	}
	g, config, acks, now := store()
	if hold := fsRetentionHoldOf(t, g, "y1"); hold.why != "" || hold.scope != otherScope {
		t.Fatalf("the planted citation leaves y1 %+v", hold)
	}
	code, stdout, stderr := runRetain(config, acks, now, "--limit", "2")
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"a1"}) || !strings.HasSuffix(lastSaid(stderr), "limit=2 due=1 deferred=1 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the first run, --limit 2: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = runRetain(config, acks, now, "--limit", "0")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"x1", "y1"}) {
		t.Fatalf("--limit 0 on the pair: %d %q %q", code, stdout, stderr)
	}

	g, config, acks, now = store()
	tree, registry := retainTree(t, g)
	code, stdout, stderr = runRetain(config, acks, now, "--scope", testScope, "--limit", "2")
	if code != retainExitRefused || stdout != "" || strings.Contains(stderr, "summary") ||
		!strings.Contains(stderr, "retain: receipt y1/1 cites receipt x1/0, of session x1, which the call would remove; its citation would no longer resolve\n") ||
		lastSaid(strings.TrimSuffix(stderr, retainUnlockedLine())) != "retain: nothing was removed" {
		t.Fatalf("a citer kept by --scope: %d %q %q", code, stdout, stderr)
	}
	requireRetainUnchanged(t, g, tree, registry)
}

// e1 and e2 cite each other, u2 after them: --limit 2 takes a1 and e1,
// and e2, left, defers e1; the next run of --limit 2 takes the pair whole,
// cited by nothing it leaves, and removes it.
func TestRetainLimitTakesACycleWholeOrDefersIt(t *testing.T) {
	g, config, acks, now := citingStore(t, [][2]string{{"e1", "a"}, {"e2", "a"}, {"u2", "a"}},
		[]string{"a1", "e1", "e2", "u2"}, [3]string{"e1", "e2", "cites"}, [3]string{"e2", "e1", "cites"})
	code, stdout, stderr := runRetain(config, acks, now, "--limit", "2")
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"a1"}) || !strings.HasSuffix(lastSaid(stderr), "limit=2 due=2 deferred=1 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the cut across the cycle: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = runRetain(config, acks, now, "--limit", "2")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"e1", "e2"}) || !strings.HasSuffix(lastSaid(stderr), "limit=2 due=1 deferred=0 group=0 read=whole unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the cut around the cycle: %d %q %q", code, stdout, stderr)
	}
	if hold := fsRetentionHoldOf(t, g, "u2"); !hold.held {
		t.Fatal("the cut around the cycle removed u2")
	}
}
