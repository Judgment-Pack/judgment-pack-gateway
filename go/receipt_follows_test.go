package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	goparser "go/parser"
	gotoken "go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// followsService is a service over the in-memory kind, which holds a
// receipt's write to follow the series' last entry as the PostgreSQL kind
// does, with its control lines kept for the test to read.
func followsService(t *testing.T) (*gatewayService, *memoryKind, *httptest.Server) {
	t.Helper()
	t.Setenv(envSourceHelper, "1")
	memory := newMemoryKind(nil)
	service, err := newGatewayServiceOn(memory, testSeed, "gateway:test",
		map[string]sourceSpec{"screening": {argv: []string{os.Args[0]}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	reports := newDiagnosticStream(func() io.Writer { return io.Discard })
	reports.once.Do(func() {})
	service.reports = reports
	service.answerCodes = true
	server := httptest.NewServer(service.handler())
	t.Cleanup(server.Close)
	return service, memory, server
}

// followsAcquire posts an acquisition into session and answers the id its
// receipt names.
func followsAcquire(t *testing.T, server *httptest.Server, session string) string {
	t.Helper()
	code, got := post(t, server, "/acquire", `{"session":"`+session+`","source":"screening","arguments":{"q":"acme"}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire into %s: %d %v", session, code, got)
	}
	receipt, _ := got["receipt"].(map[string]any)
	id, _ := receipt["sessionId"].(string)
	if id == "" {
		t.Fatalf("acquire into %s: no session id: %v", session, got)
	}
	return id
}

// entriesOf is the names of the entries the in-memory kind holds in series.
func entriesOf(memory *memoryKind, series string) []string {
	memory.mu.Lock()
	defer memory.mu.Unlock()
	return memoryNames(memory.series[series])
}

// controlLines is the control lines the service queued.
func controlLines(g *gatewayService) []string {
	g.reports.mu.Lock()
	defer g.reports.mu.Unlock()
	return slices.Clone(g.reports.control)
}

// A store that lost the last receipt of a session while the instance holds
// it (#740): the next receipt's write is refused, nothing is written, and
// the session stops at this instance. The call that met it, whose source
// ran, is answered as a failed receipt write is, request_refused, which
// the MCP front does not send again; the next call is refused
// session_left_open before its source runs, a seal is refused and appends
// nothing, and the diagnostics say so once. Another session goes on.
func TestAReceiptThatDoesNotFollowTheStoreStopsItsSession(t *testing.T) {
	service, memory, server := followsService(t)
	id := followsAcquire(t, server, "gone-1")
	followsAcquire(t, server, "gone-1")
	// the store goes back: its last receipt in the session is gone
	memory.mu.Lock()
	delete(memory.series[id], "1")
	memory.mu.Unlock()
	registry := string(memory.log)
	want := fmt.Sprintf(refusalWentBack, id)
	refused := func(name, path, body string) {
		t.Helper()
		code, got := post(t, server, path, body)
		if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != want {
			t.Fatalf("%s: %d %v", name, code, got)
		}
		if names := entriesOf(memory, id); !slices.Equal(names, []string{"0"}) {
			t.Fatalf("%s: the session holds %v", name, names)
		}
		if string(memory.log) != registry {
			t.Fatalf("%s: the registry changed", name)
		}
	}
	started := service.started.Load()
	code, got := post(t, server, "/acquire", `{"session":"gone-1","source":"screening","arguments":{"q":"next"}}`)
	if code != http.StatusBadRequest || got["code"] != codeRequestRefused || !strings.Contains(fmt.Sprint(got["error"]), "does not follow") {
		t.Fatalf("the call that meets the store gone back: %d %v", code, got)
	}
	if resendRefusal(code, []byte(`{"code":"`+fmt.Sprint(got["code"])+`"}`)) {
		t.Fatal("the MCP front would send the call that met the gap again, its source having run")
	}
	if names := entriesOf(memory, id); !slices.Equal(names, []string{"0"}) || string(memory.log) != registry {
		t.Fatalf("the call that meets the store gone back: the session holds %v", names)
	}
	if service.started.Load() != started+1 {
		t.Fatal("the call that met the refusal did not run its source")
	}
	refused("a call after it", "/acquire", `{"session":"gone-1","source":"screening","arguments":{"q":"again"}}`)
	if service.started.Load() != started+1 {
		t.Fatal("a source ran in a session stopped at this instance")
	}
	refused("a seal of it", "/seal", `{"session":"gone-1"}`)
	said := 0
	for _, line := range controlLines(service) {
		if strings.Contains(line, "session "+id+" stops at this instance") {
			said++
		}
	}
	if said != 1 {
		t.Fatalf("the stop was said %d times: %v", said, controlLines(service))
	}
	// another session goes on, and the drain does not wait for the stopped one
	other := followsAcquire(t, server, "fresh-1")
	if names := entriesOf(memory, other); !slices.Equal(names, []string{"0"}) {
		t.Fatalf("the other session holds %v", names)
	}
	service.mu.Lock()
	open := service.openSessionsLocked()
	service.mu.Unlock()
	if open != 1 {
		t.Fatalf("%d sessions counted open for a drain", open)
	}
}

// The store holding more of a session than the instance knows: a receipt
// written behind its back at the index after the next refuses the next
// write as not following and stops the session; one at the next index itself is refused
// by the write's create-once as before (faultTaken), and the session is
// not stopped by it.
func TestAReceiptPastARowWrittenBehindTheInstanceIsRefused(t *testing.T) {
	service, memory, server := followsService(t)
	id := followsAcquire(t, server, "more-1")
	followsAcquire(t, server, "more-1")
	memory.mu.Lock()
	memory.series[id]["3"] = []byte("{}\n")
	memory.mu.Unlock()
	code, got := post(t, server, "/acquire", `{"session":"more-1","source":"screening","arguments":{"q":"next"}}`)
	if code != http.StatusBadRequest || got["code"] != codeRequestRefused || !strings.Contains(fmt.Sprint(got["error"]), "does not follow") {
		t.Fatalf("a write before a row written behind the instance: %d %v", code, got)
	}
	if names := entriesOf(memory, id); !slices.Equal(names, []string{"0", "1", "3"}) {
		t.Fatalf("the session holds %v", names)
	}
	code, got = post(t, server, "/acquire", `{"session":"more-1","source":"screening","arguments":{"q":"again"}}`)
	if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != fmt.Sprintf(refusalWentBack, id) {
		t.Fatalf("a call after it: %d %v", code, got)
	}

	taken := followsAcquire(t, server, "taken-1")
	memory.mu.Lock()
	memory.series[taken]["1"] = []byte("{}\n")
	memory.mu.Unlock()
	for i := range 2 {
		started := service.started.Load()
		code, got := post(t, server, "/acquire", `{"session":"taken-1","source":"screening","arguments":{"q":"next"}}`)
		if code != http.StatusBadRequest || got["code"] == sessionLeftOpenCode || !strings.Contains(fmt.Sprint(got["error"]), "is taken") {
			t.Fatalf("a write at an index taken behind the instance (%d): %d %v", i, code, got)
		}
		if service.started.Load() != started+1 {
			t.Fatalf("a write at an index taken (%d): the source did not run, as it does where the session is not stopped", i)
		}
	}
	service.mu.Lock()
	stopped := service.sessions[taken].wentBack
	service.mu.Unlock()
	if stopped {
		t.Fatal("a write refused as taken stopped the session")
	}
}

// entryFollows: the entry before carries the head the entry chains from,
// and none is after it; nothing is looked up before the first.
func TestAnEntryFollowsTheLastOneItsSeriesHolds(t *testing.T) {
	prev := []byte(`{"callIndex":1,"signature":"aa"}` + "\n")
	for _, tc := range []struct {
		name      string
		index     int64
		prev      []byte
		prevThere bool
		nextThere bool
		head      string
		want      bool
	}{
		{"the first", 0, nil, false, false, "", true},
		{"the first before another", 0, nil, false, true, "", false},
		{"the next", 2, prev, true, false, "aa", true},
		{"the next, its previous of another signature", 2, prev, true, false, "bb", false},
		{"the next, its previous gone", 2, nil, false, false, "aa", false},
		{"before a row after it", 2, prev, true, true, "aa", false},
		{"its previous not a receipt", 2, []byte("next\n"), true, false, "aa", false},
	} {
		if got := entryFollows(tc.index, tc.prev, tc.prevThere, tc.nextThere, tc.head); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// A renewal that reads its row's renewed earlier than one the database
// acknowledged stops the instance, with storage.handOver off as on: the
// take-ups stop, the kind writes no receipt, and keep reports it as it
// reports a lost lease. A renewal that did not find it goes on.
func TestARenewalThatFindsTheDatabaseWentBackStopsTheInstance(t *testing.T) {
	kind := &pgKind{handOver: false, takeups: &takeupGuard{}, wentBack: &atomic.Bool{}}
	l := &pgStartLease{kind: kind, holder: "instance-x", period: pgStartLeasePeriod, every: pgStartLeaseRenewal}
	if err := l.renewedBack(l.acknowledged(time.Now(), 0, 1_000)); err != nil || l.loss(err) != nil {
		t.Fatalf("the first renewal: %v", err)
	}
	if err := l.renewedBack(l.acknowledged(time.Now(), 1_000, 2_000)); err != nil || l.loss(err) != nil {
		t.Fatalf("a renewal reading the renewed it acknowledged: %v", err)
	}
	if kind.wentBack.Load() || kind.takeups.stopped() != "" {
		t.Fatal("a renewal that went on stopped the instance")
	}
	err := l.renewedBack(l.acknowledged(time.Now(), 1_999, 3_000))
	if !errors.Is(err, errDatabaseWentBack) || !strings.Contains(err.Error(), "instance-x") {
		t.Fatalf("a renewal reading an earlier renewed: %v", err)
	}
	if loss := l.loss(err); !errors.Is(loss, errDatabaseWentBack) {
		t.Fatalf("keep reports %v", loss)
	}
	if !kind.wentBack.Load() || kind.takeups.stopped() != takeupLeaseWentBack {
		t.Fatalf("the kind: wentBack %v, take-ups %q", kind.wentBack.Load(), kind.takeups.stopped())
	}
	// a renewal that failed with the lease left goes on; one lost stops
	if l.loss(errors.New("a renewal's statement failed")) != nil {
		t.Fatal("a failed renewal with the lease left stopped the instance")
	}
	if !errors.Is(l.loss(errStartLeaseLost), errStartLeaseLost) {
		t.Fatal("a lost lease did not stop the instance")
	}
}

// notFollowingReceipts is a store's receipts that, while armed, refuse a
// chained entry as one that does not follow the series' last entry, as the
// PostgreSQL kind does after the store went back: the filesystem kind /act
// runs on never refuses so.
type notFollowingReceipts struct {
	indexedSpace
	armed *atomic.Bool
}

func (r notFollowingReceipts) createIndexed(series string, index int64, data []byte, held heldNames) error {
	if held.chained && r.armed.Load() {
		return storeFailure(faultNotFollowing, "create", fmt.Errorf("test: %s/%d does not follow the last entry the series holds", series, index))
	}
	return r.indexedSpace.createIndexed(series, index, data, held)
}

// An action's receipt is written as an acquisition's is (writeReceipt):
// one that does not follow the store is answered as a failed receipt write,
// request_refused, and stops the session at this instance, so the next
// action into it runs no executor and is refused session_left_open, and a
// seal of it is refused and appends nothing (#740).
func TestAnActionReceiptThatDoesNotFollowTheStoreStopsItsSession(t *testing.T) {
	service, server := testService(t)
	service.answerCodes = true
	env, _ := goodEnvelope()
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	service.sources["boards/write"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, tools: []string{"comment"}, shape: "mcp", endpoint: "h"}
	service.decisionRecords = t.TempDir()
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	service.identity = &id
	token := issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
	code, first := authed(t, server, "/acquire", `{"session":"act-w","source":"screening","arguments":{"q":"example"}}`, token)
	if code != http.StatusOK {
		t.Fatalf("acquire: %d %v", code, first)
	}
	signature := first["receipt"].(map[string]any)["signature"].(string)
	line := `{"kind":"evaluation","cites":[{"sessionId":"act-w","callIndex":0,"signature":"` + signature + `"}]}`
	if err := os.WriteFile(filepath.Join(service.decisionRecords, "evaluations.jsonl"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"session":"act-w","platform":"boards","tool":"comment","arguments":{"text":"approved"},` +
		`"decision":{"recordDigest":"sha256:` + hexOf([]byte(line)) + `","packDigest":"sha256:` + strings.Repeat("b", 64) + `"},` +
		`"cites":[{"sessionId":"act-w","callIndex":0,"signature":"` + signature + `"}]}`
	armed := &atomic.Bool{}
	armed.Store(true)
	service.store.receipts = notFollowingReceipts{indexedSpace: service.store.receipts, armed: armed}
	started := service.started.Load()
	code, got := authed(t, server, "/act", body, token)
	if code != http.StatusBadRequest || got["code"] != codeRequestRefused || !strings.Contains(fmt.Sprint(got["error"]), "does not follow") {
		t.Fatalf("the action that meets the store gone back: %d %v", code, got)
	}
	if service.started.Load() != started+1 {
		t.Fatal("the action that met the refusal did not run its executor")
	}
	service.mu.Lock()
	state := service.sessions["act-w"]
	stopped, failed := state.wentBack, state.stampFailed
	service.mu.Unlock()
	if !stopped || !failed {
		t.Fatalf("the session: wentBack %v, stampFailed %v", stopped, failed)
	}
	// the store would take a receipt now: the session is stopped all the same
	armed.Store(false)
	registry, err := os.ReadFile(service.registry.path)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(refusalWentBack, "act-w")
	for _, call := range []struct{ name, path, body string }{
		{"an action after it", "/act", body},
		{"an acquisition after it", "/acquire", `{"session":"act-w","source":"screening","arguments":{"q":"again"}}`},
		{"a seal of it", "/seal", `{"session":"act-w"}`},
	} {
		code, got := authed(t, server, call.path, call.body, token)
		if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != want {
			t.Fatalf("%s: %d %v", call.name, code, got)
		}
	}
	if service.started.Load() != started+1 {
		t.Fatal("a source or an executor ran in a session stopped at this instance")
	}
	if after, _ := os.ReadFile(service.registry.path); !bytes.Equal(after, registry) {
		t.Fatal("the registry changed")
	}
}

// Once the kind found the database went back (#740), nothing is admitted:
// a call into a session the instance holds, and one into a new session,
// are refused before their source runs, 503 instance_stopping with
// Retry-After, and no series is made for the new one; an action likewise;
// a seal is refused and signs nothing; and the hand-over writer writes no
// record. None of these answers is one the MCP front sends again.
func TestAnInstanceWhoseDatabaseWentBackAdmitsSealsAndHandsOverNothing(t *testing.T) {
	service, memory, server := followsService(t)
	held := followsAcquire(t, server, "held-1")
	memory.wentBack.Store(true)
	registry := string(memory.log)
	memory.mu.Lock()
	series := len(memory.series)
	memory.mu.Unlock()
	started := service.started.Load()
	want := gateStopped{retryAfter: retryAfterOf(pgStartLeaseRenewal)}.Error()
	for _, call := range []struct{ name, path, body string }{
		{"a call into the session it holds", "/acquire", `{"session":"held-1","source":"screening","arguments":{"q":"next"}}`},
		{"a call into a new session", "/acquire", `{"session":"new-1","source":"screening","arguments":{"q":"next"}}`},
		{"a seal", "/seal", `{"session":"held-1"}`},
	} {
		resp, err := http.Post(server.URL+call.path, "application/json", strings.NewReader(call.body))
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || signerCode(answer) != codeInstanceStopping || resp.Header.Get("Retry-After") != fmt.Sprint(retryAfterOf(pgStartLeaseRenewal)) || !strings.Contains(string(answer), want) {
			t.Fatalf("%s: %d %q %s", call.name, resp.StatusCode, resp.Header.Get("Retry-After"), answer)
		}
		if resendRefusal(resp.StatusCode, answer) {
			t.Fatalf("%s: the MCP front would send it again", call.name)
		}
	}
	if service.started.Load() != started {
		t.Fatal("a source ran after the database was found gone back")
	}
	memory.mu.Lock()
	made := len(memory.series)
	memory.mu.Unlock()
	if made != series || !slices.Equal(entriesOf(memory, held), []string{"0"}) || string(memory.log) != registry {
		t.Fatalf("the store changed: %d series, %v", made, entriesOf(memory, held))
	}
	service.mu.Lock()
	_, opened := service.sessions["new-1"]
	service.mu.Unlock()
	if opened {
		t.Fatal("the refused call opened its session")
	}
	if err := service.admitAction("act-1", ""); !errors.As(err, new(unavailable)) {
		t.Fatalf("an action: %v", err)
	}
	var said strings.Builder
	handed, open := service.handOverSessions("instance-x", time.Now().Add(time.Minute), nowStamp, &said)
	if handed != 0 || open != 1 || string(memory.log) != registry || !strings.Contains(said.String(), "no hand-over record is written") {
		t.Fatalf("the hand-over: %d of %d, %q", handed, open, said.String())
	}
}

// A database found gone back between a call's admission and its receipt's
// write: the source ran, the receipt is refused as one that does not
// follow, request_refused, and the new session's series is not made, so
// no empty session is left in the store.
func TestADatabaseFoundGoneBackDuringACallLeavesNoSessionMade(t *testing.T) {
	service, memory, server := followsService(t)
	service.beforeStamp = func() { memory.wentBack.Store(true) }
	code, got := post(t, server, "/acquire", `{"session":"race-1","source":"screening","arguments":{"q":"x"}}`)
	if code != http.StatusBadRequest || got["code"] != codeRequestRefused || !strings.Contains(fmt.Sprint(got["error"]), "gone back") {
		t.Fatalf("the call: %d %v", code, got)
	}
	memory.mu.Lock()
	n := len(memory.series)
	memory.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d series made", n)
	}
}

// Every chained receipt write goes through writeReceipt, so none can miss
// the stop of a session whose write did not follow the store: outside
// store.go, no code calls the store's receipt writes but writeReceipt.
func TestEveryReceiptWriteGoesThroughWriteReceipt(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	writes := map[string]bool{"stampInto": true, "stampOwningAfter": true, "stampOwning": true, "stampHolding": true}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || file == "store.go" {
			continue
		}
		parsed, err := goparser.ParseFile(gotoken.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "writeReceipt" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				// a store's stamp takes the receipt's core; a rereader's takes nothing
				if ok && (writes[sel.Sel.Name] || sel.Sel.Name == "stamp" && len(call.Args) == 1) {
					t.Errorf("%s: %s calls %s, a receipt write outside writeReceipt", file, fn.Name.Name, sel.Sel.Name)
				}
				return true
			})
		}
	}
}
