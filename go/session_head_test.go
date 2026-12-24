package main

import (
	"encoding/json"
	"errors"
	"io"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The head of a session (ADR-0090; session_head.go), on the filesystem
// kind.

// headLines is a refusal log's writer that hands each line to a channel,
// in the order the log writes them.
type headLines chan string

func (c headLines) Write(p []byte) (int, error) {
	c <- string(p)
	return len(p), nil
}

// next is the next line the log writes.
func (c headLines) next(t *testing.T) string {
	t.Helper()
	select {
	case line := <-c:
		return line
	case <-time.After(10 * time.Second):
		t.Fatal("no refusal line was written")
	}
	return ""
}

// headFixture is a gateway at headReadVersion over a filesystem store with
// labels, a source fixed to each of two scope identifiers and one fixed to
// none, its refused requests' lines in lines.
type headFixture struct {
	g      *gatewayService
	server *httptest.Server
	root   string
	issuer *testIssuer
	looked *labelRecorder
	lines  headLines
}

// headSetup makes the fixture: with an identity holding callers where
// callers is not nil, and none otherwise; serving /head where serve is set.
func headSetup(t *testing.T, callers *callerScopes, serve bool) *headFixture {
	t.Helper()
	t.Setenv(envSourceHelper, "1")
	root := t.TempDir()
	g, err := newGatewayService(filepath.Join(root, "store"), testSeed, "gateway:test", filepath.Join(root, "registry.jsonl"),
		map[string]sourceSpec{
			"scoped-a": {argv: []string{os.Args[0]}, env: helperEnv, scope: callerScopeA},
			"scoped-b": {argv: []string{os.Args[0]}, env: helperEnv, scope: callerScopeB},
			"plain":    {argv: []string{os.Args[0]}, env: helperEnv},
			// a write source alone serves headWriteScope: /acquire reads
			// from none of its namespace
			"tickets/write": {argv: []string{os.Args[0]}, env: helperEnv, scope: headWriteScope},
		})
	if err != nil {
		t.Fatal(err)
	}
	f := &headFixture{g: g, root: root, looked: &labelRecorder{}, lines: make(headLines, 64)}
	g.labels = fsLabels{root: g.storeRoot, looked: f.looked.note}
	g.headRead, g.answerCodes = serve, true
	g.refusalLog = newRefusalLogger(roleSigner, f.lines)
	if callers != nil {
		f.issuer = newIssuer(t)
		id := identityFor(t, f.issuer)
		id.callers = *callers
		g.identity = &id
	}
	f.server = httptest.NewServer(g.handler())
	t.Cleanup(f.server.Close)
	return f
}

// headWriteScope is the scope identifier a write source alone serves.
const headWriteScope = "équipe-w"

// headAnswer is an answer as it was sent.
type headAnswer struct {
	status int
	header http.Header
	body   string
}

// send sends method path with body, under token where it is not "", and
// the headers given, on the fixture's one kept-alive connection: a request's
// refusal line is handed off before the next request is read.
func (f *headFixture) send(t *testing.T, method, path, body, token string, headers ...string) headAnswer {
	t.Helper()
	req, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := refusalClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return headAnswer{resp.StatusCode, resp.Header, string(raw)}
}

// head posts /head for label, naming scope where it is not "".
func (f *headFixture) head(t *testing.T, label, scope, token string, headers ...string) headAnswer {
	t.Helper()
	return f.send(t, http.MethodPost, headRoute, headBody(t, label, scope), token, headers...)
}

func headBody(t *testing.T, label, scope string) string {
	if scope == "" {
		return `{"session":"` + label + `"}`
	}
	return `{"session":"` + label + `","scope":` + jsonText(t, scope) + `}`
}

// acquire posts /acquire for label from source in scope, holds it to 200,
// and answers its receipt.
func (f *headFixture) acquire(t *testing.T, label, source, scope, token string) map[string]any {
	t.Helper()
	a := f.send(t, http.MethodPost, "/acquire", acquireBodyFor(label, source, scope), token)
	var out map[string]any
	if a.status != http.StatusOK || json.Unmarshal([]byte(a.body), &out) != nil {
		t.Fatalf("acquire %s: %d %s", label, a.status, a.body)
	}
	return out["receipt"].(map[string]any)
}

// storedSignature is the signature of the receipt at index in the session
// id, as the store holds it.
func (f *headFixture) storedSignature(t *testing.T, id string, index int) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.g.storeRoot, "receipts", id, strconv.Itoa(index)+".json"))
	if err != nil {
		t.Fatal(err)
	}
	signature, ok := topLevelSignature(data)
	if !ok {
		t.Fatalf("receipt %d of %s names no signature", index, id)
	}
	return signature
}

func wantHead(t *testing.T, what string, a headAnswer, count int, signature, state string) {
	t.Helper()
	sig := "null"
	if signature != "" {
		sig = `"` + signature + `"`
	}
	want := `{"count":` + strconv.Itoa(count) + `,"headSignature":` + sig + `,"state":"` + state + `"}`
	if a.status != http.StatusOK || a.body != want {
		t.Fatalf("%s: %d %s, want %s", what, a.status, a.body, want)
	}
	if a.header.Get(sessionHeader) != "" || a.header.Get(instanceHeader) != "" {
		t.Fatalf("%s: the answer names a session or an instance: %v", what, a.header)
	}
}

// A session's head is the store's: no receipt yet, then one, then five,
// each time the count and the signature of the receipt at count - 1 as the
// store holds it, the state open; once sealed, the same count, sealed. The
// answer carries those three members and nothing else, and no read writes
// anything. A Gateway-Session header naming another session is refused.
func TestTheHeadOfASessionIsItsStoresCountAndLastSignature(t *testing.T) {
	f := headSetup(t, nil, true)
	// a label recorded before its session's first receipt
	empty, err := mintSessionID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.g.labels.recordLabel(callerScopeA, "h-0", empty); err != nil {
		t.Fatal(err)
	}
	wantHead(t, "no receipt", f.head(t, "h-0", callerScopeA, ""), 0, "", headOpen)

	first := f.acquire(t, "h-1", "scoped-a", callerScopeA, "")
	id := first["sessionId"].(string)
	if first["signature"] != f.storedSignature(t, id, 0) {
		t.Fatal("the answer's receipt is not the store's")
	}
	stored := storedUnder(t, f.root)
	wantHead(t, "one receipt", f.head(t, "h-1", callerScopeA, ""), 1, f.storedSignature(t, id, 0), headOpen)
	if storedUnder(t, f.root) != stored {
		t.Fatal("a head's read wrote to the store, the labels or the registry")
	}
	for range 4 {
		f.acquire(t, "h-1", "scoped-a", callerScopeA, "")
	}
	wantHead(t, "five receipts", f.head(t, "h-1", callerScopeA, ""), 5, f.storedSignature(t, id, 4), headOpen)
	// the label of the scope, in its namespace alone
	if a := f.head(t, "h-1", callerScopeB, ""); a.status != http.StatusBadRequest || !strings.Contains(a.body, "no such session: h-1") {
		t.Fatalf("the label in another namespace: %d %s", a.status, a.body)
	}
	if a := f.head(t, "h-1", callerScopeA, "", sessionHeader, empty); a.status != http.StatusBadRequest || !strings.Contains(a.body, `"code":"session_refused"`) {
		t.Fatalf("a Gateway-Session header of another session: %d %s", a.status, a.body)
	}
	if a := f.send(t, http.MethodPost, "/seal", headBody(t, "h-1", callerScopeA), ""); a.status != http.StatusOK {
		t.Fatalf("the seal: %d %s", a.status, a.body)
	}
	wantHead(t, "sealed", f.head(t, "h-1", callerScopeA, ""), 5, f.storedSignature(t, id, 4), headSealed)
	// a GET is refused as /seal refuses one
	if a, b := f.send(t, http.MethodGet, headRoute, "", ""), f.send(t, http.MethodGet, "/seal", "", ""); a.status != http.StatusNotFound || a.body != b.body {
		t.Fatalf("GET /head: %d %s, /seal: %s", a.status, a.body, b.body)
	}
}

// A call whose receipt was written and whose answer was lost: the head
// read after it shows the count one more than the caller last saw, and the
// signature of the receipt the store holds at the new head; the call sent
// again continues from that head.
func TestALostAnswerIsKnownByTheSessionsHead(t *testing.T) {
	f := headSetup(t, nil, true)
	inner := f.g.handler()
	drop := make(chan struct{}, 1)
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-drop:
			// the call is served whole, and its answer never sent: the
			// connection closes under it
			inner.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		default:
			inner.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	id := f.acquire(t, "lost-1", "scoped-a", callerScopeA, "")["sessionId"].(string)
	seen := f.head(t, "lost-1", callerScopeA, "")
	wantHead(t, "before", seen, 1, f.storedSignature(t, id, 0), headOpen)

	drop <- struct{}{}
	lost := &http.Client{Transport: &http.Transport{}}
	if resp, err := lost.Post(f.server.URL+"/acquire", "application/json", strings.NewReader(acquireBodyFor("lost-1", "scoped-a", callerScopeA))); err == nil {
		resp.Body.Close()
		t.Fatalf("the dropped answer arrived: %d", resp.StatusCode)
	}
	after := f.head(t, "lost-1", callerScopeA, "")
	wantHead(t, "after the lost answer", after, 2, f.storedSignature(t, id, 1), headOpen)
	var head map[string]any
	if err := json.Unmarshal([]byte(after.body), &head); err != nil {
		t.Fatal(err)
	}
	next := f.acquire(t, "lost-1", "scoped-a", callerScopeA, "")
	if next["callIndex"] != float64(2) || next["prevSignature"] != head["headSignature"] {
		t.Fatalf("the call after the head: %v, head %v", next, head)
	}
}

// A caller that could not acquire into a session -- one of another scope
// identifier, one of the sources of none alone, one that names no scope --
// is answered as a label no session has is, byte for byte but the label:
// status, code, body, headers and refusal line; with no label looked up and
// the registry not read. A token of another audience is refused 401 as
// /acquire refuses it, whatever the session.
func TestACallerWhoCouldNotAcquireIsAnsweredAsAnUnknownSession(t *testing.T) {
	callers := callerScopes{entries: map[string]callerEntry{
		subjectA:      {grants: map[string]bool{callerScopeA: true}},
		subjectB:      {grants: map[string]bool{callerScopeB: true}},
		subjectOfNone: unscopedEntry,
	}}
	f := headSetup(t, &callers, true)
	tokenA := tokenFor(t, f.issuer, subjectA, []any{callerScopeA})
	tokenB := tokenFor(t, f.issuer, subjectB, []any{callerScopeB})
	tokenNone := tokenFor(t, f.issuer, subjectOfNone, nil)
	f.acquire(t, "s-b", "scoped-b", callerScopeB, tokenB)
	if a := f.head(t, "s-b", callerScopeB, tokenB); a.status != http.StatusOK {
		t.Fatalf("B's caller: %d %s", a.status, a.body)
	}
	f.looked.take()

	// the unknown session, asked by a caller of its namespace, is the
	// answer to match: in B's namespace, and in that of none
	type reference struct {
		answer headAnswer
		line   string
	}
	unknownIn := func(token, scope, looked string) reference {
		t.Helper()
		a := f.head(t, "s-x", scope, token)
		r := reference{a, f.lines.next(t)}
		if a.status != http.StatusBadRequest || a.body != `{"code":"request_refused","error":"no such session: s-x"}` {
			t.Fatalf("an unknown session in %q: %d %s", scope, a.status, a.body)
		}
		if got := f.looked.take(); len(got) != 1 || got[0] != looked {
			t.Fatalf("the unknown label's lookups in %q: %v", scope, got)
		}
		return r
	}
	ofB, ofNone := unknownIn(tokenB, callerScopeB, callerScopeB+"|s-x"), unknownIn(tokenNone, "", "|s-x")
	same := func(what string, a headAnswer, label string, want reference) {
		t.Helper()
		body := strings.Replace(want.answer.body, "s-x", label, 1)
		if a.status != want.answer.status || a.body != body || a.header.Get("Content-Type") != want.answer.header.Get("Content-Type") ||
			a.header.Get("Content-Length") != strconv.Itoa(len(body)) || a.header.Get("Retry-After") != "" || len(a.header) != len(want.answer.header) {
			t.Fatalf("%s: %d %v %s, want %s", what, a.status, a.header, a.body, body)
		}
		if line := f.lines.next(t); line != want.line {
			t.Fatalf("%s: the line %s, want %s", what, line, want.line)
		}
		if got := f.looked.take(); len(got) != 0 {
			t.Fatalf("%s: labels looked up %v", what, got)
		}
	}
	registry, err := os.ReadFile(f.g.regPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, broken := range []bool{false, true} {
		if broken {
			// a registry that cannot be read changes nothing of the answers
			if err := os.WriteFile(f.g.regPath, []byte("not a registry\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, label := range []string{"s-b", "s-x"} {
			same("A's caller, scope B, "+label, f.head(t, label, callerScopeB, tokenA), label, ofB)
			same("the caller of none, scope B, "+label, f.head(t, label, callerScopeB, tokenNone), label, ofB)
			same("A's caller, no scope, "+label, f.head(t, label, "", tokenA), label, ofNone)
		}
	}
	if err := os.WriteFile(f.g.regPath, registry, 0o600); err != nil {
		t.Fatal(err)
	}

	// a token of another audience: /acquire's 401, whatever the session
	claims := goodClaims(time.Now())
	claims["sub"], claims["aud"] = subjectB, "gateway:another"
	other := f.issuer.mint(t, "ec-1", nil, claims)
	refused := f.send(t, http.MethodPost, "/acquire", acquireBodyFor("s-b", "scoped-b", callerScopeB), other)
	refusedLine := f.lines.next(t)
	for _, label := range []string{"s-b", "s-x"} {
		a := f.head(t, label, callerScopeB, other)
		line := f.lines.next(t)
		if a.status != http.StatusUnauthorized || a.body != refused.body || a.header.Get("WWW-Authenticate") != "Bearer" ||
			line != strings.Replace(refusedLine, `"route":"/acquire"`, `"route":"/head"`, 1) {
			t.Fatalf("another audience's token, %s: %d %s %s, want %s %s", label, a.status, a.body, line, refused.body, refusedLine)
		}
	}
	if got := f.looked.take(); len(got) != 0 {
		t.Fatalf("a refused token's request looked up %v", got)
	}
}

// Below headReadVersion /head is a route the gateway does not serve: its
// answer is any unknown path's, byte for byte, and it writes no refusal
// line. The configuration's version sets the route.
func TestTheHeadBelowItsVersionIsAnUnknownRoute(t *testing.T) {
	f := headSetup(t, nil, false)
	f.acquire(t, "v-1", "scoped-a", callerScopeA, "")
	head, unknown := f.head(t, "v-1", callerScopeA, ""), f.send(t, http.MethodPost, "/nowhere", headBody(t, "v-1", callerScopeA), "")
	if head.status != http.StatusNotFound || head.body != unknown.body || head.header.Get("Content-Type") != unknown.header.Get("Content-Type") || len(head.header) != len(unknown.header) {
		t.Fatalf("/head below its version: %d %v %q, an unknown route %d %v %q", head.status, head.header, head.body, unknown.status, unknown.header, unknown.body)
	}
	// the next line the log writes is the next refusal's, so neither wrote one
	f.send(t, http.MethodGet, "/seal", "", "")
	if line := f.lines.next(t); !strings.Contains(line, `"route":"/seal"`) {
		t.Fatalf("a line before /seal's: %s", line)
	}
	for version, served := range map[string]bool{"68": false, headReadVersion: true} {
		if got := engineServeOptions(engineConfig{version: version}, nil, nil).headRead; got != served {
			t.Fatalf("version %s serves /head: %v", version, got)
		}
	}
}

// /head is counted as the caller's other requests are: a caller of one
// scope charged to it before the body, one of several to the scope the
// request names; a scope the caller does not reach is never charged, and is
// answered no such session.
func TestTheHeadIsCountedAgainstTheCallersLimits(t *testing.T) {
	h := limitsSetup(t, &limitsConfig{beforeScope: 64, scopes: map[string]limitEntry{callerScopeA: rateOf(60, 2), limitsScopeC: rateOf(60, 1)}})
	h.g.labels = fsLabels{root: h.g.storeRoot}
	h.g.headRead, h.g.answerCodes = true, true
	h.server = httptest.NewServer(h.g.handler())
	t.Cleanup(h.server.Close)
	code, _, body := h.post(t, "/acquire", acquireBodyFor("s-1", "scoped-a", callerScopeA), "a")
	wantStatus(t, "A's acquisition", code, body, http.StatusOK)
	code, _, body = h.post(t, headRoute, `{"session":"s-1","scope":"`+callerScopeA+`"}`, "a")
	wantStatus(t, "A's head", code, body, http.StatusOK)
	code, header, body := h.post(t, headRoute, `{"session":"s-1","scope":"`+callerScopeA+`"}`, "a")
	want429(t, code, header, body, limitScopeRate, 1, "")
	code, header, body = h.post(t, headRoute, `{"session":"s-1","scope":"`+callerScopeA+`"}`, "ab")
	want429(t, code, header, body, limitScopeRate, 1, "")
	c := scopeState(h.g.limiter, limitsScopeC)
	code, _, body = h.post(t, headRoute, `{"session":"s-1","scope":"`+limitsScopeC+`"}`, "ab")
	if code != http.StatusBadRequest || !strings.Contains(body, "no such session: s-1") {
		t.Fatalf("a scope not reached: %d %s", code, body)
	}
	if now := scopeState(h.g.limiter, limitsScopeC); now != c {
		t.Fatalf("C's state changed: %s -> %s", c, now)
	}
	assertLimitNothingHeld(t, h.g.limiter)
}

// The search finds every count from its entries alone, asking for at most
// about twice the count's logarithm of them, and refuses past its bound.
func TestTheHeadsSearchFindsTheCountInFewProbes(t *testing.T) {
	for _, n := range []int64{0, 1, 2, 3, 4, 5, 7, 8, 9, 100, 127, 128, 129, 1000, 65535, 1 << 40, headSearchBound} {
		probes := 0
		got, err := searchCount(func(i int64) (bool, error) {
			probes++
			return i < n, nil
		})
		if err != nil || got != n {
			t.Fatalf("count %d: %d %v", n, got, err)
		}
		if most := 2*bits.Len64(uint64(n)) + 2; probes > most {
			t.Fatalf("count %d: %d probes, more than %d", n, probes, most)
		}
	}
	if _, err := searchCount(func(int64) (bool, error) { return true, nil }); err == nil {
		t.Fatal("a series past the bound was given a count")
	}
	failed := errors.New("unreadable")
	if _, err := searchCount(func(i int64) (bool, error) { return i < 3, map[bool]error{true: failed}[i == 2] }); !errors.Is(err, failed) {
		t.Fatalf("a probe that failed: %v", err)
	}
}

// A namespace no source /acquire reads from serves -- of a scope the
// configuration names for no source, or for a write source alone -- is
// answered no such session with no label looked up, whatever labels the
// store keeps there; and a label whose session's last receipt is of another
// scope than its namespace's is answered no such session, never with that
// session's head.
func TestAHeadIsNeverAnsweredOutsideANamespaceAcquireServes(t *testing.T) {
	f := headSetup(t, nil, true)
	ofA := f.acquire(t, "a-1", "scoped-a", callerScopeA, "")["sessionId"].(string)
	for _, scope := range []string{"équipe-z", headWriteScope} {
		id, err := mintSessionID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.g.labels.recordLabel(scope, "z-1", id); err != nil {
			t.Fatal(err)
		}
		f.looked.take()
		if a := f.head(t, "z-1", scope, ""); a.status != http.StatusBadRequest || a.body != `{"code":"request_refused","error":"no such session: z-1"}` {
			t.Fatalf("a namespace %s no read source serves: %d %s", scope, a.status, a.body)
		}
		if got := f.looked.take(); len(got) != 0 {
			t.Fatalf("a namespace %s no read source serves: labels looked up %v", scope, got)
		}
	}
	if _, err := f.g.labels.recordLabel(callerScopeB, "cross", ofA); err != nil {
		t.Fatal(err)
	}
	if a := f.head(t, "cross", callerScopeB, ""); a.status != http.StatusBadRequest || a.body != `{"code":"request_refused","error":"no such session: cross"}` {
		t.Fatalf("a label of B naming A's session: %d %s", a.status, a.body)
	}
}

// headUnreadable is a store whose series' head does not read, failing with
// err.
type headUnreadable struct {
	indexedSpace
	err error
}

func (x headUnreadable) seriesHead(string) (seriesHead, error) { return seriesHead{}, x.err }

// A store whose receipts do not read, after the label and the registry
// have, is refused with its own sentence, never answered a count it did not
// read: 503 store_unavailable where the database failed, and a plain
// refusal for any other failure, as every route answers one (storeRefusal).
func TestAHeadWhoseReceiptsDoNotReadIsRefused(t *testing.T) {
	f := headSetup(t, nil, true)
	id := f.acquire(t, "p-1", "plain", "", "")["sessionId"].(string)
	kept := f.g.store.receipts
	const sentence = `"session p-1: its receipts could not be read in the store, so its head is not known; it is refused rather than answered"`
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{storeFailure(faultUnreadable, "series-head", &pgTransportError{"the connection broke"}), http.StatusServiceUnavailable, codeStoreUnavailable},
		{storeFailure(faultUnreadable, "series-head", errors.New("store: a synthetic read failure")), http.StatusBadRequest, codeRequestRefused},
	} {
		f.g.store.receipts = headUnreadable{kept, c.err}
		a := f.head(t, "p-1", "", "")
		f.g.store.receipts = kept
		if want := `{"code":"` + c.code + `","error":` + sentence + `}`; a.status != c.status || a.body != want {
			t.Fatalf("a head whose receipts do not read (%v): %d %s, want %d %s", c.err, a.status, a.body, c.status, want)
		}
		if line := f.lines.next(t); !strings.Contains(line, `"route":"/head"`) || !strings.Contains(line, `"code":"`+c.code+`"`) {
			t.Fatalf("the refusal's line: %s", line)
		}
	}
	wantHead(t, "once the store reads", f.head(t, "p-1", "", ""), 1, f.storedSignature(t, id, 0), headOpen)
}
