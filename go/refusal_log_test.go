package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// loggedService is a gateway with a source fixed to testScope, one fixed to
// none and a throttled one, whose refused requests write their lines to the
// buffer returned (ADR-0074).
func loggedService(t *testing.T, out io.Writer) (*gatewayService, *httptest.Server) {
	t.Helper()
	t.Setenv(envSourceHelper, "1")
	root := t.TempDir()
	service, err := newGatewayService(
		filepath.Join(root, "store"), testSeed, "gateway:test",
		filepath.Join(root, "registry.jsonl"),
		map[string]sourceSpec{
			"scoped": {argv: []string{os.Args[0]}, env: helperEnv, scope: testScope},
			"plain":  {argv: []string{os.Args[0]}, env: helperEnv},
			"throttled": {argv: []string{os.Args[0], "-test.run=^TestThrottleStandIn$"}, shape: "http",
				env: []string{"THROTTLE_STAND_IN=1", `THROTTLE_STAND_IN_OUT={"throttled":{"retryAfter":30,"status":429}}`, "THROTTLE_STAND_IN_EXIT=7"}},
			"failing": {argv: []string{os.Args[0], "-test.run=^TestThrottleStandIn$"}, shape: "http",
				env: []string{"THROTTLE_STAND_IN=1", "THROTTLE_STAND_IN_OUT=source-body-MARKs1", "THROTTLE_STAND_IN_EXIT=1"}},
		})
	if err != nil {
		t.Fatal(err)
	}
	if out != nil {
		service.refusalLog = newRefusalLogger(roleSigner, out)
	}
	server := httptest.NewServer(service.handler())
	t.Cleanup(server.Close)
	return service, server
}

// waitLines waits for n lines on buf and returns them.
func waitLines(t *testing.T, buf *syncBuffer, n int) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		text := strings.TrimSuffix(buf.String(), "\n")
		var lines []string
		if text != "" {
			lines = strings.Split(text, "\n")
		}
		if len(lines) >= n || time.Now().After(deadline) {
			if len(lines) != n {
				t.Fatalf("%d lines, want %d:\n%s", len(lines), n, text)
			}
			return lines
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func sendRefused(t *testing.T, method, url, body string, header map[string]string) rawAnswer {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := refusalClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return rawAnswer{code: resp.StatusCode, header: resp.Header, body: string(raw)}
}

// refusalClient keeps its connections alive, so a handler that has not
// returned holds the next request on its connection: an answer that waits
// on the line fails within the timeout instead of hanging.
var refusalClient = &http.Client{Timeout: 10 * time.Second}

// Each refused request of a call route writes one line, its members in
// the record's order, with the source and the scope where the
// configuration holds them and the code saying so where it does not.
func TestEachRefusalWritesOneLine(t *testing.T) {
	log := &syncBuffer{}
	_, server := loggedService(t, log)
	scope := jsonText(t, testScope)
	for _, c := range []struct {
		method, path, body string
		status             int
		line               string
	}{
		{http.MethodGet, "/acquire", ``, 404, `{"event":"refusal","role":"signer","route":"/acquire","status":404,"code":"method_not_allowed"}`},
		{http.MethodPost, "/acquire", `{"session":"l-1","source":"nowhere","arguments":{}}`, 400, `{"event":"refusal","role":"signer","route":"/acquire","status":400,"code":"unknown_source"}`},
		{http.MethodPost, "/acquire", `{"session":"l-2","source":"plain","scope":` + scope + `,"arguments":{}}`, 400, `{"event":"refusal","role":"signer","route":"/acquire","status":400,"code":"scope_refused","source":"plain","scope":` + scope + `}`},
		{http.MethodPost, "/acquire", `{"session":"l-3","source":"scoped","scope":"elsewhere","arguments":{}}`, 400, `{"event":"refusal","role":"signer","route":"/acquire","status":400,"code":"unknown_scope","source":"scoped"}`},
		{http.MethodPost, "/acquire", `{"session":"l-4","source":"throttled","arguments":{}}`, 429, `{"event":"refusal","role":"signer","route":"/acquire","status":429,"code":"source_throttled","retryAfter":30,"source":"throttled"}`},
		{http.MethodPost, "/acquire", `{"session":"l-5","source":"failing","arguments":{}}`, 400, `{"event":"refusal","role":"signer","route":"/acquire","status":400,"code":"source_failed","source":"failing"}`},
		{http.MethodPost, "/acquire", `{"session":"l-6"`, 400, `{"event":"refusal","role":"signer","route":"/acquire","status":400,"code":"request_malformed"}`},
		{http.MethodPost, "/seal", `{"session":"never-opened"}`, 400, `{"event":"refusal","role":"signer","route":"/seal","status":400,"code":"request_refused"}`},
		{http.MethodPost, "/act", `{}`, 401, `{"event":"refusal","role":"signer","route":"/act","status":401,"code":"unauthenticated"}`},
	} {
		before := len(waitLines(t, log, strings.Count(log.String(), "\n")))
		got := sendRefused(t, c.method, server.URL+c.path, c.body, nil)
		if got.code != c.status {
			t.Fatalf("%s %s: %d %s", c.method, c.body, got.code, got.body)
		}
		lines := waitLines(t, log, before+1)
		if lines[before] != c.line {
			t.Errorf("%s %s:\n got %s\nwant %s", c.method, c.body, lines[before], c.line)
		}
	}
	// an answer that refuses nothing writes nothing
	if got := sendRefused(t, http.MethodPost, server.URL+"/acquire", `{"session":"l-ok","source":"plain","arguments":{}}`, nil); got.code != http.StatusOK {
		t.Fatalf("an acquisition: %d %s", got.code, got.body)
	}
	waitLines(t, log, 9)
}

// A caller-controlled value reaches no line: markers in the token, the
// headers, the path's query, the body's every member, the digest and the
// delegation, and a source's own answer, at the signer.
func TestARefusalLineCarriesNothingTheCallerSent(t *testing.T) {
	log := &syncBuffer{}
	service, server := loggedService(t, log)
	service.descriptorSnapshots = true
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	withIdentity, idServer := loggedService(t, log)
	withIdentity.identity = &id
	headers := map[string]string{"DPoP": "MARKh2", "X-Other": "MARKh3", "Origin": "https://MARKh4.example"}
	digest := "sha256:" + strings.Repeat("7e", 32)
	requests := []struct{ url, body string }{
		{server.URL + "/acquire?MARKq1=MARKq2", `{"session":"MARKb1","source":"MARKb2","arguments":{"MARKb3":"MARKb4"}}`},
		{server.URL + "/acquire", `{"session":"MARKb5","source":"plain","scope":"MARKb6","arguments":{"q":"MARKb7"},"trail":"MARKb8"}`},
		{server.URL + "/acquire", `{"session":"ok-name","source":"scoped","scope":"MARKb9","descriptorSnapshot":"` + digest + `","arguments":{}}`},
		{server.URL + "/acquire", `{"session":"ok-name","source":"failing","arguments":{"q":"MARKb10"}}`},
		{server.URL + "/acquire", `{"session":"ok-name","source":"plain","MARKb11":1}`},
		{server.URL + "/acquire", `{"session":"ok-name","source":"plain","delegation":{"MARKb12":"MARKb13"},"arguments":{}}`},
		{server.URL + "/act", `{"session":"MARKb14","platform":"MARKb15","tool":"MARKb16","arguments":{"MARKb17":1}}`},
		{server.URL + "/seal", `{"session":"MARKb18","scope":"MARKb19"}`},
		{server.URL + "/seal", `{"MARKb20":"MARKb21"}`},
	}
	n := 0
	for _, r := range requests {
		got := sendRefused(t, http.MethodPost, r.url, r.body, headers)
		if got.code < 400 {
			t.Fatalf("%s: %d %s", r.body, got.code, got.body)
		}
		if strings.Contains(r.body, "failing") && !strings.Contains(got.body, "k-7f2c") {
			t.Fatalf("the source did not run: %s", got.body)
		}
		n++
	}
	for _, path := range []string{"/acquire", "/act", "/seal"} {
		h := map[string]string{"Gateway-Session": "MARKh1"}
		if got := sendRefused(t, http.MethodPost, server.URL+path, `{"session":"other-name","source":"plain","arguments":{}}`, h); got.code < 400 {
			t.Fatalf("%s: %d %s", path, got.code, got.body)
		}
		n++
	}
	for _, path := range []string{"/acquire", "/act", "/seal"} {
		h := map[string]string{"Authorization": "Bearer MARKt1." + issuer.mint(t, "ed-1", nil, map[string]any{"sub": "MARKt2"})}
		if got := sendRefused(t, http.MethodPost, idServer.URL+path, `{"session":"MARKt3"}`, h); got.code != http.StatusUnauthorized || !strings.Contains(got.body, "error") {
			t.Fatalf("%s: %d %s", path, got.code, got.body)
		}
		n++
	}
	lines := waitLines(t, log, n)
	if strings.Contains(log.String(), "MARK") || strings.Contains(log.String(), "7e7e") || strings.Contains(log.String(), "k-7f2c") {
		t.Fatalf("a caller's value or a source's answer reached the line:\n%s", log.String())
	}
	allowed := []string{"event", "role", "route", "status", "code", "retryAfter", "source", "scope"}
	for _, line := range lines {
		var members map[string]any
		if err := json.Unmarshal([]byte(line), &members); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		for name := range members {
			if !slices.Contains(allowed, name) {
				t.Errorf("%s: member %s", line, name)
			}
		}
		if !refusalCodes[members["code"].(string)] {
			t.Errorf("%s: a code outside the table", line)
		}
	}
}

// orderWriter records what reaches the connection, in order.
type orderWriter struct {
	header http.Header
	mu     *sync.Mutex
	events *[]string
}

func (o orderWriter) add(e string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	*o.events = append(*o.events, e)
}
func (o orderWriter) Header() http.Header         { return o.header }
func (o orderWriter) WriteHeader(int)             { o.add("status") }
func (o orderWriter) Write(p []byte) (int, error) { o.add("body"); return len(p), nil }
func (o orderWriter) Flush()                      { o.add("flush") }

// The line is handed off after the answer is written and flushed, and the
// answer kept carries the Content-Length the server would have set; at
// the signer under the journal's own answer, and at the front over stdio.
func TestTheLineIsHandedOffAfterTheAnswer(t *testing.T) {
	var mu sync.Mutex
	var events []string
	w := orderWriter{header: http.Header{}, mu: &mu, events: &events}
	l := newRefusalLogger(roleSigner, io.Discard)
	l.handedOff = func() { w.add("line") }
	body := `{"error":"scope: the request's scope does not match the source's"}`
	h := refusalLogHandler(l, signerRefusalRoute, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		noteRefusalCode(w, codeScopeRefused)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(body))
		if len(events) != 0 {
			t.Errorf("the refusal reached the connection before the handler returned: %v", events)
		}
	}))
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/acquire", nil))
	if want := []string{"status", "body", "flush", "line"}; !slices.Equal(events, want) {
		t.Fatalf("%v, want %v", events, want)
	}
	if w.header.Get("Content-Length") != fmt.Sprint(len(body)) {
		t.Fatalf("Content-Length %q", w.header.Get("Content-Length"))
	}

	// the front over stdio: the answer's line is written, then the line
	nowhere := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(nowhere.Close)
	server, err := newDeclaredMCPTestServer(t, mcpTestConfig(t, nowhere, nil), mcpBindings(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	events = nil
	out := orderWriter{header: http.Header{}, mu: &mu, events: &events}
	server.refusalLog = newRefusalLogger(roleFront, io.Discard)
	server.refusalLog.handedOff = func() { out.add("line") }
	_ = server.serveStdio(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), out, "")
	if want := []string{"body", "line"}; !slices.Equal(events, want) {
		t.Fatalf("stdio: %v, want %v", events, want)
	}
}

// blockedWriter never returns from a write until it is let go.
type blockedWriter struct{ let chan struct{} }

func (b blockedWriter) Write(p []byte) (int, error) { <-b.let; return len(p), nil }

// A stderr that blocks delays and changes no answer: each answer is the
// one a gateway without the line gives, past the queue's room, at the
// signer and at the front.
func TestABlockedStderrDelaysAndChangesNoAnswer(t *testing.T) {
	blocked := blockedWriter{make(chan struct{})}
	defer close(blocked.let)
	_, logged := loggedService(t, blocked)
	_, plain := loggedService(t, nil)
	requests := []struct{ method, path, body string }{
		{http.MethodGet, "/acquire", ``},
		{http.MethodPost, "/acquire", `{"session":"b-1","source":"nowhere","arguments":{}}`},
		{http.MethodPost, "/acquire", `{"session":"b-2","source":"throttled","arguments":{}}`},
		{http.MethodPost, "/seal", `{"session":"b-3"}`},
	}
	start := time.Now()
	for i := 0; i < refusalLogQueue+20; i++ {
		r := requests[i%len(requests)]
		if i%len(requests) == 2 && i > len(requests) {
			r = requests[1] // the source runs a process; once is enough
		}
		got, want := sendRefused(t, r.method, logged.URL+r.path, r.body, nil), sendRefused(t, r.method, plain.URL+r.path, r.body, nil)
		if got.code != want.code || got.body != want.body {
			t.Fatalf("%s %s: %d %s, without the line %d %s", r.method, r.body, got.code, got.body, want.code, want.body)
		}
		for _, name := range []string{"Content-Type", "Content-Length", "Retry-After", "Www-Authenticate", "Transfer-Encoding"} {
			if !slices.Equal(got.header.Values(name), want.header.Values(name)) {
				t.Fatalf("%s %s: %s %q, without the line %q", r.method, r.body, name, got.header.Values(name), want.header.Values(name))
			}
		}
	}
	if took := time.Since(start); took > 60*time.Second {
		t.Fatalf("the answers took %v", took)
	}

	// the front: a JSON-RPC error and a transport refusal, answered past a
	// blocked stderr as without it
	f := newMCPFixture(t, false)
	plainFront := f.front
	f.server.refusalLog = newRefusalLogger(roleFront, blocked)
	front := httptest.NewServer(f.server.httpHandler())
	t.Cleanup(front.Close)
	sid := f.open(t)
	for i := 0; i < refusalLogQueue+20; i++ {
		got := sendRefused(t, http.MethodPost, front.URL+mcpEndpoint, `{"jsonrpc":"2.0","id":7,"method":"resources/list"}`, map[string]string{"Mcp-Session-Id": sid, "Accept": "application/json"})
		want := sendRefused(t, http.MethodPost, plainFront.URL+mcpEndpoint, `{"jsonrpc":"2.0","id":7,"method":"resources/list"}`, map[string]string{"Mcp-Session-Id": sid, "Accept": "application/json"})
		if got.code != want.code || got.body != want.body || got.header.Get("Content-Length") != want.header.Get("Content-Length") {
			t.Fatalf("front: %d %s, without the line %d %s", got.code, got.body, want.code, want.body)
		}
	}
}

// The bound: limit lines in a window, the rest counted by code and written
// as one summary when the window ends, codes in the table's order; a
// summary the queue has no room for is kept for the next.
func TestRefusalLinesAreBounded(t *testing.T) {
	out := &syncBuffer{}
	l := newRefusalLogger(roleSigner, out)
	l.window, l.limit = 300*time.Millisecond, 3
	for i := 0; i < 5; i++ {
		l.log(refusalLine{route: "/acquire", status: 400, code: codeScopeRefused})
		l.log(refusalLine{route: "/acquire", status: 401, code: codeUnauthenticated})
	}
	lines := waitLines(t, out, 4)
	if lines[0] != `{"event":"refusal","role":"signer","route":"/acquire","status":400,"code":"scope_refused"}` ||
		lines[2] != `{"event":"refusal","role":"signer","route":"/acquire","status":400,"code":"scope_refused"}` {
		t.Fatalf("%v", lines)
	}
	if lines[3] != `{"event":"refusal-summary","role":"signer","seconds":0,"notWritten":{"unauthenticated":4,"scope_refused":3}}` {
		t.Fatalf("summary %s", lines[3])
	}
	// the next window writes again
	l.log(refusalLine{route: "/seal", status: 400, code: codeSessionRefused})
	if lines := waitLines(t, out, 5); lines[4] != `{"event":"refusal","role":"signer","route":"/seal","status":400,"code":"session_refused"}` {
		t.Fatalf("after the window: %s", lines[4])
	}

	// a queue with no room counts, and its summary waits for room
	blocked := blockedWriter{make(chan struct{})}
	written := &syncBuffer{}
	q := newRefusalLogger(roleFront, io.MultiWriter(blocked, written))
	q.window, q.queue = 100*time.Millisecond, make(chan []byte, 2)
	for i := 0; i < 10; i++ {
		q.log(refusalLine{code: codeFrontFull})
	}
	time.Sleep(250 * time.Millisecond)
	close(blocked.let)
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(written.String(), "refusal-summary") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	var counted, refusals int
	for _, line := range strings.Split(strings.TrimSuffix(written.String(), "\n"), "\n") {
		if line == `{"event":"refusal","role":"front","code":"front_full"}` {
			refusals++
		} else if _, err := fmt.Sscanf(line, `{"event":"refusal-summary","role":"front","seconds":0,"notWritten":{"front_full":%d}}`, &counted); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if refusals < 2 || refusals > 3 || counted+refusals != 10 {
		t.Fatalf("%d written and %d counted:\n%s", refusals, counted, written.String())
	}
}

// The front writes a line for a JSON-RPC error and for a tool result with
// isError, both HTTP 200, and for its transport's refusals; nothing a
// caller sent reaches one.
func TestTheFrontWritesALineForEachRefusal(t *testing.T) {
	f := newMCPFixture(t, true)
	log := &syncBuffer{}
	f.server.refusalLog = newRefusalLogger(roleFront, log)
	front := httptest.NewServer(f.server.httpHandler())
	t.Cleanup(front.Close)
	f.front = front
	sid := f.open(t)
	call := func(body string, header map[string]string) rawAnswer {
		h := map[string]string{"Mcp-Session-Id": sid, "Accept": "application/json", "Authorization": "Bearer " + f.token, "X-Mark": "MARKf0"}
		for k, v := range header {
			h[k] = v
		}
		return sendRefused(t, http.MethodPost, front.URL+mcpEndpoint, body, h)
	}
	digest := "sha256:" + strings.Repeat("7e", 32)
	for _, c := range []struct {
		body   string
		header map[string]string
		status int
		line   string
	}{
		{`{"jsonrpc":"2.0","id":2,"method":"MARKf1/list"}`, nil, 200, `{"event":"refusal","role":"front","status":200,"rpc":-32601,"code":"method_not_found"}`},
		{toolCall(3, "MARKf2", `{"MARKf3":1}`, `{"`+mcpSessionMeta+`":"MARKf4"}`), nil, 200, `{"event":"refusal","role":"front","route":"tools/call","status":200,"rpc":-32602,"code":"unknown_tool"}`},
		{toolCall(4, "screen.lookup", `{"q":"MARKf5"}`, `{"`+mcpSessionMeta+`":"MARK f6"}`), nil, 200, `{"event":"refusal","role":"front","route":"tools/call","status":200,"code":"signer_refused","source":"screen/live"}`},
		{toolCall(5, mcpSealTool, `{"MARKf12":1}`, `{"`+mcpSnapshotMeta+`":"`+digest+`"}`), nil, 200, `{"event":"refusal","role":"front","route":"tools/call","status":200,"rpc":-32602,"code":"params_invalid"}`},
		{`{"jsonrpc":"2.0","id":6,"method":"tools/list"}`, map[string]string{"Origin": "https://MARKf7.example"}, 403, `{"event":"refusal","role":"front","status":403,"code":"origin_refused"}`},
		{`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`, map[string]string{"Authorization": "Bearer MARKf8"}, 401, `{"event":"refusal","role":"front","status":401,"code":"unauthenticated"}`},
		{`{"jsonrpc":"2.0","id":8,"method":"tools/list"}`, map[string]string{"Mcp-Session-Id": "MARKf9"}, 404, `{"event":"refusal","role":"front","status":404,"code":"transport_session_unknown"}`},
		{`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`, map[string]string{"MCP-Protocol-Version": "MARKf10"}, 400, `{"event":"refusal","role":"front","status":400,"code":"protocol_version_refused"}`},
		{`{"MARKf11"`, nil, 400, `{"event":"refusal","role":"front","status":400,"rpc":-32700,"code":"message_malformed"}`},
	} {
		before := len(waitLines(t, log, strings.Count(log.String(), "\n")))
		got := call(c.body, c.header)
		if got.code != c.status {
			t.Fatalf("%s: %d %s", c.body, got.code, got.body)
		}
		if lines := waitLines(t, log, before+1); lines[before] != c.line {
			t.Errorf("%s:\n got %s\nwant %s", c.body, lines[before], c.line)
		}
	}
	if strings.Contains(log.String(), "MARK") || strings.Contains(log.String(), "7e7e") || strings.Contains(log.String(), f.token) {
		t.Fatalf("a caller's value reached the front's line:\n%s", log.String())
	}
}

// Below version 56 the member is refused by name, and nothing is written:
// neither process makes a logger. From 56 it is on where absent, and false
// turns it off.
func TestTheRefusalLogMemberAndItsVersion(t *testing.T) {
	text := func(version, extra string) string {
		return strings.Replace(engineJSON(t, catalogWith(t, nil), extra, ""), `"engineVersion":"1"`, `"engineVersion":"`+version+`"`, 1)
	}
	if _, err := parseEngineConfig([]byte(text("55", `,"refusalLog":true`))); err == nil || err.Error() != "engine configuration: refusalLog is a version-56 member; engineVersion 55 has no refusalLog" {
		t.Fatalf("below the version: %v", err)
	}
	if _, err := parseEngineConfig([]byte(text("56", `,"refusalLog":"yes"`))); err == nil || err.Error() != "engine configuration: refusalLog, when present, is true or false" {
		t.Fatalf("not a boolean: %v", err)
	}
	for _, c := range []struct {
		version, extra string
		on             bool
	}{{"55", ``, false}, {"56", ``, true}, {"56", `,"refusalLog":true`, true}, {"56", `,"refusalLog":false`, false}} {
		cfg, err := parseEngineConfig([]byte(text(c.version, c.extra)))
		if err != nil || cfg.refusalLog != c.on || engineServeOptions(cfg, nil, nil).refusalLog != c.on {
			t.Fatalf("%s %s: %v %v", c.version, c.extra, cfg.refusalLog, err)
		}
	}
	// off, no logger: the handler is the routes', and nothing is written
	service, server := loggedService(t, nil)
	said := &syncBuffer{}
	service.reportsOut = said
	if got := sendRefused(t, http.MethodPost, server.URL+"/acquire", `{"session":"o-1","source":"nowhere","arguments":{}}`, nil); got.code != 400 {
		t.Fatalf("%d %s", got.code, got.body)
	}
	if service.refusalLog != nil || said.String() != "" {
		t.Fatalf("off: %q", said.String())
	}
	cfg := mcpTestConfig(t, server, nil)
	for _, on := range []bool{false, true} {
		cfg.refusalLog = on
		front, err := newDeclaredMCPTestServer(t, cfg, mcpBindings(), nil, "")
		if err != nil || (front.refusalLog != nil) != on {
			t.Fatalf("front %v: %v %v", on, front.refusalLog, err)
		}
	}
}
