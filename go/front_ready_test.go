package main

// GET /ready on mcp.signer.listen (ADR-0084, decision 6, with the amendment
// of ADR-0075 §2): a router's probe is answered there with no token, ahead
// of the front's token check, as on the main listener and from the same
// state of the instance. Every other request on that listener is held to the
// front's token before its method or path is read, as it was, and it serves
// its two routes alone.

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// readyFront is a front fixture whose main listener and mcp.signer.listen
// are both built after GET /ready is on (or off, as below version 65).
type readyFront struct {
	*frontFixture
	main, front *httptest.Server
}

func newReadyFront(t *testing.T, ready bool) *readyFront {
	t.Helper()
	f := newFrontFixture(t, nil)
	f.g.ready = ready
	f.g.answerCodes = true
	main := httptest.NewServer(f.g.handler())
	t.Cleanup(main.Close)
	front := httptest.NewServer(f.g.frontHandler(f.g.routes()))
	t.Cleanup(front.Close)
	return &readyFront{frontFixture: f, main: main, front: front}
}

// reply is one answer as a client reads it: what an answer discloses.
type reply struct {
	status int
	header http.Header
	closed bool // the connection is closed after the answer
	body   string
}

func (r reply) String() string {
	return strings.Join([]string{
		http.StatusText(r.status), "Retry-After=" + r.header.Get("Retry-After"),
		"Content-Type=" + r.header.Get("Content-Type"), "Cache-Control=" + r.header.Get("Cache-Control"),
		"closed=" + strconv.FormatBool(r.closed), "WWW-Authenticate=" + r.header.Get("WWW-Authenticate"),
		r.body}, " | ")
}

// ask is one request to server, the headers given once per value, and its
// answer, redirects not followed.
func ask(t *testing.T, server *httptest.Server, method, target string, headers map[string][]string) reply {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range headers {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return reply{status: resp.StatusCode, header: resp.Header, closed: resp.Close, body: string(raw)}
}

// sameAnswer is whether two answers disclose the same: the status, the
// headers a client reads, and the bytes of the body.
func sameAnswer(a, b reply) bool { return a.String() == b.String() }

// instance states a router's probe is answered from
var readyStates = []struct {
	name  string
	enter func(f *readyFront)
	code  string
}{
	{"serving", func(*readyFront) {}, ""},
	{"closed for maintenance", func(f *readyFront) { f.g.closeAdmission() }, codeAdmissionClosed},
	{"stopping", func(f *readyFront) { f.g.beginDrain(7) }, codeInstanceStopping},
}

// GET and HEAD /ready on mcp.signer.listen, with no token at all, answer the
// state of the instance exactly as the main listener answers it: status,
// Retry-After, headers and body; and the front listener then closes the
// connection, as after a refused front token, so that no party with no token
// holds connections open there to the idle bound (a review found it).
func TestTheFrontListenerAnswersReadyWithNoTokenAsTheMainListenerDoes(t *testing.T) {
	for _, state := range readyStates {
		f := newReadyFront(t, true)
		state.enter(f)
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for _, target := range []string{"/ready", "/ready?x=1"} {
				onFront := ask(t, f.front, method, target, nil)
				onMain := ask(t, f.main, method, target, nil)
				// the front listener closes the connection after it, as after
				// a 401, and the main listener does not; the answer is the same
				if !onFront.closed || onMain.closed {
					t.Errorf("%s: %s %s: the connection closed after the answer: on the front listener %v, on the main %v", state.name, method, target, onFront.closed, onMain.closed)
				}
				onFront.closed = onMain.closed
				if !sameAnswer(onFront, onMain) {
					t.Errorf("%s: %s %s: the front listener answers\n  %s\nthe main listener\n  %s", state.name, method, target, onFront, onMain)
				}
				switch {
				case state.code == "":
					if onFront.status != http.StatusOK || (method == http.MethodGet && onFront.body != `{"ready":true}`) {
						t.Errorf("%s: %s %s: %s", state.name, method, target, onFront)
					}
				case onFront.status != http.StatusServiceUnavailable || (method == http.MethodGet && !strings.Contains(onFront.body, `"code":"`+state.code+`"`)):
					t.Errorf("%s: %s %s: %s", state.name, method, target, onFront)
				}
				if method == http.MethodHead && onFront.body != "" {
					t.Errorf("%s: HEAD %s answers a body: %q", state.name, target, onFront.body)
				}
				if state.code == codeInstanceStopping && onFront.header.Get("Retry-After") != "7" {
					t.Errorf("%s: %s %s: Retry-After %q", state.name, method, target, onFront.header.Get("Retry-After"))
				}
				if state.code == codeAdmissionClosed && onFront.header.Get("Retry-After") != "" {
					t.Errorf("%s: %s %s: Retry-After %q", state.name, method, target, onFront.header.Get("Retry-After"))
				}
			}
		}
	}
}

// The route is open: a token that is wrong, the front's own beside a
// caller's, a caller's in the front's header, or none that verifies is not
// refused and is not answered differently from no token at all, so that
// nothing of the front's check is disclosed by it.
func TestTheFrontListenerReadyDisclosesNothingMoreToAWrongToken(t *testing.T) {
	f := newReadyFront(t, true)
	f.g.beginDrain(7)
	bare := ask(t, f.front, http.MethodGet, "/ready", nil)
	if bare.status != http.StatusServiceUnavailable {
		t.Fatalf("no token: %s", bare)
	}
	for name, headers := range map[string]map[string][]string{
		"a front token that is garbage":    {frontAuthorizationHeader: {"Bearer not-a-token"}},
		"two front tokens":                 {frontAuthorizationHeader: {"Bearer " + f.frontToken, "Bearer " + f.frontToken}},
		"a caller's token as the front's":  {frontAuthorizationHeader: {"Bearer " + f.callerToken}},
		"the front's token":                {frontAuthorizationHeader: {"Bearer " + f.frontToken}},
		"the front's and the caller's":     {frontAuthorizationHeader: {"Bearer " + f.frontToken}, "Authorization": {"Bearer " + f.callerToken}},
		"a caller's token alone":           {"Authorization": {"Bearer " + f.callerToken}},
		"an Authorization that is garbage": {"Authorization": {"Bearer not-a-token"}},
		"the front's header, empty":        {frontAuthorizationHeader: {""}},
	} {
		got := ask(t, f.front, http.MethodGet, "/ready", headers)
		if !sameAnswer(got, bare) {
			t.Errorf("%s: answered\n  %s\nno token answers\n  %s", name, got, bare)
		}
	}
}

// Everything but GET and HEAD of /ready is held to the front's token first,
// as it was: with none, 401 with the front's code and fixed sentence and
// the connection closed, for each method on that path, each other spelling
// of it, and each other route, the two it serves among them; with the
// front's token, a route not served is 404 as before. The answers are the
// answers of an instance that does not serve /ready, which is the instance
// as it was.
func TestTheFrontListenerHoldsEveryRequestButReadyToItsTokenAsBefore(t *testing.T) {
	with := newReadyFront(t, true)
	without := newReadyFront(t, false)
	for _, f := range []*readyFront{with, without} {
		f.g.beginDrain(7)
	}
	tokenOf := func(f *readyFront) map[string][]string {
		return map[string][]string{frontAuthorizationHeader: {"Bearer " + f.frontToken}}
	}
	for _, c := range []struct{ method, target string }{
		{http.MethodPost, "/ready"}, {http.MethodPut, "/ready"}, {http.MethodDelete, "/ready"},
		{http.MethodPatch, "/ready"}, {http.MethodOptions, "/ready"},
		{http.MethodGet, "/ready/"}, {http.MethodGet, "/ready/x"}, {http.MethodGet, "//ready"},
		{http.MethodGet, "/Ready"}, {http.MethodGet, "/readyz"}, {http.MethodGet, "/ready%2f"},
		{http.MethodHead, "/ready/"}, {http.MethodHead, "//ready"},
		{http.MethodGet, "/./ready"}, {http.MethodGet, "/%2e/ready"}, {http.MethodGet, "/%2E/ready"}, {http.MethodGet, "/ready/."},
		{http.MethodHead, "/./ready"}, {http.MethodGet, "/x/../ready"},
		{http.MethodPost, "/acquire"}, {http.MethodPost, "/seal"}, {http.MethodGet, "/acquire"},
		{http.MethodGet, "/posture"}, {http.MethodGet, "/publickey"}, {http.MethodGet, "/registry"},
		{http.MethodGet, keyHistoryRoute}, {http.MethodPost, "/act"}, {http.MethodPost, "/verify"},
	} {
		for _, what := range []string{"no token", "the front's token"} {
			var onWith, onWithout map[string][]string
			if what != "no token" {
				onWith, onWithout = tokenOf(with), tokenOf(without)
			}
			got := ask(t, with.front, c.method, c.target, onWith)
			was := ask(t, without.front, c.method, c.target, onWithout)
			if !sameAnswer(got, was) {
				t.Errorf("%s %s with %s: answered\n  %s\nwhere /ready is not served\n  %s", c.method, c.target, what, got, was)
			}
			if what == "no token" {
				// a HEAD answer has the status and the headers, and no body
				if got.status != http.StatusUnauthorized || !got.closed ||
					(c.method != http.MethodHead && (!strings.Contains(got.body, `"code":"`+codeFrontIdentityMissing+`"`) ||
						!strings.Contains(got.body, frontIdentitySentence))) {
					t.Errorf("%s %s with no token: %s", c.method, c.target, got)
				}
			}
		}
	}
	// the front's token admits a path that is not a route to the 404 of
	// the listener's two routes, /ready's other methods among them
	for _, c := range []struct{ method, target string }{{http.MethodPost, "/ready"}, {http.MethodGet, "/ready/"}, {http.MethodPut, "/ready"}} {
		got := ask(t, with.front, c.method, c.target, tokenOf(with))
		if got.status != http.StatusNotFound || !strings.Contains(got.body, `"code":"`+codeFrontRouteNotServed+`"`) {
			t.Errorf("%s %s with the front's token: %s", c.method, c.target, got)
		}
	}
}

// A request target in absolute form is read by its path: /ready so spelled
// is answered as /ready is, with no token, and every other path so spelled,
// /ready spelled with a dot segment among them, is held to the front's token
// as ever.
func TestTheFrontListenerReadsAnAbsoluteFormTargetByItsPath(t *testing.T) {
	f := newReadyFront(t, true)
	f.g.beginDrain(7)
	raw := func(method, target string) reply {
		t.Helper()
		conn, err := net.Dial("tcp", f.front.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, method+" "+target+" HTTP/1.1\r\nHost: other.example\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return reply{status: resp.StatusCode, header: resp.Header, closed: resp.Close, body: string(body)}
	}
	if got, want := raw(http.MethodGet, "http://other.example/ready"), ask(t, f.front, http.MethodGet, "/ready", nil); !sameAnswer(got, want) || got.status != http.StatusServiceUnavailable {
		t.Fatalf("/ready in absolute form:\n  %s\nwhere it is in origin form\n  %s", got, want)
	}
	for _, target := range []string{"http://other.example/./ready", "http://other.example/%2e/ready", "http://other.example//ready", "http://other.example/acquire", "http://other.example/posture"} {
		if got := raw(http.MethodGet, target); got.status != http.StatusUnauthorized || !strings.Contains(got.body, `"code":"`+codeFrontIdentityMissing+`"`) {
			t.Errorf("GET %s with no token: %s", target, got)
		}
	}
}

// An answer of /ready reaches no route and no token check: no other handler
// of the listener sees the request, and the front's pool of token checks is
// not taken.
func TestTheFrontListenerReadyReachesNoRouteAndTakesNoSlot(t *testing.T) {
	f := newReadyFront(t, true)
	reached := false
	h := f.g.frontHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusTeapot)
	}))
	f.g.frontHeld.Store(frontListenerSlots) // a pool that is full refuses every token check
	for _, c := range []struct {
		method, target string
		answered       bool
	}{
		{http.MethodGet, "/ready", true}, {http.MethodHead, "/ready", true}, {http.MethodGet, "/ready?x=1", true},
		{http.MethodPost, "/ready", false}, {http.MethodGet, "/ready/", false}, {http.MethodGet, "//ready", false},
		{http.MethodPost, "/acquire", false},
	} {
		req := httptest.NewRequest(c.method, c.target, nil)
		req.Header.Set(frontAuthorizationHeader, "Bearer "+f.frontToken)
		rec := httptest.NewRecorder()
		reached = false
		h.ServeHTTP(rec, req)
		if reached {
			t.Errorf("%s %s reached a route", c.method, c.target)
		}
		if c.answered != (rec.Code == http.StatusOK) {
			t.Errorf("%s %s: answered %d with a full pool of token checks", c.method, c.target, rec.Code)
		}
	}
}

// Below version 65 the listener answers /ready exactly as before: GET and
// HEAD of it are requests like any other, 401 with no front token and, with
// the front's, the 404 of a route it does not serve.
func TestTheFrontListenerBelowVersion65AnswersReadyAsBefore(t *testing.T) {
	f := newReadyFront(t, false)
	front := map[string][]string{frontAuthorizationHeader: {"Bearer " + f.frontToken}}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		bare := ask(t, f.front, method, "/ready", nil)
		if bare.status != http.StatusUnauthorized || !bare.closed ||
			(method == http.MethodGet && !strings.Contains(bare.body, `"code":"`+codeFrontIdentityMissing+`"`)) {
			t.Errorf("%s /ready with no token: %s", method, bare)
		}
		known := ask(t, f.front, method, "/ready", front)
		if known.status != http.StatusNotFound || (method == http.MethodGet && !strings.Contains(known.body, `"code":"`+codeFrontRouteNotServed+`"`)) {
			t.Errorf("%s /ready with the front's token: %s", method, known)
		}
	}
}

// The front-reach posture line says the open probe from the version that
// serves it, and is the line as it was below it.
func TestTheFrontReachLineNamesTheOpenProbe(t *testing.T) {
	before := frontReachLines((&frontReach{https: true, listenLoopback: true}).at("64"))
	after := frontReachLines((&frontReach{https: true, listenLoopback: true}).at(drainVersion))
	if len(before) != 1 || before[0].reason != frontReachEnforced {
		t.Fatalf("below %s the line changed: %+v", drainVersion, before)
	}
	if len(after) != 1 || !strings.Contains(after[0].reason, "GET /ready with no token") || !strings.HasPrefix(after[0].reason, frontReachEnforced) {
		t.Fatalf("from %s the line does not name the probe: %+v", drainVersion, after)
	}
}

// OPTIONS * on either listener, served as serve serves it (listenerServer),
// goes to the listener's handler and is answered as its route table answers
// it, and not 200 by net/http's general handler ahead of the admission (a
// review found it answered so): on mcp.signer.listen 401 with no front
// token, as any request, and with the front's token as the route table
// answers a path it does not serve (404); on the main listener 400, as its
// route table answers that target.
func TestOptionsStarOnEitherListenerIsAnsweredByItsHandlerNotNetHTTP(t *testing.T) {
	f := newReadyFront(t, true)
	serve := func(handler http.Handler) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := listenerServer(l.Addr(), handler)
		go func() { _ = server.Serve(l) }()
		t.Cleanup(func() { _ = server.Close() })
		return l.Addr().String()
	}
	optionsStar := func(addr, token string) reply {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		head := "OPTIONS * HTTP/1.1\r\nHost: engine.example\r\n"
		if token != "" {
			head += frontAuthorizationHeader + ": Bearer " + token + "\r\n"
		}
		if _, err := io.WriteString(conn, head+"\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return reply{status: resp.StatusCode, header: resp.Header, closed: resp.Close, body: string(body)}
	}
	front := serve(f.g.frontHandler(f.g.routes()))
	main := serve(f.g.handler())
	if got := optionsStar(front, ""); got.status != http.StatusUnauthorized || !got.closed || !strings.Contains(got.body, `"code":"`+codeFrontIdentityMissing+`"`) {
		t.Errorf("OPTIONS * on mcp.signer.listen with no token: %s", got)
	}
	if got := optionsStar(front, f.frontToken); got.status != http.StatusNotFound || !strings.Contains(got.body, `"code":"`+codeFrontRouteNotServed+`"`) {
		t.Errorf("OPTIONS * on mcp.signer.listen with the front's token: %s", got)
	}
	if got := optionsStar(main, ""); got.status != http.StatusBadRequest || !got.closed {
		t.Errorf("OPTIONS * on the main listener: %s", got)
	}
}

// OPTIONS * on the MCP HTTP transport (mcp.listen), served as it is served
// (httpServer), goes to the transport's handler, as on serve's two
// listeners, and is not answered 200 by net/http ahead of it: 400, as its
// route table answers that target, with the connection closed, with or
// without a token; no route is reached (the answer carries no
// MCP-Protocol-Version), and the refusal's line is request_refused.
func TestOptionsStarOnTheMCPTransportIsAnsweredByItsHandlerNotNetHTTP(t *testing.T) {
	f := newMCPFixture(t, true)
	log := &syncBuffer{}
	f.server.refusalLog = newRefusalLogger(roleFront, log)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := f.server.httpServer()
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	for i, token := range []string{"", f.token} {
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		head := "OPTIONS * HTTP/1.1\r\nHost: engine.example\r\n"
		if token != "" {
			head += "Authorization: Bearer " + token + "\r\n"
		}
		if _, err := io.WriteString(conn, head+"\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		conn.Close()
		if resp.StatusCode != http.StatusBadRequest || !resp.Close || resp.Header.Get("MCP-Protocol-Version") != "" {
			t.Errorf("OPTIONS * on the MCP transport, token %v: %d %v %q", token != "", resp.StatusCode, resp.Header, body)
		}
		if lines := waitLines(t, log, i+1); lines[i] != `{"event":"refusal","role":"front","status":400,"code":"`+codeRequestRefused+`"}` {
			t.Errorf("the line of OPTIONS * on the MCP transport, token %v: %s", token != "", lines[i])
		}
	}
}
