package main

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// withoutCode is a refusal's body decoded, its code taken out, and the
// code.
func withoutCode(t *testing.T, raw string) (map[string]any, any, bool) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("not a JSON object: %s", raw)
	}
	code, has := body["code"]
	delete(body, "code")
	return body, code, has
}

// The version gate of the answers' codes: from 56 alone, and whatever
// refusalLog says, since the member turns off the lines and not the
// answers (ADR-0074 §7).
func TestAnswerCodesAreAVersion56Change(t *testing.T) {
	for _, c := range []struct {
		version string
		log     bool
		want    bool
	}{{"55", false, false}, {"56", true, true}, {"56", false, true}} {
		if got := engineServeOptions(engineConfig{version: c.version, refusalLog: c.log}, nil, nil).answerCodes; got != c.want {
			t.Errorf("version %s, refusalLog %v: answerCodes %v", c.version, c.log, got)
		}
		front := &mcpServer{cfg: engineConfig{version: c.version, refusalLog: c.log}}
		if got := front.answerCodes(); got != c.want {
			t.Errorf("front at version %s: answerCodes %v", c.version, got)
		}
	}
}

// From version 56 each refusal answer of the call routes that carried no
// code carries its code of the table, the four of #704 among them: a
// throttled source, the 401, the scope refusal and an unknown source. The
// rest of the answer is the same; below 56 the answer has no code. A
// distinction the line alone makes is not answered: a scope no platform
// is fixed to is answered scope_refused.
func TestARefusalAnswerCarriesItsCodeFromVersion56(t *testing.T) {
	_, before := loggedService(t, nil)
	coded, after := loggedService(t, nil)
	coded.answerCodes = true
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	idBefore, idBeforeServer := loggedService(t, nil)
	idBefore.identity = &id
	idAfter, idAfterServer := loggedService(t, nil)
	idAfter.identity, idAfter.answerCodes = &id, true
	scope := jsonText(t, testScope)
	for _, c := range []struct {
		what, method, path, body string
		bearer                   bool
		status                   int
		code                     string
	}{
		{"a throttled source", http.MethodPost, "/acquire", `{"session":"c-1","source":"throttled","arguments":{}}`, false, 429, codeSourceThrottled},
		{"the bearer refused", http.MethodPost, "/acquire", `{"session":"c-2","source":"plain","arguments":{}}`, true, 401, codeUnauthenticated},
		{"no requester on /act", http.MethodPost, "/act", `{}`, false, 401, codeUnauthenticated},
		{"the scope refused", http.MethodPost, "/acquire", `{"session":"c-3","source":"plain","scope":` + scope + `,"arguments":{}}`, false, 400, codeScopeRefused},
		{"an unknown source", http.MethodPost, "/acquire", `{"session":"c-4","source":"nowhere","arguments":{}}`, false, 400, codeUnknownSource},
		{"a scope no platform is fixed to", http.MethodPost, "/acquire", `{"session":"c-5","source":"scoped","scope":"elsewhere","arguments":{}}`, false, 400, codeScopeRefused},
		{"a method not allowed", http.MethodGet, "/seal", ``, false, 404, codeMethodNotAllowed},
		{"a malformed body", http.MethodPost, "/acquire", `{"session":`, false, 400, codeRequestMalformed},
	} {
		was, now := before.URL, after.URL
		var h map[string]string
		if c.bearer {
			was, now = idBeforeServer.URL, idAfterServer.URL
			h = map[string]string{"Authorization": "Bearer not-a-token"}
		}
		got, want := sendRefused(t, c.method, now+c.path, c.body, h), sendRefused(t, c.method, was+c.path, c.body, h)
		if got.code != c.status || want.code != c.status || got.header.Get("Retry-After") != want.header.Get("Retry-After") {
			t.Fatalf("%s: %d, below 56 %d", c.what, got.code, want.code)
		}
		gotBody, code, has := withoutCode(t, got.body)
		wantBody, _, hadCode := withoutCode(t, want.body)
		if hadCode {
			t.Errorf("%s: below 56 the answer carries a code: %s", c.what, want.body)
		}
		if !has || code != c.code {
			t.Errorf("%s: code %v, want %s: %s", c.what, code, c.code, got.body)
		}
		if !reflect.DeepEqual(gotBody, wantBody) {
			t.Errorf("%s: the answer changed past its code:\n%s\n%s", c.what, got.body, want.body)
		}
	}
}

// A code an answer already carries keeps its string and its place: the
// limiter's 429 is the same answer at every version, and the 500 of a
// request it could not count gains limit_uncounted from 56 alone.
func TestALimiterAnswerKeepsItsCodeAndTheUncountedGainsOne(t *testing.T) {
	for _, coded := range []bool{false, true} {
		w := httptest.NewRecorder()
		writeLimitFailure(w, errors.New("the counter could not be read"), "limit", coded)
		body, code, has := withoutCode(t, w.Body.String())
		if w.Code != http.StatusInternalServerError || has != coded || (coded && code != codeLimitUncounted) {
			t.Fatalf("coded %v: %d %s", coded, w.Code, w.Body.String())
		}
		if !maps.Equal(body, map[string]any{"error": errLimitUncounted, "refusedAt": "limit"}) {
			t.Fatalf("coded %v: %s", coded, w.Body.String())
		}
		w = httptest.NewRecorder()
		writeLimitFailure(w, limitFull("gateway"), "", coded)
		if _, code, _ := withoutCode(t, w.Body.String()); w.Code != http.StatusTooManyRequests || code != codeLimitReached {
			t.Fatalf("coded %v: %d %s", coded, w.Code, w.Body.String())
		}
	}
}

// The waiting answer of an instance that waits for the start lease gains
// not_serving from 56, its sentence the same; below 56 it is the bytes it
// was.
func TestTheWaitingAnswerGainsNotServingFrom56(t *testing.T) {
	coded, code, has := withoutCode(t, string(waitingBodyCoded))
	plain, _, hadCode := withoutCode(t, string(waitingBody))
	if !has || code != codeNotServing || hadCode || !maps.Equal(coded, plain) {
		t.Fatalf("%s\n%s", waitingBodyCoded, waitingBody)
	}
	for _, c := range []struct {
		coded bool
		want  []byte
	}{{false, waitingBody}, {true, waitingBodyCoded}} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		front := serveWaiting(l, time.Second, nil, c.coded)
		resp, err := refusalClient.Post("http://"+l.Addr().String()+"/acquire", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		_ = front.handOver().Close()
		if resp.StatusCode != http.StatusServiceUnavailable || string(raw) != string(c.want) {
			t.Fatalf("coded %v: %d %s", c.coded, resp.StatusCode, raw)
		}
	}
}

// From 56 the front's own refusal answers carry their code, and a signer
// refusal it relays carries the signer's: the transport's refusal bodies
// and the tool results with isError. A JSON-RPC error is the same bytes
// at every version.
func TestTheFrontAnswersAndRelaysTheCodesFrom56(t *testing.T) {
	was, now := newMCPFixture(t, false), newMCPFixture(t, false)
	now.server.cfg.version, now.service.answerCodes = refusalLogVersion, true
	wasSession, nowSession := was.open(t), now.open(t)
	type answer struct {
		status int
		body   map[string]any
	}
	ask := func(f *mcpFixture, session, body string, headers map[string]string) answer {
		status, _, decoded := f.call(t, http.MethodPost, session, body, headers)
		return answer{status, decoded}
	}
	// the transport: an unknown transport session, an Accept without JSON
	for _, c := range []struct {
		what    string
		headers map[string]string
		session string
		status  int
		code    string
	}{
		{"an unknown transport session", nil, "no-such-session", 404, codeTransportSessionUnknown},
		{"an Accept without JSON", map[string]string{"Accept": "text/plain"}, "", 406, codeNotAcceptable},
	} {
		wasSID, nowSID := c.session, c.session
		if c.session == "" {
			wasSID, nowSID = wasSession, nowSession
		}
		got, want := ask(now, nowSID, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, c.headers), ask(was, wasSID, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, c.headers)
		if got.status != c.status || want.status != c.status || got.body["code"] != c.code {
			t.Fatalf("%s: %d %v, below 56 %d %v", c.what, got.status, got.body, want.status, want.body)
		}
		if _, had := want.body["code"]; had {
			t.Fatalf("%s: below 56 the answer carries a code: %v", c.what, want.body)
		}
		delete(got.body, "code")
		if !reflect.DeepEqual(got.body, want.body) {
			t.Fatalf("%s: %v, below 56 %v", c.what, got.body, want.body)
		}
	}
	// a JSON-RPC error: the same at every version
	got, want := ask(now, nowSession, `{"jsonrpc":"2.0","id":2,"method":"resources/list"}`, nil), ask(was, wasSession, `{"jsonrpc":"2.0","id":2,"method":"resources/list"}`, nil)
	if got.status != http.StatusOK || !reflect.DeepEqual(got, want) {
		t.Fatalf("a JSON-RPC error: %v, below 56 %v", got, want)
	}
	// tool results with isError: a signer refusal relayed, and the front's
	// own refusal while admission is closed
	structured := func(a answer) map[string]any {
		result, _ := a.body["result"].(map[string]any)
		if a.status != http.StatusOK || result["isError"] != true {
			t.Fatalf("not a tool error: %d %v", a.status, a.body)
		}
		s, _ := result["structuredContent"].(map[string]any)
		return s
	}
	relay := toolCall(3, "screen.lookup", `{"q":"x"}`, `{"`+mcpSessionMeta+`":"not a session name"}`)
	relayed, relayedBefore := structured(ask(now, nowSession, relay, nil)), structured(ask(was, wasSession, relay, nil))
	if code, _ := relayed["code"].(string); !refusalCodes[code] || code == codeSignerRefused {
		t.Fatalf("the signer's code was not relayed: %v", relayed)
	}
	if _, had := relayedBefore["code"]; had {
		t.Fatalf("below 56 a relayed refusal carries a code: %v", relayedBefore)
	}
	now.server.closeAdmission()
	was.server.closeAdmission()
	defer now.server.openAdmission()
	defer was.server.openAdmission()
	call := toolCall(4, "screen.lookup", `{"q":"x"}`, ``)
	closed, closedBefore := structured(ask(now, nowSession, call, nil)), structured(ask(was, wasSession, call, nil))
	if closed["code"] != codeAdmissionClosed {
		t.Fatalf("admission closed: %v", closed)
	}
	if _, had := closedBefore["code"]; had {
		t.Fatalf("below 56 the front's refusal carries a code: %v", closedBefore)
	}
	// each fixture names its own transport session's receipt session
	delete(closed, "code")
	delete(closed, "session")
	delete(closedBefore, "session")
	if !reflect.DeepEqual(closed, closedBefore) {
		t.Fatalf("admission closed: %v, below 56 %v", closed, closedBefore)
	}
}

// From 56 a call of a tool the caller's token does not reach is refused as
// it is below 56, a JSON-RPC error, and the front goes on serving: the
// line's source and scope are read with no result to carry a code.
func TestAFrontAt56RefusesAnUnreachedToolAndServesOn(t *testing.T) {
	for _, version := range []string{"", refusalLogVersion} {
		f := scopedMCPFixtureAt(t, mcpConfig{scopeFromCaller: true}, version)
		tokenA := tokenFor(t, f.issuer, subjectA, []any{callerScopeA})
		params, _ := json.Marshal(map[string]any{"name": "b.lookup", "arguments": map[string]any{}})
		for range 2 {
			out := f.server.admitCall(f.server.newSession(), tokenA, mcpDelegation{}, mcpRequest{id: json.RawMessage("1"), method: "tools/call", params: params})
			if out.run != nil || !strings.Contains(string(out.response), "unknown tool: b.lookup") {
				t.Fatalf("version %q: %s", version, out.response)
			}
			if version == refusalLogVersion && (out.refusal == nil || out.refusal.code != codeScopeRefused || out.refusal.source != "b/live" || out.refusal.scope != callerScopeB) {
				t.Fatalf("the line of an unreached tool: %+v", out.refusal)
			}
		}
	}
}

// The waiting answer's logger is the service's from the hand-over on, so
// one bound holds the process's lines; a service that writes no lines
// takes none.
func TestTheServiceTakesTheWaitingAnswersLogger(t *testing.T) {
	waiting := newRefusalLogger(roleSigner, io.Discard)
	writes := &gatewayService{refusalLog: newRefusalLogger(roleSigner, io.Discard)}
	shareRefusalLog(writes, waiting)
	if writes.refusalLog != waiting {
		t.Fatal("the service kept a logger of its own beside the waiting answer's")
	}
	quiet := &gatewayService{}
	shareRefusalLog(quiet, waiting)
	if quiet.refusalLog != nil {
		t.Fatal("a service that writes no lines took the waiting answer's logger")
	}
	kept := writes.refusalLog
	shareRefusalLog(writes, nil)
	if writes.refusalLog != kept {
		t.Fatal("with no waiting answer the service's logger changed")
	}
}
