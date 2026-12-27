package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The front's identity in these tests: the callers' issuer, as where a
// platform issues both, so that a token of the front's issuer and subject
// verifies as a caller's too, and is refused as one.
const (
	frontAudienceT = "https://signer.example.internal/front"
	frontSubjectT  = "front-unit-0001"
	signerURLT     = "https://signer.example.internal:8443"
)

func frontIdentityFor(t *testing.T, issuer *testIssuer) *frontIdentity {
	t.Helper()
	keys, err := parseKeySet(issuer.keySet())
	if err != nil {
		t.Fatal(err)
	}
	return &frontIdentity{verifier: identityConfig{issuer: "https://login.example", audience: frontAudienceT, keys: keys}, subject: frontSubjectT, url: signerURLT}
}

func frontClaims(now time.Time) map[string]any {
	return map[string]any{"iss": "https://login.example", "sub": frontSubjectT, "aud": frontAudienceT, "iat": now.Unix(), "exp": now.Add(50 * time.Minute).Unix()}
}

// frontFixture is a signer with an identity whose front is configured,
// served on its main listener and on mcp.signer.listen.
type frontFixture struct {
	g           *gatewayService
	main, front *httptest.Server
	issuer      *testIssuer
	frontToken  string
	callerToken string
}

func newFrontFixture(t *testing.T, out io.Writer) *frontFixture {
	t.Helper()
	g, main := loggedService(t, out)
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	id.front = frontIdentityFor(t, issuer)
	g.identity = &id
	front := httptest.NewServer(g.frontHandler(g.routes()))
	t.Cleanup(front.Close)
	return &frontFixture{g: g, main: main, front: front, issuer: issuer,
		frontToken:  issuer.mint(t, "ec-1", nil, frontClaims(time.Now())),
		callerToken: issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))}
}

// hopSend is one request to a listener, with each header given once per value.
func hopSend(t *testing.T, server *httptest.Server, method, path string, headers map[string][]string, body string) (int, http.Header, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range headers {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, resp.Header, out
}

const unknownSourceBody = `{"session":"c-1","source":"nowhere","arguments":{}}`

// readFlag is a body that says whether anything read it.
type readFlag struct{ read bool }

func (b *readFlag) Read([]byte) (int, error) { b.read = true; return 0, io.EOF }

// On mcp.signer.listen the front's token is checked before the method, the
// path or any byte of the body is read: each header that is not one, and
// each token that is not the front's, is answered 401 with its code, one
// fixed sentence, the connection closed and no WWW-Authenticate, and
// reaches nothing. The scheme is read without regard to case, and a
// lifetime of exactly an hour is admitted.
func TestTheFrontListenerAdmitsTheFrontsTokenAlone(t *testing.T) {
	g, _ := loggedService(t, nil)
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	id.front = frontIdentityFor(t, issuer)
	g.identity = &id
	other := newIssuer(t)
	reached := false
	h := g.frontHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusTeapot)
	}))
	now := time.Now()
	with := func(change func(map[string]any)) string {
		c := frontClaims(now)
		change(c)
		return "Bearer " + issuer.mint(t, "ec-1", nil, c)
	}
	good := "Bearer " + issuer.mint(t, "ec-1", nil, frontClaims(now))
	for _, c := range []struct {
		name   string
		values []string
		code   string
	}{
		{"no header", nil, codeFrontIdentityMissing},
		{"two headers", []string{good, good}, codeFrontIdentityMissing},
		{"an empty header", []string{""}, codeFrontIdentityMissing},
		{"the scheme alone", []string{"Bearer "}, codeFrontIdentityMissing},
		{"another scheme", []string{"Basic " + strings.TrimPrefix(good, "Bearer ")}, codeFrontIdentityMissing},
		{"a token over the bound", []string{"Bearer " + strings.Repeat("a", maxTokenBytes+1)}, codeFrontIdentityMissing},
		{"another issuer", []string{with(func(c map[string]any) { c["iss"] = "https://other.example.internal" })}, codeFrontIdentityRefused},
		{"the callers' audience", []string{with(func(c map[string]any) { c["aud"] = "gateway:acme" })}, codeFrontIdentityRefused},
		{"another subject", []string{with(func(c map[string]any) { c["sub"] = "front-unit-0002" })}, codeFrontIdentityRefused},
		{"a subject that differs in case", []string{with(func(c map[string]any) { c["sub"] = "FRONT-unit-0001" })}, codeFrontIdentityRefused},
		{"a key the set does not hold", []string{"Bearer " + issuer.mint(t, "ec-1", map[string]any{"kid": "ec-9"}, frontClaims(now))}, codeFrontIdentityRefused},
		{"an alg that is not the key's", []string{"Bearer " + issuer.mint(t, "ec-1", map[string]any{"alg": "RS256"}, frontClaims(now))}, codeFrontIdentityRefused},
		{"a signature of another key", []string{"Bearer " + other.mint(t, "ec-1", nil, frontClaims(now))}, codeFrontIdentityRefused},
		{"expired", []string{with(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-time.Hour).Unix(), now.Add(-2*time.Minute).Unix()
		})}, codeFrontIdentityRefused},
		{"not yet valid", []string{with(func(c map[string]any) { c["nbf"] = now.Add(5 * time.Minute).Unix() })}, codeFrontIdentityRefused},
		{"no iat", []string{with(func(c map[string]any) { delete(c, "iat") })}, codeFrontIdentityRefused},
		{"an iat that is no integer", []string{with(func(c map[string]any) { c["iat"] = "now" })}, codeFrontIdentityRefused},
		{"an iat in the future", []string{with(func(c map[string]any) { c["iat"] = now.Add(5 * time.Minute).Unix() })}, codeFrontIdentityRefused},
		{"a lifetime over an hour", []string{with(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-time.Minute).Unix(), now.Add(-time.Minute).Unix()+3601
		})}, codeFrontIdentityRefused},
		{"an iat so far below zero that exp less iat wraps", []string{with(func(c map[string]any) { c["iat"] = int64(math.MinInt64) })}, codeFrontIdentityRefused},
		{"an audience array naming another too", []string{with(func(c map[string]any) { c["aud"] = []string{frontAudienceT, "gateway:acme"} })}, codeFrontIdentityRefused},
		{"a lifetime of an hour", []string{with(func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-time.Minute).Unix(), now.Add(-time.Minute).Unix()+3600
		})}, ""},
		{"an audience array of the front's alone", []string{with(func(c map[string]any) { c["aud"] = []string{frontAudienceT} })}, ""},
		{"the scheme in lower case", []string{"bearer " + strings.TrimPrefix(good, "Bearer ")}, ""},
	} {
		body := &readFlag{}
		req := httptest.NewRequest(http.MethodPost, "/acquire", body)
		for _, v := range c.values {
			req.Header.Add(frontAuthorizationHeader, v)
		}
		rec := httptest.NewRecorder()
		reached = false
		h.ServeHTTP(rec, req)
		if c.code == "" {
			if !reached || rec.Code != http.StatusTeapot {
				t.Errorf("%s: not admitted: %d %s", c.name, rec.Code, rec.Body.String())
			}
			continue
		}
		want, _ := json.Marshal(map[string]string{"code": c.code, "error": frontIdentitySentence})
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != string(want) || reached || body.read {
			t.Errorf("%s: %d %s, reached %v, body read %v", c.name, rec.Code, rec.Body.String(), reached, body.read)
		}
		if rec.Header().Get("Connection") != "close" || rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%s: headers %v", c.name, rec.Header())
		}
	}
}

// mcp.signer.listen serves POST /acquire and POST /seal alone: every other
// method or path, the open routes and the admission route among them, is
// answered 404 with its code after the front's token is admitted, and
// reaches no route. Each refusal there writes its line, naming a call
// route alone.
func TestTheFrontListenerServesTwoRoutesAlone(t *testing.T) {
	log := &syncBuffer{}
	f := newFrontFixture(t, log)
	front := map[string][]string{frontAuthorizationHeader: {"Bearer " + f.frontToken}, "Authorization": {"Bearer " + f.callerToken}}
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/acquire"}, {http.MethodGet, "/seal"}, {http.MethodPut, "/acquire"},
		{http.MethodPost, "/act"}, {http.MethodGet, "/posture"}, {http.MethodPost, "/posture"},
		{http.MethodGet, "/registry"}, {http.MethodGet, "/publickey"}, {http.MethodGet, keyHistoryRoute},
		{http.MethodGet, admissionRoute + "x"}, {http.MethodPost, "/verify"}, {http.MethodPost, "/witness/submit"},
		{http.MethodPost, "/acquire/"}, {http.MethodPost, "/delegation/credential"}, {http.MethodPost, "/nowhere"},
	} {
		status, _, body := hopSend(t, f.front, c.method, c.path, front, unknownSourceBody)
		if status != http.StatusNotFound || body["code"] != codeFrontRouteNotServed || body["error"] != frontRouteSentence {
			t.Errorf("%s %s: %d %v", c.method, c.path, status, body)
		}
	}
	lines := waitLines(t, log, 15)
	if lines[0] != `{"event":"refusal","role":"signer","route":"/acquire","status":404,"code":"front_route_not_served"}` ||
		lines[4] != `{"event":"refusal","role":"signer","status":404,"code":"front_route_not_served"}` {
		t.Fatalf("lines:\n%s", strings.Join(lines, "\n"))
	}
	if status, _, _ := hopSend(t, f.front, http.MethodPost, "/acquire", nil, unknownSourceBody); status != http.StatusUnauthorized {
		t.Fatalf("no front token: %d", status)
	}
	if lines := waitLines(t, log, 16); lines[15] != `{"event":"refusal","role":"signer","route":"/acquire","status":401,"code":"front_identity_missing"}` {
		t.Fatalf("the 401's line: %s", lines[15])
	}
}

// Past the front's token, the route is held to its caller as on the main
// listener: no caller token, or one that does not verify, is the caller's
// 401 with its challenge; a caller's token reaches the route.
func TestTheFrontListenerHoldsEachRequestToItsCallersToken(t *testing.T) {
	f := newFrontFixture(t, nil)
	f.g.answerCodes = true
	front := []string{"Bearer " + f.frontToken}
	for name, authorization := range map[string][]string{
		"no caller token":                     nil,
		"a caller token that does not verify": {"Bearer " + newIssuer(t).mint(t, "ec-1", nil, goodClaims(time.Now()))},
	} {
		status, header, body := hopSend(t, f.front, http.MethodPost, "/acquire", map[string][]string{frontAuthorizationHeader: front, "Authorization": authorization}, unknownSourceBody)
		if status != http.StatusUnauthorized || body["code"] != codeUnauthenticated || header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: %d %v %v", name, status, header, body)
		}
	}
	if status, _, body := hopSend(t, f.front, http.MethodPost, "/acquire", map[string][]string{frontAuthorizationHeader: front, "Authorization": {"Bearer " + f.callerToken}}, unknownSourceBody); status != http.StatusBadRequest {
		t.Fatalf("a caller's token: %d %v", status, body)
	}
}

// The front's identity is never a caller, on either listener: its own
// token in Authorization, a caller token of the front's issuer and
// subject, and a caller token naming the front's audience beside the
// callers' are each refused 401 as the caller's. A caller's token is
// served on both.
func TestTheFrontsIdentityIsNeverACaller(t *testing.T) {
	f := newFrontFixture(t, nil)
	now := time.Now()
	asFront := goodClaims(now)
	asFront["sub"] = frontSubjectT
	both := goodClaims(now)
	both["aud"] = []string{"gateway:acme", frontAudienceT}
	front := []string{"Bearer " + f.frontToken}
	for name, token := range map[string]string{
		"the front's token":                          f.frontToken,
		"a caller token of the front's subject":      f.issuer.mint(t, "ec-1", nil, asFront),
		"a caller token naming the front's audience": f.issuer.mint(t, "ec-1", nil, both),
	} {
		for listener, server := range map[string]*httptest.Server{"main": f.main, "front": f.front} {
			status, _, body := hopSend(t, server, http.MethodPost, "/acquire", map[string][]string{frontAuthorizationHeader: front, "Authorization": {"Bearer " + token}}, unknownSourceBody)
			if status != http.StatusUnauthorized {
				t.Errorf("%s on the %s listener: %d %v", name, listener, status, body)
			}
		}
	}
	for listener, server := range map[string]*httptest.Server{"main": f.main, "front": f.front} {
		if status, _, body := hopSend(t, server, http.MethodPost, "/acquire", map[string][]string{frontAuthorizationHeader: front, "Authorization": {"Bearer " + f.callerToken}}, unknownSourceBody); status != http.StatusBadRequest {
			t.Errorf("a caller's token on the %s listener: %d %v", listener, status, body)
		}
	}
	if _, err := engineToken(f.g.identity, nil, f.issuer.mint(t, "ec-1", nil, both), now); !errors.Is(err, errFrontIdentityHere) {
		t.Fatalf("engineToken: %v", err)
	}
}

// The main listener never reads the front's header: a valid front token and
// no caller token is the caller's 401, and a caller's token is served with
// the header absent or of any value.
func TestTheMainListenerIgnoresTheFrontsHeader(t *testing.T) {
	f := newFrontFixture(t, nil)
	f.g.answerCodes = true
	status, header, body := hopSend(t, f.main, http.MethodPost, "/acquire", map[string][]string{frontAuthorizationHeader: {"Bearer " + f.frontToken}}, unknownSourceBody)
	if status != http.StatusUnauthorized || body["code"] != codeUnauthenticated || header.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("a front token and no caller token: %d %v", status, body)
	}
	for name, front := range map[string][]string{"no front header": nil, "a front header of no token": {"Bearer x"}} {
		if status, _, body := hopSend(t, f.main, http.MethodPost, "/acquire", map[string][]string{frontAuthorizationHeader: front, "Authorization": {"Bearer " + f.callerToken}}, unknownSourceBody); status != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
}

// The second listener holds every request it routes to the gateway-wide
// cap, after the front's token: the routes the main listener passes by
// their path are no exception there. With the cap full a forward with the
// front's token is answered 429 on it while the main listener serves
// /publickey; a request with no front token is answered 401 whatever the
// cap, each counted as unauthenticated, its check under the listener's own
// pool and never the cap's (#708).
func TestTheFrontListenerHoldsEveryRequestUnderTheCap(t *testing.T) {
	f := newFrontFixture(t, nil)
	limiter, err := newRequestLimiter((&fakeLimitClock{}).clock(), 1, map[string]limitEntry{})
	if err != nil {
		t.Fatal(err)
	}
	f.g.limiter = limiter
	main := httptest.NewServer(f.g.handler())
	defer main.Close()
	front := httptest.NewServer(f.g.frontHandler(f.g.routes()))
	defer front.Close()
	paths := []string{"/publickey", keyHistoryRoute, admissionRoute + "1"}
	held, refused := limiter.enter()
	if refused != nil {
		t.Fatal(refused)
	}
	withFront := map[string][]string{frontAuthorizationHeader: {"Bearer " + f.frontToken}}
	if status, _, body := hopSend(t, front, http.MethodPost, "/acquire", withFront, unknownSourceBody); status != http.StatusTooManyRequests || body["limit"] != limitGatewayInFlight {
		t.Errorf("a forward with the cap full: %d %v", status, body)
	}
	if status, _, _ := hopSend(t, main, http.MethodGet, "/publickey", nil, ""); status != http.StatusOK {
		t.Fatalf("the main listener's /publickey with the cap full: %d", status)
	}
	before := limiter.unauthenticatedRefusals()
	for _, path := range paths {
		if status, _, body := hopSend(t, front, http.MethodGet, path, nil, ""); status != http.StatusUnauthorized || body["code"] != codeFrontIdentityMissing {
			t.Errorf("%s with the cap full: %d %v", path, status, body)
		}
	}
	held.release()
	for _, path := range paths {
		if status, _, body := hopSend(t, front, http.MethodGet, path, nil, ""); status != http.StatusUnauthorized || body["code"] != codeFrontIdentityMissing {
			t.Errorf("%s: %d %v", path, status, body)
		}
	}
	if got := limiter.unauthenticatedRefusals() - before; got != int64(2*len(paths)) {
		t.Fatalf("%d counted as unauthenticated", got)
	}
	if n := f.g.frontHeld.Load(); n != 0 {
		t.Fatalf("%d of the listener's own slots still held", n)
	}
}

// mcp.signer.listen holds each front-token check to a pool of its own
// (#708): with it full a request there is answered 429 gateway-in-flight
// and counted as unauthenticated, with no limits configured too, while the
// main listener's callers keep every slot of the gateway-wide cap; a slot
// is given back once the check ends, admitted or refused.
func TestTheFrontListenersOwnPoolBoundsItsTokenChecks(t *testing.T) {
	for _, limits := range []bool{false, true} {
		f := newFrontFixture(t, nil)
		if limits {
			limiter, err := newRequestLimiter((&fakeLimitClock{}).clock(), 1, map[string]limitEntry{})
			if err != nil {
				t.Fatal(err)
			}
			f.g.limiter = limiter
		}
		front := httptest.NewServer(f.g.frontHandler(f.g.routes()))
		withFront := map[string][]string{frontAuthorizationHeader: {"Bearer " + f.frontToken}}
		f.g.frontHeld.Store(frontListenerSlots)
		before := f.g.limiter.unauthenticatedRefusals()
		for _, headers := range []map[string][]string{nil, withFront} {
			if status, _, body := hopSend(t, front, http.MethodPost, "/acquire", headers, unknownSourceBody); status != http.StatusTooManyRequests || body["limit"] != limitGatewayInFlight {
				t.Errorf("limits %v: with the pool full: %d %v", limits, status, body)
			}
		}
		if limits {
			if got := f.g.limiter.unauthenticatedRefusals() - before; got != 2 {
				t.Errorf("%d counted as unauthenticated", got)
			}
			// the gateway-wide cap's one slot is the main listener's
			pass, refused := f.g.limiter.enter()
			if refused != nil {
				t.Fatalf("the pool full took the cap's slot: %v", refused)
			}
			pass.release()
		}
		f.g.frontHeld.Store(frontListenerSlots - 1)
		if status, _, body := hopSend(t, front, http.MethodPost, "/acquire", nil, unknownSourceBody); status != http.StatusUnauthorized || body["code"] != codeFrontIdentityMissing {
			t.Errorf("limits %v: with a slot free, no front token: %d %v", limits, status, body)
		}
		if status, _, body := hopSend(t, front, http.MethodPost, "/acquire", withFront, unknownSourceBody); status != http.StatusUnauthorized || body["code"] == codeFrontIdentityRefused || body["code"] == codeFrontIdentityMissing {
			t.Errorf("limits %v: with a slot free, the front's token: %d %v", limits, status, body)
		}
		if n := f.g.frontHeld.Load(); n != frontListenerSlots-1 {
			t.Errorf("limits %v: %d slots held after the checks", limits, n)
		}
		front.Close()
	}
}

// The pool's slot is given back by a deferred call (#708): a front token
// check that panics, here on a key the verification cannot use, loses none
// of the listener's slots.
func TestAFrontTokenCheckThatPanicsGivesItsSlotBack(t *testing.T) {
	f := newFrontFixture(t, nil)
	f.g.identity.front.verifier.keys["ec-1"] = publicKey{alg: "ES256", key: (*ecdsa.PublicKey)(nil)}
	req := httptest.NewRequest(http.MethodPost, "/acquire", strings.NewReader(unknownSourceBody))
	req.Header.Set(frontAuthorizationHeader, "Bearer "+f.frontToken)
	handler := f.g.frontHandler(f.g.routes())
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the check did not panic")
			}
		}()
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}()
	if n := f.g.frontHeld.Load(); n != 0 {
		t.Fatalf("%d slots held after a check that panicked", n)
	}
}

// The signer's line on a refused front token names a fixed category of
// what failed and quotes nothing of the token: neither its kid nor its alg
// (#708).
func TestTheFrontTokenLineQuotesNothingOfTheToken(t *testing.T) {
	f := newFrontFixture(t, nil)
	said := &syncBuffer{}
	f.g.reportsOut = said
	now := time.Now()
	for _, c := range []struct {
		header map[string]any
		says   string
	}{
		{map[string]any{"kid": "kid-quoted-nowhere"}, "the token's kid is not in the front's key set"},
		{map[string]any{"alg": "RS512"}, "the token's alg is not its key's"},
	} {
		token := f.issuer.mint(t, "ec-1", c.header, frontClaims(now))
		if status, _, _ := hopSend(t, f.front, http.MethodPost, "/acquire", map[string][]string{frontAuthorizationHeader: {"Bearer " + token}}, ""); status != http.StatusUnauthorized {
			t.Fatalf("%v: %d", c.header, status)
		}
		if !f.g.reports.flush(5 * time.Second) {
			t.Fatal("the diagnostics were not delivered")
		}
		line := said.String()
		if !strings.Contains(line, "a request's front token refused ("+codeFrontIdentityRefused+"): "+c.says) {
			t.Fatalf("%v: %q", c.header, line)
		}
		for _, quoted := range []string{"kid-quoted-nowhere", "RS512", "ec-1", "ES256"} {
			if strings.Contains(line, quoted) {
				t.Fatalf("the line quotes %s: %q", quoted, line)
			}
		}
	}
}

// A flood of refused front tokens writes the signer's line for each category
// once in the refusal log's window, not one line each (ADR-0074).
func TestTheFrontTokenLineIsWrittenOnceForEachCategoryInAWindow(t *testing.T) {
	f := newFrontFixture(t, nil)
	said := &syncBuffer{}
	f.g.reportsOut = said
	now := time.Now()
	refused := func(header map[string]any) {
		t.Helper()
		token := f.issuer.mint(t, "ec-1", header, frontClaims(now))
		if status, _, _ := hopSend(t, f.front, http.MethodPost, "/acquire", map[string][]string{frontAuthorizationHeader: {"Bearer " + token}}, ""); status != http.StatusUnauthorized {
			t.Fatalf("%v: %d", header, status)
		}
	}
	for i := 0; i < 20; i++ {
		refused(map[string]any{"kid": "kid-quoted-nowhere"})
	}
	refused(map[string]any{"alg": "RS512"})
	if !f.g.reports.flush(5 * time.Second) {
		t.Fatal("the diagnostics were not delivered")
	}
	if n := strings.Count(said.String(), "a request's front token refused"); n != 2 {
		t.Fatalf("%d lines for 21 refused tokens of two categories, want 2: %q", n, said.String())
	}
}

// The second listener is served with the bounds of a listener off
// loopback, on loopback too.
func TestTheFrontListenersBoundsApplyOnLoopback(t *testing.T) {
	f := newFrontFixture(t, nil)
	s := f.g.frontServer(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8791})
	if s.ReadHeaderTimeout != listenerReadHeaderTimeout || s.ReadTimeout != listenerReadTimeout || s.IdleTimeout != offLoopbackIdleTimeout || s.MaxHeaderBytes != offLoopbackMaxHeaderBytes {
		t.Fatalf("bounds: %v %v %v %d", s.ReadHeaderTimeout, s.ReadTimeout, s.IdleTimeout, s.MaxHeaderBytes)
	}
}

// serveOn serves mcp.signer.listen beside the main listener, names both on
// the readiness line, and stops both at the end of the lifetime.
func TestServeOnServesTheFrontsListenerBeside(t *testing.T) {
	f := newFrontFixture(t, nil)
	g := f.g
	g.bindLifetime(context.Background())
	main, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g.frontListener = front
	if line := g.readinessLine(main.Addr()); !strings.HasSuffix(line, "), and for the MCP front on http://"+front.Addr().String()+"\n") {
		t.Fatalf("readiness line: %q", line)
	}
	done := make(chan error, 1)
	go func() { done <- g.serveOn(main) }()
	resp, err := http.Get("http://" + main.Addr().String() + "/publickey")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("main: %v %v", resp, err)
	}
	resp.Body.Close()
	resp, err = http.Post("http://"+front.Addr().String()+"/acquire", "application/json", strings.NewReader(unknownSourceBody))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("front: %v %v", resp, err)
	}
	resp.Body.Close()
	g.cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("serveOn did not return")
	}
	if c, err := net.Dial("tcp", front.Addr().String()); err == nil {
		c.Close()
		t.Fatal("the front's listener still accepts")
	}
}

// front-reach: enforced for https to a loopback listener alone, partial
// where the hop is plain HTTP across hosts, and no line without mcp.signer;
// it follows listener-reach.
func TestTheFrontReachLine(t *testing.T) {
	for _, c := range []struct {
		reach *frontReach
		state string
	}{
		{&frontReach{https: true, listenLoopback: true}, postureEnforced},
		{&frontReach{https: false, listenLoopback: true}, posturePartial},
		{&frontReach{https: true, listenLoopback: false}, posturePartial},
		{&frontReach{https: false, listenLoopback: false}, posturePartial},
	} {
		lines := frontReachLines(c.reach)
		if len(lines) != 1 || lines[0].name != protectionFrontReach || lines[0].state != c.state {
			t.Errorf("%+v: %v", *c.reach, lines)
		}
		report := hostPosture(postureInput{configured: true, front: c.reach})
		if report.lines[5].name != protectionListenerReach || report.lines[6] != lines[0] {
			t.Errorf("%+v: not after listener-reach: %v", *c.reach, report.lines)
		}
	}
	if frontReachLines(nil) != nil || frontReachOf(&mcpConfig{}) != nil {
		t.Fatal("a line without mcp.signer")
	}
	for _, line := range hostPosture(postureInput{configured: true}).lines {
		if line.name == protectionFrontReach {
			t.Fatal("a line without mcp.signer")
		}
	}
}

// On mcp.signer.listen a delegated call's proof names mcp.signer.url and
// the route, or mcp.publicURL as before; the request's own URL, built from
// the Host its sender names, is not taken there.
func TestADelegatedProofOnTheFrontsListenerNamesTheSignerURL(t *testing.T) {
	h := newDelegationHarness(t, false)
	h.g.identity.front = frontIdentityFor(t, h.issuer)
	frontToken := h.issuer.mint(t, "ec-1", nil, frontClaims(time.Now()))
	front := httptest.NewServer(h.g.frontHandler(h.g.routes()))
	defer front.Close()
	cred := h.credential(t, statement(t, nil))
	post := func(htu, host string) int {
		req, err := http.NewRequest(http.MethodPost, front.URL+"/acquire", strings.NewReader(h.acquireBody("u1", "query")))
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(frontAuthorizationHeader, "Bearer "+frontToken)
		req.Header.Set("Authorization", "DPoP "+cred)
		req.Header.Set("DPoP", h.proof(t, "/acquire", cred, nil, map[string]any{"htu": htu}))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	started := h.g.started.Load()
	if status := post(front.URL+"/acquire", ""); status != http.StatusUnauthorized {
		t.Fatalf("the request's own URL: %d", status)
	}
	if status := post("http://elsewhere.example.internal/acquire", "elsewhere.example.internal"); status != http.StatusUnauthorized {
		t.Fatalf("a URL of the Host the sender names: %d", status)
	}
	if status := post(signerURLT+"/seal", ""); status != http.StatusUnauthorized {
		t.Fatalf("mcp.signer.url with another route: %d", status)
	}
	if h.g.started.Load() != started {
		t.Fatal("a refused proof started a source")
	}
	if status := post(signerURLT+"/acquire", "elsewhere.example.internal"); status != http.StatusOK {
		t.Fatalf("mcp.signer.url and the route: %d", status)
	}
	if status, _ := h.present(t, "/acquire", h.acquireBody("u2", "query"), cred); status != http.StatusOK {
		t.Fatalf("the main listener's own URL: %d", status)
	}
}

// From version 57 no passthrough header takes either of the front's own
// names, whatever their case; below it, as before.
func TestThePassthroughNamesTheFrontReserves(t *testing.T) {
	for _, name := range []string{"Gateway-Front-Authorization", "gateway-front-configuration"} {
		b := binding{platform: "upstream-api", live: &operation{name: "live", passthrough: []passthroughHeader{{name: name, upstream: "X-B"}}}}
		if err := passthroughMatch(b, frontUnitVersion, true); err == nil || strings.Contains(err.Error(), name) && name != "Gateway-Front-Authorization" {
			t.Errorf("%s at %s: %v", name, frontUnitVersion, err)
		}
		if err := passthroughMatch(b, refusalLogVersion, true); err != nil {
			t.Errorf("%s at %s: %v", name, refusalLogVersion, err)
		}
	}
	b := binding{platform: "upstream-api", live: &operation{name: "live", passthrough: []passthroughHeader{{name: "X-Tenant", upstream: "X-B"}}}}
	if err := passthroughMatch(b, frontUnitVersion, true); err != nil {
		t.Fatal(err)
	}
}

// loadFrontIdentity reads the issuer's key file, and gives the identity
// the front's verifier, its subject and the url.
func TestLoadFrontIdentityReadsTheKeyFile(t *testing.T) {
	issuer := newIssuer(t)
	keys := filepath.Join(t.TempDir(), "front.jwks.json")
	if err := os.WriteFile(keys, issuer.keySet(), 0o600); err != nil {
		t.Fatal(err)
	}
	u, _ := parseSignerURL(signerURLT)
	s := &mcpSignerConfig{url: u, front: frontIdentitySpec{issuer: "https://login.example", subject: frontSubjectT, audience: frontAudienceT, keys: keys}}
	id := identityFor(t, issuer)
	if err := loadFrontIdentity(&id, s); err != nil {
		t.Fatal(err)
	}
	if id.front == nil || id.front.url != signerURLT || id.front.subject != frontSubjectT || len(id.front.verifier.keys) != 3 {
		t.Fatalf("front: %+v", id.front)
	}
	if missing, err := id.front.admit([]string{"Bearer " + issuer.mint(t, "ed-1", nil, frontClaims(time.Now()))}, time.Now()); err != nil || missing {
		t.Fatalf("a front token: %v %v", missing, err)
	}
	if err := loadFrontIdentity(nil, s); err == nil {
		t.Fatal("no identity")
	}
	s.front.keys = filepath.Join(t.TempDir(), "absent.json")
	if err := loadFrontIdentity(&id, s); err == nil || !strings.HasPrefix(err.Error(), "mcp.signer.frontIdentity.keys:") {
		t.Fatalf("no key file: %v", err)
	}
}

// goodSigner is a valid mcp.signer: https, to a loopback listener.
func goodSigner(t *testing.T) string {
	t.Helper()
	return signerJSON(t, `"https://signer.example.internal:8443"`, `"127.0.0.1:8791"`, `{"kind":"metadata","audience":"https://signer.example.internal/front"}`)
}

func signerJSON(t *testing.T, url, listen, token string) string {
	t.Helper()
	return `,"signer":{"url":` + url + `,"listen":` + listen + `,"frontIdentity":{"token":` + token +
		`,"issuer":"https://issuer.example.internal","subject":"front-unit-0001","keys":"` + abs(t, t.TempDir(), "front.jwks.json") + `"}}`
}

// frontConfigText is a configuration at version, with an identity, and an
// mcp member of the signer given, and extra at the top level.
func frontConfigText(t *testing.T, version, signer, extra string) string {
	t.Helper()
	identity := `,"identity":{"issuer":"https://callers.example.internal","audience":"https://engine.example.internal","keys":"` + abs(t, t.TempDir(), "callers.jwks.json") + `"}`
	mcp := `,"mcp":{"listen":"127.0.0.1:8792","resource":"https://mcp.example.internal/mcp"` + signer + `}`
	text := engineJSON(t, t.TempDir(), identity+mcp+extra, ``)
	return strings.Replace(text, `"engineVersion":"1"`, `"engineVersion":"`+version+`"`, 1)
}

// mcp.signer's load rules (ADR-0075 §1, §4): each refusal names the
// member and repeats no value of the file.
func TestTheMCPSignerLoadRules(t *testing.T) {
	const metadata = `{"kind":"metadata","audience":"https://signer.example.internal/front"}`
	accept := `,"acceptOtherHostsOverPlainHTTP":true`
	withURL := func(u string) string { return signerJSON(t, `"`+u+`"`, `"127.0.0.1:8791"`, metadata) }
	withListen := func(l string) string {
		return signerJSON(t, `"https://signer.example.internal:8443"`, `"`+l+`"`, metadata)
	}
	withToken := func(token string) string {
		return signerJSON(t, `"https://signer.example.internal:8443"`, `"127.0.0.1:8791"`, token)
	}
	urlForm := "mcp.signer.url must be https:// or http://"
	for _, c := range []struct {
		name, text, says, value string
	}{
		{"below the version", frontConfigText(t, refusalLogVersion, goodSigner(t), ``), "mcp.signer is a version-57 member; engineVersion 56 has no mcp.signer", ""},
		{"a loopback IPv4 url", frontConfigText(t, frontUnitVersion, withURL("https://127.0.0.1:8443"), ``), "mcp.signer.url names a loopback host", "8443"},
		{"a loopback IPv6 url", frontConfigText(t, frontUnitVersion, withURL("https://[::1]:8443"), ``), "mcp.signer.url names a loopback host", "8443"},
		{"a mapped loopback url", frontConfigText(t, frontUnitVersion, withURL("https://[::ffff:127.0.0.1]:8443"), ``), "mcp.signer.url names a loopback host", "8443"},
		{"localhost", frontConfigText(t, frontUnitVersion, withURL("https://localhost:8443"), ``), "mcp.signer.url names a loopback host", "8443"},
		{"a name under localhost", frontConfigText(t, frontUnitVersion, withURL("https://signer.localhost:8443"), ``), "mcp.signer.url names a loopback host", "signer.localhost"},
		{"the unspecified address", frontConfigText(t, frontUnitVersion, withURL("https://0.0.0.0:8443"), ``), "mcp.signer.url names a loopback host", "8443"},
		{"the main listen", frontConfigText(t, frontUnitVersion, withURL("https://127.0.0.1:8787"), ``), "mcp.signer.url names listen, the main listener", "8787"},
		{"the main listen over http", frontConfigText(t, frontUnitVersion, withURL("http://127.0.0.1:8787"), accept), "mcp.signer.url names listen, the main listener", "8787"},
		{"no identity", strings.Replace(frontConfigText(t, frontUnitVersion, goodSigner(t), ``), `"identity":`, `"identityX":`, 1), "", ""},
		{"a path", frontConfigText(t, frontUnitVersion, withURL("https://signer.example.internal:8443/mcp"), ``), urlForm, "signer.example"},
		{"a trailing slash", frontConfigText(t, frontUnitVersion, withURL("https://signer.example.internal/"), ``), urlForm, "signer.example"},
		{"user information", frontConfigText(t, frontUnitVersion, withURL("https://u@signer.example.internal"), ``), urlForm, "signer.example"},
		{"a query", frontConfigText(t, frontUnitVersion, withURL("https://signer.example.internal?a=b"), ``), urlForm, "signer.example"},
		{"a fragment", frontConfigText(t, frontUnitVersion, withURL("https://signer.example.internal#f"), ``), urlForm, "signer.example"},
		{"upper case", frontConfigText(t, frontUnitVersion, withURL("https://Signer.example.internal"), ``), urlForm, "igner.example"},
		{"the default port", frontConfigText(t, frontUnitVersion, withURL("https://signer.example.internal:443"), ``), urlForm, "signer.example"},
		{"a port with a leading zero", frontConfigText(t, frontUnitVersion, withURL("https://signer.example.internal:08443"), ``), urlForm, "08443"},
		{"port 0", frontConfigText(t, frontUnitVersion, withURL("https://signer.example.internal:0"), ``), urlForm, "signer.example"},
		{"another scheme", frontConfigText(t, frontUnitVersion, withURL("ftp://signer.example.internal"), ``), urlForm, "signer.example"},
		{"a name that reads as an address", frontConfigText(t, frontUnitVersion, withURL("https://127.1:8443"), ``), urlForm, "8443"},
		{"an IPv6 literal written another way", frontConfigText(t, frontUnitVersion, withURL("https://[2001:DB8::1]"), ``), urlForm, "2001"},
		{"a zone", frontConfigText(t, frontUnitVersion, withURL("https://[fe80::1%25eth0]"), ``), urlForm, "fe80"},
		{"the listen's port 0", frontConfigText(t, frontUnitVersion, withListen("127.0.0.1:0"), ``), "mcp.signer.listen names port 0", ""},
		{"the main listen's port", frontConfigText(t, frontUnitVersion, withListen("127.0.0.2:8787"), ``), "mcp.signer.listen names the port listen names", "8787"},
		{"a listen that is a name", frontConfigText(t, frontUnitVersion, withListen("signer-host:8791"), accept), "mcp.signer.listen is not an IP address and a port", "signer-host"},
		{"a listen written another way", frontConfigText(t, frontUnitVersion, withListen("[2001:DB8::1]:8791"), accept), "mcp.signer.listen is not an IP address and a port", "2001"},
		{"another token kind", frontConfigText(t, frontUnitVersion, withToken(`{"kind":"exchange","audience":"a"}`), ``), "mcp.signer.frontIdentity.token.kind is", "exchange"},
		{"a path beside metadata", frontConfigText(t, frontUnitVersion, withToken(`{"kind":"metadata","audience":"a","path":"/run/front.jwt"}`), ``), "mcp.signer.frontIdentity.token: unknown member", "/run/front.jwt"},
		{"a file kind with no path", frontConfigText(t, frontUnitVersion, withToken(`{"kind":"file","audience":"a"}`), ``), "mcp.signer.frontIdentity.token: missing member", ""},
		{"a relative token path", frontConfigText(t, frontUnitVersion, withToken(`{"kind":"file","audience":"a","path":"run/front.jwt"}`), ``), "mcp.signer.frontIdentity.token.path must be", "run/front.jwt"},
		{"an audience out of form", frontConfigText(t, frontUnitVersion, withToken(`{"kind":"metadata","audience":"a b"}`), ``), "mcp.signer.frontIdentity.token.audience is 1 to 256", "a b"},
		{"the callers' audience", frontConfigText(t, frontUnitVersion, withToken(`{"kind":"metadata","audience":"https://engine.example.internal"}`), ``), "mcp.signer.frontIdentity.token.audience is identity.audience", "engine.example"},
		{"mcp.resource", frontConfigText(t, frontUnitVersion, withToken(`{"kind":"metadata","audience":"https://mcp.example.internal/mcp"}`), ``), "mcp.signer.frontIdentity.token.audience is mcp.resource", "mcp.example"},
		{"an unknown member", frontConfigText(t, frontUnitVersion, strings.Replace(goodSigner(t), `"url"`, `"proxy":"x","url"`, 1), ``), `mcp.signer: unknown member "proxy"`, ""},
		{"http without the acknowledgement", frontConfigText(t, frontUnitVersion, withURL("http://signer.example.internal:8080"), ``), "mcp.signer: the front's hop crosses hosts in plain HTTP", "8080"},
		{"a listen off loopback without the acknowledgement", frontConfigText(t, frontUnitVersion, withListen("0.0.0.0:8791"), ``), "mcp.signer: the front's hop crosses hosts in plain HTTP", "0.0.0.0"},
		{"the acknowledgement where nothing crosses hosts", frontConfigText(t, frontUnitVersion, goodSigner(t), accept), "acceptOtherHostsOverPlainHTTP is true, and nothing crosses hosts in plain HTTP", "8443"},
		{"the acknowledgement at 57 without mcp.signer", frontConfigText(t, frontUnitVersion, ``, accept), "acceptOtherHostsOverPlainHTTP is true, and listen 127.0.0.1:8787 is a loopback address", ""},
	} {
		_, err := parseEngineConfig([]byte(c.text))
		if c.name == "no identity" {
			if err == nil || !strings.Contains(err.Error(), `unknown member "identityX"`) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.says) || (c.value != "" && strings.Contains(err.Error(), c.value)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// mcp.signer without identity, its own refusal: at load, and of the
	// rule alone
	withIdentity := frontConfigText(t, frontUnitVersion, goodSigner(t), ``)
	from := strings.Index(withIdentity, `,"identity":{`)
	to := from + strings.Index(withIdentity[from:], `}`) + 1
	if _, err := parseEngineConfig([]byte(withIdentity[:from] + withIdentity[to:])); err == nil || !strings.Contains(err.Error(), "mcp.signer needs identity") {
		t.Fatalf("no identity at load: %v", err)
	}
	cfg, err := parseEngineConfig([]byte(frontConfigText(t, frontUnitVersion, goodSigner(t), ``)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.identity = nil
	if err := frontUnitRefusal(cfg, false); err == nil || !strings.HasPrefix(err.Error(), "mcp.signer needs identity") {
		t.Fatalf("no identity: %v", err)
	}
	if s := cfg.mcp.signer; !s.url.https || s.url.host != "signer.example.internal" || s.url.port != 8443 || s.listen != "127.0.0.1:8791" || !s.listenLoopback ||
		s.front.tokenKind != "metadata" || s.front.audience != frontAudienceT || s.front.issuer != "https://issuer.example.internal" || s.front.subject != frontSubjectT {
		t.Fatalf("signer: %+v", *s)
	}
	for name, text := range map[string]string{
		"http with the acknowledgement":                  frontConfigText(t, frontUnitVersion, withURL("http://signer.example.internal:8080"), accept),
		"a listen off loopback with the acknowledgement": frontConfigText(t, frontUnitVersion, withListen("0.0.0.0:8791"), accept),
		"an IPv4 literal":                                frontConfigText(t, frontUnitVersion, withURL("https://192.0.2.10:8443"), ``),
		"an IPv6 literal":                                frontConfigText(t, frontUnitVersion, withURL("https://[2001:db8::1]"), ``),
		"a name of one label":                            frontConfigText(t, frontUnitVersion, withURL("https://signer"), ``),
		"the file kind":                                  frontConfigText(t, frontUnitVersion, withToken(`{"kind":"file","audience":"a","path":"`+abs(t, t.TempDir(), "token.jwt")+`"}`), ``),
	} {
		if _, err := parseEngineConfig([]byte(text)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// On the main listener a delegated proof whose htu is mcp.signer.url and
// the route is refused, whatever Host its sender names (#708): that URL is
// the second listener's, its scheme and host compared without regard to
// letter case and a default port taken as none. Without mcp.signer it is
// served as before, and the main listener's own URL is served throughout.
func TestTheMainListenerRefusesAProofForTheSignerURL(t *testing.T) {
	h := newDelegationHarness(t, false)
	cred := h.credential(t, statement(t, nil))
	post := func(session, host, htu string) int {
		req, err := http.NewRequest(http.MethodPost, h.server.URL+"/acquire", strings.NewReader(h.acquireBody(session, "query")))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "DPoP "+cred)
		req.Header.Set("DPoP", h.proof(t, "/acquire", cred, nil, map[string]any{"htu": htu}))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	host := strings.TrimPrefix(signerURLT, "https://")
	upper := "SIGNER.Example.Internal:8443"
	if status := post("u1", host, signerURLT+"/acquire"); status != http.StatusOK {
		t.Fatalf("without mcp.signer: %d", status)
	}
	if status := post("u1c", upper, "https://"+upper+"/acquire"); status != http.StatusOK {
		t.Fatalf("without mcp.signer, another letter case: %d", status)
	}
	u, ok := parseSignerURL(signerURLT)
	if !ok {
		t.Fatal("the url does not parse")
	}
	wireFrontURL(h.g.delegation, &mcpConfig{publicURL: h.g.delegation.frontURL, signer: &mcpSignerConfig{url: u}})
	started := h.g.started.Load()
	if status := post("u2", host, signerURLT+"/acquire"); status != http.StatusUnauthorized {
		t.Fatalf("mcp.signer.url on the main listener: %d", status)
	}
	if status := post("u2c", upper, "https://"+upper+"/acquire"); status != http.StatusUnauthorized {
		t.Fatalf("mcp.signer.url in another letter case on the main listener: %d", status)
	}
	// a url without a port, named with the scheme's default port
	bare, ok := parseSignerURL("https://signer.example.internal")
	if !ok {
		t.Fatal("the url without a port does not parse")
	}
	wireFrontURL(h.g.delegation, &mcpConfig{publicURL: h.g.delegation.frontURL, signer: &mcpSignerConfig{url: bare}})
	if status := post("u2p", "signer.example.internal:443", "https://signer.example.internal:443/acquire"); status != http.StatusUnauthorized {
		t.Fatalf("mcp.signer.url with the default port on the main listener: %d", status)
	}
	if h.g.started.Load() != started {
		t.Fatal("a refused proof started a source")
	}
	if status, _ := h.present(t, "/acquire", h.acquireBody("u3", "query"), cred); status != http.StatusOK {
		t.Fatalf("the main listener's own URL: %d", status)
	}
}

// A full table gives up its ended entries: a run of distinct lines does
// not silence the lines that come after its window.
func TestTheFrontTokenLinesTableGivesUpEndedEntries(t *testing.T) {
	n := &frontRefusalNotes{}
	t0 := time.Unix(1700000000, 0)
	for i := 0; i < frontRefusalCategories; i++ {
		if !n.due("line "+strconv.Itoa(i), t0) {
			t.Fatalf("line %d was not due in an empty table", i)
		}
	}
	if n.due("another", t0.Add(time.Second)) {
		t.Fatal("a line past the table's bound was written inside the window")
	}
	if !n.due("another", t0.Add(refusalLogWindow)) {
		t.Fatal("a new line stayed silenced after the window of the lines that filled the table")
	}
	if len(n.at) > frontRefusalCategories {
		t.Fatalf("the table holds %d entries", len(n.at))
	}
}
