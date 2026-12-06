package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hopURLT is the signer's url in these tests: a name the hop's stand-in
// resolver resolves to an address of the documentation range, which the
// stand-in dialer connects to a local listener.
const hopURLT = "http://signer.example.internal:8080"

// hopRequest is one request a listener received over the hop.
type hopRequest struct {
	path          string
	front         []string
	authorization string
	configuration []string
}

// hopRecorder records each request a listener receives.
type hopRecorder struct {
	mu   sync.Mutex
	seen []hopRequest
}

func (r *hopRecorder) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.seen = append(r.seen, hopRequest{path: req.URL.Path, front: req.Header.Values(frontAuthorizationHeader), authorization: req.Header.Get("Authorization"), configuration: req.Header.Values(frontConfigurationHeader)})
		r.mu.Unlock()
		h.ServeHTTP(w, req)
	})
}

func (r *hopRecorder) requests() []hopRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]hopRequest(nil), r.seen...)
}

// hopStandIns stand in for the dialer's resolver, this host's addresses
// and the dial: names resolve by table, and an address of the table is
// dialed at a local listener. Nothing reaches a real network or resolver.
type hopStandIns struct {
	names  map[string][]netip.Addr
	own    []netip.Addr
	ownErr error
	at     map[string]string

	mu     sync.Mutex
	dialed []string
}

func (s *hopStandIns) install(d *frontDialer) {
	d.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if addrs, ok := s.names[host]; ok {
			return addrs, nil
		}
		return nil, &net.DNSError{Err: "no such host in this test", Name: host, IsNotFound: true}
	}
	d.own = func() ([]netip.Addr, error) { return s.own, s.ownErr }
	d.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		s.mu.Lock()
		s.dialed = append(s.dialed, address)
		s.mu.Unlock()
		target, ok := s.at[address]
		if !ok {
			return nil, errors.New("nothing listens there in this test")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
}

func (s *hopStandIns) dials() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.dialed...)
}

func listenerAddr(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "http://") }

// hopSpec is the front's identity of these tests, of the kind given.
func hopSpec(kind, path string) frontIdentitySpec {
	return frontIdentitySpec{tokenKind: kind, tokenPath: path, audience: frontAudienceT, issuer: "https://login.example", subject: frontSubjectT}
}

// attachHop gives server the hop of mcp.signer at hopURLT, with the
// stand-ins and fetch as its token's source.
func attachHop(t *testing.T, s *mcpServer, ins *hopStandIns, fetch func(context.Context) (string, error)) *frontHop {
	t.Helper()
	u, ok := parseSignerURL(hopURLT)
	if !ok {
		t.Fatal("the hop's url does not parse")
	}
	hop := newFrontHop(&mcpSignerConfig{url: u, listen: "127.0.0.1:8791", front: hopSpec(frontTokenFile, filepath.Join(t.TempDir(), "front.token"))})
	ins.install(hop.dialer)
	hop.tokens.fetch = fetch
	s.front, s.signer, s.client = hop, hop.url, hop.client
	return hop
}

// hopPair is the MCP fixture's front reaching its signer's second listener
// over the hop, the signer's front identity the fixture issuer's.
type hopPair struct {
	f        *mcpFixture
	listener *hopRecorder
	ins      *hopStandIns
	hop      *frontHop
	fetches  *atomic.Int32
	said     *syncBuffer
}

func newHopPair(t *testing.T, tokens ...string) *hopPair {
	t.Helper()
	f := newMCPFixture(t, true)
	f.service.identity.front = frontIdentityFor(t, f.issuer)
	f.service.identity.front.url = hopURLT
	rec := &hopRecorder{}
	second := httptest.NewServer(rec.wrap(f.service.frontHandler(f.service.routes())))
	t.Cleanup(second.Close)
	ins := &hopStandIns{
		names: map[string][]netip.Addr{"signer.example.internal": {netip.MustParseAddr("192.0.2.10")}},
		own:   []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("fe80::1")},
		at:    map[string]string{"192.0.2.10:8080": listenerAddr(second)},
	}
	if len(tokens) == 0 {
		tokens = []string{f.issuer.mint(t, "ec-1", nil, frontClaims(time.Now()))}
	}
	p := &hopPair{f: f, listener: rec, ins: ins, fetches: &atomic.Int32{}, said: &syncBuffer{}}
	p.hop = attachHop(t, f.server, ins, func(context.Context) (string, error) {
		n := int(p.fetches.Add(1))
		if n > len(tokens) {
			n = len(tokens)
		}
		return tokens[n-1], nil
	})
	f.server.log = p.said
	return p
}

// toolResult is a tools/call answer's result and its structured content.
func toolResult(t *testing.T, code int, body map[string]any) (map[string]any, map[string]any) {
	t.Helper()
	if code != http.StatusOK {
		t.Fatalf("tools/call answered %d: %v", code, body)
	}
	result := resultOf(t, body)
	structured, _ := result["structuredContent"].(map[string]any)
	return result, structured
}

// toolAnswer is a tools/call's result and structured content.
func (f *mcpFixture) toolAnswer(t *testing.T, sid, call string, headers map[string]string) (map[string]any, map[string]any) {
	t.Helper()
	code, _, body := f.call(t, http.MethodPost, sid, call, headers)
	return toolResult(t, code, body)
}

// noAddressSaid holds the diagnostics stream to naming none of the hop's
// names or addresses.
func noAddressSaid(t *testing.T, said string, addresses ...string) {
	t.Helper()
	for _, a := range append(addresses, "signer.example.internal", "192.0.2.10") {
		if strings.Contains(said, a) {
			t.Fatalf("the diagnostics stream names %s: %q", a, said)
		}
	}
}

// With mcp.signer the front reaches the signer's second listener at its
// url (ADR-0075 §3): a call and a seal are admitted there and answered as
// over loopback, every forward carries the front's token in its own header
// beside the caller's Authorization, and the one token held serves both.
func TestTheFrontReachesTheSignerInAnotherUnit(t *testing.T) {
	p := newHopPair(t)
	sid := p.f.open(t)
	result, structured := p.f.toolAnswer(t, sid, toolCall(1, "screen.lookup", `{"subject":"acme"}`, `{"io.judgment-pack/session":"hop-1"}`), nil)
	if result["isError"] == true {
		t.Fatalf("a call over the hop: %v", result)
	}
	if receipt, _ := structured["receipt"].(map[string]any); receipt == nil || receipt["sessionId"] != "hop-1" || receipt["source"] != "screen/live" {
		t.Fatalf("the receipt: %v", structured["receipt"])
	}
	result, _ = p.f.toolAnswer(t, sid, toolCall(2, mcpSealTool, `{"session":"hop-1"}`, ""), nil)
	if result["isError"] == true {
		t.Fatalf("a seal over the hop: %v", result)
	}
	seen := p.listener.requests()
	if len(seen) != 2 || seen[0].path != "/acquire" || seen[1].path != "/seal" {
		t.Fatalf("the second listener received %+v", seen)
	}
	for _, r := range seen {
		if len(r.front) != 1 || !strings.HasPrefix(r.front[0], "Bearer ") || r.authorization != "Bearer "+p.f.token {
			t.Fatalf("a forward's headers: front %q, authorization %q", r.front, r.authorization)
		}
	}
	if seen[0].front[0] != seen[1].front[0] || p.fetches.Load() != 1 {
		t.Fatalf("the token held served %d fetches", p.fetches.Load())
	}
	if dials := p.ins.dials(); len(dials) == 0 || dials[0] != "192.0.2.10:8080" {
		t.Fatalf("dialed %v", dials)
	}
	if line := p.hop.startLine(); !strings.Contains(line, "over plain HTTP, acknowledged") || strings.Contains(line, "signer.example.internal") {
		t.Fatalf("the start line: %q", line)
	}
}

// A delegated call reaches the second listener with its credential and its
// proof, the proof made for mcp.signer.url's /acquire (ADR-0075 §8a), and
// the front's token beside them.
func TestADelegatedCallReachesTheSignerInAnotherUnit(t *testing.T) {
	h := newDelegationHarness(t, false)
	h.g.identity.front = frontIdentityFor(t, h.issuer)
	h.g.identity.front.url = hopURLT
	rec := &hopRecorder{}
	second := httptest.NewServer(rec.wrap(h.g.frontHandler(h.g.routes())))
	t.Cleanup(second.Close)
	f := delegationFront(t, h)
	ins := &hopStandIns{names: map[string][]netip.Addr{"signer.example.internal": {netip.MustParseAddr("192.0.2.10")}}, at: map[string]string{"192.0.2.10:8080": listenerAddr(second)}}
	token := h.issuer.mint(t, "ed-1", nil, frontClaims(time.Now()))
	attachHop(t, f.server, ins, func(context.Context) (string, error) { return token, nil })
	root := statement(t, nil)
	cred := h.credential(t, root, childOf(t, root, nil))
	sid := f.open(t)
	headers := map[string]string{"Delegation-Authorization": "DPoP " + cred, "DPoP": h.proof(t, "/acquire", cred, nil, map[string]any{"htu": hopURLT + "/acquire"})}
	result, structured := f.toolAnswer(t, sid, ticketsCall(1, "d1"), headers)
	if result["isError"] == true {
		t.Fatalf("a delegated call over the hop: %v", result)
	}
	if member, _ := structured["receipt"].(map[string]any)["delegation"].(map[string]any); member == nil {
		t.Fatalf("the receipt names no delegation: %v", structured["receipt"])
	}
	seen := rec.requests()
	if len(seen) != 1 || seen[0].path != "/acquire" || len(seen[0].front) != 1 || seen[0].front[0] != "Bearer "+token || seen[0].authorization != "DPoP "+cred {
		t.Fatalf("the second listener received %+v", seen)
	}
}

// With no token of its own to be had the front forwards nothing (ADR-0075
// §3): the call and the seal are answered front_identity_unavailable, 503,
// saying the call did not run; the diagnostics stream names the kind and
// the member, never a token or an address; and a call within the latch
// does not ask the source again.
func TestNoFrontTokenForwardsNothing(t *testing.T) {
	p := newHopPair(t)
	var fetches atomic.Int32
	p.hop.tokens.fetch = func(context.Context) (string, error) {
		fetches.Add(1)
		return "", &frontTokenProblem{member: "mcp.signer.frontIdentity.token.path", why: "the token file is not there"}
	}
	sid := p.f.open(t)
	for i, call := range []string{
		toolCall(1, "screen.lookup", `{}`, `{"io.judgment-pack/session":"none-1"}`),
		toolCall(2, mcpSealTool, `{"session":"none-1"}`, ""),
	} {
		result, structured := p.f.toolAnswer(t, sid, call, nil)
		if result["isError"] != true || structured["code"] != codeFrontIdentityUnavailable || structured["status"] != float64(http.StatusServiceUnavailable) || structured["error"] != frontIdentityUnavailableSentence {
			t.Fatalf("call %d: %v", i, result)
		}
	}
	if seen := p.listener.requests(); len(seen) != 0 {
		t.Fatalf("forwarded without a token: %+v", seen)
	}
	if dials := p.ins.dials(); len(dials) != 0 {
		t.Fatalf("dialed without a token: %v", dials)
	}
	if fetches.Load() != 1 {
		t.Fatalf("the source was asked %d times within the latch", fetches.Load())
	}
	waitUntil(t, "the diagnostic", func() bool { return strings.Contains(p.said.String(), "not sent") })
	said := p.said.String()
	if !strings.Contains(said, "(kind file): mcp.signer.frontIdentity.token.path: the token file is not there") || strings.Contains(said, "did not answer") {
		t.Fatalf("the diagnostics stream: %q", said)
	}
	noAddressSaid(t, said)
}

// A 401 the signer answers with a front code is the front's, not the
// caller's (ADR-0075 §3): a tool error with the code and no transport
// challenge, the token held let go so that a forward after the latch
// obtains another, and one within it none (#708); a 401 of the caller's
// token is still the transport's.
func TestARefusedFrontTokenIsLetGo(t *testing.T) {
	stranger := newIssuer(t)
	p := newHopPair(t)
	good := p.f.issuer.mint(t, "ec-1", nil, frontClaims(time.Now()))
	refused := stranger.mint(t, "ec-1", nil, frontClaims(time.Now()))
	var fetches atomic.Int32
	p.hop.tokens.fetch = func(context.Context) (string, error) {
		if fetches.Add(1) == 1 {
			return refused, nil
		}
		return good, nil
	}
	sid := p.f.open(t)
	code, header, body := p.f.call(t, http.MethodPost, sid, toolCall(1, "screen.lookup", `{}`, `{"io.judgment-pack/session":"let-1"}`), nil)
	result, structured := toolResult(t, code, body)
	if header.Get("WWW-Authenticate") != "" || result["isError"] != true || structured["code"] != codeFrontIdentityRefused || structured["status"] != float64(http.StatusUnauthorized) || structured["error"] != frontIdentityRefusedSentence {
		t.Fatalf("a refused front token: %q %v", header.Get("WWW-Authenticate"), result)
	}
	// within the latch the drop set, no token is asked for and nothing is
	// forwarded
	result, structured = p.f.toolAnswer(t, sid, toolCall(2, "screen.lookup", `{}`, `{"io.judgment-pack/session":"let-1"}`), nil)
	if result["isError"] != true || structured["code"] != codeFrontIdentityUnavailable || fetches.Load() != 1 || len(p.listener.requests()) != 1 {
		t.Fatalf("a call within the latch, after %d fetches: %v", fetches.Load(), result)
	}
	p.hop.tokens.mu.Lock()
	p.hop.tokens.now = func() time.Time { return time.Now().Add(frontTokenLatch) }
	p.hop.tokens.mu.Unlock()
	result, _ = p.f.toolAnswer(t, sid, toolCall(4, "screen.lookup", `{}`, `{"io.judgment-pack/session":"let-1"}`), nil)
	if result["isError"] == true || fetches.Load() != 2 {
		t.Fatalf("the next call after the latch, after %d fetches: %v", fetches.Load(), result)
	}
	seen := p.listener.requests()
	if len(seen) != 2 || seen[0].front[0] != "Bearer "+refused || seen[1].front[0] != "Bearer "+good {
		t.Fatalf("the second listener received %+v", seen)
	}
	// the caller's token refused at the second listener, the front's
	// admitted: the transport's challenge, as on loopback
	other := identityFor(t, newIssuer(t))
	other.front = p.f.service.identity.front
	p.f.service.identity = &other
	code, header, body = p.f.call(t, http.MethodPost, sid, toolCall(3, "screen.lookup", `{}`, ""), nil)
	if code != http.StatusUnauthorized || !strings.HasPrefix(header.Get("WWW-Authenticate"), `Bearer resource_metadata=`) {
		t.Fatalf("the caller's token refused: %d %q %v", code, header.Get("WWW-Authenticate"), body)
	}
	if fetches.Load() != 2 {
		t.Fatal("the caller's refusal let the front's token go")
	}
}

// The hop takes no proxy from the environment (ADR-0075 §3): its
// transport's Proxy is nil, so the proxy variables are never consulted, and
// the call reaches the signer directly. Setting the variables here would
// prove nothing: the standard library reads them once per process (#708),
// so the nil Proxy is what this test holds.
func TestTheHopTakesNoProxyFromTheEnvironment(t *testing.T) {
	p := newHopPair(t)
	if transport := p.hop.client.Transport.(*http.Transport); transport.Proxy != nil {
		t.Fatal("the hop's transport takes a proxy")
	}
	sid := p.f.open(t)
	result, _ := p.f.toolAnswer(t, sid, toolCall(1, "screen.lookup", `{}`, ""), nil)
	if result["isError"] == true || len(p.listener.requests()) != 1 {
		t.Fatalf("the call: %v", result)
	}
}

// dialRefusedCall is a call whose dial the hop refuses: nothing forwarded
// or dialed, the tool error front_dial_refused, and a diagnostic of the
// category that names no address.
func dialRefusedCall(t *testing.T, p *hopPair, category string, addresses ...string) {
	t.Helper()
	sid := p.f.open(t)
	result, structured := p.f.toolAnswer(t, sid, toolCall(1, "screen.lookup", `{}`, ""), nil)
	if result["isError"] != true || structured["code"] != codeFrontDialRefused || structured["status"] != float64(http.StatusServiceUnavailable) || structured["error"] != frontDialRefusedSentence {
		t.Fatalf("the call: %v", result)
	}
	if seen, dials := p.listener.requests(), p.ins.dials(); len(seen) != 0 || len(dials) != 0 {
		t.Fatalf("forwarded %+v, dialed %v", seen, dials)
	}
	waitUntil(t, "the diagnostic", func() bool { return strings.Contains(p.said.String(), "not sent") })
	said := p.said.String()
	if !strings.Contains(said, category) || strings.Contains(said, "did not answer") {
		t.Fatalf("the diagnostics stream: %q", said)
	}
	noAddressSaid(t, said, addresses...)
}

// A url whose name resolves to a loopback address is never dialed
// (ADR-0075 §3), whichever of the name's addresses is the loopback one.
func TestTheHopDialsNoLoopbackAddress(t *testing.T) {
	for _, addrs := range [][]string{{"127.0.0.1"}, {"::1"}, {"::ffff:127.0.0.1"}, {"192.0.2.10", "127.0.0.2"}, {"0.0.0.0"}} {
		p := newHopPair(t)
		resolved := make([]netip.Addr, len(addrs))
		for i, a := range addrs {
			resolved[i] = netip.MustParseAddr(a)
		}
		p.ins.names["signer.example.internal"] = resolved
		for _, a := range addrs {
			p.ins.at[net.JoinHostPort(a, "8080")] = p.ins.at["192.0.2.10:8080"]
		}
		dialRefusedCall(t, p, "a loopback or unspecified address", addrs...)
	}
}

// Nor is an address one of this host's interfaces holds: a front that
// shares the signer's network namespace would reach it there (ADR-0075 §3).
// A host whose addresses cannot be read is refused the same way.
func TestTheHopDialsNoAddressOfItsOwnHost(t *testing.T) {
	p := newHopPair(t)
	p.ins.own = append(p.ins.own, netip.MustParseAddr("192.0.2.10"))
	dialRefusedCall(t, p, "an address of this host's own")

	p = newHopPair(t)
	p.ins.own, p.ins.ownErr = nil, errors.New("the interfaces could not be listed")
	dialRefusedCall(t, p, "this host's own addresses could not be read")

	// the dialer at once: a literal is held as a resolved name is
	d := &frontDialer{own: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("2001:db8::7")}, nil },
		dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("dialed") }}
	for _, addr := range []string{"[2001:db8::7]:8080", "[::ffff:127.0.0.1]:8080", "127.0.0.1:8080"} {
		var refusal *frontDialRefusal
		if _, err := d.dialContext(context.Background(), "tcp", addr); !errors.As(err, &refusal) {
			t.Fatalf("%s: %v", addr, err)
		}
	}
}

// A redirect from the signer is answered as the status it is, and its
// Location is never asked.
func TestTheHopFollowsNoRedirect(t *testing.T) {
	p := newHopPair(t)
	elsewhere := &hopRecorder{}
	target := httptest.NewServer(elsewhere.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) })))
	t.Cleanup(target.Close)
	redirecting := httptest.NewServer(p.listener.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://elsewhere.example.internal:8080"+r.URL.Path, http.StatusTemporaryRedirect)
	})))
	t.Cleanup(redirecting.Close)
	p.ins.at["192.0.2.10:8080"] = listenerAddr(redirecting)
	p.ins.names["elsewhere.example.internal"] = []netip.Addr{netip.MustParseAddr("192.0.2.20")}
	p.ins.at["192.0.2.20:8080"] = listenerAddr(target)
	sid := p.f.open(t)
	result, structured := p.f.toolAnswer(t, sid, toolCall(1, "screen.lookup", `{}`, ""), nil)
	if result["isError"] != true || structured["status"] != float64(http.StatusTemporaryRedirect) {
		t.Fatalf("a redirect: %v", result)
	}
	if len(p.listener.requests()) != 1 || len(elsewhere.requests()) != 0 {
		t.Fatalf("the redirect was followed: %d", len(elsewhere.requests()))
	}
}

// unsignedToken is a compact JWS of claims whose signature nothing checks:
// the front reads its claims without verifying them.
func unsignedToken(claims map[string]any) string {
	header, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c2lnbmF0dXJl"
}

// The start, and every fetch after it, holds the token's claims to the
// configuration (ADR-0075 §3): each refusal names the member and never the
// value.
func TestTheFrontTokenClaimsAreHeldToTheConfiguration(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	with := func(change map[string]any) string {
		claims := frontClaims(now)
		for k, v := range change {
			if v == nil {
				delete(claims, k)
			} else {
				claims[k] = v
			}
		}
		return unsignedToken(claims)
	}
	file := newFrontTokenSource(hopSpec(frontTokenFile, "/run/front.token"), keyServiceMetadataBase)
	metadata := newFrontTokenSource(hopSpec(federatedTokenMetadata, ""), keyServiceMetadataBase)
	if until, err := file.holdable(with(nil), now); err != nil || !until.Equal(now.Add(50*time.Minute-time.Minute)) {
		t.Fatalf("a good token: %v %v", until, err)
	}
	if _, err := file.holdable(with(map[string]any{"aud": []any{frontAudienceT}}), now); err != nil {
		t.Fatalf("a file token's audience array of one: %v", err)
	}
	// an iat ahead of now by the signer's leeway is taken, as the signer
	// takes it (#708)
	if _, err := file.holdable(with(map[string]any{"iat": now.Add(tokenLeeway).Unix()}), now); err != nil {
		t.Fatalf("an iat ahead by the leeway: %v", err)
	}
	for _, c := range []struct {
		name, token, member, value string
		source                     *frontTokenSource
	}{
		{"another iss", with(map[string]any{"iss": "https://other.example.internal"}), "mcp.signer.frontIdentity.issuer: ", "other.example.internal", file},
		{"another aud", with(map[string]any{"aud": "https://other.example.internal/front"}), "mcp.signer.frontIdentity.token.audience: ", "other.example.internal", file},
		{"a second aud", with(map[string]any{"aud": []any{frontAudienceT, "https://other.example.internal/front"}}), "mcp.signer.frontIdentity.token.audience: ", "other.example.internal", file},
		{"a metadata aud array", with(map[string]any{"aud": []any{frontAudienceT}}), "mcp.signer.frontIdentity.token.audience: ", "", metadata},
		{"another sub", with(map[string]any{"sub": "front-unit-9999"}), "mcp.signer.frontIdentity.subject: ", "front-unit-9999", file},
		{"no iat", with(map[string]any{"iat": nil}), "mcp.signer.frontIdentity.token: ", "", file},
		{"an iat not an integer", with(map[string]any{"iat": "early"}), "mcp.signer.frontIdentity.token: ", "early", file},
		{"over an hour", with(map[string]any{"iat": now.Add(-2 * time.Minute).Unix(), "exp": now.Add(58*time.Minute + time.Second).Unix()}), "mcp.signer.frontIdentity.token: ", "", file},
		{"an iat below zero", with(map[string]any{"iat": -1 << 62}), "mcp.signer.frontIdentity.token: ", "", file},
		{"an iat in the future", with(map[string]any{"iat": now.Add(tokenLeeway + time.Second).Unix()}), "mcp.signer.frontIdentity.token: the token obtained has an iat in the future", "", file},
		{"lapsing within the margin", with(map[string]any{"iat": now.Add(-50 * time.Minute).Unix(), "exp": now.Add(30 * time.Second).Unix()}), "mcp.signer.frontIdentity.token: ", "", file},
		{"no exp", with(map[string]any{"exp": nil}), "mcp.signer.frontIdentity.token: ", "", file},
		{"not a compact JWS", "a.b", "mcp.signer.frontIdentity.token: ", "", file},
		{"a payload not base64url", "a.b=c.d", "mcp.signer.frontIdentity.token: ", "", file},
	} {
		_, err := c.source.holdable(c.token, now)
		var problem *frontTokenProblem
		if !errors.As(err, &problem) || !errors.Is(err, errFrontIdentityUnavailable) || !strings.HasPrefix(err.Error(), c.member) {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.value != "" && strings.Contains(err.Error(), c.value) {
			t.Fatalf("%s: the refusal repeats the value: %v", c.name, err)
		}
	}
	// at start: the server's first token, refused by its member
	f := newMCPFixture(t, true)
	attachHop(t, f.server, &hopStandIns{}, func(context.Context) (string, error) {
		return unsignedToken(map[string]any{"iss": "https://other.example.internal", "sub": frontSubjectT, "aud": frontAudienceT, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}), nil
	})
	if err := f.server.frontStart(context.Background()); err == nil || !strings.HasPrefix(err.Error(), "mcp.signer.frontIdentity.issuer: ") || strings.Contains(err.Error(), "other.example.internal") {
		t.Fatalf("the start: %v", err)
	}
	f.server.front = nil
	if err := f.server.frontStart(context.Background()); err != nil {
		t.Fatalf("without mcp.signer: %v", err)
	}
}

// One token held, obtained by one fetch at a time that the calls needing
// it wait for, refreshed a minute before its exp, let go on a refusal, and
// not fetched again for 2 seconds after a fetch failed (ADR-0075 §3).
func TestTheFrontHoldsOneTokenAndFetchesOneAtATime(t *testing.T) {
	var mu sync.Mutex
	clock := time.Unix(1_900_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	advance := func(d time.Duration) {
		mu.Lock()
		clock = clock.Add(d)
		mu.Unlock()
	}
	s := newFrontTokenSource(hopSpec(frontTokenFile, "/run/front.token"), keyServiceMetadataBase)
	s.now = now
	var fetches atomic.Int32
	gate := make(chan struct{})
	var failing atomic.Bool
	s.fetch = func(context.Context) (string, error) {
		fetches.Add(1)
		<-gate
		if failing.Load() {
			return "", errors.New("the source is down")
		}
		at := now()
		return unsignedToken(map[string]any{"iss": "https://login.example", "sub": frontSubjectT, "aud": frontAudienceT, "iat": at.Unix(), "exp": at.Add(50 * time.Minute).Unix()}), nil
	}
	ctx := context.Background()
	results := make(chan string, 5)
	for i := 0; i < 5; i++ {
		go func() {
			token, err := s.token(ctx)
			if err != nil {
				token = "error: " + err.Error()
			}
			results <- token
		}()
	}
	waitUntil(t, "the fetch to start", func() bool { return fetches.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	close(gate)
	first := <-results
	for i := 1; i < 5; i++ {
		if got := <-results; got != first || strings.HasPrefix(got, "error") {
			t.Fatalf("a waiter got %q, not %q", got, first)
		}
	}
	if fetches.Load() != 1 {
		t.Fatalf("%d fetches for five calls", fetches.Load())
	}
	// held until a minute before exp, then fetched again
	advance(48*time.Minute + 59*time.Second)
	if got, _ := s.token(ctx); got != first || fetches.Load() != 1 {
		t.Fatalf("a held token was fetched again (%d)", fetches.Load())
	}
	advance(2 * time.Second)
	second, err := s.token(ctx)
	if err != nil || second == first || fetches.Load() != 2 {
		t.Fatalf("the refresh: %v, %d fetches", err, fetches.Load())
	}
	// a refusal of another token lets nothing go; of the one held, it
	s.drop(first)
	if got, _ := s.token(ctx); got != second || fetches.Load() != 2 {
		t.Fatal("a refusal of another token let the one held go")
	}
	s.drop(second)
	// the drop latches as a failed fetch does: within 2 seconds no other
	// token is asked for (#708)
	if _, err := s.token(ctx); !errors.Is(err, errFrontIdentityUnavailable) || !strings.Contains(err.Error(), "the signer refused the token held") || fetches.Load() != 2 {
		t.Fatalf("within the latch of a drop: %v, %d fetches", err, fetches.Load())
	}
	advance(frontTokenLatch)
	failing.Store(true)
	if _, err := s.token(ctx); !errors.Is(err, errFrontIdentityUnavailable) || fetches.Load() != 3 {
		t.Fatalf("a failed fetch: %v, %d fetches", err, fetches.Load())
	}
	advance(1900 * time.Millisecond)
	if _, err := s.token(ctx); err == nil || fetches.Load() != 3 {
		t.Fatalf("within the latch: %v, %d fetches", err, fetches.Load())
	}
	failing.Store(false)
	advance(200 * time.Millisecond)
	if _, err := s.token(ctx); err != nil || fetches.Load() != 4 {
		t.Fatalf("after the latch: %v, %d fetches", err, fetches.Load())
	}
	// a fetch that does not end within the wait is no token
	defer func(was time.Duration) { frontTokenWait = was }(frontTokenWait)
	frontTokenWait = 50 * time.Millisecond
	stalled := make(chan struct{})
	defer close(stalled)
	slow := newFrontTokenSource(hopSpec(frontTokenFile, "/run/front.token"), keyServiceMetadataBase)
	slow.fetch = func(context.Context) (string, error) { <-stalled; return "", errors.New("late") }
	if _, err := slow.token(ctx); !errors.Is(err, errFrontIdentityUnavailable) || !strings.Contains(err.Error(), "no token was obtained") {
		t.Fatalf("a stalled fetch: %v", err)
	}
}

// A fetch that heeds no deadline, as a read of the file kind that hangs,
// ends at frontTokenFetchTimeout (#708): the call is refused then, not at
// its own wait, the fetch is no longer in flight, and its failure is
// latched. After the latch no other read is started while the hung one has
// not returned (#712): the call fails at once, latched again. Once it has
// returned, another fetch is made.
func TestAFetchThatHangsEndsAtItsDeadline(t *testing.T) {
	defer func(wait, timeout time.Duration) { frontTokenWait, frontTokenFetchTimeout = wait, timeout }(frontTokenWait, frontTokenFetchTimeout)
	frontTokenWait, frontTokenFetchTimeout = 10*time.Second, 50*time.Millisecond
	var mu sync.Mutex
	clock := time.Unix(1_900_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	s := newFrontTokenSource(hopSpec(frontTokenFile, "/run/front.token"), keyServiceMetadataBase)
	s.now = now
	hung := make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(hung)
		}
	}()
	var fetches atomic.Int32
	s.fetch = func(context.Context) (string, error) {
		if fetches.Add(1) == 1 {
			<-hung // heeds no deadline
			return "", errors.New("late")
		}
		at := now()
		return unsignedToken(map[string]any{"iss": "https://login.example", "sub": frontSubjectT, "aud": frontAudienceT, "iat": at.Unix(), "exp": at.Add(50 * time.Minute).Unix()}), nil
	}
	ctx := context.Background()
	began := time.Now()
	if _, err := s.token(ctx); !errors.Is(err, errFrontIdentityUnavailable) || time.Since(began) > 5*time.Second {
		t.Fatalf("a fetch that hangs: %v after %v", err, time.Since(began))
	}
	s.mu.Lock()
	inFlight, latched := s.fetching != nil, s.failed != nil && s.failedUntil.After(now())
	s.mu.Unlock()
	if inFlight || !latched {
		t.Fatalf("after the deadline: in flight %v, latched %v", inFlight, latched)
	}
	if _, err := s.token(ctx); err == nil || fetches.Load() != 1 {
		t.Fatalf("within the latch: %v, %d fetches", err, fetches.Load())
	}
	later := func() {
		mu.Lock()
		clock = clock.Add(frontTokenLatch)
		mu.Unlock()
	}
	later()
	began = time.Now()
	if _, err := s.token(ctx); !errors.Is(err, errFrontIdentityUnavailable) || fetches.Load() != 1 || time.Since(began) > 5*time.Second {
		t.Fatalf("after the latch, the read still hung: %v, %d fetches, after %v", err, fetches.Load(), time.Since(began))
	}
	released = true
	close(hung)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		reading := s.reading
		s.mu.Unlock()
		if !reading {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the hung read returned, but is still counted")
		}
	}
	later()
	if token, err := s.token(ctx); err != nil || token == "" || fetches.Load() != 2 {
		t.Fatalf("after the hung read returned: %v, %d fetches", err, fetches.Load())
	}
}

// The metadata kind asks the platform's metadata server, here a stand-in at
// a loopback literal, by the adapters' rules (ADR-0067): the flavor header
// asked and answered once, 200, a bounded answer, and no redirect.
func TestTheMetadataKindAsksByTheAdaptersRules(t *testing.T) {
	var mode atomic.Value
	var asked atomic.Int32
	var bad atomic.Value
	bad.Store("")
	good := func() string {
		now := time.Now()
		return unsignedToken(map[string]any{"iss": "https://login.example", "sub": frontSubjectT, "aud": frontAudienceT, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	}
	elsewhere := &atomic.Int32{}
	stand := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			elsewhere.Add(1)
			return
		}
		asked.Add(1)
		if r.URL.Path != metadataIdentityPath || r.URL.Query().Get("audience") != frontAudienceT || r.URL.Query().Get("format") != "full" || r.Header.Get("Metadata-Flavor") != metadataFlavor {
			bad.Store(r.URL.String())
		}
		switch mode.Load() {
		case "good":
			w.Header().Set("Metadata-Flavor", metadataFlavor)
			fmt.Fprintln(w, good())
		case "no flavor":
			fmt.Fprint(w, good())
		case "two flavors":
			w.Header().Add("Metadata-Flavor", metadataFlavor)
			w.Header().Add("Metadata-Flavor", metadataFlavor)
			fmt.Fprint(w, good())
		case "refused":
			w.Header().Set("Metadata-Flavor", metadataFlavor)
			w.WriteHeader(http.StatusNotFound)
		case "redirect":
			w.Header().Set("Metadata-Flavor", metadataFlavor)
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "large":
			w.Header().Set("Metadata-Flavor", metadataFlavor)
			fmt.Fprint(w, strings.Repeat("a", frontMetadataAnswerLimit+1))
		case "not a token":
			w.Header().Set("Metadata-Flavor", metadataFlavor)
			fmt.Fprint(w, "not-a-token")
		}
	}))
	t.Cleanup(stand.Close)
	source := func() *frontTokenSource { return newFrontTokenSource(hopSpec(federatedTokenMetadata, ""), stand.URL) }
	mode.Store("good")
	if token, err := source().token(context.Background()); err != nil || strings.Count(token, ".") != 2 || bad.Load() != "" {
		t.Fatalf("a good answer: %v (asked %v)", err, bad.Load())
	}
	for _, c := range []struct{ mode, says string }{
		{"no flavor", "without its flavor header"},
		{"two flavors", "without its flavor header"},
		{"refused", "refused the request (404)"},
		{"redirect", "redirect, which is not followed"},
		{"large", "more than 16 KiB"},
		{"not a token", "holds no compact JWS"},
	} {
		mode.Store(c.mode)
		_, err := source().token(context.Background())
		if !errors.Is(err, errFrontIdentityUnavailable) || !strings.Contains(err.Error(), c.says) || strings.Contains(err.Error(), "127.0.0.1") {
			t.Fatalf("%s: %v", c.mode, err)
		}
	}
	if elsewhere.Load() != 0 {
		t.Fatal("the metadata server's redirect was followed")
	}
	if _, err := newFrontTokenSource(hopSpec(federatedTokenMetadata, ""), "https://192.0.2.1").fetchMetadata(context.Background()); err == nil {
		t.Fatal("a metadata base over https was asked")
	}
}

// The file kind reads the configured path each time a token is needed,
// under the trusted-file rule: a final newline allowed, a file past the
// bound, an absent file and (on Unix) one others may write refused, none
// naming the path.
func TestTheFileKindReadsUnderTheTrustedFileRule(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "front.token")
	token := func(sub string) string {
		now := time.Now()
		return unsignedToken(map[string]any{"iss": "https://login.example", "sub": sub, "aud": frontAudienceT, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	}
	first := token(frontSubjectT)
	if err := os.WriteFile(path, []byte(first+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newFrontTokenSource(hopSpec(frontTokenFile, path), keyServiceMetadataBase)
	if got, err := s.token(context.Background()); err != nil || got != first {
		t.Fatalf("the file's token: %v", err)
	}
	// the platform replaces it; the next fetch reads what is there now
	second := unsignedToken(map[string]any{"iss": "https://login.example", "sub": frontSubjectT, "aud": frontAudienceT, "iat": time.Now().Unix(), "exp": time.Now().Add(59 * time.Minute).Unix()})
	if err := os.WriteFile(path, []byte(second), 0o600); err != nil {
		t.Fatal(err)
	}
	s.drop(first)
	// past the latch the drop sets (#708)
	s.mu.Lock()
	s.now = func() time.Time { return time.Now().Add(frontTokenLatch) }
	s.mu.Unlock()
	if got, err := s.token(context.Background()); err != nil || got != second {
		t.Fatalf("the replaced file: %v", err)
	}
	refused := func(name, why string) {
		t.Helper()
		_, err := newFrontTokenSource(hopSpec(frontTokenFile, path), keyServiceMetadataBase).token(context.Background())
		if !errors.Is(err, errFrontIdentityUnavailable) || !strings.HasPrefix(err.Error(), "mcp.signer.frontIdentity.token.path: ") || !strings.Contains(err.Error(), why) || strings.Contains(err.Error(), dir) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("a", maxTokenBytes+2)), 0o600); err != nil {
		t.Fatal(err)
	}
	refused("past the bound", "more than a token")
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(path, []byte(first), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o620); err != nil {
			t.Fatal(err)
		}
		refused("group-writable", "writable beyond its owner")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	refused("absent", "not there")
}

// The reach check (ADR-0075 §5): with mcp.signer an absent seed is
// accepted beside a denial; without it, refused as before; and a seed the
// front can open, or any other answer, is refused either way.
func TestTheReachCheckAcceptsAnAbsenceWithMCPSignerAlone(t *testing.T) {
	seed := filepath.Join(t.TempDir(), "gateway.seed")
	host := func(seedAnswer error) mcpReachHost {
		return mcpReachHost{euid: frontendUID, gid: frontendUID, groups: func() ([]int, error) { return nil, nil }, caps: func() (bool, string) { return true, "" },
			open: func(path string) error {
				if path == seed {
					return seedAnswer
				}
				return fs.ErrPermission
			}}
	}
	without := engineConfig{seed: seed, store: filepath.Join(t.TempDir(), "store"), mcp: &mcpConfig{}}
	with := without
	with.mcp = &mcpConfig{signer: &mcpSignerConfig{}}
	if err := mcpReachCheck(without, host(fs.ErrNotExist)); err == nil || !strings.Contains(err.Error(), "not a denial") {
		t.Fatalf("an absent seed without mcp.signer: %v", err)
	}
	if err := mcpReachCheck(with, host(fs.ErrNotExist)); err != nil {
		t.Fatalf("an absent seed with mcp.signer: %v", err)
	}
	if err := mcpReachCheck(with, host(fs.ErrPermission)); err != nil {
		t.Fatalf("a denied seed with mcp.signer: %v", err)
	}
	for _, c := range []engineConfig{with, without} {
		if err := mcpReachCheck(c, host(nil)); err == nil || !strings.Contains(err.Error(), "can open the seed") {
			t.Fatalf("a readable seed: %v", err)
		}
		if err := mcpReachCheck(c, host(errors.New("an input/output error"))); err == nil || !strings.Contains(err.Error(), "not a denial") {
			t.Fatalf("another answer: %v", err)
		}
	}
}

// pinnedLive pins a live operation's snapshot, which no load reads.
const pinnedLive = `,"operationDescriptors":{"live":"sha256:abababababababababababababababababababababababababababababababab"}`

// signerFileText is a configuration at 57 with an identity, mcp.signer
// and a platform whose user the account lookup is asked for.
func signerFileText(t *testing.T, signer string) string {
	t.Helper()
	catalog := catalogWith(t, map[string]string{"tickets": mcpRereadTickets})
	platform := platformJSONFor(t, "passed", "tickets@"+digestOf(mcpRereadTickets), "engine-passed", pinnedLive, "live")
	identity := `,"identity":{"issuer":"https://callers.example.internal","audience":"https://engine.example.internal","keys":"` + abs(t, t.TempDir(), "callers.jwks.json") + `"}`
	mcp := `,"mcp":{"listen":"127.0.0.1:8792","resource":"https://mcp.example.internal/mcp"` + signer + `}`
	return strings.Replace(engineJSON(t, catalog, identity+mcp, platform), `"engineVersion":"1"`, `"engineVersion":"`+frontUnitVersion+`"`, 1)
}

// With mcp.signer, gateway mcp looks no platform's user up, since its unit
// need not have them (ADR-0075 §5); without it, and in serve, a user the
// host does not have refuses the file as before.
func TestGatewayMCPLooksUpNoPlatformUserWithMCPSigner(t *testing.T) {
	nobody := stubAccounts(map[string]int{})
	write := func(text string) string {
		path := filepath.Join(t.TempDir(), "engine.json")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	with, without := write(signerFileText(t, goodSigner(t))), write(signerFileText(t, ""))
	cfg, _, err := mcpLoadConfig(with, nobody)
	if err != nil || len(cfg.platforms) != 1 || cfg.platforms[0].uid != -1 || cfg.platforms[0].home != "" {
		t.Fatalf("gateway mcp with mcp.signer: %v", err)
	}
	if _, _, err := mcpLoadConfig(without, nobody); err == nil || !strings.Contains(err.Error(), "platform passed") {
		t.Fatalf("gateway mcp without mcp.signer: %v", err)
	}
	if _, _, err := loadEngineConfig(with, nobody); err == nil || !strings.Contains(err.Error(), "platform passed") {
		t.Fatalf("serve with mcp.signer: %v", err)
	}
	if cfg, _, err := mcpLoadConfig(without, stubAccounts(map[string]int{"engine-passed": 2103})); err != nil || cfg.platforms[0].uid != 2103 {
		t.Fatalf("gateway mcp without mcp.signer, the user there: %v", err)
	}
}

// A passthrough header of either name the front reserves is refused at
// load from 57 (ADR-0075 §2), by the binding's own name in the catalog.
func TestAPassthroughHeaderOfAReservedNameIsRefusedAtLoad(t *testing.T) {
	accounts := stubAccounts(map[string]int{"engine-passed": 2103})
	for _, name := range []string{frontAuthorizationHeader, strings.ToLower(frontConfigurationHeader)} {
		binding := strings.Replace(mcpRereadTickets, `"name":"X-Subject-Token"`, `"name":"`+name+`"`, 1)
		catalog := catalogWith(t, map[string]string{"tickets": binding})
		platform := platformJSONFor(t, "passed", "tickets@"+digestOf(binding), "engine-passed", pinnedLive, "live")
		identity := `,"identity":{"issuer":"https://callers.example.internal","audience":"https://engine.example.internal","keys":"` + abs(t, t.TempDir(), "callers.jwks.json") + `"}`
		text := strings.Replace(engineJSON(t, catalog, identity, platform), `"engineVersion":"1"`, `"engineVersion":"`+frontUnitVersion+`"`, 1)
		path := filepath.Join(t.TempDir(), "engine.json")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadEngineConfig(path, accounts); err == nil || !strings.Contains(err.Error(), "the MCP front's own, which engineVersion "+frontUnitVersion+" reserves") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	path := filepath.Join(t.TempDir(), "engine.json")
	if err := os.WriteFile(path, []byte(signerFileText(t, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadEngineConfig(path, accounts); err != nil {
		t.Fatalf("a name of its own: %v", err)
	}
}

// Several instances behind one url (ADR-0075 §7): the front routes nothing,
// and relays the signer's coded session refusals as it does on loopback.
func TestTheHopRelaysTheSessionRefusalsOfSeveralInstances(t *testing.T) {
	p := newHopPair(t)
	for _, code := range []string{sessionHeldElsewhereCode, sessionLeftOpenCode} {
		instance := httptest.NewServer(p.listener.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			fmt.Fprintf(w, `{"error":"the session is another instance's","code":%q}`, code)
		})))
		t.Cleanup(instance.Close)
		p.ins.at["192.0.2.10:8080"] = listenerAddr(instance)
		p.hop.client.CloseIdleConnections()
		sid := p.f.open(t)
		result, structured := p.f.toolAnswer(t, sid, toolCall(1, "screen.lookup", `{}`, `{"io.judgment-pack/session":"elsewhere-1"}`), nil)
		if result["isError"] != true || structured["code"] != code || structured["status"] != float64(http.StatusConflict) {
			t.Fatalf("%s: %v", code, result)
		}
	}
	if seen := p.listener.requests(); len(seen) != 2 || len(seen[1].front) != 1 {
		t.Fatalf("the instances received %+v", seen)
	}
}
