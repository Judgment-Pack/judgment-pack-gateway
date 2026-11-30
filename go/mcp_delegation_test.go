package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// A delegated call through the MCP front (ADR-0069): the front relays the
// caller's credential, proof and chain to the one /acquire of the call they
// came with, byte for byte, holds them to form and size alone, keeps
// nothing, and answers /acquire's refusal as the call's.

// forwarded is one request the recording signer received.
type forwarded struct {
	authorization string
	proofs        []string
	body          string
}

// recordingSigner answers every forward with status and body, and keeps
// what each forward carried.
func recordingSigner(t *testing.T, status int, answer string) (*httptest.Server, func() []forwarded) {
	t.Helper()
	var mu sync.Mutex
	var seen []forwarded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, forwarded{authorization: r.Header.Get("Authorization"), proofs: r.Header.Values("DPoP"), body: string(body)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []forwarded {
		mu.Lock()
		defer mu.Unlock()
		return append([]forwarded(nil), seen...)
	}
}

const relayAcquired = `{"result":{},"receipt":{"kind":"acquisition"},"salts":{}}`

// delegatingFront is the identity fixture's front, its configuration naming
// a delegation, forwarding to a recording signer.
func delegatingFront(t *testing.T, status int, answer string) (*mcpFixture, func() []forwarded) {
	t.Helper()
	f := newMCPFixture(t, true)
	f.server.cfg.delegation = &delegationSpec{}
	signer, seen := recordingSigner(t, status, answer)
	f.server.signer = signer.URL
	return f, seen
}

func chainHeader(raw string) string { return base64.RawURLEncoding.EncodeToString([]byte(raw)) }

// The values go to /acquire as they arrived, and to that call alone: the
// next call, on the same transport session or another, is the call made
// without them, byte for byte, under the bearer.
func TestMCPFrontRelaysADelegationToItsCallAlone(t *testing.T) {
	f, seen := delegatingFront(t, http.StatusOK, relayAcquired)
	sid := f.open(t)
	call := toolCall(1, "screen.lookup", `{"q":"x"}`, `{"io.judgment-pack/session":"s1"}`)
	if code, _, body := f.call(t, http.MethodPost, sid, call, nil); code != http.StatusOK || resultOf(t, body)["isError"] == true {
		t.Fatalf("a call without a delegation: %d %v", code, body)
	}
	chain := `[{"id":"a", "depth":0}]` // the caller's bytes, spaces kept
	headers := map[string]string{"Delegation-Authorization": "DPoP jpd1_abc", "DPoP": "h.p.s", "Delegation-Chain": chainHeader(chain)}
	if code, _, body := f.call(t, http.MethodPost, sid, call, headers); code != http.StatusOK || resultOf(t, body)["isError"] == true {
		t.Fatalf("a delegated call: %d %v", code, body)
	}
	if code, _, body := f.call(t, http.MethodPost, sid, call, nil); code != http.StatusOK {
		t.Fatalf("the next call: %d %v", code, body)
	}
	other := f.open(t)
	if code, _, body := f.call(t, http.MethodPost, other, call, nil); code != http.StatusOK {
		t.Fatalf("another session's call: %d %v", code, body)
	}
	got := seen()
	if len(got) != 4 {
		t.Fatalf("four forwards, got %d", len(got))
	}
	plain := got[0]
	if plain.authorization != "Bearer "+f.token || len(plain.proofs) != 0 || strings.Contains(plain.body, "delegation") {
		t.Fatalf("a call without a delegation is forwarded as before: %+v", plain)
	}
	delegated := got[1]
	if delegated.authorization != "DPoP jpd1_abc" || len(delegated.proofs) != 1 || delegated.proofs[0] != "h.p.s" {
		t.Fatalf("the credential and the proof, as they arrived: %+v", delegated)
	}
	want := strings.Replace(plain.body, `,"arguments":`, `,"delegation":`+chain+`,"arguments":`, 1)
	if delegated.body != want {
		t.Fatalf("the chain is the body's delegation member, byte for byte:\n%s\nwant\n%s", delegated.body, want)
	}
	for i, next := range got[2:] {
		if next.authorization != plain.authorization || len(next.proofs) != 0 || next.body != plain.body {
			t.Fatalf("call %d after the delegated one carries a value of it: %+v", i+3, next)
		}
	}
}

// Each value is held to its form and bound at the front, and a call that
// fails is refused as invalid params with nothing forwarded; so is any
// delegation where the configuration names none.
func TestMCPFrontHoldsADelegationToFormAndSize(t *testing.T) {
	f, seen := delegatingFront(t, http.StatusOK, relayAcquired)
	sid := f.open(t)
	cred := "DPoP jpd1_abc"
	for name, headers := range map[string]map[string]string{
		"an oversize proof":               {"Delegation-Authorization": cred, "DPoP": strings.Repeat("p", maxProofSize+1)},
		"an oversize credential":          {"Delegation-Authorization": "DPoP jpd1_" + strings.Repeat("a", mcpMaxDelegationAuthorization)},
		"an oversize chain":               {"Delegation-Authorization": cred, "Delegation-Chain": chainHeader(`"` + strings.Repeat("a", mcpMaxDelegationChain) + `"`)},
		"an identity token":               {"Delegation-Authorization": "Bearer " + f.token},
		"a short token, not a credential": {"Delegation-Authorization": "Bearer eyJhbGciOiJ.e30.sig"},
		"no scheme":                       {"Delegation-Authorization": "jpd1_abc"},
		"a proof with no credential":      {"DPoP": "h.p.s"},
		"a chain with no credential":      {"Delegation-Chain": chainHeader(`[]`)},
		"a chain not base64url":           {"Delegation-Authorization": cred, "Delegation-Chain": "W10="},
		"a chain not one value":           {"Delegation-Authorization": cred, "Delegation-Chain": chainHeader(`1,"session":"other"`)},
		"an empty chain":                  {"Delegation-Authorization": cred, "Delegation-Chain": ""},
		"two proofs":                      {"Delegation-Authorization": cred, "DPoP": "a.b.c", "Proof-Second": "d.e.f"},
	} {
		req, _ := http.NewRequest(http.MethodPost, f.front.URL+mcpEndpoint, strings.NewReader(toolCall(2, "screen.lookup", `{}`, "")))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+f.token)
		req.Header.Set("Mcp-Session-Id", sid)
		for k, v := range headers {
			if k == "Proof-Second" {
				continue
			}
			req.Header[http.CanonicalHeaderKey(k)] = []string{v}
		}
		if second, ok := headers["Proof-Second"]; ok {
			req.Header.Add("DPoP", second)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		e, _ := out["error"].(map[string]any)
		if resp.StatusCode != http.StatusOK || e == nil || e["code"] != float64(rpcInvalidParams) || !strings.HasSuffix(e["message"].(string), "nothing was forwarded") {
			t.Fatalf("%s: %d %s", name, resp.StatusCode, raw)
		}
		if strings.Contains(string(raw), "jpd1_") || strings.Contains(string(raw), f.token) {
			t.Fatalf("%s: the refusal repeats a value: %s", name, raw)
		}
	}
	if n := len(seen()); n != 0 {
		t.Fatalf("a refused delegation forwarded %d calls", n)
	}
	// at the bounds, each value is relayed
	at := map[string]string{"Delegation-Authorization": "DPoP jpd1_" + strings.Repeat("a", mcpMaxDelegationAuthorization-len("DPoP jpd1_")), "DPoP": strings.Repeat("p", maxProofSize)}
	if code, _, body := f.call(t, http.MethodPost, sid, toolCall(3, "screen.lookup", `{}`, ""), at); code != http.StatusOK || body["error"] != nil {
		t.Fatalf("values at their bounds: %d %v", code, body)
	}
	if n := len(seen()); n != 1 {
		t.Fatalf("values at their bounds are forwarded once: %d", n)
	}
	// a configuration that names no delegation carries none
	f.server.cfg.delegation = nil
	_, _, body := f.call(t, http.MethodPost, sid, toolCall(4, "screen.lookup", `{}`, ""), map[string]string{"Delegation-Authorization": cred})
	if e, _ := body["error"].(map[string]any); e == nil || !strings.Contains(e["message"].(string), "admits no delegated calls") {
		t.Fatalf("a delegation where none is configured: %v", body)
	}
	if n := len(seen()); n != 1 {
		t.Fatalf("a delegation where none is configured was forwarded: %d", n)
	}
}

// /acquire's refusal of a delegated call, its 401 included, is the call's
// error result, carrying the status and the signer's reason and nothing
// more; without a delegation a 401 stays the transport's, as before.
func TestMCPFrontAnswersADelegatedRefusalAsTheCalls(t *testing.T) {
	f, _ := delegatingFront(t, http.StatusUnauthorized, `{"error":"the proof of possession does not hold: the proof's htu is not the request's URI","refusal":"credential-mismatch"}`)
	sid := f.open(t)
	code, header, body := f.call(t, http.MethodPost, sid, toolCall(1, "screen.lookup", `{}`, ""), map[string]string{"Delegation-Authorization": "DPoP jpd1_abc", "DPoP": "h.p.s"})
	if code != http.StatusOK || header.Get("WWW-Authenticate") != "" {
		t.Fatalf("a delegated 401 is not the transport's: %d %v", code, header)
	}
	result := resultOf(t, body)
	structured := result["structuredContent"].(map[string]any)
	if result["isError"] != true || structured["status"] != float64(http.StatusUnauthorized) || structured["error"] != "the proof of possession does not hold: the proof's htu is not the request's URI" {
		t.Fatalf("the refusal as the call's: %v", result)
	}
	if _, more := structured["refusal"]; more || len(structured) != 3 {
		t.Fatalf("no new detail: %v", structured)
	}
	if code, header, _ := f.call(t, http.MethodPost, sid, toolCall(2, "screen.lookup", `{}`, ""), nil); code != http.StatusUnauthorized || header.Get("WWW-Authenticate") == "" {
		t.Fatalf("a 401 without a delegation stays the transport's: %d %v", code, header)
	}
}

// The seal tool is made under the bearer: a delegation beside it is not
// relayed.
func TestMCPFrontSealsUnderTheBearer(t *testing.T) {
	f, seen := delegatingFront(t, http.StatusOK, `{"sealed":true}`)
	sid := f.open(t)
	code, _, body := f.call(t, http.MethodPost, sid, toolCall(1, mcpSealTool, `{"session":"s1"}`, ""), map[string]string{"Delegation-Authorization": "DPoP jpd1_abc", "DPoP": "h.p.s"})
	if code != http.StatusOK || body["error"] != nil {
		t.Fatalf("seal: %d %v", code, body)
	}
	if got := seen(); len(got) != 1 || got[0].authorization != "Bearer "+f.token || len(got[0].proofs) != 0 {
		t.Fatalf("the seal is forwarded under the bearer alone: %+v", got)
	}
}

// --- through a gateway that admits delegated calls -------------------------

// delegationFront is a front, under the harness's issuer, for the harness's
// gateway: its one live tool tickets.query.
func delegationFront(t *testing.T, h *delegationHarness) *mcpFixture {
	t.Helper()
	u, _ := net.ResolveTCPAddr("tcp", strings.TrimPrefix(h.server.URL, "http://"))
	id := h.g.identity
	cfg := engineConfig{
		authority:  "gateway:test",
		listen:     u.String(),
		identity:   &identitySpec{issuer: id.issuer, audience: id.audience, keys: "/keys.json"},
		delegation: &delegationSpec{},
		platforms:  []platformConfig{{name: "tickets", binding: "tickets@sha256:" + strings.Repeat("ef", 32)}},
		mcp:        &mcpConfig{listen: "127.0.0.1:0", resource: "https://engine.test/mcp", sessions: 4, idleSeconds: 60, concurrency: 2, callsPerMinute: 100},
	}
	server, err := newDeclaredMCPTestServer(t, cfg, map[string]binding{"tickets": {platform: "tickets", live: &operation{shape: "mcp", tools: []string{"query"}}}}, id, "")
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(server.httpHandler())
	t.Cleanup(front.Close)
	return &mcpFixture{server: server, front: front, token: h.token(t, testSubjectSub)}
}

func ticketsCall(id int, session string) string {
	return toolCall(id, "tickets.query", `{"key":"k"}`, `{"io.judgment-pack/session":"`+session+`"}`)
}

// A DPoP-bound delegated call through the front, its proof made for the
// /acquire request the front makes, is admitted and receipted as it is over
// HTTP; a proof made for the front's own URL is refused by /acquire and
// starts nothing; and the next call, without the values, is the bearer's.
func TestMCPFrontDPoPBoundDelegatedCall(t *testing.T) {
	h := newDelegationHarness(t, false)
	root := statement(t, nil)
	child := childOf(t, root, nil)
	cred := h.credential(t, root, child)
	f := delegationFront(t, h)
	sid := f.open(t)

	headers := map[string]string{"Delegation-Authorization": "DPoP " + cred, "DPoP": h.proof(t, "/acquire", cred, nil, nil)}
	code, _, body := f.call(t, http.MethodPost, sid, ticketsCall(1, "d1"), headers)
	result := resultOf(t, body)
	if code != http.StatusOK || result["isError"] == true {
		t.Fatalf("a DPoP-bound call through the front: %d %v", code, body)
	}
	receipt := result["structuredContent"].(map[string]any)["receipt"].(map[string]any)
	if member, _ := receipt["delegation"].(map[string]any); member == nil || member["id"] != child["id"] {
		t.Fatalf("the receipt's delegation member: %v", receipt["delegation"])
	}
	if who := receipt["caller"].(map[string]any); who["tokenDigest"] != tokenDigestOf(cred) {
		t.Fatalf("the receipt names the credential: %v", who)
	}

	started := h.g.started.Load()
	wrong := map[string]string{"Delegation-Authorization": "DPoP " + cred, "DPoP": h.proof(t, "/mcp", cred, nil, map[string]any{"htu": f.front.URL + mcpEndpoint})}
	code, header, body := f.call(t, http.MethodPost, sid, ticketsCall(2, "d1"), wrong)
	result = resultOf(t, body)
	structured := result["structuredContent"].(map[string]any)
	if code != http.StatusOK || header.Get("WWW-Authenticate") != "" || result["isError"] != true || structured["status"] != float64(http.StatusUnauthorized) || !strings.Contains(structured["error"].(string), "htu") {
		t.Fatalf("a proof for the front's URL: %d %v", code, body)
	}
	if h.g.started.Load() != started {
		t.Fatal("a refused proof started a source")
	}

	code, _, body = f.call(t, http.MethodPost, sid, ticketsCall(3, "d1"), nil)
	result = resultOf(t, body)
	if code != http.StatusOK || result["isError"] == true {
		t.Fatalf("the next call, under the bearer: %d %v", code, body)
	}
	receipt = result["structuredContent"].(map[string]any)["receipt"].(map[string]any)
	if _, delegated := receipt["delegation"]; delegated || receipt["caller"].(map[string]any)["tokenDigest"] == tokenDigestOf(cred) {
		t.Fatalf("the next call carried the delegation: %v", receipt)
	}
}

// A delegated call under a bearer credential, with the chain it believes it
// acts under, is admitted through the front; a chain not its own is refused
// by /acquire.
func TestMCPFrontBearerDelegatedCallWithItsChain(t *testing.T) {
	h := newDelegationHarness(t, true)
	readOnly := statement(t, map[string]any{"scope": map[string]any{"sources": []any{scopeOf("tickets/live", []any{"query"}, []any{"read-external"}, map[string]any{})}}})
	status, out := h.bind(t, []map[string]any{readOnly}, "null")
	if status != http.StatusOK || out["tokenType"] != "Bearer" {
		t.Fatalf("bind: %d %v", status, out)
	}
	cred := out["credential"].(string)
	f := delegationFront(t, h)
	sid := f.open(t)
	own, _ := json.Marshal([]any{readOnly})
	code, _, body := f.call(t, http.MethodPost, sid, ticketsCall(1, "b1"), map[string]string{"Delegation-Authorization": "Bearer " + cred, "Delegation-Chain": chainHeader(string(own))})
	result := resultOf(t, body)
	if code != http.StatusOK || result["isError"] == true {
		t.Fatalf("a bearer delegated call with its chain: %d %v", code, body)
	}
	receipt := result["structuredContent"].(map[string]any)["receipt"].(map[string]any)
	if member, _ := receipt["delegation"].(map[string]any); member == nil || member["id"] != readOnly["id"] {
		t.Fatalf("the receipt's delegation member: %v", receipt["delegation"])
	}
	other, _ := json.Marshal([]any{statement(t, nil)})
	code, _, body = f.call(t, http.MethodPost, sid, ticketsCall(2, "b1"), map[string]string{"Delegation-Authorization": "Bearer " + cred, "Delegation-Chain": chainHeader(string(other))})
	result = resultOf(t, body)
	if code != http.StatusOK || result["isError"] != true || result["structuredContent"].(map[string]any)["status"] != float64(http.StatusUnauthorized) {
		t.Fatalf("a chain not its own: %d %v", code, body)
	}
}

// --- a proof made for the MCP server's URL (mcp.publicURL) ---------------

// mcp.publicURL is a version-53 member, refused by name below it, and held
// to an absolute https URL, or an http URL of a loopback host, with a path
// and no user information, query or fragment.
func TestMCPPublicURLIsAVersion53Member(t *testing.T) {
	at := func(version, url string) (engineConfig, error) {
		text := strings.Replace(engineJSON(t, t.TempDir(), `,"mcp":{"listen":"127.0.0.1:8788","publicURL":"`+url+`"}`, ``), `"engineVersion":"1"`, `"engineVersion":"`+version+`"`, 1)
		return parseEngineConfig([]byte(text))
	}
	if _, err := at("52", "https://engine.example/mcp"); err == nil || !strings.Contains(err.Error(), "mcp.publicURL is a version-53 member; engineVersion 52 has no mcp.publicURL") {
		t.Fatalf("below 53: %v", err)
	}
	for _, good := range []string{"https://engine.example/mcp", "https://lb.example:8443/engine/mcp", "http://127.0.0.1:8788/mcp", "http://[::1]:8788/mcp", "http://localhost:8788/mcp"} {
		cfg, err := at(mcpPublicURLVersion, good)
		if err != nil || cfg.mcp.publicURL != good {
			t.Fatalf("%s at 53: %v", good, err)
		}
	}
	for _, bad := range []string{"http://engine.example/mcp", "https://engine.example", "https://engine.example/mcp?x=1", "https://engine.example/mcp#f", "https://user@engine.example/mcp", "ftp://engine.example/mcp", "/mcp", "https:///mcp",
		"https://Engine.example/mcp", "https://engine.example:443/mcp", "http://127.0.0.1:80/mcp", "http://LOCALHOST:8788/mcp"} {
		if _, err := at(mcpPublicURLVersion, bad); err == nil || !strings.Contains(err.Error(), "mcp.publicURL:") {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}

// The start hands the delegation service the configuration's mcp.publicURL,
// and leaves it empty for a configuration with no delegation or no mcp
// section.
func TestTheStartWiresMCPPublicURLIntoTheDelegationService(t *testing.T) {
	d := &delegationService{}
	wireFrontURL(d, &mcpConfig{publicURL: "https://engine.example/mcp"})
	if d.frontURL != "https://engine.example/mcp" {
		t.Fatalf("frontURL %q", d.frontURL)
	}
	d = &delegationService{}
	wireFrontURL(d, nil)
	wireFrontURL(nil, &mcpConfig{publicURL: "https://engine.example/mcp"})
	if d.frontURL != "" {
		t.Fatalf("frontURL %q without an mcp section", d.frontURL)
	}
}

// A proof a standard DPoP client makes, for the MCP server's URL, passes
// through the server where the configuration names that URL; sent directly
// to /acquire it passes once, and is refused when replayed through either
// path, since the one jti memory holds both; any other URL, and the
// server's URL at /act, are refused.
func TestMCPFrontURLProofIsSingleUseAcrossBothPaths(t *testing.T) {
	h := newDelegationHarness(t, false)
	root := statement(t, nil)
	cred := h.credential(t, root)
	f := delegationFront(t, h)
	frontURL := f.front.URL + mcpEndpoint
	h.d.frontURL = frontURL
	sid := f.open(t)
	forFront := func() string { return h.proof(t, "/mcp", cred, nil, map[string]any{"htu": frontURL}) }
	through := func(id int, proof string) (bool, map[string]any) {
		_, _, body := f.call(t, http.MethodPost, sid, ticketsCall(id, "u1"), map[string]string{"Delegation-Authorization": "DPoP " + cred, "DPoP": proof})
		result := resultOf(t, body)
		return result["isError"] != true, result
	}
	direct := func(path, body, proof string) int {
		status, _ := h.post(t, path, body, map[string]string{"Authorization": "DPoP " + cred, "DPoP": proof})
		return status
	}

	first := forFront()
	if ok, result := through(1, first); !ok {
		t.Fatalf("a proof for the server's URL, through it: %v", result)
	}
	if status := direct("/acquire", h.acquireBody("u1", "query"), first); status != http.StatusUnauthorized {
		t.Fatalf("that proof again, directly: %d", status)
	}
	second := forFront()
	if status := direct("/acquire", h.acquireBody("u1", "query"), second); status != http.StatusOK {
		t.Fatalf("a proof for the server's URL, directly, once: %d", status)
	}
	if status := direct("/acquire", h.acquireBody("u1", "query"), second); status != http.StatusUnauthorized {
		t.Fatalf("that proof replayed directly: %d", status)
	}
	if ok, result := through(2, second); ok || result["structuredContent"].(map[string]any)["status"] != float64(http.StatusUnauthorized) {
		t.Fatalf("that proof replayed through the server: %v", result)
	}

	started := h.g.started.Load()
	for name, htu := range map[string]string{"another URL": "https://other.example/mcp", "the server's URL with another path": f.front.URL + "/other"} {
		if ok, result := through(3, h.proof(t, "/mcp", cred, nil, map[string]any{"htu": htu})); ok {
			t.Fatalf("%s: %v", name, result)
		}
	}
	if status := direct("/act", h.actBody("u-act", delegationKey(7), ""), forFront()); status != http.StatusUnauthorized {
		t.Fatalf("the server's URL at /act: %d", status)
	}
	if h.g.started.Load() != started {
		t.Fatal("a refused proof started a source")
	}
	// with no server URL configured, a proof naming none is refused too
	h.d.frontURL = ""
	if status := direct("/acquire", h.acquireBody("u1", "query"), h.proof(t, "/acquire", cred, nil, map[string]any{"htu": ""})); status != http.StatusUnauthorized {
		t.Fatalf("an empty htu with no server URL: %d", status)
	}
}
