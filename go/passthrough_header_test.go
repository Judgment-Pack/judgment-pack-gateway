package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// Synthetic values a caller passes through (ADR-0070): a user's token and
// its DPoP proof. Neither may reach a receipt, a store file, an answer or a
// refusal.
const (
	ptSubject = "subject-value-41c9e2.eyJhbGciOiJFUzI1NiJ9"
	ptProof   = "proof-value-8d03b7.eyJ0eXAiOiJkcG9wK2p3dCJ9"
)

func ptEntries() []passthroughHeader {
	return []passthroughHeader{{name: "X-Subject-Token", upstream: "X-Subject-Token", refuseWhenAbsent: true}, {name: "X-Upstream-Dpop", upstream: "DPoP"}}
}

func noPassthroughValue(t *testing.T, what string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(text, ptSubject) || strings.Contains(text, ptProof) {
			t.Fatalf("%s carries a passed-through value: %s", what, text)
		}
	}
}

// The member's form is held at load: one or two entries, a client-side
// name the gateway does not read for itself -- DPoP, the front's delegation
// proof, among them -- an upstream name the client does not write, no name
// twice, and the value's name alone on the adapter's command line.
func TestPassthroughHeadersAreHeldAtLoad(t *testing.T) {
	entry := func(name, upstream, absent string) string {
		return `{"name":"` + name + `","upstreamName":"` + upstream + `","whenAbsent":"` + absent + `"}`
	}
	member := func(entries ...string) string { return `,"passthroughHeaders":[` + strings.Join(entries, ",") + `]` }
	parse := func(extra string) (operation, error) {
		t.Helper()
		v, err := parseJSON([]byte(`{"url":"https://upstream-api.example/mcp","bearer":"TOKEN"` + extra + `}`))
		if err != nil {
			t.Fatal(err)
		}
		var o operation
		return o, parseRemoteServer(v.(*vObject), "live", &o)
	}
	o, err := parse(member(entry("X-Subject-Token", "X-Subject-Token", "refuse"), entry("X-Upstream-DPoP", "DPoP", "omit")))
	if err != nil || len(o.passthrough) != 2 || o.passthrough[1].upstream != "DPoP" || !o.passthrough[0].refuseWhenAbsent || o.passthrough[1].refuseWhenAbsent {
		t.Fatalf("%+v %v", o.passthrough, err)
	}
	argv := strings.Join(mcpServerArgv("adapter-mcp", o, "/creds.json", "", "", "upstream-api/live"), " ")
	if !strings.Contains(argv, "--passthrough-header=X-Subject-Token") || !strings.Contains(argv, "--passthrough-header=DPoP") || strings.Contains(argv, "X-Upstream-DPoP") {
		t.Fatalf("argv %s", argv)
	}
	for name, extra := range map[string]string{
		"three entries":                       member(entry("X-A", "X-A", "omit"), entry("X-B", "X-B", "omit"), entry("X-C", "X-C", "omit")),
		"no entry":                            member(),
		"client name DPoP, the front's proof": member(entry("DPoP", "DPoP", "refuse")),
		"client name dpop":                    member(entry("dpop", "DPoP", "refuse")),
		"client name Authorization":           member(entry("Authorization", "X-A", "refuse")),
		"client name of the gateway":          member(entry("Gateway-Session", "X-A", "refuse")),
		"client name of a delegation":         member(entry("Delegation-Authorization", "X-A", "refuse")),
		"client name of the protocol":         member(entry("Mcp-Session-Id", "X-A", "refuse")),
		"upstream Authorization, the bearer":  member(entry("X-A", "Authorization", "refuse")),
		"upstream Cookie":                     member(entry("X-A", "Cookie", "refuse")),
		"upstream of the protocol":            member(entry("X-A", "MCP-Protocol-Version", "refuse")),
		"client name twice":                   member(entry("X-A", "X-B", "refuse"), entry("x-a", "X-C", "omit")),
		"upstream name twice":                 member(entry("X-A", "X-B", "refuse"), entry("X-C", "x-b", "omit")),
		"upstream fixed":                      `,"headers":["X-B=1"]` + member(entry("X-A", "X-B", "refuse")),
		"whenAbsent of another word":          member(entry("X-A", "X-B", "maybe")),
		"a member more":                       member(`{"name":"X-A","upstreamName":"X-B","whenAbsent":"omit","value":"x"}`),
		"a name that is not a header's":       member(entry("X A", "X-B", "omit")),
		"a name past 64 bytes":                member(entry("X-"+strings.Repeat("a", 63), "X-B", "omit")),
		"not an array":                        `,"passthroughHeaders":` + entry("X-A", "X-B", "omit"),
	} {
		if _, err := parse(extra); err == nil {
			t.Fatalf("%s: loaded", name)
		}
	}
}

// A member of version 54, on a live operation alone, and only where the
// engine has an identity: the header never stands in for a caller.
func TestPassthroughHeadersNeedVersion54AnIdentityAndALiveOperation(t *testing.T) {
	b := binding{platform: "upstream-api", live: &operation{name: "live", passthrough: ptEntries()}}
	if err := passthroughMatch(b, "53", true); err == nil || !strings.Contains(err.Error(), "version-54") {
		t.Fatalf("version 53: %v", err)
	}
	if err := passthroughMatch(b, "54", false); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("no identity: %v", err)
	}
	if err := passthroughMatch(b, "54", true); err != nil {
		t.Fatal(err)
	}
	w := binding{platform: "upstream-api", write: &operation{name: "write", passthrough: ptEntries()}}
	if err := passthroughMatch(w, "54", true); err == nil {
		t.Fatal("a write operation's passthrough headers loaded")
	}
	if !engineVersions[passthroughHeaderVersion] || !versionAtLeast(engineVersion, passthroughHeaderVersion) {
		t.Fatalf("engine versions: %q", engineVersion)
	}
}

// Each call, at the front and at the signer alike: the values byte for
// byte, an absent "omit" header passed as none, and every other case
// refused with no value quoted.
func TestPassthroughFromHoldsEachCall(t *testing.T) {
	names := map[string]bool{"X-Subject-Token": true, "X-Upstream-Dpop": true, "X-Other-Token": true}
	given := func(kv ...string) map[string][]string {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h[http.CanonicalHeaderKey(kv[i])] = append(h[http.CanonicalHeaderKey(kv[i])], kv[i+1])
		}
		return passthroughGiven(h, names)
	}
	passed, err := passthroughFrom(ptEntries(), given("X-Subject-Token", ptSubject, "X-Upstream-DPoP", ptProof), "source t")
	if err != nil || len(passed) != 2 || passed[0].value != ptSubject || passed[1].upstream != "DPoP" || passed[1].value != ptProof {
		t.Fatalf("%+v %v", passed, err)
	}
	if passed, err := passthroughFrom(ptEntries(), given("X-Subject-Token", ptSubject), "source t"); err != nil || len(passed) != 1 {
		t.Fatalf("omit: %+v %v", passed, err)
	}
	longest := strings.Repeat("a", passthroughMaxValue)
	if passed, err := passthroughFrom(ptEntries(), given("X-Subject-Token", longest), "source t"); err != nil || passed[0].value != longest {
		t.Fatalf("8192 bytes: %v", err)
	}
	// a header this binding does not name is ignored, whether another
	// binding names it or none does: a call learns nothing of another
	// binding's names (ADR-0070)
	if passed, err := passthroughFrom(ptEntries(), given("X-Subject-Token", ptSubject, "X-Other-Token", ptSubject), "source t"); err != nil || len(passed) != 1 || passed[0].value != ptSubject {
		t.Fatalf("another binding's: %+v %v", passed, err)
	}
	if passed, err := passthroughFrom(ptEntries(), given("X-Subject-Token", ptSubject, "X-Unknown-Token", ptSubject), "source t"); err != nil || len(passed) != 1 {
		t.Fatalf("no binding's: %+v %v", passed, err)
	}
	for name, g := range map[string]map[string][]string{
		"absent where refuse":    given("X-Upstream-DPoP", ptProof),
		"two values folded":      given("X-Subject-Token", ptSubject+","+ptSubject),
		"a comma":                given("X-Subject-Token", "a,"+ptSubject),
		"given twice":            given("X-Subject-Token", ptSubject, "X-Subject-Token", ptSubject),
		"past 8192 bytes":        given("X-Subject-Token", longest+"a"),
		"under 8 bytes":          given("X-Subject-Token", "abcdefg"),
		"empty":                  given("X-Subject-Token", ""),
		"CR":                     given("X-Subject-Token", ptSubject+"\r"),
		"LF":                     given("X-Subject-Token", ptSubject+"\nX: y"),
		"NUL":                    given("X-Subject-Token", ptSubject+"\x00"),
		"space":                  given("X-Subject-Token", ptSubject+" x"),
		"quote":                  given("X-Subject-Token", ptSubject+`"`),
		"backslash":              given("X-Subject-Token", ptSubject+`\`),
		"outside ASCII":          given("X-Subject-Token", ptSubject+"\xc3\xa9"),
		"the proof given twice":  given("X-Subject-Token", ptSubject, "X-Upstream-DPoP", ptProof, "X-Upstream-DPoP", ptProof),
		"the proof off its form": given("X-Subject-Token", ptSubject, "X-Upstream-DPoP", ptProof+" "),
	} {
		_, err := passthroughFrom(ptEntries(), g, "source t")
		if err == nil {
			t.Fatalf("%s: passed", name)
		}
		noPassthroughValue(t, name, err.Error())
	}
	if passed, err := passthroughFrom(nil, given("X-Subject-Token", ptSubject), "source o"); err != nil || len(passed) != 0 {
		t.Fatalf("a binding naming none: %+v %v", passed, err)
	}
}

// acquireWith posts one /acquire with headers and returns the status, the
// answer and what the source was handed on stdin ("" when it did not run).
func acquireWith(t *testing.T, server *httptest.Server, stdinFile, source, args string, headers ...string) (int, []byte, string) {
	t.Helper()
	_ = os.Remove(stdinFile)
	req, err := http.NewRequest(http.MethodPost, server.URL+"/acquire", strings.NewReader(`{"session":"pt-1","source":"`+source+`","arguments":`+args+`}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	stdin, _ := os.ReadFile(stdinFile)
	return resp.StatusCode, raw, string(stdin)
}

type handedRequest struct {
	Tool        string          `json:"tool"`
	Arguments   json.RawMessage `json:"arguments"`
	Passthrough []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"passthroughHeaders"`
}

func receiptKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	var answer map[string]any
	if err := json.Unmarshal(raw, &answer); err != nil {
		t.Fatal(err)
	}
	receipt, _ := answer["receipt"].(map[string]any)
	var keys []string
	for k, v := range receipt {
		keys = append(keys, k)
		if inner, ok := v.(map[string]any); ok {
			for ik := range inner {
				keys = append(keys, k+"."+ik)
			}
		}
	}
	sort.Strings(keys)
	return keys
}

// The signer hands the values to the adapter on stdin under their upstream
// names, byte for byte, beside the canonical arguments; the receipt has the
// shape of a call that passed none, and neither the answer nor the store
// holds a value. A header the source's binding does not name is ignored.
// Refused at the signer, before anything runs: its own given twice, one
// absent where the binding refuses, and a body that names the stdin member
// itself, whether or not the call carries a header.
func TestASignerHandsPassthroughValuesOnStdinAndRecordsNone(t *testing.T) {
	service, server := testService(t)
	stdinFile := filepath.Join(t.TempDir(), "stdin")
	t.Setenv(envSourceEnvelope, callRefEnvelope)
	t.Setenv(envSourceStdinFile, stdinFile)
	service.sources["tickets/live"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", endpoint: "https://upstream-api.example/mcp", passthrough: ptEntries()}
	service.sources["other/live"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", endpoint: "https://upstream-api.example/mcp"}
	service.sources["optional/live"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", endpoint: "https://upstream-api.example/mcp",
		passthrough: []passthroughHeader{{name: "X-Optional-Token", upstream: "X-Optional-Token"}}}
	args := `{"tool":"read","arguments":{"id":"T-1"}}`

	code, raw, stdin := acquireWith(t, server, stdinFile, "tickets/live", args, "X-Subject-Token", ptSubject, "X-Upstream-DPoP", ptProof)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, raw)
	}
	var handed handedRequest
	if err := json.Unmarshal([]byte(stdin), &handed); err != nil {
		t.Fatalf("stdin %q: %v", stdin, err)
	}
	if handed.Tool != "read" || string(handed.Arguments) != `{"id":"T-1"}` || len(handed.Passthrough) != 2 ||
		handed.Passthrough[0].Name != "X-Subject-Token" || handed.Passthrough[0].Value != ptSubject ||
		handed.Passthrough[1].Name != "DPoP" || handed.Passthrough[1].Value != ptProof {
		t.Fatalf("handed %+v", handed)
	}
	noPassthroughValue(t, "the answer", string(raw))
	withValues := receiptKeys(t, raw)

	code, raw, stdin = acquireWith(t, server, stdinFile, "other/live", args)
	if code != http.StatusOK || stdin != `{"arguments":{"id":"T-1"},"tool":"read"}` {
		t.Fatalf("none: %d %s %q", code, raw, stdin)
	}
	// another binding's header, on a binding that names none: ignored, and
	// answered as any call that passes none
	if code, raw, stdin := acquireWith(t, server, stdinFile, "other/live", args, "X-Subject-Token", ptSubject); code != http.StatusOK || stdin != `{"arguments":{"id":"T-1"},"tool":"read"}` {
		t.Fatalf("another binding's header: %d %s %q", code, raw, stdin)
	}
	if without := receiptKeys(t, raw); strings.Join(without, ",") != strings.Join(withValues, ",") {
		t.Fatalf("the receipt changed shape:\n%v\n%v", withValues, without)
	}
	if err := filepath.WalkDir(service.store.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil && (bytes.Contains(data, []byte(ptSubject)) || bytes.Contains(data, []byte(ptProof))) {
			t.Fatalf("the store's %s holds a passed-through value", path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, source, args string
		headers            []string
	}{
		{"absent where the binding refuses", "tickets/live", args, []string{"X-Upstream-DPoP", ptProof}},
		{"given twice", "tickets/live", args, []string{"X-Subject-Token", ptSubject, "X-Subject-Token", ptSubject}},
		{"off its form", "tickets/live", args, []string{"X-Subject-Token", "short"}},
		{"named in the body", "tickets/live", `{"tool":"read","arguments":{},"passthroughHeaders":[{"name":"X-Subject-Token","value":"` + ptSubject + `"}]}`, []string{"X-Subject-Token", ptSubject}},
		// no header at all, on a binding whose every entry is "omit": the
		// body's member alone is refused, by the body rule and nothing else
		{"named in the body, no header", "optional/live", `{"tool":"read","arguments":{},"passthroughHeaders":[{"name":"X-Optional-Token","value":"` + ptSubject + `"}]}`, nil},
	} {
		code, raw, stdin := acquireWith(t, server, stdinFile, tc.source, tc.args, tc.headers...)
		if code != http.StatusBadRequest || stdin != "" {
			t.Fatalf("%s: %d %s, handed %q", tc.name, code, raw, stdin)
		}
		noPassthroughValue(t, tc.name, string(raw))
	}
}

// The front relays the values under their client-side names beside the
// caller's verified bearer, never in its place, and refuses before
// forwarding one absent where it refuses; a header the tool's binding does
// not name, the seal tool's call among them, is ignored. DPoP is the front's own delegation
// proof and is never read as a passthrough header; the binding's proof
// header has a name of its own, which no delegation reads.
func TestTheFrontRelaysPassthroughValuesBesideTheBearer(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	stdinFile := filepath.Join(t.TempDir(), "stdin")
	t.Setenv(envSourceEnvelope, callRefEnvelope)
	t.Setenv(envSourceStdinFile, stdinFile)
	root := t.TempDir()
	service, err := newGatewayService(filepath.Join(root, "store"), testSeed, "gateway:test", filepath.Join(root, "registry.jsonl"), map[string]sourceSpec{
		"screen/live": {argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", endpoint: "https://upstream-api.example/mcp", passthrough: ptEntries()},
		"other/live":  {argv: []string{os.Args[0]}, env: helperEnv},
	})
	if err != nil {
		t.Fatal(err)
	}
	signer := httptest.NewServer(service.handler())
	t.Cleanup(signer.Close)
	f := &mcpFixture{service: service, signer: signer, root: root, issuer: newIssuer(t)}
	id := identityFor(t, f.issuer)
	service.identity = &id
	f.token = f.issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
	bindings := mcpBindings()
	screen := bindings["screen"]
	live := *screen.live
	live.passthrough = ptEntries()
	screen.live = &live
	bindings["screen"] = screen
	f.server, err = newDeclaredMCPTestServer(t, mcpTestConfig(t, signer, &identitySpec{issuer: id.issuer, audience: id.audience, keys: "/keys.json"}), bindings, &id, "")
	if err != nil {
		t.Fatal(err)
	}
	f.front = httptest.NewServer(f.server.httpHandler())
	t.Cleanup(f.front.Close)
	sid := f.open(t)
	// The listing names the headers of each tool of the passing binding, and
	// nothing of the kind for another tool or the seal.
	_, _, listed := f.call(t, http.MethodPost, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, nil)
	lres, _ := listed["result"].(map[string]any)
	ltools, _ := lres["tools"].([]any)
	metas := map[string]string{}
	for _, raw := range ltools {
		entry, _ := raw.(map[string]any)
		meta, _ := entry["_meta"].(map[string]any)
		pt, _ := json.Marshal(meta["passthrough"])
		metas[fmt.Sprint(entry["name"])] = string(pt)
	}
	wantMeta := `{"headers":[{"name":"X-Subject-Token","on":"call","upstreamName":"X-Subject-Token","whenAbsent":"refuse"},{"name":"X-Upstream-Dpop","on":"call","upstreamName":"DPoP","whenAbsent":"omit"}]}`
	if metas["screen.lookup"] != wantMeta || metas["engine.seal"] != "null" {
		t.Fatalf("the listing's passthrough: %v", metas)
	}
	for name, m := range metas {
		if strings.HasPrefix(name, "screen.") != (m == wantMeta) || !strings.HasPrefix(name, "screen.") && m != "null" {
			t.Fatalf("%s lists a passthrough: %s", name, m)
		}
	}
	call := func(tool string, headers map[string]string) (int, map[string]any, string) {
		t.Helper()
		_ = os.Remove(stdinFile)
		code, _, body := f.call(t, http.MethodPost, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+tool+`","arguments":{"q":"x"}}}`, headers)
		raw, _ := json.Marshal(body)
		noPassthroughValue(t, "the front's answer", string(raw))
		stdin, _ := os.ReadFile(stdinFile)
		return code, body, string(stdin)
	}

	code, body, stdin := call("screen.lookup", map[string]string{"X-Subject-Token": ptSubject, "X-Upstream-DPoP": ptProof})
	result, _ := body["result"].(map[string]any)
	var handed handedRequest
	if code != http.StatusOK || result == nil || result["isError"] == true || json.Unmarshal([]byte(stdin), &handed) != nil {
		t.Fatalf("%d %v %q", code, body, stdin)
	}
	if len(handed.Passthrough) != 2 || handed.Passthrough[0].Value != ptSubject || handed.Passthrough[1].Name != "DPoP" || handed.Passthrough[1].Value != ptProof {
		t.Fatalf("handed %+v", handed)
	}
	// another binding's header on a tool whose binding names none is
	// ignored: the call runs, and nothing of it is relayed or handed in
	if code, body, stdin := call("other.lookup", map[string]string{"X-Subject-Token": ptSubject}); code != http.StatusOK || body["error"] != nil || stdin == "" || strings.Contains(stdin, passthroughStdinMember) {
		t.Fatalf("a tool whose binding names none: %d %v, handed %q", code, body, stdin)
	}
	// a server's DPoP nonce challenge, reported beside the adapter's status:
	// the tool error carries the nonce whole, at its 256-byte bound, in
	// dpopNonce and at the end of its sentence
	nonce := strings.Repeat("n", maxDPoPNonce-8) + "-_.~+/=!"
	t.Setenv(envSourceExit, "11")
	t.Setenv(envSourceReport, `{"dpopNonce":"`+nonce+`"}`)
	_, body, _ = call("screen.lookup", map[string]string{"X-Subject-Token": ptSubject, "X-Upstream-DPoP": ptProof})
	t.Setenv(envSourceExit, "")
	t.Setenv(envSourceReport, "")
	result, _ = body["result"].(map[string]any)
	structured, _ := result["structuredContent"].(map[string]any)
	if result["isError"] != true || structured["code"] != sourceDPoPNonceCode || structured["dpopNonce"] != nonce ||
		!strings.HasSuffix(fmt.Sprint(structured["error"]), "DPoP-Nonce "+nonce) {
		t.Fatalf("the nonce challenge: %v", body)
	}
	for name, tc := range map[string]struct {
		tool    string
		headers map[string]string
	}{
		"absent where the binding refuses": {"screen.lookup", map[string]string{"X-Upstream-DPoP": ptProof}},
		"the seal tool, off its arguments": {mcpSealTool, map[string]string{"X-Subject-Token": ptSubject}},
		"DPoP, the front's own proof":      {"screen.lookup", map[string]string{"X-Subject-Token": ptSubject, "DPoP": ptProof}},
	} {
		_, body, stdin := call(tc.tool, tc.headers)
		if body["error"] == nil || stdin != "" {
			t.Fatalf("%s: %v, handed %q", name, body, stdin)
		}
	}
	f.token = ""
	if code, _, stdin := call("screen.lookup", map[string]string{"X-Subject-Token": ptSubject}); code != http.StatusUnauthorized || stdin != "" {
		t.Fatalf("no bearer: %d, handed %q", code, stdin)
	}
}

// on: "call", the default, or "session", handed to the adapter as the flag
// of each; a DPoP proof is single-use and is never a session header.
func TestAPassthroughHeadersRequestScope(t *testing.T) {
	parse := func(entries string) (operation, error) {
		t.Helper()
		v, err := parseJSON([]byte(`{"url":"https://upstream-api.example/mcp","bearer":"TOKEN","passthroughHeaders":[` + entries + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		var o operation
		return o, parseRemoteServer(v.(*vObject), "live", &o)
	}
	o, err := parse(`{"name":"X-Subject-Token","upstreamName":"X-Subject-Token","whenAbsent":"refuse","on":"session"},{"name":"X-Upstream-DPoP","upstreamName":"DPoP","whenAbsent":"omit","on":"call"}`)
	if err != nil || !o.passthrough[0].session || o.passthrough[1].session {
		t.Fatalf("%+v %v", o.passthrough, err)
	}
	argv := strings.Join(mcpServerArgv("adapter-mcp", o, "/creds.json", "", "", "upstream-api/live"), " ")
	if !strings.Contains(argv, "--passthrough-session-header=X-Subject-Token") || !strings.Contains(argv, "--passthrough-header=DPoP") {
		t.Fatalf("argv %s", argv)
	}
	for name, entries := range map[string]string{
		"DPoP for the session": `{"name":"X-Upstream-DPoP","upstreamName":"DPoP","whenAbsent":"omit","on":"session"}`,
		"dpop for the session": `{"name":"X-Upstream-DPoP","upstreamName":"dpop","whenAbsent":"omit","on":"session"}`,
		"another scope":        `{"name":"X-A","upstreamName":"X-A","whenAbsent":"omit","on":"always"}`,
		"not a word":           `{"name":"X-A","upstreamName":"X-A","whenAbsent":"omit","on":1}`,
	} {
		if _, err := parse(entries); err == nil {
			t.Fatalf("%s: loaded", name)
		}
	}
}

// A server's DPoP nonce challenge reaches the caller whole, end to end:
// the real adapter-mcp, a remote server answering the tool call 401 with a
// nonce at its 256-byte bound, and /acquire answering the code, a sentence
// ending with the nonce and the nonce in dpopNonce. The adapter's stderr,
// quoted at 200 bytes, would have cut it; nothing was minted.
func TestADPoPNonceReachesTheCallerWholeThroughTheSigner(t *testing.T) {
	dir := t.TempDir()
	bin, _ := buildMCPStandIns(t, dir)
	nonce := strings.Repeat("n", maxDPoPNonce-8) + "-_.~+/=!"
	proofs := 0
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		json.Unmarshal(body, &m)
		if r.Method == http.MethodDelete || len(m.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any
		switch m.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "remote-session")
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "remote-standin", "version": "3.1"}}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": "lookup", "inputSchema": map[string]any{"type": "object"}}}}
		case "tools/call":
			if r.Header.Get("DPoP") == ptProof && r.Header.Get("X-Subject-Token") == ptSubject {
				proofs++
			}
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			w.Header().Set("DPoP-Nonce", nonce)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
		w.Write(out)
	}))
	t.Cleanup(remote.Close)
	credentials := filepath.Join(dir, "remote.json")
	if err := os.WriteFile(credentials, []byte(`{"TOKEN":"remote-secret-token"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		filepath.Join(dir, "store"), "seed-is-loaded-separately", "gateway:test", filepath.Join(dir, "registry.jsonl"),
		"--source", "live=" + filepath.Join(bin, "adapter-mcp") + " --url " + remote.URL + "/api/mcp --credentials " + credentials +
			" --bearer TOKEN --tools lookup --passthrough-header X-Subject-Token --passthrough-header DPoP",
		"--source-shape", "live=mcp",
	}
	opts, msg, ok := parseServeOptions(args)
	if !ok {
		t.Fatal(msg)
	}
	service, err := buildService(args[0], testSeed, args[2], args[3], opts)
	if err != nil {
		t.Fatal(err)
	}
	spec := service.sources["live"]
	spec.passthrough = ptEntries()
	service.sources["live"] = spec
	server := httptest.NewServer(service.handler())
	t.Cleanup(server.Close)
	code, raw, _ := acquireWith(t, server, filepath.Join(dir, "unused"), "live", `{"tool":"lookup","arguments":{"id":7}}`, "X-Subject-Token", ptSubject, "X-Upstream-DPoP", ptProof)
	var answer struct {
		Error, Code, DPoPNonce string
		Receipt                json.RawMessage
	}
	if err := json.Unmarshal(raw, &answer); err != nil || code != http.StatusBadRequest || answer.Code != sourceDPoPNonceCode ||
		answer.DPoPNonce != nonce || !strings.HasSuffix(answer.Error, "DPoP-Nonce "+nonce) || answer.Receipt != nil {
		t.Fatalf("%d %s", code, raw)
	}
	if proofs != 1 {
		t.Fatalf("the proof went upstream %d times", proofs)
	}
	noPassthroughValue(t, "the answer", string(raw))
}

// A nonce report is read in its one form alone: anything else beside the
// status is a failed source as any other.
func TestADPoPNonceReportIsReadInItsFormAlone(t *testing.T) {
	longest := strings.Repeat("a", maxDPoPNonce)
	if nonce, ok := dpopNonceReport([]byte(`{"dpopNonce":"` + longest + `"}`)); !ok || nonce != longest {
		t.Fatalf("256 bytes: %q %v", nonce, ok)
	}
	for name, report := range map[string]string{
		"past 256 bytes": `{"dpopNonce":"` + longest + `a"}`,
		"empty":          `{"dpopNonce":""}`,
		"a space":        `{"dpopNonce":"a b"}`,
		"an escape":      `{"dpopNonce":"a` + "\\" + `u0062"}`,
		"a quote":        `{"dpopNonce":"a"b"}`,
		"whitespace":     `{"dpopNonce":"ab"} `,
		"another member": `{"dpopNonce":"ab","x":1}`,
		"none":           ``,
	} {
		if _, ok := dpopNonceReport([]byte(report)); ok {
			t.Fatalf("%s: read", name)
		}
	}
}

// A caller that does not reach a source is refused for its reach before its
// passthrough header is looked at (v0.43.0's clean room): the header absent
// or off its form, the answer is the one a binding without passthrough
// gives, so the refusal says nothing of the source or of the header it
// needs. At the signer, then at the front.
func TestReachIsHeldBeforeThePassthroughHeader(t *testing.T) {
	service, server := testService(t)
	stdinFile := filepath.Join(t.TempDir(), "stdin")
	t.Setenv(envSourceEnvelope, callRefEnvelope)
	t.Setenv(envSourceStdinFile, stdinFile)
	service.sources["scoped/live"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", endpoint: "https://upstream-api.example/mcp", scope: callerScopeA, passthrough: ptEntries()}
	service.sources["bare/live"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", endpoint: "https://upstream-api.example/mcp", scope: callerScopeA}
	ask := func(source string, headers ...string) (int, string) {
		body := `{"session":"pt-r","source":"` + source + `","scope":"` + callerScopeB + `","arguments":{"tool":"read","arguments":{}}}`
		req, err := http.NewRequest(http.MethodPost, server.URL+"/acquire", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for i := 0; i < len(headers); i += 2 {
			req.Header.Add(headers[i], headers[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.ReplaceAll(string(raw), source, "SOURCE")
	}
	wantCode, want := ask("bare/live")
	if wantCode != http.StatusBadRequest || !strings.Contains(want, scopeRefusal) {
		t.Fatalf("the bare binding: %d %s", wantCode, want)
	}
	for _, headers := range [][]string{nil, {"X-Subject-Token", "short"}, {"X-Subject-Token", ptSubject, "X-Subject-Token", ptSubject}} {
		if code, got := ask("scoped/live", headers...); code != wantCode || got != want {
			t.Fatalf("headers %q: %d %s, want %d %s", headers, code, got, wantCode, want)
		}
	}

	f := scopedMCPFixtureWith(t, mcpConfig{scopeFromCaller: true}, "", func(b map[string]binding) {
		bb := b["b"]
		live := *bb.live
		live.passthrough = ptEntries()
		bb.live = &live
		b["b"] = bb
	})
	f.token = tokenFor(t, f.issuer, subjectA, []any{callerScopeA})
	sid := f.open(t)
	started := f.service.started.Load()
	for i, headers := range []map[string]string{nil, {"X-Subject-Token": "short"}} {
		_, _, body := f.call(t, http.MethodPost, sid, toolCall(20+i, "b.lookup", `{}`, ""), headers)
		if got := rpcErrorOf(t, body); got != "unknown tool: b.lookup" {
			t.Fatalf("the front, headers %v: %s", headers, got)
		}
	}
	if f.service.started.Load() != started {
		t.Fatal("a source started for a tool the caller does not reach")
	}
}

// The adapter's stdin for a call that passes values through holds the
// canonical arguments byte for byte, so the statement written from them is
// the one a call without passthrough has (v0.43.0's clean room).
func TestWithPassthroughKeepsTheCanonicalBytes(t *testing.T) {
	for _, canonical := range []string{`{"arguments":{"q":"<a&b>\u2028"},"tool":"search"}`, `{}`} {
		out, err := withPassthrough([]byte(canonical), []passedHeader{{upstream: "X-Subject-Token", value: "a<b&c>d" + ptSubject}})
		if err != nil {
			t.Fatal(err)
		}
		var request map[string]json.RawMessage
		if err := json.Unmarshal(out, &request); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		if !strings.HasSuffix(string(out), canonical[1:]) || strings.Contains(string(out), `\u0026`) || strings.Contains(string(out), `\u003c`) {
			t.Fatalf("%s from %s", out, canonical)
		}
		if _, ok := request[passthroughStdinMember]; !ok {
			t.Fatalf("no member: %s", out)
		}
	}
}

// TestTheListingNamesThePassthroughURL: a tool whose binding passes headers
// through is listed with its server's url, the htu a DPoP proof is made
// for, beside the headers; a tool of a binding passing none is not.
func TestTheListingNamesThePassthroughURL(t *testing.T) {
	tool := mcpTool{name: "screen.lookup", platform: "screen", tool: "lookup", taxonomy: ToolTaxonomy{Operation: "read", Effect: "read-external"}, passthrough: passthroughArray(ptEntries()), passthroughURL: "https://upstream-api.example/mcp"}
	out, err := listingEntry(tool, nil, -1)
	if err != nil {
		t.Fatal(err)
	}
	var entry struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if err := json.Unmarshal(out, &entry); err != nil {
		t.Fatal(err)
	}
	want := `{"headers":[{"name":"X-Subject-Token","on":"call","upstreamName":"X-Subject-Token","whenAbsent":"refuse"},{"name":"X-Upstream-Dpop","on":"call","upstreamName":"DPoP","whenAbsent":"omit"}],"url":"https://upstream-api.example/mcp"}`
	if string(entry.Meta["passthrough"]) != want {
		t.Fatalf("listed %s", entry.Meta["passthrough"])
	}
	plain, err := listingEntry(mcpTool{name: "screen.lookup", platform: "screen", tool: "lookup", taxonomy: ToolTaxonomy{Operation: "read", Effect: "read-external"}}, nil, -1)
	if err != nil || strings.Contains(string(plain), "passthrough") {
		t.Fatalf("a tool passing nothing: %s %v", plain, err)
	}
}
