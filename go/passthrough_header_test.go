package main

import (
	"bytes"
	"encoding/json"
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
	if !engineVersions[passthroughHeaderVersion] || engineVersion != passthroughHeaderVersion {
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
	for name, g := range map[string]map[string][]string{
		"absent where refuse":    given("X-Upstream-DPoP", ptProof),
		"another binding's":      given("X-Subject-Token", ptSubject, "X-Other-Token", ptSubject),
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
	if _, err := passthroughFrom(nil, given("X-Subject-Token", ptSubject), "source o"); err == nil {
		t.Fatal("a binding naming none passed one through")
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
// holds a value. Refused at the signer, before anything runs: a header the
// source's binding does not name, its own given twice, one absent where
// the binding refuses, and a body that names the stdin member itself.
func TestASignerHandsPassthroughValuesOnStdinAndRecordsNone(t *testing.T) {
	service, server := testService(t)
	stdinFile := filepath.Join(t.TempDir(), "stdin")
	t.Setenv(envSourceEnvelope, callRefEnvelope)
	t.Setenv(envSourceStdinFile, stdinFile)
	service.sources["tickets/live"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", endpoint: "https://upstream-api.example/mcp", passthrough: ptEntries()}
	service.sources["other/live"] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, shape: "mcp", endpoint: "https://upstream-api.example/mcp"}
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
		{"a binding that names none", "other/live", args, []string{"X-Subject-Token", ptSubject}},
		{"given twice", "tickets/live", args, []string{"X-Subject-Token", ptSubject, "X-Subject-Token", ptSubject}},
		{"off its form", "tickets/live", args, []string{"X-Subject-Token", "short"}},
		{"named in the body", "tickets/live", `{"tool":"read","arguments":{},"passthroughHeaders":[{"name":"X-Subject-Token","value":"` + ptSubject + `"}]}`, []string{"X-Subject-Token", ptSubject}},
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
// forwarding: a header the tool's binding does not name, one absent where
// it refuses, and the seal tool's call. DPoP is the front's own delegation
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
	for name, tc := range map[string]struct {
		tool    string
		headers map[string]string
	}{
		"a tool whose binding names none":  {"other.lookup", map[string]string{"X-Subject-Token": ptSubject}},
		"absent where the binding refuses": {"screen.lookup", map[string]string{"X-Upstream-DPoP": ptProof}},
		"the seal tool":                    {mcpSealTool, map[string]string{"X-Subject-Token": ptSubject}},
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
