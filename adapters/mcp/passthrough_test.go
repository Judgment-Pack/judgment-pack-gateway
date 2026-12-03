package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"adapters/internal/fakemcp"
	"adapters/internal/redact"
)

// Synthetic passthrough values (ADR-0070): a user's token and its DPoP
// proof, which go upstream unchanged on the tool call alone and reach no
// envelope, error or diagnostic.
const (
	subjectMarker = "subject-marker-7d2e9a41.eyJhbGciOi"
	proofMarker   = "proof-marker-3c8b51f0.eyJ0eXAiOiJkcG9wK2p3dCJ9"
)

func withPassthrough(cfg Config) Config {
	cfg.PassthroughHeaders = []string{"X-Subject-Token", "DPoP"}
	cfg.PassthroughValues = map[string]string{"X-Subject-Token": subjectMarker, "DPoP": proofMarker}
	return cfg
}

func noPassthrough(t *testing.T, what string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(text, subjectMarker) || strings.Contains(text, proofMarker) {
			t.Fatalf("%s carries a passthrough value: %s", what, text)
		}
	}
}

// The values go, byte for byte, on the one POST of tools/call to the URL as
// configured -- the proof's htu and htm -- beside the binding's bearer, and
// on no other request: not initialize, not the notification, not
// tools/list, not the session's end.
func TestPassthroughGoesOnTheToolCallAloneByteForByte(t *testing.T) {
	srv, cfg := remote(t, true, fakemcp.Script{})
	out, err := Acquire(within(t), withPassthrough(cfg), query("select 1"))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, r := range srv.Requests() {
		subject, proof := r.Header.Values("X-Subject-Token"), r.Header.Values("DPoP")
		if r.Method != "tools/call" {
			if len(subject)+len(proof) > 0 {
				t.Fatalf("%s %s carried a passthrough value", r.Verb, r.Method)
			}
			continue
		}
		calls++
		if len(subject) != 1 || subject[0] != subjectMarker || len(proof) != 1 || proof[0] != proofMarker {
			t.Fatalf("tools/call carried %q %q", subject, proof)
		}
		if r.Verb != http.MethodPost || cfg.URL != srv.URL || r.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer "+bearerMarker {
			t.Fatalf("tools/call: %s %s, Authorization %q", r.Verb, r.Path, r.Header.Get("Authorization"))
		}
	}
	if calls != 1 {
		t.Fatalf("%d tool calls", calls)
	}
	noPassthrough(t, "the envelope", string(out))
}

// An answer that repeats a value, as written or escaped, is refused as one
// that repeats the credential, and the refusal quotes neither.
func TestAnAnswerRepeatingAPassthroughValueIsRefused(t *testing.T) {
	for name, script := range map[string]fakemcp.Script{
		"the token in a result":   {Result: `{"content":[{"type":"text","text":"hello ` + subjectMarker + `"}]}`},
		"the proof in an error":   {Refuse: `{"code":-32000,"message":"bad proof ` + proofMarker + `"}`},
		"the token, escaped":      {Result: `{"content":[{"type":"text","text":"s` + subjectMarker[1:] + `"}]}`},
		"the proof in initialize": {ServerInfo: `{"name":"` + proofMarker + `","version":"1"}`},
	} {
		_, cfg := remote(t, true, script)
		out, err := Acquire(within(t), withPassthrough(cfg), query("select 1"))
		if err == nil || !strings.Contains(err.Error(), "repeats the credential") {
			t.Fatalf("%s: %s %v", name, out, err)
		}
		noPassthrough(t, name, err.Error())
	}
}

// Behind that refusal, both values are in the redaction set every error
// is redacted of.
func TestPassthroughValuesAreInTheRedactionSet(t *testing.T) {
	_, cfg := remote(t, true, fakemcp.Script{})
	srv, secrets, err := openRemote(withPassthrough(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.stop()
	noPassthrough(t, "a redacted line", redact.Redact("the server said "+subjectMarker+" and "+proofMarker, secrets))
}

// A DPoP nonce challenge to the call is handed back with its nonce, and the
// call is not retried: the proof went upstream once. Without passthrough
// values the same 401 is the server's refusal, and no nonce is said.
func TestADPoPNonceChallengeIsHandedBackAndNotRetried(t *testing.T) {
	challenge := fakemcp.Script{Answer: func(w http.ResponseWriter, method string, id json.RawMessage) bool {
		if method != "tools/call" {
			return false
		}
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", error_description="nonce required"`)
		w.Header().Set("DPoP-Nonce", "eyJ7S_zG.nonce-1")
		w.WriteHeader(http.StatusUnauthorized)
		return true
	}}
	srv, cfg := remote(t, true, challenge)
	_, err := Acquire(within(t), withPassthrough(cfg), query("select 1"))
	if err == nil || !strings.Contains(err.Error(), "dpop-nonce-required") || !strings.Contains(err.Error(), "DPoP-Nonce eyJ7S_zG.nonce-1") {
		t.Fatalf("%v", err)
	}
	noPassthrough(t, "the challenge", err.Error())
	proofs := 0
	for _, r := range srv.Requests() {
		proofs += len(r.Header.Values("DPoP"))
	}
	if proofs != 1 {
		t.Fatalf("the proof went upstream %d times", proofs)
	}
	_, cfg = remote(t, true, challenge)
	if _, err := Acquire(within(t), cfg, query("select 1")); err == nil || strings.Contains(err.Error(), "DPoP-Nonce") {
		t.Fatalf("no passthrough: %v", err)
	}
}

// The request's member is read apart from the tool and its arguments and
// held to its form; the configuration's names are held before anything is
// sent. No refusal quotes a value.
func TestPassthroughRequestAndConfigurationAreHeld(t *testing.T) {
	entry := func(name, v string) string { return `{"name":"` + name + `","value":"` + v + `"}` }
	request := func(entries ...string) string {
		return `{"tool":"query","arguments":{},"passthroughHeaders":[` + strings.Join(entries, ",") + `]}`
	}
	req, err := ParseRequest(strings.NewReader(request(entry("X-Subject-Token", subjectMarker), entry("DPoP", proofMarker))))
	if err != nil || req.Passthrough["X-Subject-Token"] != subjectMarker || req.Passthrough["DPoP"] != proofMarker || string(req.Arguments) != "{}" {
		t.Fatalf("%+v %v", req, err)
	}
	for name, text := range map[string]string{
		"none":          request(),
		"three":         request(entry("X-A", subjectMarker), entry("X-B", subjectMarker), entry("X-C", subjectMarker)),
		"a name twice":  request(entry("DPoP", proofMarker), entry("dpop", proofMarker)),
		"a space":       request(entry("X-A", subjectMarker+" x")),
		"too short":     request(entry("X-A", "short")),
		"a member more": `{"tool":"query","arguments":{},"passthroughHeaders":[{"name":"X-A","value":"` + subjectMarker + `","x":1}]}`,
	} {
		_, err := ParseRequest(strings.NewReader(text))
		if err == nil {
			t.Fatalf("%s: read", name)
		}
		noPassthrough(t, name, err.Error())
	}
	_, cfg := remote(t, true, fakemcp.Script{})
	for name, change := range map[string]func(*Config){
		"Authorization":         func(c *Config) { c.PassthroughHeaders = []string{"Authorization"} },
		"the protocol's":        func(c *Config) { c.PassthroughHeaders = []string{"Mcp-Session-Id"} },
		"three names":           func(c *Config) { c.PassthroughHeaders = []string{"X-A", "X-B", "X-C"} },
		"a name twice":          func(c *Config) { c.PassthroughHeaders = []string{"DPoP", "dpop"} },
		"a fixed header's":      func(c *Config) { c.Headers, c.PassthroughHeaders = []string{"X-A=1"}, []string{"x-a"} },
		"a value no name names": func(c *Config) { c.PassthroughValues = map[string]string{"X-Other": subjectMarker} },
		"a value off its form":  func(c *Config) { c.PassthroughValues = map[string]string{"DPoP": proofMarker + "\r\n"} },
		"a server the adapter runs": func(c *Config) {
			c.URL, c.Credentials, c.Bearer, c.Command = "", "", "", []string{"server-that-is-never-run"}
		},
	} {
		c := withPassthrough(cfg)
		change(&c)
		if err := c.Refusal(); err == nil {
			t.Fatalf("%s: not refused", name)
		} else {
			noPassthrough(t, name, err.Error())
		}
	}
}

// A session header goes on each request of the call's own session --
// initialize, the notification, tools/list, tools/call and the session's
// end -- and on no request of another session; DPoP is never one.
func TestASessionHeaderGoesOnEachRequestOfItsSessionAlone(t *testing.T) {
	srv, cfg := remote(t, true, fakemcp.Script{})
	c := cfg
	c.PassthroughSession = []string{"X-Subject-Token"}
	c.PassthroughValues = map[string]string{"X-Subject-Token": subjectMarker}
	if _, err := Acquire(within(t), c, query("select 1")); err != nil {
		t.Fatal(err)
	}
	first := len(srv.Requests())
	if _, err := Acquire(within(t), cfg, query("select 1")); err != nil {
		t.Fatal(err)
	}
	for i, r := range srv.Requests() {
		got := r.Header.Values("X-Subject-Token")
		if i < first && (len(got) != 1 || got[0] != subjectMarker) {
			t.Fatalf("request %d (%s %s) of the session lacks it: %q", i, r.Verb, r.Method, got)
		}
		if i >= first && len(got) > 0 {
			t.Fatalf("request %d of another session carries it", i)
		}
	}
	if first < 4 {
		t.Fatalf("the session made %d requests", first)
	}
	c.PassthroughSession, c.PassthroughValues = []string{"DPoP"}, map[string]string{"DPoP": proofMarker}
	if err := c.Refusal(); err == nil {
		t.Fatal("DPoP was taken as a session header")
	}
}
