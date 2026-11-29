package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"adapters/internal/fakemcp"
)

const identitySealKey = "0123456789abcdef0123456789abcdef0123456789abcdef"

func identityJWT(t *testing.T, audience string, exp time.Time) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"aud": audience, "exp": exp.Unix(), "sub": "stand-in"})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c3RhbmQtaW4"
}

// metadataStandIn points metadataBase at a stand-in on loopback for the
// test, answering by answer, and counts what it was asked.
func metadataStandIn(t *testing.T, answer http.HandlerFunc) *atomic.Int64 {
	t.Helper()
	var hits atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		answer(w, r)
	}))
	t.Cleanup(s.Close)
	previous := metadataBase
	metadataBase = s.URL
	t.Cleanup(func() { metadataBase = previous })
	return &hits
}

func answering(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Metadata-Flavor", "Google")
		io.WriteString(w, token)
	}
}

// identityRemote is a remote server configuration with an identity token
// step for audience in place of --bearer, its credentials file of sealKey.
func identityRemote(t *testing.T, audience string) (*fakemcp.HTTPServer, Config) {
	t.Helper()
	return identityRemoteScripted(t, audience, fakemcp.Script{})
}

// identityRemoteScripted is identityRemote against a server of script.
func identityRemoteScripted(t *testing.T, audience string, script fakemcp.Script) (*fakemcp.HTTPServer, Config) {
	t.Helper()
	srv, cfg := remote(t, true, script)
	if err := os.WriteFile(cfg.Credentials, []byte(`{"sealKey":"`+identitySealKey+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Bearer, cfg.IdentityAudience = "", audience
	return srv, cfg
}

func identityStatus(err error) int {
	var failure *IdentityFailure
	if errors.As(err, &failure) {
		return failure.Status
	}
	return 0
}

// The identity token the metadata server issues for the audience is the
// remote server's bearer: on every request of a call; answered sealed by
// the step alone; and sent by a call handed it without asking the
// metadata server again. A seal of another audience is not opened.
func TestRemoteIdentityTokenIsTheBearer(t *testing.T) {
	const audience = "https://tickets.example"
	identity := identityJWT(t, audience, time.Now().Add(time.Hour))
	hits := metadataStandIn(t, answering(identity+"\n"))
	srv, cfg := identityRemote(t, audience)
	if _, err := Acquire(within(t), cfg, query("select 1")); err != nil {
		t.Fatal(err)
	}
	out, err := ObtainSealed(within(t), cfg)
	if err != nil || strings.Contains(string(out), identity) {
		t.Fatalf("%s %v", out, err)
	}
	var answer struct {
		Sealed    string `json:"sealed"`
		ExpiresIn int    `json:"expiresIn"`
	}
	if err := json.Unmarshal(out, &answer); err != nil || answer.ExpiresIn < 3590 || answer.ExpiresIn > 3600 {
		t.Fatalf("%s %v", out, err)
	}
	handed := cfg
	handed.SealedToken = answer.Sealed
	envelope, err := Acquire(within(t), handed, query("select 1"))
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Fatalf("the metadata server was asked %d times, not twice", hits.Load())
	}
	requests := srv.Requests()
	if len(requests) == 0 {
		t.Fatal("nothing reached the server")
	}
	for _, r := range requests {
		if got := r.Header.Get("Authorization"); got != "Bearer "+identity {
			t.Fatalf("%s %s was sent %q", r.Verb, r.Method, got)
		}
	}
	noMarker(t, "the envelope", string(envelope))
	if strings.Contains(string(envelope), identity) || strings.Contains(string(envelope), identitySealKey) {
		t.Fatal("the envelope carries the token or the seal key")
	}
	other := handed
	other.IdentityAudience = "https://other.example"
	if _, err := Acquire(within(t), other, query("select 1")); identityStatus(err) != IdentitySealUnusable {
		t.Fatalf("a seal opened under another audience: %v", err)
	}
}

// One or the other is the bearer, never both; the credentials file holds
// sealKey alone, so no member supplies a bearer; a metadata server that
// redirects, or answers a token of another audience, is no credential, and
// nothing reaches the server. No refusal repeats the token or a member.
func TestRemoteIdentityTokenStepRefusals(t *testing.T) {
	const audience = "https://tickets.example"
	identity := identityJWT(t, audience, time.Now().Add(time.Hour))
	srv, cfg := identityRemote(t, audience)
	both := cfg
	both.Bearer = "TOKEN"
	if err := both.Refusal(); err == nil || !strings.Contains(err.Error(), "never both") {
		t.Fatalf("--bearer beside the step: %v", err)
	}
	stdio := cfg
	stdio.URL, stdio.Command = "", []string{"server"}
	if err := stdio.Refusal(); err == nil || !strings.Contains(err.Error(), "remote server given by --url") {
		t.Fatalf("a server the adapter runs: %v", err)
	}
	if err := os.WriteFile(cfg.Credentials, []byte(`{"sealKey":"`+identitySealKey+`","TOKEN":"`+bearerMarker+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hits := metadataStandIn(t, answering(identity))
	if _, err := Acquire(within(t), cfg, query("select 1")); identityStatus(err) != IdentityNoCredential || !strings.Contains(err.Error(), "holds sealKey alone") {
		t.Fatalf("a bearer member beside sealKey: %v", err)
	} else {
		noMarker(t, "the refusal", err.Error())
	}
	if hits.Load() != 0 {
		t.Fatal("the metadata server was asked for a refused step")
	}
	if err := os.WriteFile(cfg.Credentials, []byte(`{"sealKey":"`+identitySealKey+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		answer http.HandlerFunc
	}{
		{"a redirect", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Metadata-Flavor", "Google")
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}},
		{"another audience", answering(identityJWT(t, "https://other.example", time.Now().Add(time.Hour)))},
		{"no flavor", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, identity) }},
	} {
		metadataStandIn(t, c.answer)
		_, err := Acquire(within(t), cfg, query("select 1"))
		if identityStatus(err) != IdentityNoCredential || strings.Contains(err.Error(), identity) || strings.Contains(err.Error(), "other.example") {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	if len(srv.Requests()) != 0 {
		t.Fatalf("%d requests reached the server without a token", len(srv.Requests()))
	}
}

// A server that answers 401 to the identity token it was handed is the
// source refusing the token: the call fails with exit 5, as adapter-http's
// does, so the signer drops the token it holds. Any other refusal stays a
// plain failure.
func TestRemoteIdentityTokenRefusedByServerIsRejectedBySource(t *testing.T) {
	const audience = "https://tickets.example"
	identity := identityJWT(t, audience, time.Now().Add(time.Hour))
	metadataStandIn(t, answering(identity+"\n"))
	for _, c := range []struct {
		name   string
		status int
		want   int
	}{{"401", http.StatusUnauthorized, IdentityRejectedBySource}, {"403", http.StatusForbidden, 0}, {"500", http.StatusInternalServerError, 0}} {
		status := c.status
		_, cfg := identityRemoteScripted(t, audience, fakemcp.Script{Answer: func(w http.ResponseWriter, method string, id json.RawMessage) bool {
			w.WriteHeader(status)
			return true
		}})
		sealedOut, err := ObtainSealed(within(t), cfg)
		if err != nil {
			t.Fatal(err)
		}
		var answer struct {
			Sealed string `json:"sealed"`
		}
		if err := json.Unmarshal(sealedOut, &answer); err != nil {
			t.Fatal(err)
		}
		cfg.SealedToken = answer.Sealed
		_, err = Acquire(within(t), cfg, query("select 1"))
		if err == nil || identityStatus(err) != c.want || strings.Contains(err.Error(), identity) {
			t.Fatalf("%s: status %d, err %v", c.name, identityStatus(err), err)
		}
	}
}
