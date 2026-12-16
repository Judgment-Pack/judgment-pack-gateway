package httpsource

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// identitySource is a stand-in source recording the Authorization header
// of each request; status is what it answers, its body echoing the header.
type identitySource struct {
	server *httptest.Server
	mu     sync.Mutex
	got    []string
	status int
}

func newIdentitySource(t *testing.T) *identitySource {
	t.Helper()
	s := &identitySource{status: http.StatusOK}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.got = append(s.got, r.Header.Get("Authorization"))
		status := s.status
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			io.WriteString(w, `{"rows":[]}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"seen": r.Header.Get("Authorization")})
	}))
	t.Cleanup(s.server.Close)
	return s
}

// identityConfig is the source's configuration with an identity token
// step for audience, its credentials file holding members.
func identityConfig(t *testing.T, source *identitySource, audience string, members map[string]string) Config {
	t.Helper()
	creds := filepath.Join(t.TempDir(), "credentials.json")
	data, _ := json.Marshal(members)
	if err := os.WriteFile(creds, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{Endpoint: source.server.URL, Credentials: creds, Paths: []string{"/read"}, Methods: []string{"GET"}, MaxOutput: 1 << 20,
		Token: &TokenStep{IdentityAudience: audience}}
}

// The identity token the metadata server issues for the audience is the
// bearer: answered sealed by the token step alone, its lifetime read from
// its exp, and sent by an acquisition handed it without asking the
// metadata server again; an acquisition handed none asks it itself.
func TestIdentityTokenStepSendsTheMintedTokenAsTheBearer(t *testing.T) {
	const audience = "https://records.example"
	identity := identityFor(t, audience, time.Now().Add(time.Hour), "minted")
	meta := newMetadataStub(t, func() string { return identity + "\n" })
	source := newIdentitySource(t)
	cfg := identityConfig(t, source, audience, map[string]string{"sealKey": testSealKey})
	out, err := ObtainSealed(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), identity) {
		t.Fatalf("the token is on stdout in the clear: %s", out)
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
	for i := 0; i < 2; i++ {
		if _, err := Acquire(context.Background(), handed, Request{Path: "/read", Method: "GET"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Acquire(context.Background(), cfg, Request{Path: "/read", Method: "GET"}); err != nil {
		t.Fatal(err)
	}
	if meta.hits.Load() != 2 || len(source.got) != 3 {
		t.Fatalf("%d metadata requests, %d source requests", meta.hits.Load(), len(source.got))
	}
	for _, got := range source.got {
		if got != "Bearer "+identity {
			t.Fatalf("the source was sent %q", got)
		}
	}
	// The seal is bound to the audience.
	other := cfg
	other.Token = &TokenStep{IdentityAudience: "https://other.example"}
	other.SealedToken = answer.Sealed
	if _, err := Acquire(context.Background(), other, Request{Path: "/read", Method: "GET"}); failureKind(err) != TokenSealUnusable {
		t.Fatalf("a seal opened under another audience: %v", err)
	}
	// A source's refusal echoing the bearer repeats no token in the error.
	source.status = http.StatusInternalServerError
	if _, err := Acquire(context.Background(), handed, Request{Path: "/read", Method: "GET"}); err == nil || strings.Contains(err.Error(), identity) {
		t.Fatalf("a refusal repeats the token: %v", err)
	}
}

// The lifetime is read from exp and never longer than an hour; a token
// lapsing within a minute is no credential, and no request is sent.
func TestIdentityTokenStepLifetimeIsBoundedAndRefreshedEarly(t *testing.T) {
	const audience = "https://records.example"
	exp := time.Now().Add(10 * time.Hour)
	meta := newMetadataStub(t, func() string { return identityFor(t, audience, exp, "minted") })
	source := newIdentitySource(t)
	cfg := identityConfig(t, source, audience, map[string]string{"sealKey": testSealKey})
	for _, c := range []struct {
		exp      time.Duration
		min, max int
	}{{10 * time.Hour, 3599, 3600}, {10 * time.Minute, 595, 600}} {
		exp = time.Now().Add(c.exp)
		out, err := ObtainSealed(context.Background(), cfg)
		var answer struct{ ExpiresIn int }
		if err != nil || json.Unmarshal(out, &answer) != nil || answer.ExpiresIn < c.min || answer.ExpiresIn > c.max {
			t.Fatalf("an exp %v ahead: %s %v", c.exp, out, err)
		}
	}
	exp = time.Now().Add(30 * time.Second)
	if _, err := ObtainSealed(context.Background(), cfg); !refusedWith(err, "answered with an identity token that lapses within 60 seconds") {
		t.Fatalf("a token lapsing within a minute: %v", err)
	}
	if meta.hits.Load() != 3 || len(source.got) != 0 {
		t.Fatalf("%d metadata requests, %d source requests", meta.hits.Load(), len(source.got))
	}
}

// The step is the whole token step: no bearer, no other token step member,
// a credentials file of sealKey alone, and an audience in its form. Each
// refusal is before the metadata server is asked and repeats no value.
func TestIdentityTokenStepIsTheWholeStepAndTheOnlyBearer(t *testing.T) {
	meta := newMetadataStub(t, func() string { return "unused" })
	source := newIdentitySource(t)
	for _, c := range []struct {
		name    string
		members map[string]string
		change  func(*Config)
		want    string
	}{
		{"a bearer member beside sealKey", map[string]string{"sealKey": testSealKey, "API_TOKEN": "static-bearer-value"}, nil, "holds sealKey alone"},
		{"no sealKey", map[string]string{"API_TOKEN": "static-bearer-value"}, nil, "holds sealKey alone"},
		{"a short sealKey", map[string]string{"sealKey": "short-seal-key-value"}, nil, "holds sealKey alone"},
		{"--bearer beside it", map[string]string{"sealKey": testSealKey}, func(c *Config) { c.Bearer = "API_TOKEN" }, "--bearer and --credential-header name a static credential"},
		{"a token endpoint beside it", map[string]string{"sealKey": testSealKey}, func(c *Config) { c.Token.Endpoint = "https://login.example/token" }, "is the whole token step"},
		{"an audience out of form", map[string]string{"sealKey": testSealKey}, func(c *Config) { c.Token.IdentityAudience = "https://records.example?x=1" }, "1 to 256 ASCII letters"},
	} {
		cfg := identityConfig(t, source, "https://records.example", c.members)
		if c.change != nil {
			c.change(&cfg)
		}
		_, err := ObtainSealed(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "static-bearer-value") || strings.Contains(err.Error(), "short-seal-key-value") {
			t.Fatalf("%s: want %q, got %v", c.name, c.want, err)
		}
	}
	if meta.hits.Load() != 0 || len(source.got) != 0 {
		t.Fatalf("a refused step asked something: %d metadata, %d source", meta.hits.Load(), len(source.got))
	}
}

func TestIdentityStepObservesRefusedAndMalformedReplies(t *testing.T) {
	meta := newMetadataStub(t, func() string { return "" })
	cfg := identityConfig(t, newIdentitySource(t), "https://records.example", map[string]string{"sealKey": testSealKey})
	for _, status := range []int{403, 200} {
		meta.answerWith(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Metadata-Flavor", "Google")
			w.WriteHeader(status)
			io.WriteString(w, "private malformed token")
		})
		cfg.Observation = &Observation{}
		_, err := ObtainSealed(context.Background(), cfg)
		if err == nil || strings.Contains(err.Error(), "private") || cfg.Observation.Status != status || cfg.Observation.Timeout {
			t.Fatalf("status %d: %+v, %v", status, cfg.Observation, err)
		}
	}
}
