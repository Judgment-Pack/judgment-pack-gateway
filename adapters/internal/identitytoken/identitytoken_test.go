package identitytoken

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// jwt is an identity token of the platform's form, its signature a
// stand-in: the adapters read its claims and verify nothing.
func jwt(t *testing.T, audience string, exp time.Time) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"aud": audience, "exp": exp.Unix(), "sub": "stand-in"})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c3RhbmQtaW4"
}

// stand is a stand-in metadata server on loopback answering by answer.
func stand(t *testing.T, answer http.HandlerFunc) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		answer(w, r)
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

func flavored(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Metadata-Flavor", "Google")
		io.WriteString(w, body)
	}
}

func refusedAs(err error, why string) bool {
	var refused *Refused
	return errors.As(err, &refused) && refused.Why == why
}

// The token is asked for the one audience, percent-encoded, with the
// flavor header, and answered with its exp.
func TestFetchAsksForTheAudienceAndAnswersItsExp(t *testing.T) {
	now := time.Now()
	const audience = "https://records.example/api"
	token := jwt(t, audience, now.Add(time.Hour))
	var query, flavor string
	s, _ := stand(t, func(w http.ResponseWriter, r *http.Request) {
		query, flavor = r.URL.RawQuery, r.Header.Get("Metadata-Flavor")
		flavored(token+"\n")(w, r)
	})
	got, exp, err := Fetch(context.Background(), s.URL, audience, now)
	if err != nil || got != token || exp != now.Add(time.Hour).Unix() {
		t.Fatalf("%v %d", err, exp)
	}
	if query != "audience=https%3A%2F%2Frecords.example%2Fapi&format=full" || flavor != "Google" {
		t.Fatalf("asked %q with flavor %q", query, flavor)
	}
	if _, _, err := Fetch(context.Background(), s.URL, audience+"&audience=other", now); !refusedAs(err, "was not asked, the audience being out of form") {
		t.Fatalf("an audience adding a query member: %v", err)
	}
}

// A redirect is refused and not followed.
func TestFetchRefusesARedirect(t *testing.T) {
	var elsewhere atomic.Int64
	s, hits := stand(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/elsewhere") {
			elsewhere.Add(1)
			return
		}
		w.Header().Set("Metadata-Flavor", "Google")
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	_, _, err := Fetch(context.Background(), s.URL, "aud", time.Now())
	if !refusedAs(err, "answered with a redirect, which is not followed") || hits.Load() != 1 || elsewhere.Load() != 0 {
		t.Fatalf("a redirect: %v, %d requests, %d elsewhere", err, hits.Load(), elsewhere.Load())
	}
}

// No proxy the environment names carries the request.
func TestFetchTakesNoProxyFromTheEnvironment(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the proxy was asked") }))
	defer proxy.Close()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(name, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	now := time.Now()
	s, hits := stand(t, flavored(jwt(t, "aud", now.Add(time.Hour))))
	c, err := client(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if transport, ok := c.Transport.(*http.Transport); !ok || transport.Proxy != nil {
		t.Fatal("the identity token's client takes a proxy")
	}
	if _, _, err := Fetch(context.Background(), s.URL, "aud", now); err != nil || hits.Load() != 1 {
		t.Fatalf("%v, %d requests", err, hits.Load())
	}
}

// The answer's body is bounded to 16 KiB and its header to 64 KiB.
func TestFetchBoundsTheAnswer(t *testing.T) {
	s, _ := stand(t, flavored(strings.Repeat("a", MaxToken+1)))
	if _, _, err := Fetch(context.Background(), s.URL, "aud", time.Now()); !refusedAs(err, "answered with more than 16 KiB") {
		t.Fatalf("a body over 16 KiB: %v", err)
	}
	now := time.Now()
	h, _ := stand(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Pad", strings.Repeat("p", 65<<10))
		flavored(jwt(t, "aud", now.Add(time.Hour)))(w, r)
	})
	if _, _, err := Fetch(context.Background(), h.URL, "aud", now); !refusedAs(err, "could not be reached in time") {
		t.Fatalf("a header over 64 KiB: %v", err)
	}
}

// A token for another audience, or lapsing within the margin, is refused;
// one claiming a long life is held no longer than MaxLifetime.
func TestFetchHoldsTheClaimsAndLifetimeIsBounded(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		token, why string
	}{
		{jwt(t, "other", now.Add(time.Hour)), "answered with an identity token of another audience"},
		{jwt(t, "aud", now.Add(59*time.Second)), "answered with an identity token that lapses within 60 seconds"},
		{"not-a-jws", "answered with no identity token this adapter takes"},
	} {
		s, _ := stand(t, flavored(c.token))
		if _, _, err := Fetch(context.Background(), s.URL, "aud", now); !refusedAs(err, c.why) || strings.Contains(err.Error(), c.token) {
			t.Fatalf("want %q, got %v", c.why, err)
		}
	}
	if got := Lifetime(now.Add(10*time.Hour).Unix(), now); got != MaxLifetime {
		t.Fatalf("a ten-hour exp is held for %v", got)
	}
	if got := Lifetime(now.Add(10*time.Minute).Unix(), now); got > 10*time.Minute || got < 10*time.Minute-time.Second {
		t.Fatalf("a ten-minute exp is held for %v", got)
	}
}

// A sealed token opens under its key and binding alone, until its time.
func TestSealIsBoundToItsKeyBindingAndTime(t *testing.T) {
	now := time.Now()
	key, binding := []byte(strings.Repeat("k", 32)), []byte(`["a"]`)
	token := jwt(t, "aud", now.Add(time.Hour))
	text, err := Seal(key, binding, token, now.Add(time.Minute))
	if err != nil || strings.Contains(text, token) {
		t.Fatal(err)
	}
	if got, ok := Open(key, binding, text, now); !ok || got != token {
		t.Fatal("the seal does not open under its own key and binding")
	}
	for name, open := range map[string]func() bool{
		"another key":     func() bool { _, ok := Open([]byte(strings.Repeat("x", 32)), binding, text, now); return ok },
		"another binding": func() bool { _, ok := Open(key, []byte(`["b"]`), text, now); return ok },
		"past its time":   func() bool { _, ok := Open(key, binding, text, now.Add(time.Minute)); return ok },
	} {
		if open() {
			t.Fatalf("opened under %s", name)
		}
	}
}
