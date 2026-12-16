package httpsource

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPathHeadersApplyToResolvedFixedPathForGETAndPOST(t *testing.T) {
	e := newEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	})
	cfg := e.config(t)
	cfg.Paths = []string{"/read", "/other", "/items/{id}"}
	cfg.Methods = []string{"GET", "POST"}
	cfg.Headers = []string{"X-Global=fixed"}
	cfg.PathHeaders = []string{`["/read",["X-Mode=detail,summary=a"]]`}
	for _, tc := range []struct{ request, method, path, header, body string }{
		{`{"path":"/read","method":"GET"}`, "GET", "/read", "detail,summary=a", ""},
		{`{"path":"/read","method":"POST","body":{"query":"bounded"}}`, "POST", "/read", "detail,summary=a", `{"query":"bounded"}`},
		{`{"link":"` + e.server.URL + `/read?next=1","method":"GET"}`, "GET", "/read", "detail,summary=a", ""},
		{`{"path":"/other","method":"GET"}`, "GET", "/other", "", ""},
		{`{"path":"/items/00000000-0000-0000-0000-000000000001","method":"GET"}`, "GET", "/items/00000000-0000-0000-0000-000000000001", "", ""},
	} {
		if _, err := Acquire(context.Background(), cfg, parseRequest(t, tc.request)); err != nil {
			t.Fatal(err)
		}
		received := e.received()
		last := received[len(received)-1]
		if last.Method != tc.method || last.URL.Path != tc.path || last.Header.Get("X-Mode") != tc.header || last.Header.Get("X-Global") != "fixed" || last.Header.Get("Authorization") != "Bearer secret-token-value" {
			t.Fatalf("wrong resolved path headers: %+v", last)
		}
		e.mu.Lock()
		body := string(e.bodies[len(e.bodies)-1])
		e.mu.Unlock()
		if body != tc.body {
			t.Fatalf("body %q, want %q", body, tc.body)
		}
	}
	before := len(e.received())
	cfg.MaxBody = 32
	bounded := parseRequest(t, `{"path":"/read","body":{"query":"bounded"}}`)
	if _, err := Acquire(context.Background(), cfg, bounded); err == nil || !strings.Contains(err.Error(), "dedicated POST") || len(e.received()) != before {
		t.Fatal("mixed-method configuration accepted a POST body limit")
	}
	cfg.Methods = []string{"POST"}
	if _, err := Acquire(context.Background(), cfg, bounded); err != nil {
		t.Fatalf("declared POST-only operation: %v", err)
	}
	received := e.received()
	last := received[len(received)-1]
	if last.Method != "POST" || last.Header.Get("X-Mode") != "detail,summary=a" || last.Header.Get("Content-Type") != "application/json" {
		t.Fatal("bounded POST did not carry its fixed path header and JSON content type")
	}
	before = len(received)
	req := parseRequest(t, `{"path":"/read","method":"POST","body":{"query":"`+strings.Repeat("a", 32)+`"}}`)
	if _, err := Acquire(context.Background(), cfg, req); err == nil || len(e.received()) != before {
		t.Fatal("over-limit POST body reached the provider")
	}
	before = len(e.received())
	if _, err := Acquire(context.Background(), cfg, parseRequest(t, `{"path":"/read","method":"GET"}`)); err == nil || len(e.received()) != before {
		t.Fatal("POST-only operation admitted GET")
	}
}

func TestPathHeaderConfigurationRefusalsBeforeDispatch(t *testing.T) {
	e := newEndpoint(t, func(w http.ResponseWriter, r *http.Request) { t.Error("invalid config reached provider") })
	for _, raw := range []string{
		`null`, `{}`, `[]`, `["/read"]`, `["/read",[],true]`, `["/read",null]`, `["/read",[]]`,
		`["/unknown",["X-A=a"]]`, `["/items/{id}",["X-A=a"]]`,
		`["/read",[null]]`, `["/read",["X Mode=a"]]`, `["/read",["X-A="]]`,
		`["/read",["X-A= a"]]`, `["/read",["X-A=a\r\nb"]]`, `["/read",["X-A=café"]]`,
		`["/read",["Authorization=Bearer a"]]`, `["/read",["Proxy-Authorization=a"]]`,
		`["/read",["Cookie=a"]]`, `["/read",["Content-Type=a"]]`,
		`["/read",["X-A=a","x-a=b"]]`, `["/read",["x-global=b"]]`,
	} {
		t.Run(raw, func(t *testing.T) {
			cfg := e.config(t)
			cfg.Paths = []string{"/read", "/items/{id}"}
			cfg.Headers = []string{"X-Global=fixed"}
			cfg.PathHeaders = []string{raw}
			if _, err := Acquire(context.Background(), cfg, parseRequest(t, `{"path":"/read"}`)); err == nil {
				t.Fatal("invalid path header configuration admitted")
			}
		})
	}
	cfg := e.config(t)
	cfg.Paths = []string{"/read"}
	cfg.PathHeaders = []string{`["/read",["X-A=a"]]`, `["/read",["X-B=b"]]`}
	if _, err := ParsePathHeaders(cfg); err == nil {
		t.Fatal("repeated path accepted")
	}
	cfg.PathHeaders = cfg.PathHeaders[:1]
	cfg.BatchProfile = "graph-v1"
	if _, err := ParsePathHeaders(cfg); err == nil {
		t.Fatal("batch profile accepted with path headers")
	}
	cfg.BatchProfile, cfg.Bearer, cfg.CredentialHeader = "", "", "X-A=TOKEN"
	if _, err := ParsePathHeaders(cfg); err == nil {
		t.Fatal("credential header collision accepted")
	}
	if len(e.received()) != 0 {
		t.Fatal("invalid path headers dispatched requests")
	}
}

func TestPathHeaderAggregateBounds(t *testing.T) {
	for _, tc := range []struct{ paths, pairs, valueBytes int }{{1, 32, 1}, {1, 33, 1}, {5, 26, 1}, {3, 24, 1000}} {
		cfg := Config{}
		for i := range tc.paths {
			path := fmt.Sprintf("/p%d", i)
			cfg.Paths = append(cfg.Paths, path)
			var pairs []string
			for j := range tc.pairs {
				pairs = append(pairs, fmt.Sprintf(`"X-%d=%s"`, j, strings.Repeat("a", tc.valueBytes)))
			}
			cfg.PathHeaders = append(cfg.PathHeaders, `["`+path+`",[`+strings.Join(pairs, ",")+`]]`)
		}
		_, err := ParsePathHeaders(cfg)
		if (err == nil) != (tc.paths == 1 && tc.pairs == 32) {
			t.Fatalf("aggregate limits %+v: %v", tc, err)
		}
	}
}
