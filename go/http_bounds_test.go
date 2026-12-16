package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestHTTPBindingBounds(t *testing.T) {
	const base = `,"endpoint":"https://records.example","paths":["/read"],"bearer":"KEY"`
	for _, bad := range []string{`"maxOutputBytes":0`, `"maxOutputBytes":8388609`, `"maxOutputBytes":"42"`, `"timeoutSeconds":-1`, `"timeoutSeconds":46`, `"timeoutSeconds":true`, `"reuseConnections":false`, `"reuseConnections":"true"`, `"responseHeaders":["Authorization"]`, `"responseHeaders":["Set-Cookie"]`, `"responseHeaders":["X-Other"]`, `"responseHeaders":["Retry-After","retry-after"]`} {
		if _, err := parseBinding([]byte(httpLive(base + "," + bad))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, option := range []string{`"reuseConnections":true`, `"maxOutputBytes":8388608`, `"timeoutSeconds":45`, `"responseHeaders":["Retry-After"]`} {
		b, err := parseBinding([]byte(httpLive(base + "," + option)))
		if err != nil {
			t.Fatal(err)
		}
		if needed, err := httpTemplatesMatch(b, "p", "60"); err == nil || needed != "61" {
			t.Fatalf("legacy version accepted %s", option)
		}
	}
}

func TestHTTPBindingBoundsEndToEnd(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("X-Test-Resource-Unit", "1")
		w.Header().Add("X-Test-Resource-Unit", "2")
		w.Header().Set("X-Test-Throttle-Scope", "fixture-secret")
		w.Header().Set("Set-Cookie", "forbidden")
		w.Header().Set("X-Other-Resource-Unit", "3")
		if r.URL.Path == "/busy" {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			return
		}
		if r.URL.Path == "/error" {
			w.WriteHeader(500)
			return
		}
		n := 3 << 20
		switch r.URL.Path {
		case "/body":
			n = 4<<20 + 1
		case "/envelope":
			n = 4 << 20
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `"`+strings.Repeat("x", n-2)+`"`)
	}))
	defer api.Close()
	bindingText := httpLive(`,"endpoint":"` + api.URL + `","paths":["/read","/body","/envelope","/busy","/error"],"responseHeaders":["X-Test-Resource-Unit","X-Test-Throttle-Scope","Retry-After"],"methods":["GET"],"bearer":"KEY","maxOutputBytes":4194304,"timeoutSeconds":45`)
	catalog := catalogWith(t, map[string]string{"p": bindingText})
	platform := platformJSONFor(t, "records", "p@"+digestOf(bindingText), "engine-docs", "", "live")
	bin := t.TempDir()
	buildAdapterInto(t, bin, "adapter-http")
	cfg, sources, err := load(t, atVersion(t, "61", catalog, `,"adapters":"`+abs(t, bin)+`"`, platform))
	if err != nil {
		t.Fatal(err)
	}
	spec := sources["records/live"]
	if spec.timeout != time.Minute || spec.httpMaxOutput != 4<<20 || argumentValue(spec.argv, "--timeout=") != "45s" || argumentValue(spec.argv, "--max-output=") != "4194304" {
		t.Fatalf("derived bounds: %+v", spec)
	}
	if err := os.WriteFile(cfg.platforms[0].credentials["live"], []byte(`{"KEY":"fixture-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// As in the HTTP fixture, exercise the real adapter as the test user.
	spec.user = ""
	spec.sandbox = nil
	sources["records/live"] = spec
	svc, err := buildService(cfg.store, testSeed, cfg.authority, cfg.registry, engineServeOptions(cfg, sources, nil))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(svc.handler())
	defer server.Close()
	for _, path := range []string{"/busy", "/error", "/body", "/envelope", "/read"} {
		status, out := post(t, server, "/acquire", `{"session":"bounds","source":"records/live","arguments":{"path":"`+path+`","method":"GET"}}`)
		want := map[string]any{"x-test-resource-unit": []any{"1", "2"}}
		if path == "/busy" {
			want["retry-after"] = []any{"7"}
		}
		if !reflect.DeepEqual(out["providerHeaders"], want) {
			t.Fatalf("metadata %s: %v %v", path, out["providerHeaders"], out["error"])
		}
		if path == "/busy" || path == "/error" {
			if path == "/busy" && (status != 429 || out["code"] != "source_throttled") || path == "/error" && (status != 400 || out["code"] != "source_failed") {
				t.Fatalf("failure %s: %d %v", path, status, out["code"])
			}
			continue
		}
		if path != "/read" {
			if status != 400 || out["reason"] != "source_output_too_large" || out["code"] != "source_failed" || out["receipt"] != nil {
				t.Fatalf("overflow %s: %d %v", path, status, out["error"])
			}
		} else if status != 200 || out["receipt"] == nil || len(out["result"].(map[string]any)["body"].(string)) != 3<<20-2 {
			t.Fatalf("read: %d %v", status, out["error"])
		}
	}
	if status, _ := post(t, server, "/seal", `{"session":"bounds"}`); status != 200 {
		t.Fatal(status)
	}
	if report, err := verifyWithRegistry(svc.storeRoot, svc.regPath, cfg.authority, svc.publicKey); err != nil || !report.OK {
		t.Fatalf("verification: %v %v", err, report)
	}
}

func TestRejectBadProviderMetadata(t *testing.T) {
	for _, line := range []string{`{"cookie":["a"]}`, `{"retry-after":"1"}`, `{"retry-after":["a\nb"]}`, `{"retry-after":["a"],"retry-after":["b"]}`, `{"retry-after":[]}`, `{"retry-after":["` + strings.Repeat("a", 513) + `"]}`} {
		if _, err := readProviderHeaders(bytes.NewBufferString(line+"\n{}"), []string{"retry-after"}); err == nil {
			t.Errorf("accepted %s", line)
		}
	}
}
