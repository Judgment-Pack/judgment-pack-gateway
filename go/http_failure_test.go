package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// Exercise the real adapter's failure reports through the acquisition route.
// Every provider answer remains unreceipted, with its status distinct from the
// gateway HTTP status and only the binding's selected quota headers exposed.
func TestHTTPProviderFailureAnswersEndToEnd(t *testing.T) {
	var hits atomic.Int64
	statuses := map[string]int{"/error": 500, "/missing": 404, "/throttled": 429, "/unavailable": 503, "/expired": 410, "/forbidden": 403}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer failure-fixture" {
			t.Errorf("unexpected provider request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/timeout" {
			// No response headers have arrived when the declared one-second HTTP
			// deadline expires. The request context ends when the adapter disconnects.
			<-r.Context().Done()
			return
		}
		w.Header().Set("Retry-After", "7")
		w.Header().Add("X-Test-Resource-Unit", "1")
		w.Header().Add("X-Test-Resource-Unit", "2")
		w.Header().Set("Set-Cookie", "provider-private")
		w.Header().Set("X-Other-Resource-Unit", "provider-private")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/invalid" {
			io.WriteString(w, `{"broken":`)
			return
		}
		status, known := statuses[r.URL.Path]
		if !known {
			t.Errorf("undeclared fixture path %s", r.URL.Path)
			status = 500
		}
		w.WriteHeader(status)
		io.WriteString(w, `{"error":"provider-private"}`)
	}))
	defer api.Close()
	raw := httpLive(`,"endpoint":"` + api.URL + `","paths":["/error","/missing","/throttled","/unavailable","/expired","/forbidden","/invalid","/timeout"],"methods":["GET"],"bearer":"KEY","timeoutSeconds":1,"responseHeaders":["Retry-After","X-Test-Resource-Unit"]`)
	catalog := catalogWith(t, map[string]string{"p": raw})
	platform := platformJSONFor(t, "records", "p@"+digestOf(raw), "engine-docs", "", "live")
	bin := t.TempDir()
	buildAdapterInto(t, bin, "adapter-http")
	cfg, sources, err := load(t, atVersion(t, "64", catalog, `,"adapters":"`+abs(t, bin)+`"`, platform))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.platforms[0].credentials["live"], []byte(`{"KEY":"failure-fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	spec := sources["records/live"]
	spec.user, spec.sandbox = "", nil
	sources["records/live"] = spec
	svc, err := buildService(cfg.store, testSeed, cfg.authority, cfg.registry, engineServeOptions(cfg, sources, nil))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(svc.handler())
	defer server.Close()
	cases := []struct {
		path                          string
		gatewayStatus, endpointStatus int
		code, reason                  string
	}{
		{"/error", 400, 500, "source_failed", "provider_http_error"},
		{"/missing", 400, 404, "source_failed", "provider_http_error"},
		{"/throttled", 429, 429, "source_throttled", ""},
		{"/unavailable", 503, 503, "source_throttled", ""},
		{"/expired", 410, 410, "source_reference_expired", ""},
		{"/forbidden", 403, 403, "source_access_refused", ""},
		{"/invalid", 400, 200, "source_failed", "provider_invalid_response"},
		{"/timeout", 400, 0, "source_failed", "gateway_timeout"},
	}
	wantHeaders := map[string]any{"retry-after": []any{"7"}, "x-test-resource-unit": []any{"1", "2"}}
	for i, tc := range cases {
		t.Run(strings.TrimPrefix(tc.path, "/"), func(t *testing.T) {
			before := hits.Load()
			status, out := post(t, server, "/acquire", fmt.Sprintf(`{"session":"failure-%d","source":"records/live","arguments":{"path":%q,"method":"GET"}}`, i, tc.path))
			if status != tc.gatewayStatus || out["code"] != tc.code || out["receipt"] != nil {
				t.Fatalf("failure answer: %d %v; want %d %s and no receipt", status, out, tc.gatewayStatus, tc.code)
			}
			if tc.reason != "" && out["reason"] != tc.reason {
				t.Fatalf("reason: %v; want %s", out, tc.reason)
			}
			endpoint, present := out["endpointStatus"]
			if !present {
				t.Fatalf("failure omits endpointStatus: %v", out)
			}
			if tc.endpointStatus == 0 {
				if endpoint != nil {
					t.Fatalf("timeout endpointStatus: %v; want null", endpoint)
				}
			} else if endpoint != float64(tc.endpointStatus) {
				t.Fatalf("endpointStatus: %v; want %d", endpoint, tc.endpointStatus)
			}
			if tc.endpointStatus != 0 && !reflect.DeepEqual(out["providerHeaders"], wantHeaders) {
				t.Fatalf("selected quota headers: %v; want %v", out["providerHeaders"], wantHeaders)
			}
			if strings.Contains(fmt.Sprint(out), "provider-private") || strings.Contains(fmt.Sprint(out), "failure-fixture") {
				t.Fatal("failure answer exposed provider body, undeclared headers or credential")
			}
			if hits.Load() != before+1 {
				t.Fatalf("provider hit count: %d -> %d; want exactly one request", before, hits.Load())
			}
		})
	}
	if hits.Load() != int64(len(cases)) {
		t.Fatalf("provider hits %d; want %d", hits.Load(), len(cases))
	}
}

func TestHTTPFailurePrefixIsClosed(t *testing.T) {
	for _, bad := range []string{"HTTP:099:true\n", "HTTP:600:true\n", "HTTP:200:t\n", "HTTP:+20:false\n", "HTTP:200:false", "HTTP:200:false extra\n", "HTTP:200:true\r\n", "HTTP:2xx:false\n"} {
		if _, _, ok := parseHTTPFailure([]byte(bad)); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	spec := sourceSpec{shape: "http", structuredHTTP: true}
	report := []byte("HTTP:503:false\n" + `{"throttled":{"status":503,"retryAfter":2}}`)
	if fitsFailureReport(spec, false, report, 10) || fitsFailureReport(spec, true, report, 10) {
		t.Fatal("status prefix widened the output limit")
	}
	if _, ok := sourceExitError(sourceSpec{shape: "http"}, sourceExitThrottled, report, "").(*sourceThrottled); ok {
		t.Fatal("legacy reader consumed new prefix")
	}
	for _, tc := range []struct {
		raw    string
		code   int
		reason string
	}{
		{"HTTP:000:true\n", 1, "gateway_timeout"}, {"HTTP:000:false\n", 1, "provider_unavailable"}, {"HTTP:500:false\n", 1, "provider_http_error"},
	} {
		e := httpMetadataError{error: sourceExitError(spec, tc.code, []byte(tc.raw), "private"), structured: true}
		body := map[string]any{}
		if e.describe(body, "") != codeSourceFailed || body["reason"] != tc.reason {
			t.Fatalf("wrong classification %v", body)
		}
	}
}
