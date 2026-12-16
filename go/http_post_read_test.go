package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// A catalog binding pins POST as a bounded read operation. Exercise the real
// engine, adapter, provider request and receipt together; failed admissions
// must never reach even this synthetic provider.
func TestPOSTOnlyHTTPReadBindingEndToEnd(t *testing.T) {
	type observed struct{ path, method, body, mode string }
	received := make(chan observed, 8)
	var hits atomic.Int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("provider body: %v", err)
			w.WriteHeader(400)
			return
		}
		received <- observed{r.URL.Path, r.Method, string(body), r.Header.Get("X-Mode")}
		if r.Header.Get("Authorization") != "Bearer read-fixture" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || (r.URL.Path != "/query" && r.URL.Path != "/summary") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"read-1"`)
		io.WriteString(w, `{"items":[{"id":"r-1","value":"read-result"}]}`)
	}))
	defer api.Close()
	bindingText := httpLive(`,"endpoint":"` + api.URL + `","paths":["/query","/summary"],"methods":["POST"],"bearer":"KEY","maxBodyBytes":16,"pathHeaders":{"/query":["X-Mode=detail"]}`)
	bindingText = strings.Replace(bindingText, `"platform":"p"`, `"platform":"post-read"`, 1)
	catalog := catalogWith(t, map[string]string{"post-read": bindingText})
	platform := platformJSONFor(t, "records", "post-read@"+digestOf(bindingText), "engine-docs", "", "live")
	bin := t.TempDir()
	buildAdapterInto(t, bin, "adapter-http")
	cfg, sources, err := load(t, atVersion(t, "64", catalog, `,"adapters":"`+abs(t, bin)+`"`, platform))
	if err != nil {
		t.Fatal(err)
	}
	if _, write := sources["records/write"]; write {
		t.Fatal("POST read binding generated a write source")
	}
	if err := os.WriteFile(cfg.platforms[0].credentials["live"], []byte(`{"KEY":"read-fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	// The existing adapter fixture verifies user switching separately.
	spec := sources["records/live"]
	spec.user, spec.sandbox = "", nil
	sources["records/live"] = spec
	svc, err := buildService(cfg.store, testSeed, cfg.authority, cfg.registry, engineServeOptions(cfg, sources, nil))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(svc.handler())
	defer server.Close()
	acquire := func(arguments string) (int, map[string]any) {
		return post(t, server, "/acquire", `{"session":"post-read","source":"records/live","arguments":`+arguments+`}`)
	}
	for _, tc := range []struct{ name, args string }{
		{"undeclared path", `{"path":"/admin","method":"POST","body":{"q":"1"}}`},
		{"GET", `{"path":"/query","method":"GET"}`},
		{"one canonical byte over bound", `{"path":"/query","method":"POST","body":{"q":"123456789"}}`},
	} {
		before := hits.Load()
		code, out := acquire(tc.args)
		if code == http.StatusOK || out["receipt"] != nil || hits.Load() != before {
			t.Fatalf("%s dispatched or minted a receipt: %d %v (provider hits %d -> %d)", tc.name, code, out, before, hits.Load())
		}
	}
	for _, tc := range []struct{ args, path, body, mode string }{
		// This body is exactly 16 canonical bytes. The acquisition envelope and
		// whitespace inside body exceed 16, which must not change admission.
		{`{"path":"/query","method":"POST","body": {  "q" : "12345678"  }}`, "/query", `{"q":"12345678"}`, "detail"},
		{`{"path":"/summary","method":"POST","body":{"q":"1"}}`, "/summary", `{"q":"1"}`, ""},
	} {
		before := hits.Load()
		code, out := acquire(tc.args)
		if code != http.StatusOK || out["receipt"] == nil || hits.Load() != before+1 {
			t.Fatalf("declared POST read: %d %v (provider hits %d -> %d)", code, out, before, hits.Load())
		}
		got := <-received
		if got != (observed{tc.path, http.MethodPost, tc.body, tc.mode}) {
			t.Fatalf("provider request: %+v; want path %q body %q mode %q", got, tc.path, tc.body, tc.mode)
		}
		receipt := out["receipt"].(map[string]any)
		acquisition := receipt["acquisition"].(map[string]any)
		if receipt["kind"] != "acquisition" || receipt["source"] != "records/live" ||
			acquisition["shape"] != "http" || acquisition["endpoint"] != api.URL+tc.path || acquisition["snapshot"] != `"read-1"` {
			t.Fatalf("POST read receipt: %v", receipt)
		}
		args, err := parseJSON([]byte(tc.args))
		if err != nil {
			t.Fatal(err)
		}
		salt, err := hex.DecodeString(out["salts"].(map[string]any)["args"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if receipt["argumentsCommitment"] != commitmentOver(salt, "args:", canon(args)) {
			t.Fatal("POST read receipt did not commit to the complete canonical acquisition arguments")
		}
		encoded, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), "read-fixture") {
			t.Fatal("provider credential leaked into result")
		}
	}
	if code, out := post(t, server, "/seal", `{"session":"post-read"}`); code != http.StatusOK {
		t.Fatalf("seal: %d %v", code, out)
	}
	if report, err := verifyWithRegistry(svc.storeRoot, svc.regPath, cfg.authority, svc.publicKey); err != nil || !report.OK {
		t.Fatalf("POST read receipts and sealed store: %v %v", err, report)
	}
}

func TestPOSTBodyBoundAdmission(t *testing.T) {
	parse := func(methods, bound string) (binding, error) {
		return parseBinding([]byte(httpLive(`,"endpoint":"https://records.example","paths":["/read"],"methods":` + methods + `,"maxBodyBytes":` + bound + `,"bearer":"KEY"`)))
	}
	for _, bad := range []string{"0", "-1", "1048577", "1.5", "null", `"1"`} {
		if _, err := parse(`["POST"]`, bad); err == nil {
			t.Errorf("accepted invalid bound %s", bad)
		}
	}
	for _, methods := range []string{`["GET"]`, `["GET","POST"]`} {
		if _, err := parse(methods, "1"); err == nil {
			t.Errorf("accepted body bound for %s", methods)
		}
	}
	for _, bound := range []string{"1", "1048576"} {
		b, err := parse(`["POST"]`, bound)
		if err != nil {
			t.Fatal(err)
		}
		if required, err := httpTemplatesMatch(b, "p", "63"); err == nil || required != "64" {
			t.Fatalf("bad version gate %s %v", required, err)
		}
	}
}
