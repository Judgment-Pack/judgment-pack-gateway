package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// headed posts body to path with the token ("" for none) and the request
// headers given, a header given twice when its values are, and answers the
// status, the decoded body and the answer's headers.
func headed(t *testing.T, server *httptest.Server, path, body, token string, headers map[string][]string) (int, map[string]any, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for name, values := range headers {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header
}

func naming(session string) map[string][]string {
	return map[string][]string{sessionHeader: {session}}
}

// holderPattern is the form of an instance's row of the start lease
// (store_pg_definitions.go, start_lease_holder_check).
var holderPattern = regexp.MustCompile(`^instance-[0-9a-f]{32}$`)

// An answer that opens a session, and one that continues it, name the
// session id its receipt carries in Gateway-Session; a request naming the
// same session in the header is served as one naming none; a seal's answer,
// which closes the session, and a refusal name none.
func TestAnAcquisitionNamesItsSessionInAHeader(t *testing.T) {
	_, server := testService(t)
	body := `{"session":"hdr-1","source":"screening","arguments":{"q":"acme"}}`
	for i, headers := range []map[string][]string{nil, naming("hdr-1")} {
		code, out, got := headed(t, server, "/acquire", body, "", headers)
		if code != http.StatusOK {
			t.Fatalf("call %d: %d %v", i, code, out)
		}
		receipt := out["receipt"].(map[string]any)
		if values := got.Values(sessionHeader); len(values) != 1 || values[0] != "hdr-1" || values[0] != receipt["sessionId"] || requireSession(values[0]) != nil {
			t.Fatalf("call %d names %v, its receipt %v", i, values, receipt["sessionId"])
		}
		if receipt["callIndex"] != float64(i) {
			t.Fatalf("call %d is at %v", i, receipt["callIndex"])
		}
		if got.Get(instanceHeader) != "" {
			t.Fatalf("an answer of one instance names an instance: %q", got.Get(instanceHeader))
		}
	}
	code, out, got := headed(t, server, "/seal", `{"session":"hdr-1"}`, "", naming("hdr-1"))
	if code != http.StatusOK || out["finalCount"] != float64(2) || got.Get(sessionHeader) != "" {
		t.Fatalf("the seal: %d %v %v", code, out, got)
	}
	code, _, got = headed(t, server, "/acquire", body, "", nil)
	if code == http.StatusOK || got.Get(sessionHeader) != "" {
		t.Fatalf("a refused call into a sealed session: %d %v", code, got)
	}
}

// A header naming another session than the body is refused, with one fixed
// sentence, before anything is admitted or run: the session the body names
// is left as it was, its next call at its next index and its seal its own.
func TestASessionHeaderNamingAnotherSessionIsRefused(t *testing.T) {
	_, server := testService(t)
	body := `{"session":"hdr-2","source":"screening","arguments":{"q":"acme"}}`
	if code, out, _ := headed(t, server, "/acquire", body, "", nil); code != http.StatusOK {
		t.Fatalf("the first call: %d %v", code, out)
	}
	for _, tc := range []struct{ path, body string }{
		{"/acquire", body},
		{"/acquire", `{"session":"hdr-3","source":"screening","arguments":{"q":"acme"}}`},
		{"/seal", `{"session":"hdr-2"}`},
	} {
		named := "hdr-3"
		if strings.Contains(tc.body, "hdr-3") {
			named = "hdr-2"
		}
		code, out, got := headed(t, server, tc.path, tc.body, "", naming(named))
		if code != http.StatusBadRequest || out["error"] != refusalSessionHeaderMismatch || got.Get(sessionHeader) != "" {
			t.Fatalf("%s %s named %s: %d %v", tc.path, tc.body, named, code, out)
		}
	}
	code, out, _ := headed(t, server, "/acquire", body, "", naming("hdr-2"))
	if code != http.StatusOK || out["receipt"].(map[string]any)["callIndex"] != float64(1) {
		t.Fatalf("the session after the refusals: %d %v", code, out)
	}
	if code, out, _ := headed(t, server, "/acquire", `{"session":"hdr-3","source":"screening","arguments":{"q":"acme"}}`, "", nil); code != http.StatusOK || out["receipt"].(map[string]any)["callIndex"] != float64(0) {
		t.Fatalf("a refused first call opened its session: %d %v", code, out)
	}
	if code, out, _ := headed(t, server, "/seal", `{"session":"hdr-2"}`, "", nil); code != http.StatusOK || out["finalCount"] != float64(2) {
		t.Fatalf("the seal after the refused one: %d %v", code, out)
	}
}

// A header out of form -- sent twice, or not a session id -- is refused
// before the body is read: a body that would be refused itself is not what
// is answered. A header alone, with no session in the body, names no session.
func TestASessionHeaderOutOfFormIsRefusedBeforeTheBody(t *testing.T) {
	_, server := testService(t)
	for _, headers := range []map[string][]string{
		{sessionHeader: {"hdr-4", "hdr-4"}},
		{sessionHeader: {"hdr/4"}},
		{sessionHeader: {""}},
		{sessionHeader: {strings.Repeat("h", 129)}},
	} {
		for _, path := range []string{"/acquire", "/seal", "/act"} {
			code, out, _ := headed(t, server, path, `not a body`, "", headers)
			if code != http.StatusBadRequest || out["error"] != refusalSessionHeaderForm {
				if path == "/act" && code == http.StatusUnauthorized {
					// no identity: /act's first step refuses before the header
					continue
				}
				t.Fatalf("%s with %v: %d %v", path, headers, code, out)
			}
		}
	}
	code, out, _ := headed(t, server, "/acquire", `{"source":"screening","arguments":{"q":"acme"}}`, "", naming("hdr-5"))
	if code != http.StatusBadRequest || strings.Contains(strings.ToLower(jsonOf(out)), "receipt") {
		t.Fatalf("a header alone opened a session: %d %v", code, out)
	}
}

func jsonOf(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

// From labelsVersion the body names a label and the header the session id
// the label names in its scope's namespace: the id the first answer names
// continues the session; the label itself, or the id another scope's label
// names, is refused with the one sentence; a label's first call with a
// header is refused, and leaves no label.
func TestALabelledSessionIsNamedByItsIDInTheHeader(t *testing.T) {
	_, server, _ := labelledStore(t)
	acquire := func(label, source, scope, named string) (int, map[string]any, http.Header) {
		t.Helper()
		body := `{"session":"` + label + `","source":"` + source + `","scope":` + jsonText(t, scope) + `,"arguments":{"q":"x"}}`
		var headers map[string][]string
		if named != "" {
			headers = naming(named)
		}
		return headed(t, server, "/acquire", body, "", headers)
	}
	code, out, got := acquire("night", "a", testScope, "")
	if code != http.StatusOK {
		t.Fatalf("the first call: %d %v", code, out)
	}
	ofA := out["receipt"].(map[string]any)["sessionId"].(string)
	if got.Get(sessionHeader) != ofA || ofA == "night" {
		t.Fatalf("the answer names %q, its receipt %q", got.Get(sessionHeader), ofA)
	}
	if code, out, _ := acquire("night", "b", otherScope, ""); code != http.StatusOK {
		t.Fatalf("B's first call: %d %v", code, out)
	}
	if code, out, got := acquire("night", "a", testScope, ofA); code != http.StatusOK || got.Get(sessionHeader) != ofA || out["receipt"].(map[string]any)["callIndex"] != float64(1) {
		t.Fatalf("the id named in the header: %d %v %v", code, out, got)
	}
	for _, named := range []string{"night", "fresh-1"} {
		if code, out, _ := acquire("night", "a", testScope, named); code != http.StatusBadRequest || out["error"] != refusalSessionHeaderMismatch {
			t.Fatalf("named %s: %d %v", named, code, out)
		}
	}
	// B's label is answered in B's namespace alone: A's id is another session
	if code, out, _ := acquire("night", "b", otherScope, ofA); code != http.StatusBadRequest || out["error"] != refusalSessionHeaderMismatch {
		t.Fatalf("A's id under B's label: %d %v", code, out)
	}
	if code, out, _ := acquire("new-label", "a", testScope, ofA); code != http.StatusBadRequest || out["error"] != refusalSessionHeaderMismatch {
		t.Fatalf("a label's first call with a header: %d %v", code, out)
	}
	if code, out, _ := acquire("new-label", "a", testScope, ""); code != http.StatusOK || out["receipt"].(map[string]any)["callIndex"] != float64(0) {
		t.Fatalf("the label after its refused first call: %d %v", code, out)
	}
	body := `{"session":"night","scope":` + jsonText(t, testScope) + `}`
	if code, out, _ := headed(t, server, "/seal", body, "", naming("night")); code != http.StatusBadRequest || out["error"] != refusalSessionHeaderMismatch {
		t.Fatalf("a seal naming the label in the header: %d %v", code, out)
	}
	if code, out, _ := headed(t, server, "/seal", body, "", naming(ofA)); code != http.StatusOK || out["sessionId"] != ofA {
		t.Fatalf("a seal naming the id: %d %v", code, out)
	}
}

// An action's session step holds the header to the session member, and an
// answer names the session its receipt carries, and only one with a receipt.
func TestAnActionHoldsTheSessionHeaderAtItsSessionStep(t *testing.T) {
	service, _ := testService(t)
	who := &caller{issuer: "https://issuer.example", subject: "requester"}
	_, err := service.actKeyed(json.RawMessage(`"act-h"`), json.RawMessage(`"tickets"`), json.RawMessage(`"update_ticket"`), json.RawMessage(`{}`), json.RawMessage(`{}`), json.RawMessage(`[]`), who, actionKeyMembers{sessionHeader: "act-other"})
	if refusal, ok := err.(actRefusal); !ok || refusal.step != "session" || refusal.reason != refusalSessionHeaderMismatch {
		t.Fatalf("an action named another session in its header: %v", err)
	}
	_, err = service.actKeyed(json.RawMessage(`"act-h"`), json.RawMessage(`"tickets"`), json.RawMessage(`"update_ticket"`), json.RawMessage(`{}`), json.RawMessage(`{}`), json.RawMessage(`[]`), who, actionKeyMembers{sessionHeader: "act-h"})
	if refusal, ok := err.(actRefusal); ok && refusal.step == "session" {
		t.Fatalf("an action naming its own session in the header fell at the session step: %v", err)
	}
	for _, tc := range []struct {
		out  map[string]any
		want string
	}{
		{map[string]any{"receipt": map[string]any{"sessionId": "act-h"}}, "act-h"},
		{map[string]any{"result": map[string]any{}}, ""},
	} {
		w := httptest.NewRecorder()
		headerSession(w, tc.out, "")
		if got := w.Header().Values(sessionHeader); (tc.want == "" && len(got) != 0) || (tc.want != "" && (len(got) != 1 || got[0] != tc.want)) {
			t.Fatalf("%v names %v", tc.out, got)
		}
	}
}
