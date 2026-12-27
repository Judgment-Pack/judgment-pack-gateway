package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A binding is repinned only where it equals the one in force but for its
// live operation's tools (#702): its endpoint, its fixed headers, its
// bearer member and its other operations each refuse, and its tools, their
// declarations and its version labels do not.
func TestABindingDiffersPastItsLiveToolsInEachOfItsParts(t *testing.T) {
	const base = `{"bindingVersion":"2","platform":"tickets","operations":{"live":{"shape":"mcp","server":{"url":"https://upstream-api.example/mcp","bearer":"TOKEN","headers":["X-Tenant=t-1"]},"tools":["read"],"toolTaxonomies":{"read":{"operation":"read","effect":"read-external"}},"licence":"MIT"}}}`
	parse := func(text string) binding {
		t.Helper()
		b, err := parseBinding([]byte(text))
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		return b
	}
	before := parse(base)
	for _, c := range []struct {
		name, from, to string
		alike          bool
	}{
		{"another tool", `"tools":["read"],"toolTaxonomies":{"read":{"operation":"read","effect":"read-external"}}`, `"tools":["read","search"],"toolTaxonomies":{"read":{"operation":"read","effect":"read-external"},"search":{"operation":"read","effect":"read-external"}}`, true},
		{"another endpoint", `https://upstream-api.example/mcp`, `https://upstream-api.example/v2/mcp`, false},
		{"another fixed header", `"headers":["X-Tenant=t-1"]`, `"headers":["X-Tenant=t-2"]`, false},
		{"a fixed header removed", `,"headers":["X-Tenant=t-1"]`, ``, false},
		{"another bearer member", `"bearer":"TOKEN"`, `"bearer":"OTHER"`, false},
		{"another licence", `"licence":"MIT"`, `"licence":"Apache-2.0"`, false},
	} {
		changed := strings.Replace(base, c.from, c.to, 1)
		if changed == base {
			t.Fatalf("%s: nothing changed", c.name)
		}
		if got := bindingAlikeButLiveTools(before, parse(changed)); got != c.alike {
			t.Fatalf("%s: alike %v", c.name, got)
		}
	}
}

// A binding the owner declares, pinned by operationDescriptors.live, is
// repinned as one pinned by descriptors (#702): the call naming the earlier
// snapshot is served it, one naming none the new one, and the journal's
// entry names both pairs.
func TestARepinOfAnOwnerDeclaredBinding(t *testing.T) {
	h, _, first := newRepinRigOf(t, true, "", "close", "search")
	ref := h.rebind("mcp-tickets", "search", "open")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "search", "open"))
	h.repinTo(ref, second, "", "")
	if said := h.reread(); !strings.HasPrefix(said, "reread: applied: 1 platforms repinned (tickets)") {
		t.Fatalf("stderr: %q", said)
	}
	if p, tools := h.served(h.call("s-earlier", "search", first.snapshot, "a")); p != first || tools != "search" {
		t.Fatalf("a call naming the earlier snapshot: %+v under %s", p, tools)
	}
	if p, _ := h.served(h.call("s-none", "search", "", "a")); p != second {
		t.Fatalf("a call naming none: %+v", p)
	}
	bodies := h.operatorBodies()
	last := bodies[len(bodies)-1]
	repinned := rereadMember(last, "repinned")
	if rereadMember(last, "kind") != `"descriptor-repin"` || rereadMember(last, "outcome") != `"applied"` ||
		!strings.Contains(repinned, first.snapshot) || !strings.Contains(repinned, second.snapshot) {
		t.Fatalf("the journal's entry: %s", canon(last))
	}
}

// A repin moves the live source alone (#702): another source of the platform
// that would change with the binding, whether it is derived differently or
// not derived at all, refuses it, and one that stays as it is does not.
func TestARepinRefusesAnotherSourceThatWouldChangeWithTheBinding(t *testing.T) {
	pair := repinPair{from: platformConfig{name: "tickets", binding: "sha256:a"}, to: platformConfig{name: "tickets", binding: "sha256:a"}}
	live := sourceSpec{shape: "mcp", descriptorProvenance: &descriptorProvenance{}}
	other := sourceSpec{shape: "mcp", tools: []string{"read"}}
	held := func(derived map[string]sourceSpec) *rereadRefusal {
		current := map[string]sourceSpec{"tickets/live": live, "tickets/other": other}
		return repinHeld(pair, nil, nil, current, derived)
	}
	if r := held(map[string]sourceSpec{"tickets/live": live, "tickets/other": other}); r != nil {
		t.Fatalf("a source that stays as it is: %+v", r)
	}
	changed := other
	changed.tools = []string{"read", "close"}
	for name, derived := range map[string]map[string]sourceSpec{
		"derived differently": {"tickets/live": live, "tickets/other": changed},
		"not derived":         {"tickets/live": live},
	} {
		r := held(derived)
		if r == nil || r.reason != reasonRepinBinding || !r.repin || !strings.Contains(r.detail, "platform tickets: its source tickets/other would change with the binding") {
			t.Fatalf("%s: %+v", name, r)
		}
	}
}

// A signer's coded session refusal reaches the caller through the front
// (#702): the tool result carries isError, the signer's status and
// sentence, and its code, and the front's line names the code; a code the
// front does not relay is not in the result.
func TestTheFrontRelaysASignersCodedSessionRefusal(t *testing.T) {
	for _, c := range []struct{ answer, relayed string }{
		{`{"error":"the session is held by another instance","code":"session_held_elsewhere"}`, "session_held_elsewhere"},
		{`{"error":"the session was left open by an instance that stopped","code":"session_left_open"}`, "session_left_open"},
		{`{"error":"the receipt was not forwarded","code":"receipt_not_forwarded"}`, ""},
	} {
		signer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(c.answer))
		}))
		t.Cleanup(signer.Close)
		server, err := newDeclaredMCPTestServer(t, mcpTestConfig(t, signer, nil), mcpBindings(), nil, "")
		if err != nil {
			t.Fatal(err)
		}
		log := &syncBuffer{}
		server.refusalLog = newRefusalLogger(roleFront, log)
		f := &mcpFixture{signer: signer, server: server, front: httptest.NewServer(server.httpHandler())}
		t.Cleanup(f.front.Close)
		sid := f.open(t)
		_, _, body := f.call(t, http.MethodPost, sid, toolCall(2, "screen.lookup", `{}`, `{"`+mcpSessionMeta+`":"held-1"}`), nil)
		result := resultOf(t, body)
		structured, _ := result["structuredContent"].(map[string]any)
		code, coded := structured["code"]
		if result["isError"] != true || structured["status"] != float64(http.StatusConflict) || structured["session"] != "held-1" || coded != (c.relayed != "") || c.relayed != "" && code != c.relayed {
			t.Fatalf("%s: %v", c.answer, body)
		}
		if c.relayed != "" {
			waitLines(t, log, 1) // the line is written after the answer is flushed
		}
		if c.relayed != "" && !strings.Contains(log.String(), `"code":"`+c.relayed+`"`) {
			t.Fatalf("%s: the front's line: %q", c.answer, log.String())
		}
	}
}
