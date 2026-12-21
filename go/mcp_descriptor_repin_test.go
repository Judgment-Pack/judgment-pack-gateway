package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The front's side of a repin (ADR-0073 §6): the repin rig
// (descriptor_repin_test.go) in the owners' form, with an mcp member taking
// each caller's scope identifiers, and a front beside it forwarding to its
// signer (mcp_reread_test.go). Every name and digest is synthetic.

// repinFront is a front beside a repin rig, driven as one transport
// session at a time under the caller of scope A.
type repinFront struct {
	*mcpRereadFront
	h *repinRig
}

func newRepinFront(t *testing.T, tools ...string) (*repinFront, string, descriptorProvenance) {
	t.Helper()
	h, ref, first := newRepinRigOf(t, true, mcpRereadMember, tools...)
	fr := startMCPRereadFront(t, h.rereadRig)
	fr.token = h.tokens["a"]
	return &repinFront{mcpRereadFront: fr, h: h}, ref, first
}

// open is a new transport session of A's caller.
func (fr *repinFront) open(t *testing.T) string {
	t.Helper()
	sid, _ := fr.session(t, fr.h.tokens["a"])
	return sid
}

// list is a tools/list of the session: each tool's _meta by its name.
func (fr *repinFront) list(t *testing.T, sid string) map[string]map[string]any {
	t.Helper()
	_, _, body := fr.call(t, http.MethodPost, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, nil)
	out := map[string]map[string]any{}
	for _, tool := range body["result"].(map[string]any)["tools"].([]any) {
		entry := tool.(map[string]any)
		out[entry["name"].(string)] = entry["_meta"].(map[string]any)
	}
	return out
}

// tool is a tools/call of the session, naming snapshot in _meta where it
// is not "": the answer.
func (fr *repinFront) tool(t *testing.T, sid, name, snapshot string) map[string]any {
	t.Helper()
	meta := ""
	if snapshot != "" {
		meta = `,"_meta":{"` + mcpSnapshotMeta + `":"` + snapshot + `"}`
	}
	_, _, body := fr.call(t, http.MethodPost, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"`+name+`","arguments":{}`+meta+`}}`, nil)
	return body
}

// pairOf is the pair an answer's receipt names, or a failure.
func pairOf(t *testing.T, body map[string]any) descriptorProvenance {
	t.Helper()
	result, _ := body["result"].(map[string]any)
	if result == nil || result["isError"] == true {
		t.Fatalf("the call was not served: %s", answerText(body))
	}
	var receipt struct {
		Acquisition struct {
			Provenance struct {
				Snapshot  string `json:"snapshot"`
				Statement string `json:"statement"`
				Binding   string `json:"binding"`
			} `json:"descriptorProvenance"`
		} `json:"acquisition"`
	}
	raw, _ := json.Marshal(result["structuredContent"].(map[string]any)["receipt"])
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	p := receipt.Acquisition.Provenance
	return descriptorProvenance{snapshot: p.Snapshot, statement: p.Statement, binding: p.Binding}
}

// toolRefusal holds an answer to a tool error of status 409 and sentence.
func toolRefusal(t *testing.T, body map[string]any, sentence, what string) {
	t.Helper()
	result, _ := body["result"].(map[string]any)
	if result == nil || result["isError"] != true {
		t.Fatalf("%s: %s", what, answerText(body))
	}
	structured := result["structuredContent"].(map[string]any)
	if structured["status"] != float64(http.StatusConflict) || structured["error"] != sentence {
		t.Fatalf("%s: %s, want 409 %q", what, answerText(body), sentence)
	}
	// the code a caller matches: the snapshot refusal's, the front's own and
	// the signer's relayed alike; "send the call again" carries none
	var code any
	if sentence == descriptorSnapshotNotServedText {
		code = descriptorSnapshotNotServedCode
	}
	if structured["code"] != code {
		t.Fatalf("%s: code %v, want %v", what, structured["code"], code)
	}
}

// The listing names the pair a call is served under; a session that listed
// before a repin is forwarded under the earlier snapshot, and after a
// tools/list under the new one; a tool the repin removed is unknown and one
// it added is refused under the earlier snapshot; where the front took the
// file before serve, its calls under the snapshot in force are refused as
// not yet taken; after the overlap, a call held to the earlier snapshot is
// told to list the tools again; and the front says the repin.
func TestTheFrontHoldsACallToTheSnapshotItWasListedUnder(t *testing.T) {
	fr, _, first := newRepinFront(t, "close", "search")
	h := fr.h
	before := fr.open(t)
	meta := fr.list(t, before)
	if meta["tickets.search"][mcpSnapshotMeta] != first.snapshot || meta["tickets.search"][mcpStatementMeta] != first.statement ||
		meta["tickets.close"][mcpSnapshotMeta] != first.snapshot {
		t.Fatalf("the listing's _meta: %v", meta)
	}
	if _, named := meta["engine.seal"][mcpSnapshotMeta]; named {
		t.Fatal("the seal tool names a snapshot")
	}
	if p := pairOf(t, fr.tool(t, before, "tickets.search", "")); p.snapshot != first.snapshot || p.statement != first.statement {
		t.Fatalf("the receipt names %+v, the listing %v", p, meta["tickets.search"])
	}

	ref := h.rebind("mcp-tickets", "search", "open")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "search", "open"))
	h.repinTo(ref, second, "", mcpRereadMember)
	// the front takes the file first: a session that listed before is
	// served under the earlier snapshot, which serve still has in force,
	// and a session held to the new one is told to send the call again
	fr.server.rereadNow()
	view := h.r.view.Load()
	if said := fr.saidNow(t); !strings.Contains(said, "mcp: reread: applied: 1 platforms repinned (tickets); the earlier descriptors are served to calls that name them for 300 seconds; the configuration in force has SHA-256 ") {
		t.Fatalf("the front's repin: %s", said)
	}
	if p := pairOf(t, fr.tool(t, before, "tickets.search", "")); p != first {
		t.Fatalf("before serve's swap, a session listed before: %+v", p)
	}
	toolRefusal(t, fr.tool(t, fr.open(t), "tickets.search", ""), mcpSnapshotNotTaken, "before serve's swap, a session of the new listing")
	// the front holds its own overlap's tools: a tool the repin added, held
	// to the earlier snapshot, is refused at the front, though serve has
	// that snapshot in force still
	toolRefusal(t, fr.tool(t, before, "tickets.open", ""), descriptorSnapshotNotServedText, "before serve's swap, the added tool under the earlier snapshot")
	// serve takes the file 200 seconds after the front: its overlap ends
	// 200 seconds after the front's
	*h.clock = h.clock.Add(200 * time.Second)
	if said := h.reread(); !strings.Contains(said, "1 platforms repinned (tickets)") {
		t.Fatalf("serve: %s", said)
	}
	if h.r.view.Load().digest == view.digest {
		t.Fatal("serve did not take the file")
	}

	// after both swaps
	if p := pairOf(t, fr.tool(t, before, "tickets.search", "")); p != first {
		t.Fatalf("a session listed before the repin: %+v", p)
	}
	if body := fr.tool(t, before, "tickets.close", ""); body["error"] == nil || body["error"].(map[string]any)["message"] != "unknown tool: tickets.close" {
		t.Fatalf("the removed tool: %s", answerText(body))
	}
	toolRefusal(t, fr.tool(t, before, "tickets.open", ""), descriptorSnapshotNotServedText, "the added tool under the earlier snapshot")
	toolRefusal(t, fr.tool(t, fr.open(t), "tickets.search", "sha256:"+strings.Repeat("e", 64)), descriptorSnapshotNotServedText, "a snapshot never served")
	if p := pairOf(t, fr.tool(t, fr.open(t), "tickets.search", first.snapshot)); p != first {
		t.Fatalf("a call naming the earlier snapshot: %+v", p)
	}
	meta = fr.list(t, before)
	if meta["tickets.search"][mcpSnapshotMeta] != second.snapshot || meta["tickets.open"][mcpStatementMeta] != second.statement {
		t.Fatalf("the listing after the repin: %v", meta)
	}
	for _, name := range []string{"tickets.search", "tickets.open"} {
		if p := pairOf(t, fr.tool(t, before, name, "")); p != second {
			t.Fatalf("%s after a tools/list: %+v", name, p)
		}
	}

	// the front's overlap ended and serve's runs: the front refuses a call
	// held to the earlier snapshot itself
	*h.clock = h.clock.Add(101 * time.Second)
	toolRefusal(t, fr.tool(t, fr.open(t), "tickets.search", first.snapshot), descriptorSnapshotNotServedText, "the earlier snapshot after the front's overlap")
	if p, _ := h.served(h.call("s-serve", "search", first.snapshot, "a")); p != first {
		t.Fatalf("serve's overlap after the front's: %+v", p)
	}

	// after both overlaps the earlier snapshot is no longer kept
	*h.clock = h.clock.Add(301 * time.Second)
	toolRefusal(t, fr.tool(t, fr.open(t), "tickets.search", first.snapshot), descriptorSnapshotNotServedText, "the earlier snapshot after the overlap")
	if p := pairOf(t, fr.tool(t, fr.open(t), "tickets.search", "")); p != second {
		t.Fatalf("a call naming none after the overlap: %+v", p)
	}
	if body := fr.tool(t, fr.open(t), "tickets.search", "sha256:E"); body["error"] == nil || !strings.Contains(body["error"].(map[string]any)["message"].(string), mcpSnapshotMeta+" must be a digest") {
		t.Fatalf("a snapshot not of a digest's form: %s", answerText(body))
	}
}

// A repin the front refuses changes nothing at the front: a binding that
// differs past its live tools, and a snapshot beside the configuration that
// holds a tool the new binding does not allow.
func TestTheFrontRefusesARepinPastWhatItIsHeldTo(t *testing.T) {
	fr, ref, first := newRepinFront(t, "close", "search")
	h := fr.h
	sid := fr.open(t)
	fr.list(t, sid)
	before := fr.server.table()
	for _, c := range []struct {
		name, want string
		write      func()
	}{
		{"a binding past its tools", "refused: " + reasonRepinBinding + ": platform tickets changed in member binding past its live operation's tools", func() {
			other := h.rebind("mcp-tickets-other", "close", "search")
			h.repinTo(other, repinCapture(t, h, h.snapshotOf(other, "2026-12-02T00:00:00Z", "close", "search")), "", mcpRereadMember)
		}},
		{"a snapshot of a tool the binding does not allow", "refused: " + reasonChecks, func() {
			h.rebind("mcp-tickets", "close", "search")
			h.repinTo(ref, repinCapture(t, h, h.snapshotOf(ref, "2026-12-03T00:00:00Z", "close", "search", "drop")), "", mcpRereadMember)
		}},
	} {
		mark := len(fr.saidNow(t))
		c.write()
		fr.server.rereadNow()
		if said := fr.saidNow(t)[mark:]; !strings.Contains(said, "mcp: reread: "+c.want) || !strings.Contains(said, "nothing was changed") {
			t.Fatalf("%s: %s", c.name, said)
		}
		if after := fr.server.table(); after.provenance["tickets"] != before.provenance["tickets"] || len(after.retiring) != 0 {
			t.Fatalf("%s: the table moved", c.name)
		}
		if p := pairOf(t, fr.tool(t, sid, "tickets.close", "")); p != first {
			t.Fatalf("%s: %+v", c.name, p)
		}
	}
}

// Below version 55 the front names no snapshot: not in its listing, not in
// its forward, and a call's _meta member of that name is read as any other.
func TestBelowVersion55TheFrontNamesNoSnapshot(t *testing.T) {
	cfg := engineConfig{version: "54", mcp: &mcpConfig{}}
	tool := mcpTool{name: "tickets.search", platform: "tickets", tool: "search", binding: "tickets@sha256:" + strings.Repeat("1", 64),
		taxonomy: ToolTaxonomy{Operation: "read", Effect: "read-external"}, snapshot: "sha256:" + strings.Repeat("2", 64), statement: "sha256:" + strings.Repeat("3", 64),
		snapshotMeta: versionAtLeast(cfg.version, descriptorRepinVersion)}
	entry, err := listingEntry(tool, nil, -1)
	if err != nil || strings.Contains(string(entry), "descriptorSnapshot") || strings.Contains(string(entry), "descriptorStatement") {
		t.Fatalf("at 54 the listing names a snapshot: %s %v", entry, err)
	}
	tool.snapshotMeta = true
	if entry, _ := listingEntry(tool, nil, -1); !strings.Contains(string(entry), `"`+mcpSnapshotMeta+`":"`+tool.snapshot+`"`) || !strings.Contains(string(entry), `"`+mcpStatementMeta+`":"`+tool.statement+`"`) {
		t.Fatalf("at 55 the listing does not name the snapshot: %s", entry)
	}
	s := &mcpServer{cfg: cfg}
	held, served := s.heldSnapshot(mcpTable{provenance: map[string]string{}}, &mcpSession{}, tool, "")
	if !served || held.digest != "" {
		t.Fatalf("at 54 a call is held to %+v", held)
	}
}

// The front relays the code of the four refusals a caller recovers from,
// and no other code of the signer's.
func TestTheFrontRelaysTheRecoverableRefusalCodes(t *testing.T) {
	for answer, want := range map[string]string{
		`{"error":"x","code":"session_held_elsewhere"}`:         "session_held_elsewhere",
		`{"error":"x","code":"session_left_open"}`:              "session_left_open",
		`{"error":"x","code":"session_handing_over"}`:           "session_handing_over",
		`{"error":"x","code":"descriptor-snapshot-not-served"}`: "descriptor-snapshot-not-served",
		`{"error":"x","code":"receipt_not_forwarded"}`:          "",
		`{"error":"x"}`: "",
		`not json`:      "",
	} {
		if got := relayedCode([]byte(answer)); got != want {
			t.Fatalf("%s: relayed %q, want %q", answer, got, want)
		}
	}
}
