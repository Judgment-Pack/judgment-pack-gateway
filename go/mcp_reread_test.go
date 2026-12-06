package main

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The MCP front's re-read of its configuration file (ADR-0064, D11 as
// amended for #636): a running front adds and removes the tools of the
// platforms a re-read adds and removes, under serve's own classification,
// with a start's checks, and says the configuration digest it serves. The
// rig is serve's own re-read rig (platform_reread_test.go) with a live
// binding and an mcp member; the front forwards to the rig's signer. Every
// scope identifier, subject, platform and host name is synthetic.

// mcpRereadTickets is a binding of one live tool on a remote server that
// passes one header through, refused where it is absent (ADR-0070).
const mcpRereadTickets = `{"bindingVersion":"2","platform":"tickets","operations":{"live":{"shape":"mcp","server":{"url":"https://upstream-api.example/mcp","bearer":"TOKEN","passthroughHeaders":[{"name":"X-Subject-Token","upstreamName":"X-Subject-Token","whenAbsent":"refuse"}]},"tools":["read"],"toolTaxonomies":{"read":{"operation":"read","effect":"read-external"}},"licence":"MIT"}}}`

// mcpRereadMember is the front's member: each caller's scope identifiers
// from its token.
const mcpRereadMember = `,"mcp":{"listen":"127.0.0.1:8788","scopeFrom":"caller"}`

// mcpRereadKey is a signing key the file names, which the start's does not.
var mcpRereadKey = `,"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + strings.Repeat("00", 32) + `"`

// mcpRereadSnapshot is the snapshot connect pins for a platform's live
// operation: its one tool's taxonomy, and a remote server's endpoint.
func mcpRereadSnapshot(t *testing.T, platform, ref, tool, endpoint string) []byte {
	t.Helper()
	v, err := parseJSON([]byte(`{"binding":"` + ref + `","capturedAt":"2026-11-29T00:00:00Z"` + endpoint + `,"operation":"live","platform":"` + platform + `","policy":1,"server":{"name":"fixture","version":"1"},"snapshotVersion":"2","tools":{"` + tool + `":{"taxonomy":{"effect":"read-external","operation":"read"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return canon(v)
}

// mcpRereadSnapshots are the fixture's snapshots, by pin, which
// writeMCPRereadSnapshots puts beside a rig's configuration.
var mcpRereadSnapshots = map[string][]byte{}

func newMCPRereadFixture(t *testing.T) *rereadFixture {
	t.Helper()
	catalog := catalogWith(t, map[string]string{"postgres": restrictedBinding, "tickets": mcpRereadTickets})
	f := &rereadFixture{
		template: strings.Replace(engineJSON(t, catalog, "@EXTRA@", "@PLATFORMS@"), `"engineVersion":"1"`, `"engineVersion":"@VERSION@"`, 1),
		entries:  map[string]string{},
		users:    map[string]int{"engine-alpha": 2101, "engine-beta": 2102, "engine-passed": 2103, "engine-pinned": 2104, "engine-other": 2199},
	}
	pg, tickets := "postgres@"+digestOf(restrictedBinding), "tickets@"+digestOf(mcpRereadTickets)
	entry := func(name, ref, scope string, ops ...string) string {
		tool, endpoint := "query", ""
		if ref == tickets {
			tool, endpoint = "read", `,"endpoint":"https://upstream-api.example/mcp"`
		}
		snapshot := mcpRereadSnapshot(t, name, ref, tool, endpoint)
		pin := digestOf(string(snapshot))
		if name == "pinned" {
			// a pin no snapshot beside the configuration holds
			pin = "sha256:" + strings.Repeat("ab", 32)
		} else {
			mcpRereadSnapshots[pin] = snapshot
		}
		return platformJSONFor(t, name, ref, "engine-"+name, `,"scope":"`+scope+`","operationDescriptors":{"live":"`+pin+`"}`, ops...)
	}
	f.entries["alpha"] = entry("alpha", pg, callerScopeA, "history", "live")
	f.entries["beta"] = entry("beta", pg, callerScopeB, "history", "live")
	f.entries["alpha-moved"] = strings.Replace(f.entries["alpha"], `"user":"engine-alpha"`, `"user":"engine-other"`, 1)
	f.entries["passed"] = entry("passed", tickets, callerScopeB, "live")
	f.entries["pinned"] = entry("pinned", pg, callerScopeB, "history", "live")
	return f
}

// writeMCPRereadSnapshots puts the fixture's snapshots in the directory a
// front reads them from, beside the rig's configuration.
func writeMCPRereadSnapshots(t *testing.T, h *rereadRig) {
	t.Helper()
	dir := h.path + ".descriptors"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for pin, snapshot := range mcpRereadSnapshots {
		path := filepath.Join(dir, strings.TrimPrefix(pin, "sha256:")+".json")
		if err := os.WriteFile(path, snapshot, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// mcpRereadFront is a running front beside a rig: its server, its
// transport, what it said, and the credentials paths its host lets it open.
type mcpRereadFront struct {
	*mcpFixture
	server   *mcpServer
	said     *syncBuffer
	openable map[string]bool
}

func startMCPRereadFront(t *testing.T, h *rereadRig) *mcpRereadFront {
	t.Helper()
	writeMCPRereadSnapshots(t, h)
	// as gateway mcp loads it: with mcp.signer no platform's user is
	// looked up (ADR-0075 §5)
	cfg, bindings, err := mcpLoadConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	id := *h.g.identity
	id.reread, id.keysNow = nil, nil
	server, err := newMCPServer(cfg, bindings, &id, h.path)
	if err != nil {
		t.Fatal(err)
	}
	server.signer = h.server.URL
	fr := &mcpRereadFront{server: server, said: &syncBuffer{}, openable: map[string]bool{}}
	server.log = fr.said
	host := mcpReachHost{euid: frontendUID, gid: frontendUID,
		groups: func() ([]int, error) { return nil, nil },
		caps:   func() (bool, string) { return true, "" },
		open: func(path string) error {
			for name := range fr.openable {
				if strings.HasSuffix(path, name) {
					return nil
				}
			}
			return fs.ErrPermission
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); server.reread.wait() })
	server.installReread(ctx, newMCPReread(cfg, stubAccounts(h.users), host))
	if server.reread == nil {
		t.Fatal("no re-read at version 53")
	}
	front := httptest.NewServer(server.httpHandler())
	t.Cleanup(front.Close)
	fr.mcpFixture = &mcpFixture{front: front}
	return fr
}

// saidNow is everything the front has said.
func (fr *mcpRereadFront) saidNow(t *testing.T) string {
	t.Helper()
	if !fr.server.reports.flush(5 * time.Second) {
		t.Fatal("the front's diagnostics were not delivered")
	}
	return fr.said.String()
}

// session opens a transport session under token and answers its id and the
// initialize result.
func (fr *mcpRereadFront) session(t *testing.T, token string) (string, map[string]any) {
	t.Helper()
	fr.token = token
	code, header, body := fr.call(t, http.MethodPost, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`, nil)
	if code != http.StatusOK || header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize: %d %v", code, body)
	}
	return header.Get("Mcp-Session-Id"), body["result"].(map[string]any)
}

// listed is the tool names a caller under token is listed.
func (fr *mcpRereadFront) listed(t *testing.T, token string) string {
	t.Helper()
	sid, _ := fr.session(t, token)
	_, _, body := fr.call(t, http.MethodPost, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, nil)
	var names []string
	for _, tool := range body["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	return strings.Join(names, ",")
}

// callTool is a caller's call of a tool with headers, and the answer.
func (fr *mcpRereadFront) callTool(t *testing.T, token, tool string, headers map[string]string) map[string]any {
	t.Helper()
	sid, _ := fr.session(t, token)
	_, _, body := fr.call(t, http.MethodPost, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"`+tool+`","arguments":{"sql":"select 1"}}}`, headers)
	return body
}

func answerText(body map[string]any) string {
	out, _ := json.Marshal(body)
	return string(out)
}

// A running front given a re-read that adds a platform lists its tools to a
// caller of its scope and serves a call of one; one that removes a platform
// drops its tools, and a call of one is answered as for a tool the table
// never held. The digest it says is serve's, and it says no list_changed,
// which it does not declare.
func TestTheMCPFrontRereadAddsAndRemovesAPlatform(t *testing.T) {
	f := newMCPRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), mcpRereadMember, "alpha"))
	fr := startMCPRereadFront(t, h)
	if got := fr.listed(t, h.tokens["a"]); got != "alpha.query,engine.seal" {
		t.Fatalf("at start, A's caller is listed %s", got)
	}
	if got := fr.listed(t, h.tokens["b"]); got != "engine.seal" {
		t.Fatalf("at start, B's caller is listed %s", got)
	}
	_, init := fr.session(t, h.tokens["b"])
	if tools := init["capabilities"].(map[string]any)["tools"].(map[string]any); len(tools) != 0 {
		t.Fatalf("the front declares %v of tools; a re-read sends notifications/tools/list_changed only where listChanged is declared", tools)
	}
	if !strings.Contains(fr.saidNow(t), "mcp: the configuration in force has SHA-256 "+h.r.view.Load().digest+"; its platforms member has SHA-256 "+h.r.view.Load().platformsDigest+" and names 1 platforms") {
		t.Fatalf("the front's start does not say serve's digest %s: %s", h.r.view.Load().digest, fr.saidNow(t))
	}

	// the add grants A's subject the added scope too: a token naming both
	// is wider than its subject's entry until the re-read
	ab := tokenFor(t, h.issuer, subjectA, []any{callerScopeA, callerScopeB})
	h.write(f.text(t, "53", rereadCallers(callerScopeB), mcpRereadMember, "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "reread: applied") {
		t.Fatalf("serve: %s", said)
	}
	fr.server.rereadNow()
	said := fr.saidNow(t)
	view := h.r.view.Load()
	if !strings.Contains(said, "mcp: reread: applied: 1 platforms added (beta), 0 removed; the configuration in force has SHA-256 "+view.digest+"; its platforms member has SHA-256 "+view.platformsDigest+" and names 2 platforms") {
		t.Fatalf("the front's re-read does not say serve's digest %s: %s", view.digest, said)
	}
	if got := fr.listed(t, h.tokens["b"]); got != "beta.query,engine.seal" {
		t.Fatalf("after the add, B's caller is listed %s", got)
	}
	if got := fr.listed(t, ab); got != "alpha.query,beta.query,engine.seal" {
		t.Fatalf("after the add, a caller of A's subject granted the added scope is listed %s", got)
	}
	if body := fr.callTool(t, h.tokens["b"], "beta.query", nil); body["result"] == nil || body["result"].(map[string]any)["isError"] == true {
		t.Fatalf("a call of the added platform's tool: %s", answerText(body))
	}

	// a call of alpha's tool admitted before the front's swap keeps its
	// tool, and its forward is the signer's to answer
	sess := fr.server.newSession()
	if out := fr.server.handle(context.Background(), sess, h.tokens["a"], []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`)); !out.initialized {
		t.Fatalf("initialize: %s", out.response)
	}
	admitted := fr.server.admit(sess, h.tokens["a"], []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"alpha.query","arguments":{"sql":"select 1"}}}`))
	if admitted.run == nil {
		t.Fatalf("the call was not admitted: %s", admitted.response)
	}
	h.write(f.text(t, "53", rereadCallers(callerScopeB), mcpRereadMember, "beta"))
	fr.server.rereadNow()
	if said := fr.saidNow(t); !strings.Contains(said, "mcp: reread: applied: 0 platforms added, 1 removed (alpha)") {
		t.Fatalf("the front's removal: %s", said)
	}
	if out := admitted.run(context.Background()); !strings.Contains(string(out.response), `"result"`) || strings.Contains(string(out.response), `"isError":true`) {
		t.Fatalf("a call admitted before the front's swap, its signer not yet re-read, does not complete: %s", out.response)
	}
	if got := fr.listed(t, h.tokens["a"]); got != "engine.seal" {
		t.Fatalf("after the removal, A's caller is listed %s", got)
	}
	body := fr.callTool(t, h.tokens["a"], "alpha.query", nil)
	if e, _ := body["error"].(map[string]any); e == nil || e["message"] != "unknown tool: alpha.query" {
		t.Fatalf("a call of the removed platform's tool: %s", answerText(body))
	}
}

// A re-read the classification refuses, one the file does not load for, and
// one whose added platform's credentials the front can open, each change
// nothing and say why.
func TestAnMCPFrontRereadRefusedChangesNothing(t *testing.T) {
	f := newMCPRereadFixture(t)
	start := f.text(t, "53", rereadCallers(), mcpRereadMember, "alpha")
	h := f.rig(t, "53", start)
	fr := startMCPRereadFront(t, h)
	before, digest := fr.server.table(), fr.server.reread.inForce.digest
	for _, c := range []struct {
		name, text, want string
		openable         string
	}{
		{"an entry that stays changed", f.text(t, "53", rereadCallers(), mcpRereadMember, "alpha-moved"), "refused: a platform entry that stays changed: platform alpha changed in member user", ""},
		{"a member outside platforms", f.text(t, "53", rereadCallers(callerScopeB), mcpRereadMember, "alpha"), "refused: a member outside platforms changed: member identity.callerScopes changed", ""},
		{"the key and the platforms", f.text(t, "53", rereadCallers(), mcpRereadMember+mcpRereadKey, "alpha", "beta"), "refused: one change per re-read: the signing key and the platforms both changed", ""},
		{"the key alone", f.text(t, "53", rereadCallers(), mcpRereadMember+mcpRereadKey, "alpha"), "refused: " + mcpReasonKey, ""},
		{"a file cut short", start[:len(start)/2], "refused: the configuration file could not be read or does not load", ""},
		{"an added platform's credentials the front can open", f.text(t, "53", rereadCallers(), mcpRereadMember, "alpha", "beta"), "refused: the added platforms did not pass the start's checks: the MCP server can open platform beta's live credentials", "beta-live.json"},
	} {
		fr.openable = map[string]bool{}
		if c.openable != "" {
			fr.openable[c.openable] = true
		}
		mark := len(fr.saidNow(t))
		h.write(c.text)
		fr.server.rereadNow()
		said := fr.saidNow(t)[mark:]
		if !strings.Contains(said, "mcp: reread: "+c.want) || !strings.Contains(said, "; nothing was changed; the configuration in force has SHA-256 "+digest) {
			t.Fatalf("%s: %s", c.name, said)
		}
		if after := fr.server.table(); !reflect.DeepEqual(after, before) || fr.server.reread.inForce.digest != digest {
			t.Fatalf("%s: the refused re-read changed the table or the configuration in force", c.name)
		}
		if got := fr.listed(t, h.tokens["b"]); got != "engine.seal" {
			t.Fatalf("%s: B's caller is listed %s", c.name, got)
		}
	}
}

// A platform added at a re-read is held to every check a start holds it
// to: the table a re-read swaps in is the one a start on the same file
// builds, its passthrough header read and refused where absent; and a
// platform whose pinned snapshot cannot be read refuses the re-read with
// the start's own refusal.
func TestAnMCPFrontRereadHoldsAnAddedPlatformToTheStartsChecks(t *testing.T) {
	f := newMCPRereadFixture(t)
	h := f.rig(t, "54", f.text(t, "54", rereadCallers(), mcpRereadMember, "alpha"))
	fr := startMCPRereadFront(t, h)
	if fr.server.table().passthroughNames["X-Subject-Token"] {
		t.Fatal("the header is read before a platform passes it through")
	}

	pinned := f.text(t, "54", rereadCallers(), mcpRereadMember, "alpha", "pinned")
	h.write(pinned)
	cfg, bindings, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	_, startErr := newMCPServer(cfg, bindings, nil, h.path)
	if startErr == nil {
		t.Fatal("a start reads a snapshot that is not there")
	}
	mark := len(fr.saidNow(t))
	fr.server.rereadNow()
	if said := fr.saidNow(t)[mark:]; !strings.Contains(said, "mcp: reread: refused: the added platforms did not pass the start's checks: "+startErr.Error()+"; nothing was changed") {
		t.Fatalf("the re-read of a platform whose snapshot is not there, where a start says %q: %s", startErr, said)
	}

	h.write(f.text(t, "54", rereadCallers(), mcpRereadMember, "alpha", "passed"))
	fr.server.rereadNow()
	cfg, bindings, err = loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	started, err := buildMCPTable(cfg, bindings, h.path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fr.server.table(); !reflect.DeepEqual(got, started) {
		t.Fatalf("the re-read's table is not a start's:\n%v %v\n%v %v", got.order, got.passthroughNames, started.order, started.passthroughNames)
	}
	if !fr.server.table().passthroughNames["X-Subject-Token"] {
		t.Fatalf("the added platform's header is not read: %s", fr.saidNow(t))
	}
	body := fr.callTool(t, h.tokens["b"], "passed.read", nil)
	if e, _ := body["error"].(map[string]any); e == nil || !strings.Contains(e["message"].(string), "X-Subject-Token") {
		t.Fatalf("a call without the header the added platform refuses one without: %s", answerText(body))
	}
}

// Below version 53 the front reads its configuration at its start alone.
func TestBelow53TheMCPFrontHasNoReread(t *testing.T) {
	f := newMCPRereadFixture(t)
	h := f.rig(t, "52", f.text(t, "52", rereadCallers(), mcpRereadMember, "alpha"))
	cfg, _, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	if r := newMCPReread(cfg, stubAccounts(h.users), mcpReachHost{}); r != nil {
		t.Fatal("a re-read below version 53")
	}
}

// The front re-reads on serve's triggers: SIGHUP, and the watcher of the
// file's digest.
func TestTheMCPFrontRereadsOnSIGHUPAndOnTheWatcher(t *testing.T) {
	for _, trigger := range []string{"watcher", "SIGHUP"} {
		t.Run(trigger, func(t *testing.T) {
			interval := rereadWatchInterval
			t.Cleanup(func() { rereadWatchInterval = interval })
			rereadWatchInterval = time.Hour
			if trigger == "watcher" {
				rereadWatchInterval = 20 * time.Millisecond
			}
			f := newMCPRereadFixture(t)
			h := f.rig(t, "53", f.text(t, "53", rereadCallers(), mcpRereadMember, "alpha"))
			fr := startMCPRereadFront(t, h)
			h.write(f.text(t, "53", rereadCallers(), mcpRereadMember, "alpha", "beta"))
			if trigger == "SIGHUP" {
				hangupSelf(t)
			}
			waitUntil(t, "the front to list the added platform's tool", func() bool { _, ok := fr.server.table().tools["beta.query"]; return ok })
		})
	}
}
