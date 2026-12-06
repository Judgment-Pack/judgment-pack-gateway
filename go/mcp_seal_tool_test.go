package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mcp.sealTool is a version-57 member (frontUnitVersion), refused by name
// below it; true or false, and false alone leaves the seal unlisted.
func TestTheSealToolMemberAndItsVersion(t *testing.T) {
	text := func(version, member string) string {
		return strings.Replace(engineJSON(t, catalogWith(t, nil), `,"mcp":{"listen":"127.0.0.1:8788"`+member+`}`, ""), `"engineVersion":"1"`, `"engineVersion":"`+version+`"`, 1)
	}
	for _, member := range []string{`,"sealTool":false`, `,"sealTool":true`} {
		if _, err := parseEngineConfig([]byte(text("56", member))); err == nil || err.Error() != "engine configuration: mcp.sealTool is a version-57 member; engineVersion 56 has no mcp.sealTool" {
			t.Fatalf("below the version, %s: %v", member, err)
		}
	}
	if _, err := parseEngineConfig([]byte(text("57", `,"sealTool":"no"`))); err == nil || err.Error() != "engine configuration: mcp.sealTool, when present, is true or false" {
		t.Fatalf("not a boolean: %v", err)
	}
	for _, c := range []struct {
		version, member string
		unlisted        bool
	}{{"56", ``, false}, {"57", ``, false}, {"57", `,"sealTool":true`, false}, {"57", `,"sealTool":false`, true}} {
		cfg, err := parseEngineConfig([]byte(text(c.version, c.member)))
		if err != nil || cfg.mcp == nil || cfg.mcp.sealUnlisted != c.unlisted {
			t.Fatalf("%s %s: %v", c.version, c.member, err)
		}
	}
}

// With sealTool: false, tools/list holds no engine.seal, a call of it is
// answered as an unknown tool with the unknown tool's line and reaches no
// signer, and the instructions do not name it. Without the member, and with
// true, nothing changes.
func TestWithSealToolFalseTheSealIsNeitherListedNorCalled(t *testing.T) {
	for _, unlisted := range []bool{false, true} {
		f := newMCPFixture(t, false)
		cfg := mcpTestConfig(t, f.signer, nil)
		cfg.mcp.sealUnlisted = unlisted
		server, err := newDeclaredMCPTestServer(t, cfg, mcpBindings(), nil, "")
		if err != nil {
			t.Fatal(err)
		}
		log := &syncBuffer{}
		server.refusalLog = newRefusalLogger(roleFront, log)
		f.server = server
		f.front = httptest.NewServer(server.httpHandler())
		t.Cleanup(f.front.Close)
		_, _, init := f.call(t, http.MethodPost, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`, nil)
		instructions, _ := resultOf(t, init)["instructions"].(string)
		if names := strings.Contains(instructions, mcpSealTool); names == unlisted {
			t.Fatalf("unlisted %v: the instructions %q", unlisted, instructions)
		}
		sid := f.open(t)
		want := "engine.seal,other.lookup,screen.lookup,screen.search"
		if unlisted {
			want = "other.lookup,screen.lookup,screen.search"
		}
		if names := f.listed(t, sid); names != want {
			t.Fatalf("unlisted %v: tools/list: %s", unlisted, names)
		}
		_, _, body := f.call(t, http.MethodPost, sid, toolCall(4, mcpSealTool, `{"session":"seal-1"}`, ""), nil)
		e, _ := body["error"].(map[string]any)
		if !unlisted {
			if e != nil {
				t.Fatalf("the seal without the member: %v", body)
			}
			continue
		}
		if e == nil || e["message"] != "unknown tool: engine.seal" || e["code"] != float64(rpcInvalidParams) {
			t.Fatalf("the seal with the member: %v", body)
		}
		// The line is written after the answer is flushed: wait for it.
		waitLines(t, log, 1)
		before := log.String()
		_, _, other := f.call(t, http.MethodPost, sid, toolCall(5, "nothing.here", `{}`, ""), nil)
		if rpcErrorOf(t, other) != "unknown tool: nothing.here" {
			t.Fatalf("an unknown name: %v", other)
		}
		line := `{"event":"refusal","role":"front","route":"tools/call","status":200,"rpc":-32602,"code":"unknown_tool"}` + "\n"
		waitLines(t, log, 2)
		if before != line || log.String() != line+line {
			t.Fatalf("the lines: %q", log.String())
		}
		if f.receiptsOf("seal-1") != 0 || f.service.started.Load() != 0 {
			t.Fatal("the seal's call reached the signer")
		}
	}
}

// A server that serves each caller's scope identifiers lists no seal to
// any caller with the member, and the seal tool's name stays held: a
// platform's tool cannot take it.
func TestWithSealToolFalseAScopedListingHoldsNoSeal(t *testing.T) {
	listed := map[bool]string{}
	var f *mcpFixture
	for _, unlisted := range []bool{false, true} {
		f = scopedMCPFixtureAt(t, mcpConfig{scopeFromCaller: true, sealUnlisted: unlisted}, "57")
		f.token = tokenFor(t, f.issuer, subjectA, []any{callerScopeA})
		listed[unlisted] = f.listed(t, f.open(t))
	}
	if listed[false] != "a.lookup,engine.seal" || listed[true] != "a.lookup" {
		t.Fatalf("tools/list: %q without the member, %q with it", listed[false], listed[true])
	}
	cfg := mcpTestConfig(t, f.signer, nil)
	cfg.mcp.sealUnlisted = true
	cfg.platforms = append(cfg.platforms, platformConfig{name: "engine", binding: "engine@sha256:" + strings.Repeat("ef", 32)})
	bindings := mcpBindings()
	bindings["engine"] = binding{platform: "engine", live: &operation{shape: "mcp", tools: []string{"seal"}}}
	if _, err := newDeclaredMCPTestServer(t, cfg, bindings, nil, ""); err == nil || !strings.Contains(err.Error(), `tool name "engine.seal" would name both the engine's seal tool and`) {
		t.Fatalf("a platform's engine.seal: %v", err)
	}
}
