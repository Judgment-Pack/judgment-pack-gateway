package main

// What a caller of the MCP front reaches is read from the table a message
// reads its tools from (mcpTable.callers): a re-read that removes a scope
// identifier and a later one that adds it again granted to another caller
// do not give one table's tools to the other's caller. Every scope
// identifier, subject and platform name is synthetic.

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// mcpRereadGrants is identity.callerScopes with A's and B's subjects
// granted the scope identifiers given, rereadCallers' entries otherwise; B's
// subject keeps "unscoped" where B is taken from it, since an entry names
// at least one.
func mcpRereadGrants(a, b []string) string {
	quoted := func(ids []string) string {
		return `"` + strings.Join(ids, `","`) + `"`
	}
	return `{"caller-of-all":"installation","` + subjectA + `":[` + quoted(a) + `],"` + subjectB + `":[` + quoted(b) + `],"` + rereadSubjectC + `":["` + limitsScopeC + `"]}`
}

// reuseScopeB re-reads the front twice: beta, and B's grant to B's
// subject, removed; then beta added again, B granted to A's subject.
func reuseScopeB(t *testing.T, f *rereadFixture, h *rereadRig, fr *mcpRereadFront, member string) {
	t.Helper()
	h.write(f.text(t, "53", mcpRereadGrants([]string{callerScopeA}, []string{"unscoped"}), member, "alpha"))
	fr.server.rereadNow()
	if said := fr.saidNow(t); !strings.Contains(said, "mcp: reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("the removal: %s", said)
	}
	h.write(f.text(t, "53", mcpRereadGrants([]string{callerScopeA, callerScopeB}, []string{"unscoped"}), member, "alpha", "beta"))
	fr.server.rereadNow()
	if said := fr.saidNow(t); !strings.Contains(said, "mcp: reread: applied: 1 platforms added (beta), 0 removed") {
		t.Fatalf("the add: %s", said)
	}
}

// A message holding a table reads its caller's reach under that table's
// caller scopes, not under a later re-read's.
func TestAnMCPFrontMessageReadsItsCallersFromItsTable(t *testing.T) {
	f := newMCPRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", mcpRereadGrants([]string{callerScopeA}, []string{callerScopeB, "unscoped"}), mcpRereadMember, "alpha", "beta"))
	fr := startMCPRereadFront(t, h)
	held := fr.server.table()
	reuseScopeB(t, f, h, fr, mcpRereadMember)
	now := fr.server.table()
	ab := tokenFor(t, h.issuer, subjectA, []any{callerScopeA, callerScopeB})
	if fr.server.callReach(held, nil, ab)().holds(callerScopeB) {
		t.Fatal("under the table read before the re-reads, a caller of A's subject reaches B, which the re-read after it granted")
	}
	if !fr.server.callReach(now, nil, ab)().holds(callerScopeB) {
		t.Fatal("under the table in force, the grant of B to A's subject is not read")
	}
	if !fr.server.callReach(held, nil, h.tokens["b"])().holds(callerScopeB) {
		t.Fatal("under the table read before the re-reads, B's caller does not reach B")
	}
	if fr.server.callReach(now, nil, h.tokens["b"])().holds(callerScopeB) {
		t.Fatal("under the table in force, B's caller reaches B, which the re-read took away")
	}
}

// A stdio caller's listing is read from the table in force at each
// message, as the signer reads each forward's token: once a re-read removes
// a scope identifier the token given at start names, and takes it from its
// subject's entry, the token is wider than that entry, the signer refuses
// it, and beta's tool is no longer listed to it. (A server fixed to a scope
// identifier keeps a platform of it at every re-read, so the identifier
// stdio serves is never removed and granted again to another caller.)
func TestAnMCPStdioCallerIsListedFromTheTableInForce(t *testing.T) {
	f := newMCPRereadFixture(t)
	member := `,"mcp":{"listen":"127.0.0.1:8788","scope":"` + callerScopeB + `"}`
	h := f.rig(t, "53", f.text(t, "53", mcpRereadGrants([]string{callerScopeA}, []string{callerScopeB, callerScopeA}), member, "alpha", "beta"))
	fr := startMCPRereadFront(t, h)
	token := tokenFor(t, h.issuer, subjectB, []any{callerScopeB, callerScopeA})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- fr.server.serveStdio(ctx, inR, outW, token) }()
	t.Cleanup(func() { cancel(); inW.Close(); outR.Close(); <-done })
	answers := bufio.NewScanner(outR)
	answers.Buffer(make([]byte, 0, 64*1024), mcpMaxMessageBytes+1)
	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(inW, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	listed := func() string {
		t.Helper()
		send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		if !answers.Scan() {
			t.Fatalf("no answer: %v", answers.Err())
		}
		var body struct {
			Result struct {
				Tools []struct {
					Name string `json:"name"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(answers.Bytes(), &body); err != nil {
			t.Fatalf("%v: %s", err, answers.Bytes())
		}
		var names []string
		for _, tool := range body.Result.Tools {
			names = append(names, tool.Name)
		}
		return strings.Join(names, ",")
	}
	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`)
	if !answers.Scan() {
		t.Fatalf("no answer to initialize: %v", answers.Err())
	}
	send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if got := listed(); got != "beta.query,engine.seal" {
		t.Fatalf("at start, B's stdio caller is listed %s", got)
	}
	h.write(f.text(t, "53", mcpRereadGrants([]string{callerScopeA}, []string{callerScopeB}), member, "beta"))
	fr.server.rereadNow()
	if said := fr.saidNow(t); !strings.Contains(said, "mcp: reread: applied: 0 platforms added, 1 removed (alpha)") {
		t.Fatalf("the removal: %s", said)
	}
	if got := listed(); strings.Contains(got, "beta.query") {
		t.Fatalf("after A was removed and taken from its subject, a stdio token naming A is listed %s", got)
	}
}
