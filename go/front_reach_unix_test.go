//go:build unix

package main

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// gateway mcp starts with mcp.signer (ADR-0075 §3, §5), its own unit
// holding neither the seed nor the store: the start obtains its token from
// the file and holds its claims to the configuration, refusing by the
// member and never the value, and says the hop's kind and no address.
func TestGatewayMCPStartsWithMCPSigner(t *testing.T) {
	issuer := newIssuer(t)
	dir := tempDirAt(t, 0o700)
	keys := filepath.Join(dir, "callers.jwks.json")
	if err := os.WriteFile(keys, issuer.keySet(), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "front.token")
	signer := signerJSON(t, `"https://signer.example.internal:8443"`, `"127.0.0.1:8791"`, `{"kind":"file","audience":"`+frontAudienceT+`","path":"`+tokenPath+`"}`)
	identity := `,"identity":{"issuer":"https://login.example","audience":"gateway:acme","keys":"` + keys + `"}`
	mcp := `,"mcp":{"listen":"127.0.0.1:8792","resource":"https://mcp.example.internal/mcp"` + signer + `}`
	config := filepath.Join(dir, "engine.json")
	text := strings.Replace(engineJSON(t, t.TempDir(), identity+mcp, ``), `"engineVersion":"1"`, `"engineVersion":"`+frontUnitVersion+`"`, 1)
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(mcpTokenEnv, issuer.mint(t, "ec-1", nil, goodClaims(time.Now())))
	// the front's unit holds none of what it must not reach
	absent := mcpReachHost{euid: frontendUID, gid: frontendUID, groups: func() ([]int, error) { return nil, nil }, caps: func() (bool, string) { return true, "" }, open: func(string) error { return fs.ErrNotExist }}
	run := func(iss string) (int, string, string) {
		t.Helper()
		now := time.Now()
		token := unsignedToken(map[string]any{"iss": iss, "sub": frontSubjectT, "aud": frontAudienceT, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
		if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		said := &syncBuffer{}
		code := runMCP(context.Background(), []string{"--config", config, "--stdio"}, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &out, said, absent)
		return code, out.String(), said.String()
	}
	if code, _, said := run("https://other.example.internal"); code != 1 || !strings.Contains(said, "start: mcp.signer.frontIdentity.issuer: ") || strings.Contains(said, "other.example.internal") {
		t.Fatalf("a token of another issuer: exit %d: %q", code, said)
	}
	code, out, said := run("https://issuer.example.internal")
	if code != 0 || !strings.Contains(out, `"id":1`) {
		t.Fatalf("exit %d: %q %q", code, out, said)
	}
	if !strings.Contains(said, "over https, under this server's own identity token (kind file)") || strings.Contains(said, "signer.example.internal") {
		t.Fatalf("the start line: %q", said)
	}
}
