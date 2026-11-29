package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An identity token step's failure exits with the token step's status the
// gateway reads (3, no credential), and its flags are held before anything
// is read: --token-only is for the step alone, and --bearer is never beside
// it. No diagnostic repeats a credentials member.
func TestIdentityTokenStepExitStatuses(t *testing.T) {
	creds := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(creds, []byte(`{"sealKey":"0123456789abcdef0123456789abcdef","TOKEN":"static-bearer-value"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--url=https://tickets.example/mcp", "--credentials=" + creds, "--tools=query"}
	for _, c := range []struct {
		name  string
		extra []string
		code  int
		want  string
	}{
		{"beside --bearer", []string{"--identity-token-audience=https://tickets.example", "--bearer=TOKEN"}, 1, "never both"},
		{"--token-only without the step", []string{"--bearer=TOKEN", "--token-only"}, 2, "--token-only is for --identity-token-audience"},
		{"--token-only with --check", []string{"--identity-token-audience=https://tickets.example", "--token-only", "--check"}, 2, "--token-only is for --identity-token-audience"},
		{"a bearer member beside sealKey", []string{"--identity-token-audience=https://tickets.example", "--token-only"}, 3, "holds sealKey alone"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(append(append([]string(nil), base...), c.extra...), strings.NewReader(""), &stdout, &stderr)
		if code != c.code || !strings.Contains(stderr.String(), c.want) || strings.Contains(stderr.String()+stdout.String(), "static-bearer-value") {
			t.Fatalf("%s: exit %d, stderr %q", c.name, code, stderr.String())
		}
	}
}
