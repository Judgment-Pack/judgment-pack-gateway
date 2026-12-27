package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The command is refused, before anything is read, unless it names one
// reference to the connection string, both roles, the seed or the
// configuration, a scope identifier and a label; gateway store dispatches
// it (ADR-0095 §8).
func TestTheStoreReleaseScopeCommandLine(t *testing.T) {
	file := filepath.Join(t.TempDir(), "connection")
	full := []string{"--connection-file", file, "--owner", "o", "--runtime", "r", "--seed", "s", "--scope", "scope-a", "--by", "operator-1"}
	without := func(flag string) []string {
		var out []string
		for i := 0; i < len(full); i += 2 {
			if full[i] != flag {
				out = append(out, full[i], full[i+1])
			}
		}
		return out
	}
	for _, args := range [][]string{
		{},
		without("--connection-file"),
		append(without("--connection-file"), "--connection-env", "X", "--connection-file", file),
		without("--owner"),
		without("--runtime"),
		without("--seed"),
		append(slices.Clone(full), "--config", "c"),
		without("--scope"),
		without("--by"),
		append(without("--by"), "--by", "operator\n1"),
		append(without("--scope"), "--scope", ""),
		append(without("--scope"), "--scope", "a\tb"),
		append(without("--scope"), "--scope", unscopedMarker),
		append(slices.Clone(full), "--timeout", "0"),
		append(slices.Clone(full), "--scope", "scope-b"),
		append(slices.Clone(full), "--store", "x"),
	} {
		if code, stdout, stderr := runStoreReleaseScope(args...); code != 2 || stdout != "" || !strings.Contains(stderr, "usage:") {
			t.Errorf("%q: %d %q %q", args, code, stdout, stderr)
		}
	}
	if code, _, stderr := runStore("release-scope"); code != 2 || !strings.Contains(stderr, "gateway store release-scope (") {
		t.Fatalf("gateway store release-scope: %d %q", code, stderr)
	}
	if code, _, stderr := runStore("release"); code != 2 || !strings.Contains(stderr, "gateway store release-scope (") {
		t.Fatalf("gateway store release: %d %q", code, stderr)
	}
}

// On the filesystem kind no identifier is marked: the release is refused,
// saying so, before any connection (ADR-0095 §8; gateway #852).
func TestStoreReleaseScopeOnTheFilesystemKindSaysNothingIsMarked(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(config, []byte(engineJSON(t, catalogWith(t, map[string]string{}), "", "")), 0o600); err != nil {
		t.Fatal(err)
	}
	connection := filepath.Join(dir, "connection")
	if err := os.WriteFile(connection, []byte("postgresql://nobody:synthetic@127.0.0.1:1/none\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runStoreReleaseScope("--connection-file", connection, "--owner", "owner_role", "--runtime", "runtime_role", "--config", config, "--scope", "scope-a", "--by", "operator-1")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "names the filesystem kind, which marks no scope identifier removed: a start there begins a removed scope anew") || !strings.HasSuffix(stderr, "; nothing was released\n") {
		t.Fatalf("a filesystem configuration: %d %q %q", code, stdout, stderr)
	}
}
