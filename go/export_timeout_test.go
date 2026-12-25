package main

// gateway export --timeout (#827): its form, and its kind.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --timeout is a number of seconds from 1 to 3600, given once, and not with
// --check; each other form is a usage error, exit 2.
func TestTheExportTimeoutsForm(t *testing.T) {
	for _, args := range [][]string{
		{"--config", "c", "--out", "o", "--timeout", "0"},
		{"--config", "c", "--out", "o", "--timeout", "3601"},
		{"--config", "c", "--out", "o", "--timeout", "-5"},
		{"--config", "c", "--out", "o", "--timeout", "30s"},
		{"--config", "c", "--out", "o", "--timeout", ""},
		{"--config", "c", "--out", "o", "--timeout"},
		{"--config", "c", "--out", "o", "--timeout", "5", "--timeout", "5"},
		{"--check", "dir", "--timeout", "5"},
	} {
		var stdout, stderr bytes.Buffer
		if code := cmdExport(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage:") {
			t.Errorf("gateway export %q: exit %d, %q %q; want 2 and the usage", args, code, stdout.String(), stderr.String())
		}
	}
	var stderr bytes.Buffer
	if code := cmdExport([]string{"--config", "c", "--out", "o", "--timeout", "3601"}, &bytes.Buffer{}, &stderr); code != 2 ||
		!strings.HasPrefix(stderr.String(), "export: --timeout is a number of seconds from 1 to 3600\n") {
		t.Errorf("--timeout 3601: exit %d, %q", code, stderr.String())
	}
}

// On the filesystem kind --timeout bounds nothing, and is refused as a flag
// of the other kind, exit 2, before anything is read or written; the same
// configuration without it is read on.
func TestTheExportTimeoutIsRefusedOnTheFilesystemKind(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "engine.json")
	str := func(s string) string { return string(canon(vString(s))) }
	text := `{"engineVersion":"3","authority":"gateway:test","seed":` + str(filepath.Join(dir, "no-seed")) + `,"store":` + str(filepath.Join(dir, "store")) + `,` +
		`"registry":` + str(filepath.Join(dir, "registry")) + `,"decisionRecords":` + str(filepath.Join(dir, "records")) + `,"listen":"127.0.0.1:8787",` +
		`"catalog":` + str(filepath.Join(dir, "catalog")) + `,"platforms":{}}`
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "export")
	var stdout, stderr bytes.Buffer
	code := cmdExport([]string{"--config", config, "--out", out, "--timeout", "60"}, &stdout, &stderr)
	want := "export: --timeout is not of the storage kind the configuration names: the filesystem kind's export runs no store operation it bounds\n"
	if code != 2 || stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), want) || !strings.Contains(stderr.String(), "usage:") {
		t.Fatalf("--timeout on the filesystem kind: exit %d, %q %q", code, stdout.String(), stderr.String())
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("the refused export made its directory: %v", err)
	}
	// without it the export goes on, and fails at the seed it cannot read
	stderr.Reset()
	if code := cmdExport([]string{"--config", config, "--out", out}, &stdout, &stderr); code != 1 || !strings.HasPrefix(stderr.String(), "export: seed: ") {
		t.Fatalf("the same export without --timeout: exit %d, %q", code, stderr.String())
	}
}
