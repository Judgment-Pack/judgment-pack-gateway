//go:build unix

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The key file a start or a re-read opens is held to the owner and mode
// rule by its descriptor, not by the look at its path alone (ADR-0064's
// amendment, F): a file the look found no file at, put there after it, is
// refused as the look would have refused it. Here the look's host reports
// no file at the path, and the file there is one its group may write.
func TestTheKeyFileOpenedIsHeldToTheRuleByItsDescriptor(t *testing.T) {
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	h, f := keysRig(t, platformRereadVersion, old)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
	euid := os.Geteuid()
	fs := ownership{}
	for dir := filepath.Dir(f.keysFile); ; dir = filepath.Dir(dir) {
		fs[dir] = fileOwnership{uid: 0, mode: 0o755, dir: true}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	// no entry for the file: the look finds none, as before it is put there
	notThere := engineHost{euid: euid, fileOwner: fs.owner, readLink: readLinkStub}
	h.r.mu.Lock()
	h.r.keysHost = notThere
	h.r.mu.Unlock()
	both := keyFileOf(t, f.keysIssuer, old, next)
	h.writeKeys(f, both)
	if err := os.Chmod(f.keysFile, 0o664); err != nil {
		t.Fatal(err)
	}
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonKeysUntrusted+": identity.keys: "+f.keysFile+" is writable beyond its owner (mode 0664)") {
		t.Fatalf("stderr: %q", said)
	}
	if h.admits("k-old") != http.StatusOK || h.admits("k-new") != http.StatusUnauthorized {
		t.Fatal("the keys in force changed")
	}
	body, _ := h.lastBody()
	wantKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(both), reasonKeysUntrusted)
	if err := os.Chmod(f.keysFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if said := h.reread(); !strings.Contains(said, "reread: applied: caller identity keys: 1 added, 0 removed") {
		t.Fatalf("the file held again: stderr: %q", said)
	}

	// the start's read, as gateway mcp's hold leaves it: the same file,
	// group-writable again, is refused by loadIdentity
	if err := os.Chmod(f.keysFile, 0o664); err != nil {
		t.Fatal(err)
	}
	cfg := engineConfig{version: platformRereadVersion, identity: &identitySpec{issuer: "https://login.example", audience: "gateway:acme", keys: f.keysFile}}
	if err := mcpHoldKeyFile(&cfg, notThere); err != nil {
		t.Fatalf("the look at a path with no file: %v", err)
	}
	if _, err := loadIdentity(cfg.identity); err == nil || !strings.Contains(err.Error(), "is writable beyond its owner (mode 0664)") {
		t.Fatalf("the start's read of a group-writable file: %v", err)
	}
	if err := os.Chmod(f.keysFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIdentity(cfg.identity); err != nil {
		t.Fatalf("the start's read of the file held again: %v", err)
	}
}
