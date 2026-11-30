package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// From version 53 the start holds the caller identity key file to the
// trusted-file rule the seed's way is held to, and the file itself to root
// or the signer, written by its owner alone (ADR-0064's amendment, F): a
// file its group or every user may write, another user's, or one under a
// directory its group may write is refused with the reason, and the path
// read from then on is the resolved one, the path named kept for a re-read.
// At version 52 nothing of it is held, as before.
func TestTheStartHoldsTheIdentityKeyFileToTheTrustedFileRuleFrom53(t *testing.T) {
	root := string(filepath.Separator)
	seed := filepath.Join(root, "var", "lib", "engine", "gateway.seed")
	credentials := filepath.Join(root, "run", "secrets", "warehouse")
	dir := filepath.Join(root, "etc", "engine")
	keys := filepath.Join(dir, "issuer-keys.json")
	both := map[string]string{"history": credentials, "live": credentials}
	three := uint64(1<<capSetuid | 1<<capSetgid | 1<<capKill)
	for _, tc := range []struct {
		name    string
		file    fileOwnership
		dir     fileOwnership
		refused string
	}{
		{"the signer's", fileOwnership{uid: 1000, mode: 0o644}, fileOwnership{uid: 0, mode: 0o755, dir: true}, ""},
		{"root's", fileOwnership{uid: 0, mode: 0o444}, fileOwnership{uid: 0, mode: 0o755, dir: true}, ""},
		{"group-writable", fileOwnership{uid: 1000, mode: 0o664}, fileOwnership{uid: 0, mode: 0o755, dir: true},
			"identity.keys: " + keys + " is writable beyond its owner (mode 0664), so another user could put a key in it; run: chmod go-w " + keys},
		{"world-writable", fileOwnership{uid: 1000, mode: 0o646}, fileOwnership{uid: 0, mode: 0o755, dir: true},
			"identity.keys: " + keys + " is writable beyond its owner (mode 0646), so another user could put a key in it"},
		{"another user's", fileOwnership{uid: 1002, mode: 0o644}, fileOwnership{uid: 0, mode: 0o755, dir: true},
			"identity.keys: " + keys + " is owned by uid 1002, neither root nor uid 1000, so its owner could put a key in it"},
		{"under a directory its group may write", fileOwnership{uid: 1000, mode: 0o644}, fileOwnership{uid: 0, mode: 0o775, dir: true},
			"identity.keys: " + dir + " is writable beyond its owner (mode 0775) without the sticky bit"},
	} {
		for _, version := range []string{"52", platformRereadVersion} {
			fs := goodFilesystem(seed, credentials, 1000, 1001)
			fs[filepath.Join(root, "etc")] = fileOwnership{uid: 0, mode: 0o755, dir: true}
			fs[dir], fs[keys] = tc.dir, tc.file
			host := engineHost{euid: 1000, sockets: func(string) []string { return nil }, capabilities: func() capabilitySets {
				return capabilitySets{known: true, effective: three, permitted: three}
			}, fileOwner: fs.owner, readLink: readLinkStub}
			cfg := ptr(engineConfig{version: version, runtime: "docker", seed: seed, identity: &identitySpec{issuer: "https://issuer.example", audience: "gateway:acme", keys: keys},
				platforms: []platformConfig{{name: "warehouse", credentials: both, user: "engine-warehouse", uid: 1001}}})
			_, err := engineRefusals(cfg, host)
			want := tc.refused
			if version == "52" {
				want = ""
			}
			switch {
			case want == "" && err != nil:
				t.Fatalf("%s at %s: %v", tc.name, version, err)
			case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
				t.Fatalf("%s at %s: %v, want %q", tc.name, version, err, want)
			case want == "" && version != "52" && (cfg.identity.keys != keys || cfg.identity.keysNamed != keys):
				t.Fatalf("%s at %s: read %q, named %q", tc.name, version, cfg.identity.keys, cfg.identity.keysNamed)
			case want == "" && version != "52" && (!cfg.identity.keysHeld || cfg.identity.keysEUID != 1000):
				t.Fatalf("%s at %s: the read is not held to the rule by its descriptor: %v %d", tc.name, version, cfg.identity.keysHeld, cfg.identity.keysEUID)
			case version == "52" && cfg.identity.keysNamed != "":
				t.Fatalf("at 52 the start resolved the key file: %q", cfg.identity.keysNamed)
			}
		}
	}
}

// From 53 a re-read holds the key file to the rule the start holds it to,
// whatever else changed: a file its group or every user may write, or
// another user's, refuses the re-read, the keys in force unchanged, and the
// refusal is journaled against the bytes it refused, none of them loaded.
// The same bytes held again apply.
func TestAnIdentityKeyRereadHoldsTheFileToTheTrustedFileRule(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("from version 53 the key file is held to the trusted-file rule, whose checks need a Unix filesystem")
	}
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	h, f := keysRig(t, platformRereadVersion, old)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
	both := keyFileOf(t, f.keysIssuer, old, next)
	euid := os.Geteuid()
	holdAs := func(file fileOwnership) {
		fs := ownership{}
		for dir := filepath.Dir(f.keysFile); ; dir = filepath.Dir(dir) {
			fs[dir] = fileOwnership{uid: 0, mode: 0o755, dir: true}
			if filepath.Dir(dir) == dir {
				break
			}
		}
		fs[f.keysFile] = file
		h.r.mu.Lock()
		h.r.keysHost = engineHost{euid: euid, fileOwner: fs.owner, readLink: readLinkStub}
		h.r.mu.Unlock()
	}
	h.writeKeys(f, both)
	for _, tc := range []struct {
		name string
		file fileOwnership
		why  string
	}{
		{"group-writable", fileOwnership{uid: euid, mode: 0o664}, "is writable beyond its owner (mode 0664), so another user could put a key in it"},
		{"world-writable", fileOwnership{uid: euid, mode: 0o646}, "is writable beyond its owner (mode 0646), so another user could put a key in it"},
		{"another user's", fileOwnership{uid: euid + 1, mode: 0o644}, fmt.Sprintf("is owned by uid %d, neither root nor uid %d, so its owner could put a key in it", euid+1, euid)},
	} {
		holdAs(tc.file)
		said := h.reread()
		if !strings.Contains(said, "reread: refused: "+reasonKeysUntrusted+": identity.keys: "+f.keysFile+" "+tc.why) || !strings.Contains(said, "nothing was changed") {
			t.Fatalf("%s: stderr: %q", tc.name, said)
		}
		if h.admits("k-old") != http.StatusOK || h.admits("k-new") != http.StatusUnauthorized {
			t.Fatalf("%s: the keys in force changed", tc.name)
		}
		body, _ := h.lastBody()
		wantKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(both), reasonKeysUntrusted)
	}
	holdAs(fileOwnership{uid: 0, mode: 0o644})
	if said := h.reread(); !strings.Contains(said, "reread: applied: caller identity keys: 1 added, 0 removed") {
		t.Fatalf("held again: stderr: %q", said)
	}
	if h.admits("k-new") != http.StatusOK {
		t.Fatal("the key held again was not admitted")
	}
}

// gateway mcp holds the key file it reads at its start to the same rule
// from version 53, as its own user: root's or its own, written by its
// owner alone; another user's (the signer's among them), a file its group
// or every user may write, or one under a directory its group may write is
// refused, and below 53 nothing is held (ADR-0064's amendment, F).
func TestTheMCPFrontHoldsTheIdentityKeyFileToTheTrustedFileRuleFrom53(t *testing.T) {
	root := string(filepath.Separator)
	dir := filepath.Join(root, "etc", "engine")
	keys := filepath.Join(dir, "issuer-keys.json")
	const front = 1003
	for _, tc := range []struct {
		name    string
		file    fileOwnership
		dir     fileOwnership
		refused string
	}{
		{"its own", fileOwnership{uid: front, mode: 0o644}, fileOwnership{uid: 0, mode: 0o755, dir: true}, ""},
		{"root's", fileOwnership{uid: 0, mode: 0o444}, fileOwnership{uid: 0, mode: 0o755, dir: true}, ""},
		{"group-writable", fileOwnership{uid: 0, mode: 0o664}, fileOwnership{uid: 0, mode: 0o755, dir: true}, "is writable beyond its owner (mode 0664)"},
		{"world-writable", fileOwnership{uid: 0, mode: 0o646}, fileOwnership{uid: 0, mode: 0o755, dir: true}, "is writable beyond its owner (mode 0646)"},
		{"the signer's", fileOwnership{uid: 1000, mode: 0o644}, fileOwnership{uid: 0, mode: 0o755, dir: true}, "is owned by uid 1000, neither root nor uid 1003"},
		{"under a directory its group may write", fileOwnership{uid: 0, mode: 0o644}, fileOwnership{uid: 0, mode: 0o775, dir: true}, dir + " is writable beyond its owner (mode 0775) without the sticky bit"},
	} {
		for _, version := range []string{"52", platformRereadVersion} {
			fs := ownership{root: {uid: 0, mode: 0o755, dir: true}, filepath.Join(root, "etc"): {uid: 0, mode: 0o755, dir: true}, dir: tc.dir, keys: tc.file}
			host := engineHost{euid: front, fileOwner: fs.owner, readLink: readLinkStub}
			cfg := &engineConfig{version: version, identity: &identitySpec{issuer: "https://issuer.example", audience: "gateway:acme", keys: keys}}
			err := mcpHoldKeyFile(cfg, host)
			want := tc.refused
			if version == "52" {
				want = ""
			}
			switch {
			case want == "" && err != nil:
				t.Fatalf("%s at %s: %v", tc.name, version, err)
			case want != "" && (err == nil || !strings.HasPrefix(err.Error(), "identity.keys: ") || !strings.Contains(err.Error(), want)):
				t.Fatalf("%s at %s: %v, want %q", tc.name, version, err, want)
			}
		}
	}
}
