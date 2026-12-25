package main

import (
	"crypto/ed25519"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The sessions an export by scope on the PostgreSQL kind asks other
// scopes' rows of (docs/adr/0093, §2) are those the registry's seal lines
// name, of every form, each once: not the sessions a hand-over record, a
// take-up line, a statement of kind removal-key, a rotation statement or a
// store continuation names, nor any of a line that is no JSON object.
func TestTheRegistrysSealNamesAreOfItsSealLines(t *testing.T) {
	key := newSigningKey(newSeedSigner(testSeed))
	salted := newObject()
	salted.set("finalCount", vInt(1))
	salted.set("keyId", vString(key.keyID))
	setScopeNaming(salted, "v3", "scope-a", strings.Repeat("a", 64))
	salted.set("sealedAt", vString("2026-11-15T00:00:00Z"))
	salted.set("sessionId", vString("v3"))
	lines := []string{
		pgSealLine(testSeed, "v1", 1, "2026-11-15T00:00:00Z"),
		`{"kind":"session-handover","sessionId":"handed"}`,
		unsaltedSealLine(t, "v2", "scope-a", 1),
		`{"kind":"session-takeup","sessionId":"taken"}`,
		`{"kind":"session-takeup-left-open","sessionId":"left"}`,
		string(canon(salted)),
		`{"kind":"removal-key","sessionId":"stated"}`,
		`{"kind":"store-continuation","sessionId":"continued"}`,
		`{"kind":"` + rotationKindForward + `","sessionId":"rotated"}`,
		`{"kind":"seal-after-interruption","sessionId":"cut-short"}`,
		`["not","an","object"]`,
		`{"sessionId":`,
		"",
		pgSealLine(testSeed, "v1", 2, "2026-11-16T00:00:00Z"),
	}
	got := registrySealNames([]byte(strings.Join(lines, "\n") + "\n"))
	if want := []string{"v1", "v2", "v3", "cut-short"}; !slices.Equal(got, want) {
		t.Fatalf("the registry's seal names: %v, want %v", got, want)
	}
}

// Every seal a walk loads, of every registry of the corpus, names a session
// among the registry's seal names: the export by scope asks of each.
func TestEverySealAWalkLoadsIsAmongTheRegistrysSealNames(t *testing.T) {
	vectors, err := filepath.Glob(corpusPath("stores", "*.json"))
	if err != nil || len(vectors) == 0 {
		t.Fatalf("the corpus's stores: %v %v", vectors, err)
	}
	own := edKey(ed25519.NewKeyFromSeed(corpusSeed(t)).Public().(ed25519.PublicKey))
	sealed, handed := 0, 0
	for _, path := range vectors {
		var vec storeVector
		readJSON(t, path, &vec)
		data := []byte(vec.Registry)
		names := map[string]bool{}
		for _, name := range registrySealNames(data) {
			names[name] = true
		}
		w := walkRegistryFrom(data, registryFirstKey(data, own))
		for id := range w.seals {
			if !names[id] {
				t.Errorf("%s: the walk loads a seal of %s, which the registry's seal names lack", filepath.Base(path), id)
			}
			sealed++
		}
		handed += len(w.handovers)
	}
	if sealed == 0 || handed == 0 {
		t.Fatalf("the corpus's walks loaded %d seals and %d hand-over lines; the test tests nothing", sealed, handed)
	}
}
