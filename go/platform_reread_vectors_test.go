package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// The platform re-read vectors of corpus/v3/stores (ADR-0064 §8):
// v3-journal-holds with a second operator entry, a platform re-read's,
// signed by the corpus's TEST-SEED. The applied one adds and removes a
// platform; the refused one names its reason; the two that are signed again
// break the body's form, a reason on an applied re-read and its added out
// of byte order, and do not load. Both verifiers run them by
// TestStoreVectors and verify-ts's corpus test; this test writes them again
// where GATEWAY_WRITE_PLATFORM_REREAD_VECTORS is 1.
func TestPlatformRereadVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_PLATFORM_REREAD_VECTORS") != "1" {
		t.Skip("writes the corpus's platform re-read vectors where GATEWAY_WRITE_PLATFORM_REREAD_VECTORS is 1")
	}
	digest := rereadDigest([]byte("a corpus engine configuration"))
	entries := func(names ...[2]string) vArray {
		out := vArray{}
		for _, n := range names {
			item := newObject()
			item.set("platform", vString(n[0]))
			item.set("scope", vString(n[1]))
			out = append(out, item)
		}
		return out
	}
	applied := func() *vObject {
		b := rereadBody(rereadApplied, nil, nil, digest, "")
		b.set("added", entries([2]string{"corpus-p", "corpus-b"}))
		b.set("removed", entries([2]string{"corpus-q", "corpus-c"}))
		return b
	}
	refused := func() *vObject {
		return rereadBody(rereadRefused, nil, nil, digest, reasonChanged)
	}
	writeOperatorEntryVectors(t, []operatorEntryVector{
		{"v3-journal-platform-reread", "v3-journal-holds with a second operator entry, a platform re-read's: outcome applied, added corpus-p of the scope corpus-b, removed corpus-q of corpus-c, and config the SHA-256 of the file read (ADR-0064 §8). It names no record range: no finding, and journal-from as in v3-journal-holds.",
			applied, nil},
		{"v3-journal-platform-reread-refused", "v3-journal-holds with a second operator entry, a refused platform re-read's: outcome refused, added and removed empty, and its reason one of the fixed sentences (ADR-0064 §8): no finding, and journal-from as in v3-journal-holds.",
			refused, nil},
		{"v3-journal-platform-reread-reason-applied", "v3-journal-platform-reread with a reason added to its applied entry, signed again by the key in force: a re-read gives its reason exactly where it was refused, so the entry does not load: journal-entry-forged at ordinal 1.",
			applied, func(b *vObject) *vObject { b.set("reason", vString(reasonChanged)); return b }},
		{"v3-journal-platform-reread-out-of-order", "v3-journal-platform-reread with its added naming corpus-r before corpus-p, signed again by the key in force: added is in platform byte order, each name once, so the entry does not load: journal-entry-forged at ordinal 1.",
			applied, func(b *vObject) *vObject {
				b.set("added", entries([2]string{"corpus-r", "corpus-b"}, [2]string{"corpus-p", "corpus-b"}))
				return b
			}},
	})
}

// The vectors of gateway #722, written as TestPlatformRereadVectorsAreWritten
// writes its own, where GATEWAY_WRITE_SCOPE_JOURNAL_VECTORS is 1: a
// platform re-read naming two scopes of one platform in added and in
// removed (ADR-0077 §6), and the same with added's two items of one
// platform out of scope byte order; a seal within the grace after its
// scope's removal (ADR-0078 §4), and the same with a grace of 0, which no
// such entry is written under. Both verifiers run them by TestStoreVectors
// and verify-ts's corpus test.
func TestScopeJournalVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_SCOPE_JOURNAL_VECTORS") != "1" {
		t.Skip("writes the corpus's vectors of gateway #722 where GATEWAY_WRITE_SCOPE_JOURNAL_VECTORS is 1")
	}
	digest := rereadDigest([]byte("a corpus engine configuration"))
	entries := func(names ...[2]string) vArray {
		out := vArray{}
		for _, n := range names {
			item := newObject()
			item.set("platform", vString(n[0]))
			item.set("scope", vString(n[1]))
			out = append(out, item)
		}
		return out
	}
	scopes := func() *vObject {
		b := rereadBody(rereadApplied, nil, nil, digest, "")
		b.set("added", entries([2]string{"corpus-p", "corpus-b"}, [2]string{"corpus-p", "corpus-c"}))
		b.set("removed", entries([2]string{"corpus-q", "corpus-b"}, [2]string{"corpus-q", "corpus-c"}))
		return b
	}
	seal := func() *vObject {
		b := newObject()
		b.set("kind", vString(removedScopeSealKind))
		b.set("session", vString("corpus-session"))
		b.set("scope", vString("corpus-b"))
		b.set("removedAt", vString("2026-09-12T00:00:03Z"))
		b.set("graceSeconds", vInt(60))
		return b
	}
	writeOperatorEntryVectors(t, []operatorEntryVector{
		{"v3-journal-platform-reread-scopes", "v3-journal-holds with a second operator entry, a platform re-read's naming two scopes of one platform: added corpus-p of the scopes corpus-b and corpus-c, removed corpus-q of the same two (ADR-0077 §6). The items are in (platform, scope) byte order, each pair once (gateway #722): no finding, and journal-from as in v3-journal-holds.",
			scopes, nil},
		{"v3-journal-platform-reread-scopes-out-of-order", "v3-journal-platform-reread-scopes with its added naming corpus-p of corpus-c before corpus-p of corpus-b, signed again by the key in force: the items of one platform are in scope byte order, so the entry does not load: journal-entry-forged at ordinal 1.",
			scopes, func(b *vObject) *vObject {
				b.set("added", entries([2]string{"corpus-p", "corpus-c"}, [2]string{"corpus-p", "corpus-b"}))
				return b
			}},
		{"v3-journal-removed-scope-seal", "v3-journal-holds with a second operator entry, a seal's within the grace after its scope's removal (ADR-0078 §4): session corpus-session of the scope corpus-b, removedAt 2026-09-12T00:00:03Z and graceSeconds 60. It names no record range: no finding, and journal-from as in v3-journal-holds.",
			seal, nil},
		{"v3-journal-removed-scope-seal-grace-zero", "v3-journal-removed-scope-seal with graceSeconds 0, signed again by the key in force: a grace of 0 seals nothing within it, so graceSeconds is from 1 to 3600 and the entry does not load: journal-entry-forged at ordinal 1.",
			seal, func(b *vObject) *vObject { b.set("graceSeconds", vInt(0)); return b }},
	})
}

// The vectors of gateway #783, written as the others are, where
// GATEWAY_WRITE_IN_FLIGHT_REREAD_VECTORS is 1: a platform re-read's entry of
// engine configuration version 69, with inFlightChanged naming the in-flight
// limits that changed (inFlightChangedVersion), and with it empty; the first
// with its names out of byte order, and with a name that is none of the four,
// each signed again; and an identity key re-read's entry with the member,
// which is not its own, signed again. The earlier v3-journal-platform-reread
// vectors, which have no such member, are the entry of version 68 and
// earlier and still load. Both verifiers run them by TestStoreVectors and
// verify-ts's corpus test.
func TestInFlightRereadVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_IN_FLIGHT_REREAD_VECTORS") != "1" {
		t.Skip("writes the corpus's vectors of gateway #783 where GATEWAY_WRITE_IN_FLIGHT_REREAD_VECTORS is 1")
	}
	digest := rereadDigest([]byte("a corpus engine configuration"))
	changed := func(names ...string) func() *vObject {
		return func() *vObject {
			return withInFlightChanged(rereadBody(rereadApplied, nil, nil, digest, ""), inFlightChangedVersion, names)
		}
	}
	list := func(names ...string) vArray {
		out := vArray{}
		for _, n := range names {
			out = append(out, vString(n))
		}
		return out
	}
	writeOperatorEntryVectors(t, []operatorEntryVector{
		{"v3-journal-platform-reread-in-flight", "v3-journal-holds with a second operator entry, a platform re-read's of engine configuration version 69: outcome applied, added and removed empty, and inFlightChanged naming default and total, the in-flight limits it changed, in byte order (gateway #783). It names no record range: no finding, and journal-from as in v3-journal-holds.",
			changed(inFlightDefault, inFlightTotal), nil},
		{"v3-journal-platform-reread-in-flight-none", "v3-journal-holds with a second operator entry, a platform re-read's of engine configuration version 69 that changed no in-flight limit: inFlightChanged is empty (gateway #783). It names no record range: no finding, and journal-from as in v3-journal-holds.",
			changed(), nil},
		{"v3-journal-platform-reread-in-flight-out-of-order", "v3-journal-platform-reread-in-flight with its inFlightChanged naming total before default, signed again by the key in force: its names are in byte order, each once, so the entry does not load: journal-entry-forged at ordinal 1.",
			changed(inFlightDefault, inFlightTotal), func(b *vObject) *vObject {
				b.set("inFlightChanged", list(inFlightTotal, inFlightDefault))
				return b
			}},
		{"v3-journal-platform-reread-in-flight-unknown-name", "v3-journal-platform-reread-in-flight with its inFlightChanged naming perCaller, signed again by the key in force: its names are of beforeScope, default, scopes and total, so the entry does not load: journal-entry-forged at ordinal 1.",
			changed(inFlightDefault, inFlightTotal), func(b *vObject) *vObject {
				b.set("inFlightChanged", list("perCaller"))
				return b
			}},
		{"v3-journal-identity-keys-reread-in-flight", "v3-journal-identity-keys-reread with an inFlightChanged member, empty, signed again by the key in force: only a platform re-read's entry has it, so the entry does not load: journal-entry-forged at ordinal 1.",
			func() *vObject {
				return identityRereadBody(rereadApplied, []string{"corpus-k2"}, []string{"corpus-k1"}, rereadDigest([]byte("a corpus caller identity key file")), "")
			}, func(b *vObject) *vObject {
				b.set("inFlightChanged", vArray{})
				return b
			}},
	})
}

// operatorEntryVector is a vector written from v3-journal-holds with a
// second operator entry of body, signed again with resign's body where
// resign is set (journal-entry-forged at ordinal 1).
type operatorEntryVector struct {
	name, note string
	body       func() *vObject
	resign     func(body *vObject) *vObject
}

// writeOperatorEntryVectors writes each vector to corpus/v3/stores.
func writeOperatorEntryVectors(t *testing.T, vectors []operatorEntryVector) {
	t.Helper()
	const sourceName = "v3-journal-holds"
	for _, w := range vectors {
		var source storeVector
		readJSON(t, corpusPath("v3", "stores", sourceName+".json"), &source)
		tmp, root, registryPath, _, err := materializeVector(source)
		if err != nil {
			t.Fatal(err)
		}
		key := newSigningKey(newSeedSigner(corpusSeed(t)))
		walk, err := engineWalk([]byte(readFile(t, registryPath)), key.held())
		if err != nil {
			t.Fatal(err)
		}
		journal, err := beginOperatorJournal(root, registryPath, platformRereadVersion, key, walk.keys, fixedStamp("2026-09-12T00:00:04Z"))
		if err != nil {
			t.Fatal(err)
		}
		line, err := journal.entry(w.body())
		if err != nil {
			t.Fatal(err)
		}
		if w.resign != nil {
			v, err := parseRecordJSON(line)
			if err != nil {
				t.Fatal(err)
			}
			entry := v.(*vObject)
			raw, _ := entry.get("body")
			ordinal, _ := recordCount(entry, "ordinal")
			previous, _ := memberString(entry, "previous")
			at, _ := memberString(entry, "at")
			if line, err = signedJournalEntry(key, operatorJournal, ordinal, previous, at, w.resign(raw.(*vObject))); err != nil {
				t.Fatal(err)
			}
		}
		if err := journal.appendEntry(line); err != nil {
			t.Fatal(err)
		}
		files := map[string]any{}
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			files[filepath.ToSlash(rel)] = readFile(t, path)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		os.RemoveAll(tmp)
		if len(files) != len(source.Files) {
			t.Fatalf("the store after the re-read's entry: %v", files)
		}
		var vec map[string]any
		raw, err := os.ReadFile(corpusPath("v3", "stores", sourceName+".json"))
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&vec); err != nil {
			t.Fatal(err)
		}
		vec["name"], vec["note"], vec["files"] = w.name, w.note, files
		if w.resign != nil {
			expected := vec["expected"].(map[string]any)
			findings, _ := expected["findings"].([]any)
			expected["findings"] = append(findings, map[string]any{"journal": operatorJournal, "ordinal": 1, "status": "journal-entry-forged"})
			expected["ok"] = false
			var kept []any
			for _, o := range expected["observations"].([]any) {
				if o.(map[string]any)["journal"] != operatorJournal {
					kept = append(kept, o)
				}
			}
			expected["observations"] = kept
		}
		var buf bytes.Buffer
		encoder := json.NewEncoder(&buf)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(vec); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(corpusPath("v3", "stores", w.name+".json"), buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
