package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The release vectors of corpus/v3/stores (ADR-0095 §8):
// v3-journal-remove-scope-refusal-journal with a release-scope entry of
// corpus-a after its remove-scope entry, as gateway store release-scope
// writes it, signed by the corpus's TEST-SEED; and that entry changed,
// signed again by the key in force, to name no scope, to carry a member of
// another kind, or to name a scope that is not an identifier; or changed
// after signing. Both verifiers run them by TestStoreVectors and
// verify-ts's corpus test; this test writes them again where
// GATEWAY_WRITE_RELEASE_VECTORS is 1.
func TestReleaseVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_RELEASE_VECTORS") != "1" {
		t.Skip("writes the corpus's release vectors where GATEWAY_WRITE_RELEASE_VECTORS is 1")
	}
	const base = "v3-journal-remove-scope-refusal-journal"
	var source storeVector
	readJSON(t, corpusPath("v3", "stores", base+".json"), &source)
	tmp, root, registryPath, _, err := materializeVector(source)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	key := newSigningKey(newSeedSigner(corpusSeed(t)))
	walk, err := engineWalk([]byte(readFile(t, registryPath)), key.held())
	if err != nil {
		t.Fatal(err)
	}
	journal, err := beginOperatorJournal(root, registryPath, operatorJournalVersion, key, walk, fixedStamp("2026-09-12T00:00:04Z"))
	if err != nil || journal == nil {
		t.Fatalf("the journal: %v", err)
	}
	line, err := journal.entry(releaseScopeBody("operator-1", "corpus-a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.appendEntry(line); err != nil {
		t.Fatal(err)
	}
	operator := readFile(t, filepath.Join(root, journalsDir, operatorJournal+".jsonl"))
	lines, _ := journalLines([]byte(operator))
	if len(lines) != 3 {
		t.Fatalf("%d operator entries", len(lines))
	}
	v, err := parseRecordJSON(lines[2])
	if err != nil {
		t.Fatal(err)
	}
	last := v.(*vObject)
	raw, _ := last.get("body")
	body := raw.(*vObject)
	ordinal, _ := recordCount(last, "ordinal")
	previous, _ := memberString(last, "previous")
	at, _ := memberString(last, "at")
	files := map[string]any{}
	for path, data := range source.Files {
		files[path] = data
	}
	files["journals/"+operatorJournal+".jsonl"] = operator
	withLast := func(entry []byte) map[string]any {
		out := map[string]any{}
		for path, data := range files {
			out[path] = data
		}
		var kept []byte
		for _, l := range lines[:2] {
			kept = append(append(kept, l...), '\n')
		}
		out["journals/"+operatorJournal+".jsonl"] = string(kept) + strings.TrimSuffix(string(entry), "\n") + "\n"
		return out
	}
	// resigned is the files with the last entry's body changed, signed again
	resigned := func(drop string, add map[string]value) map[string]any {
		changed := newObject()
		for _, member := range body.names {
			if member != drop {
				m, _ := body.get(member)
				changed.set(member, m)
			}
		}
		for member, v := range add {
			changed.set(member, v)
		}
		line, err := signedJournalEntry(key, operatorJournal, ordinal, previous, at, changed)
		if err != nil {
			t.Fatal(err)
		}
		return withLast(line)
	}
	// changed is the last entry with its label changed after signing
	changed := withLast(bytes.Replace(lines[2], []byte(`"by":"operator-1"`), []byte(`"by":"operator-2"`), 1))

	for _, w := range []struct {
		name, note string
		files      map[string]any
		forged     bool
	}{
		{"v3-journal-release-scope", base + " with a release-scope entry of corpus-a after its remove-scope entry, as gateway store release-scope writes it, naming by and scope (ADR-0095 §8; ADR-0056 §4, amended): no finding, and journal-from.",
			files, false},
		{"v3-journal-release-scope-no-scope", "v3-journal-release-scope with scope dropped from the last entry, signed again by the key in force: a release names the scope identifier it frees, so the entry does not load: journal-entry-forged at ordinal 2.",
			resigned("scope", nil), true},
		{"v3-journal-release-scope-member-of-another-kind", "v3-journal-release-scope with an abandonment's entry member added to the last entry, signed again by the key in force: a release carries by and scope alone, so the entry does not load: journal-entry-forged at ordinal 2.",
			resigned("", map[string]value{"entry": vString(strings.Repeat("e", 64))}), true},
		{"v3-journal-release-scope-scope-not-an-identifier", "v3-journal-release-scope with the last entry's scope holding a tab, signed again by the key in force: a release's scope is a scope identifier, so the entry does not load: journal-entry-forged at ordinal 2.",
			resigned("", map[string]value{"scope": vString("corpus\ta")}), true},
		{"v3-journal-release-scope-changed-after-signing", "v3-journal-release-scope with the last entry's by changed after it was signed: its signature does not hold, so the entry does not load: journal-entry-forged at ordinal 2.",
			changed, true},
	} {
		var vec map[string]any
		raw, err := os.ReadFile(corpusPath("v3", "stores", base+".json"))
		if err != nil {
			t.Fatal(err)
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&vec); err != nil {
			t.Fatal(err)
		}
		vec["name"], vec["note"], vec["files"] = w.name, w.note, w.files
		expected := vec["expected"].(map[string]any)
		if w.forged {
			findings, _ := expected["findings"].([]any)
			expected["findings"] = append(findings, map[string]any{"journal": operatorJournal, "ordinal": 2, "status": "journal-entry-forged"})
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
