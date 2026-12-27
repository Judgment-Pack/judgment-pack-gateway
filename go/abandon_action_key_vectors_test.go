package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The abandonment vectors of corpus/v3/stores (ADR-0097 §9):
// v3-journal-holds with three abandon-action-key entries after its one, as
// gateway store abandon-action-key and gateway abandon-action-key write
// them, signed by the corpus's TEST-SEED: one by an answer's digest, one by
// an attempt with its claim's holder and time written, and one by an
// attempt alone; and the last of them changed, signed again by the key in
// force, to name no state, two states, a holder with no time written, or an
// attempt past the last. Both verifiers run them by TestStoreVectors and
// verify-ts's corpus test; this test writes them again where
// GATEWAY_WRITE_ABANDONMENT_VECTORS is 1.
func TestAbandonmentVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_ABANDONMENT_VECTORS") != "1" {
		t.Skip("writes the corpus's abandonment vectors where GATEWAY_WRITE_ABANDONMENT_VECTORS is 1")
	}
	var source storeVector
	readJSON(t, corpusPath("v3", "stores", "v3-journal-holds.json"), &source)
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
	journal, err := beginOperatorJournal(root, registryPath, operatorJournalVersion, key, walk, fixedStamp("2026-08-01T00:00:01Z"))
	if err != nil || journal == nil {
		t.Fatalf("the journal: %v", err)
	}
	entry := strings.Repeat("e", 64)
	for _, a := range []actionAbandonment{
		{entry: entry, answerDigest: strings.Repeat("c", 64)},
		{entry: entry, begun: actionBegun{n: 2, holder: "instance-" + strings.Repeat("d", 32), written: 1785542400000000}},
		{entry: strings.Repeat("f", 64), begun: actionBegun{n: 1}},
	} {
		line, err := journal.entry(abandonmentBody("operator-1", "corpus-a", a))
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.appendEntry(line); err != nil {
			t.Fatal(err)
		}
		journal.advance(line)
	}
	operator := readFile(t, filepath.Join(root, journalsDir, operatorJournal+".jsonl"))
	lines, _ := journalLines([]byte(operator))
	if len(lines) != 4 {
		t.Fatalf("%d operator entries", len(lines))
	}
	v, err := parseRecordJSON(lines[3])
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
		out := map[string]any{}
		for path, data := range files {
			out[path] = data
		}
		var kept []byte
		for _, l := range lines[:3] {
			kept = append(append(kept, l...), '\n')
		}
		out["journals/"+operatorJournal+".jsonl"] = string(kept) + string(line)
		return out
	}
	holder := vString("instance-" + strings.Repeat("d", 32))

	for _, w := range []struct {
		name, note string
		files      map[string]any
		forged     bool
	}{
		{"v3-journal-abandon-action-key", "v3-journal-holds with three abandon-action-key entries after its one, as gateway store abandon-action-key and gateway abandon-action-key write them, each of by, scope and entry beside one state: an answer's digest (answerDigest), an attempt with its claim's holder and time written (attempt, holder, written), and an attempt alone (ADR-0097 §9; ADR-0056 §4, amended): no finding, and journal-from.",
			files, false},
		{"v3-journal-abandon-action-key-no-state", "v3-journal-abandon-action-key with attempt dropped from the last entry, signed again by the key in force: an abandonment names exactly one state, an answer's digest or an attempt, so the entry does not load: journal-entry-forged at ordinal 3.",
			resigned("attempt", nil), true},
		{"v3-journal-abandon-action-key-two-states", "v3-journal-abandon-action-key with an answerDigest added to the last entry beside its attempt, signed again by the key in force: an abandonment names exactly one state, so the entry does not load: journal-entry-forged at ordinal 3.",
			resigned("", map[string]value{"answerDigest": vString(strings.Repeat("c", 64))}), true},
		{"v3-journal-abandon-action-key-holder-alone", "v3-journal-abandon-action-key with a holder added to the last entry and no time written, signed again by the key in force: a claim's holder and time written are both present or neither, so the entry does not load: journal-entry-forged at ordinal 3.",
			resigned("", map[string]value{"holder": holder}), true},
		{"v3-journal-abandon-action-key-attempt-past-the-last", "v3-journal-abandon-action-key with the last entry's attempt 17, signed again by the key in force: a key's dispatch takes at most 16 attempts, so the entry does not load: journal-entry-forged at ordinal 3.",
			resigned("", map[string]value{"attempt": vInt(17)}), true},
	} {
		var vec map[string]any
		raw, err := os.ReadFile(corpusPath("v3", "stores", "v3-journal-holds.json"))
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
			expected["findings"] = append(findings, map[string]any{"journal": operatorJournal, "ordinal": 3, "status": "journal-entry-forged"})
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
