package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The projection vectors of corpus/v3/stores (ADR-0096 §7, §8):
// v3-cut-two-scopes with an operator journal, as the gateway's commands
// write it and signed by the corpus's TEST-SEED; its export by scope-a, as
// gateway export --scope writes it under a fixed salt and time; and that
// export changed, its statement signed again where the change needs it.
// The journals are four: three abandon-action-key entries, of scope-b,
// scope-a and scope-b; a removed-scope-seal entry of scope-a between two
// of scope-b; and an abandon-action-key entry of scope-b followed by
// gateway store remove-scope --scope scope-a's entry, its range holding
// the records that call appends, and that journal with gateway store
// release-scope --scope scope-a's entry after it. Both verifiers run them by
// TestStoreVectors and verify-ts's corpus test; this test writes them
// again where GATEWAY_WRITE_PROJECTION_VECTORS is 1, and refuses to write
// a vector whose journal findings and observations are not the ones its
// note names.
func TestProjectionVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_PROJECTION_VECTORS") != "1" {
		t.Skip("writes the corpus's projection vectors where GATEWAY_WRITE_PROJECTION_VECTORS is 1")
	}
	var source storeVector
	readJSON(t, corpusPath("v3", "stores", "v3-cut-two-scopes.json"), &source)
	key := corpusKey(t)
	saved := projectionSalt
	defer func() { projectionSalt = saved }()
	// journaled is v3-cut-two-scopes, materialized, with each call run on
	// it under a call of its own on the operator journal, as a command
	// holds the journal, and the store exported by scope-a under a fixed
	// salt and time into out.
	type call func(j *operatorJournalCall, root, registryPath string, walk *registryWalk) error
	journaled := func(calls ...call) (root, registryPath, out string) {
		tmp, root, registryPath, _, err := materializeVector(source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(tmp) })
		for _, c := range calls {
			walk, err := engineWalk([]byte(readFile(t, registryPath)), key.held())
			if err != nil {
				t.Fatal(err)
			}
			journal, err := beginOperatorJournal(root, registryPath, operatorJournalVersion, key, walk, fixedStamp("2026-08-01T00:00:01Z"))
			if err != nil || journal == nil {
				t.Fatalf("the journal: %v", err)
			}
			if err := c(journal, root, registryPath, walk); err != nil {
				t.Fatal(err)
			}
		}
		projectionSalt = bytes.NewReader(fixedSalt(0x5a))
		out = filepath.Join(tmp, "export")
		if _, err := writeExport(exportInputs{authority: source.Authority, keyID: key.keyID, publicKey: key.public, keyAlg: algEd25519,
			kind: newFsKind(fsLayout{store: root, registry: registryPath}), storeRoot: root, scope: "scope-a",
			signer: key, stamp: fixedStamp("2026-08-01T00:00:02Z")}, out); err != nil {
			t.Fatal(err)
		}
		return root, registryPath, out
	}
	// entries appends each body as one entry of the call
	entries := func(bodies ...*vObject) call {
		return func(j *operatorJournalCall, _, _ string, _ *registryWalk) error {
			for _, body := range bodies {
				line, err := j.entry(body)
				if err != nil {
					return err
				}
				if err := j.appendEntry(line); err != nil {
					return err
				}
				j.advance(line)
			}
			return nil
		}
	}
	abandonment := func(scope string, entry rune) *vObject {
		return abandonmentBody("operator-1", scope, actionAbandonment{entry: strings.Repeat(string(entry), 64), answerDigest: strings.Repeat("c", 64)})
	}
	projectionPath := journalsDir + "/" + projectionFile
	join := func(ls ...[]byte) string {
		var out []byte
		for _, l := range ls {
			out = append(append(out, l...), '\n')
		}
		return string(out)
	}
	type vectorOf struct {
		name, note  string
		files       map[string]string
		registry    string
		scope       bool
		require     bool
		journalSaid []string
		// cut, where set, is the --scope the vector is read with
		cut string
	}
	var vectors []vectorOf

	// the first journal: three abandon-action-key entries
	var bodies []*vObject
	for i, scope := range []string{"scope-b", "scope-a", "scope-b"} {
		bodies = append(bodies, abandonment(scope, rune('d'+i)))
	}
	root, registryPath, out := journaled(entries(bodies...))
	exported := storeFilesOf(t, filepath.Join(out, "store"))
	registry := readFile(t, filepath.Join(out, "registry"))
	data := []byte(exported[projectionPath])
	lines := projectionLines(data)
	if len(lines) != 4 {
		t.Fatalf("the projection: %q", lines)
	}
	items := lines[:3]
	with := func(projection string) map[string]string { return withProjection(exported, projectionPath, projection) }
	own, err := parseRecordJSON(items[1])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := own.(*vObject).get("body")
	body.(*vObject).set("registryFrom", vInt(int64(len(registry)+1)))
	pastTheRegistry := canon(own)
	body.(*vObject).set("registryFrom", vInt(int64(len(registry)-1)))
	beforeTheJournal := canon(own)
	whole := storeFilesOf(t, root)
	whole[projectionPath] = string(data)

	const base = "v3-cut-two-scopes with an operator journal of three abandon-action-key entries, of scope-b, scope-a and scope-b, signed by the corpus's TEST-SEED, exported by scope-a: "
	vectors = append(vectors, []vectorOf{
		{"v3-scope-export-projection-holds", base + "the export holds store/journals/operator.projection.jsonl, a hidden item for the first entry, the second restated as an own item, a hidden item for the third, and the statement signed by the key in force over them (ADR-0096 §2). Read with --scope-export and --require-journal operator: no finding, the projection met, and journal-projected naming the scope and its restated journalFrom.",
			with(string(data)), registry, true, true, []string{"journal-projected"}, ""},
		{"v3-scope-export-projection-truncated", "v3-scope-export-projection-holds with its statement cut away, the items alone: a projection ends in its statement, so it is journal-projection-forged.",
			with(join(items...)), registry, true, true, []string{"journal-projection-forged"}, ""},
		{"v3-scope-export-projection-reordered", "v3-scope-export-projection-holds with its first two items swapped: the statement's items digest does not hold, so it is journal-projection-forged.",
			with(join(items[1], items[0], items[2], lines[3])), registry, true, true, []string{"journal-projection-forged"}, ""},
		{"v3-scope-export-projection-adjacent-hidden", "v3-scope-export-projection-holds with its own item dropped and its statement signed again by the key in force over the two hidden items left: a gateway writes one hidden item for each run of other entries, so two side by side are journal-projection-forged.",
			with(string(resignedProjection(t, data, [][]byte{items[0], items[2]}, key, nil))), registry, true, true, []string{"journal-projection-forged"}, ""},
		{"v3-scope-export-projection-unreached-key", "v3-scope-export-projection-holds with its statement signed by a key the registry's walk does not reach: journal-projection-forged.",
			with(string(resignedProjection(t, data, items, otherKey(), nil))), registry, true, true, []string{"journal-projection-forged"}, ""},
		{"v3-scope-export-projection-other-scope", "v3-scope-export-projection-holds read with --scope scope-b: the statement names scope-a, so the projection is journal-projection-scope.",
			with(string(data)), registry, true, true, []string{"journal-projection-scope"}, "scope-b"},
		{"v3-scope-export-projection-statement-of-another-scope", "v3-scope-export-projection-holds with its statement naming scope-b, signed again by the key in force, read with no --scope: its own item names scope-a, so it is journal-projection-scope.",
			with(string(resignedProjection(t, data, items, key, func(st *vObject) { st.set("scope", vString("scope-b")) }))), registry, true, true, []string{"journal-projection-scope"}, ""},
		{"v3-scope-export-projection-older-cut", "v3-scope-export-projection-holds with its statement binding a registry of other bytes, as a projection of another cut would, signed again by the key in force: it is not the projection of this export's registry, so it is journal-projection-stale.",
			with(string(resignedProjection(t, data, items, key, func(st *vObject) { st.set("registry", fileNamed([]byte("{}\n"))) }))), registry, true, true, []string{"journal-projection-stale"}, ""},
		{"v3-scope-export-projection-mismatch", "v3-scope-export-projection-holds with its own item's registryFrom one past the export's registry, signed again by the key in force: journal-projection-mismatch.",
			with(string(resignedProjection(t, data, [][]byte{items[0], pastTheRegistry, items[2]}, key, nil))), registry, true, true, []string{"journal-projection-mismatch"}, ""},
		{"v3-scope-export-projection-offset-decreases", "v3-scope-export-projection-holds with its own item's registryFrom one before the statement's journalFrom.registryFrom, the export's whole registry, signed again by the key in force: an entry's offsets never decrease along the journal, so the item cannot follow the journal's first entry, and the projection is journal-projection-mismatch.",
			with(string(resignedProjection(t, data, [][]byte{items[0], beforeTheJournal, items[2]}, key, nil))), registry, true, true, []string{"journal-projection-mismatch"}, ""},
		{"v3-scope-export-projection-absent", "v3-scope-export-projection-holds without its projection, read with --scope-export and --require-journal operator: an export without the file reads as one before it, and the store holds nothing a journaled command writes (ADR-0056 §6), so there is no finding.",
			with(""), registry, true, true, nil, ""},
		{"v3-scope-export-projection-read-whole", "v3-scope-export-projection-holds read as a whole store, without --scope-export: the projection is judged where journals/ holds no operator journal, and holds, so the verdict observes journal-projected; it meets --require-journal operator only for an export by scope (ADR-0096 §5).",
			with(string(data)), registry, false, false, []string{"journal-projected"}, ""},
		{"v3-scope-export-projection-beside-journal", "The store the export was made from, its operator journal and the export's projection beside it, read as a whole store: a projection is read only where journals/ holds no operator journal, so it is journal-unknown, and the journal holds.",
			whole, readFile(t, registryPath), false, false, []string{"journal-from", "journal-unknown"}, ""},
	}...)

	// the second journal: a removed-scope-seal entry of scope-a, its body
	// as a gateway journals a seal of s1 made within the grace after a
	// re-read removed scope-a from its sources (ADR-0078 §4), between two
	// abandon-action-key entries of scope-b
	seal := newObject()
	seal.set("kind", vString(removedScopeSealKind))
	seal.set("session", vString("s1"))
	seal.set("scope", vString("scope-a"))
	seal.set("removedAt", vString("2026-08-01T00:00:00Z"))
	seal.set("graceSeconds", vInt(60))
	_, _, out = journaled(entries(abandonment("scope-b", 'd'), seal, abandonment("scope-b", 'f')))
	sealed := storeFilesOf(t, filepath.Join(out, "store"))
	if n := len(projectionLines([]byte(sealed[projectionPath]))); n != 4 {
		t.Fatalf("the projection of the seal: %d lines", n)
	}
	const sealBase = "v3-cut-two-scopes with an operator journal of an abandon-action-key entry of scope-b, a removed-scope-seal entry of scope-a, as a gateway journals a seal of s1 made within the grace after a re-read removed scope-a from its sources (ADR-0078 §4), and an abandon-action-key entry of scope-b, signed by the corpus's TEST-SEED, exported by scope-a: "
	vectors = append(vectors, vectorOf{"v3-scope-export-projection-removed-scope-seal", sealBase + "the export's projection holds a hidden item, the removed-scope-seal entry restated as an own item, a hidden item and the statement (ADR-0096 §1, §2). Read with --scope-export and --require-journal operator: no finding, the projection met, and journal-projected.",
		sealed, readFile(t, filepath.Join(out, "registry")), true, true, []string{"journal-projected"}, ""})

	// the third journal: an abandon-action-key entry of scope-b, then
	// gateway store remove-scope --scope scope-a as the command runs it,
	// under a call of its own
	removal := func(j *operatorJournalCall, root, registryPath string, walk *registryWalk) error {
		o := removeScopeOptions{store: root, registry: registryPath, authority: source.Authority, scope: "scope-a", by: "operator-1", journal: j}
		done, err := removeScopeFrom(root, source.Authority, key, walk, o, fixedStamp("2026-08-01T00:00:01Z"))
		if err == nil && len(done.refused) > 0 {
			err = fmt.Errorf("remove-scope refused: %v", done.refused)
		}
		return err
	}
	_, _, out = journaled(entries(abandonment("scope-b", 'd')), removal)
	removed := storeFilesOf(t, filepath.Join(out, "store"))
	removedRegistry := readFile(t, filepath.Join(out, "registry"))
	removedData := []byte(removed[projectionPath])
	removedLines := projectionLines(removedData)
	if len(removedLines) != 3 || !strings.Contains(removed[removalsFile], `"kind":"scope-removal"`) {
		t.Fatalf("the projection of the removal: %q, the removal file %q", removedLines, removed[removalsFile])
	}
	withRemoved := func(projection string) map[string]string { return withProjection(removed, projectionPath, projection) }
	ownRemoval, err := parseRecordJSON(removedLines[1])
	if err != nil {
		t.Fatal(err)
	}
	removalItem, _ := ownRemoval.(*vObject).get("body")
	removalItem.(*vObject).set("removalDigest", vString(journalDigest(nil)))
	otherRange := canon(ownRemoval)
	const removalBase = "v3-cut-two-scopes with an operator journal of an abandon-action-key entry of scope-b and the remove-scope entry gateway store remove-scope --scope scope-a makes, its range the removal file's records that call appends, s1's session-removal record and scope-a's scope-removal record, signed by the corpus's TEST-SEED, exported by scope-a: "
	const removalHolds = "v3-scope-export-projection-remove-scope-holds"
	vectors = append(vectors, []vectorOf{
		{removalHolds, removalBase + "the export's projection holds a hidden item, the remove-scope entry restated as an own item, its range restated over the export's removal file, and the statement (ADR-0096 §1, §2). Read with --scope-export and --require-journal operator: no finding, the projection met, and journal-projected beside s1's session-removed.",
			withRemoved(string(removedData)), removedRegistry, true, true, []string{"journal-projected"}, ""},
		{"v3-scope-export-projection-range-mismatch", removalHolds + " with its own remove-scope item's removalDigest the digest of no bytes, signed again by the key in force: the item's range of the removal file does not hold the bytes it names, so the projection is journal-projection-mismatch.",
			withRemoved(string(resignedProjection(t, removedData, [][]byte{removedLines[0], otherRange}, key, nil))), removedRegistry, true, true, []string{"journal-projection-mismatch"}, ""},
		{"v3-scope-export-projection-scope-removal-unheld", removalHolds + " with its own remove-scope item taken away, its statement signed again by the key in force over the hidden item left: scope-a's scope-removal record lies past journalFrom.removalFrom in no own remove-scope item's range, so the projection is journal-projection-mismatch.",
			withRemoved(string(resignedProjection(t, removedData, removedLines[:1], key, nil))), removedRegistry, true, true, []string{"journal-projection-mismatch"}, ""},
		{"v3-scope-export-projection-required-absent", removalHolds + " without its projection, read with --scope-export and --require-journal operator: the removal file holds records a journaled command writes (ADR-0056 §6), so the journal the reading requires is journal-missing.",
			withRemoved(""), removedRegistry, true, true, []string{"journal-missing"}, ""},
	}...)

	// the fourth journal: the third, and gateway store release-scope
	// --scope scope-a's entry after the removal's (ADR-0095 §8)
	_, _, out = journaled(entries(abandonment("scope-b", 'd')), removal, entries(releaseScopeBody("operator-1", "scope-a")))
	released := storeFilesOf(t, filepath.Join(out, "store"))
	if n := len(projectionLines([]byte(released[projectionPath]))); n != 4 {
		t.Fatalf("the projection of the release: %d lines", n)
	}
	vectors = append(vectors, vectorOf{"v3-scope-export-projection-release-scope", removalHolds + " with the release-scope entry gateway store release-scope --scope scope-a makes after the removal's: the export's projection holds a hidden item, the remove-scope entry and the release-scope entry restated as own items, and the statement (ADR-0096 §1, §2; ADR-0095 §8). Read with --scope-export and --require-journal operator: no finding, the projection met, and journal-projected beside s1's session-removed.",
		released, readFile(t, filepath.Join(out, "registry")), true, true, []string{"journal-projected"}, ""})

	for _, w := range vectors {
		vec := map[string]any{"name": w.name, "note": w.note, "authority": source.Authority, "files": w.files, "registry": w.registry}
		if w.cut != "" {
			vec["scope"] = w.cut
		}
		if w.scope {
			vec["scopeExport"] = true
		}
		var require []string
		if w.require {
			require = []string{operatorJournal}
			vec["requireJournal"] = require
		}
		vector := storeVector{Name: w.name, Authority: source.Authority, Files: w.files, Registry: w.registry, ScopeExport: w.scope, RequireJournal: require, Scope: w.cut}
		mroot, mstore, mregistry, _, err := materializeVector(vector)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := verifyReading(mstore, mregistry, source.Authority, "", nil, "", key.held(), false, false, w.cut, w.scope)
		os.RemoveAll(mroot)
		if err != nil {
			t.Fatalf("%s: %v", w.name, err)
		}
		rep.requireJournals(require)
		said := journalSaid(rep)
		for _, f := range rep.Findings {
			if f["status"] == "journal-unknown" {
				said = append(said, "journal-unknown")
			}
		}
		slices.Sort(said)
		if strings.Join(said, ",") != strings.Join(w.journalSaid, ",") {
			t.Fatalf("%s: the verdict says %v, the note %v", w.name, said, w.journalSaid)
		}
		text, err := rep.marshal()
		if err != nil {
			t.Fatal(err)
		}
		var expected map[string]any
		decoder := json.NewDecoder(bytes.NewReader(text))
		decoder.UseNumber()
		if err := decoder.Decode(&expected); err != nil {
			t.Fatal(err)
		}
		vec["expected"] = expected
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

// withProjection is files with the projection at path: removed where
// projection is "".
func withProjection(files map[string]string, path, projection string) map[string]string {
	out := map[string]string{}
	for p, text := range files {
		out[p] = text
	}
	if projection == "" {
		delete(out, path)
	} else {
		out[path] = projection
	}
	return out
}

// storeFilesOf is every regular file under dir, by its slash path, as text.
func storeFilesOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		files[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
