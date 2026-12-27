package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The projection vectors of corpus/v3/stores (ADR-0096 §7):
// v3-cut-two-scopes with an operator journal of three abandon-action-key
// entries, of scope-b, scope-a and scope-b, as gateway store
// abandon-action-key writes them, signed by the corpus's TEST-SEED; its
// export by scope-a, as gateway export --scope writes it under a fixed salt
// and time; and that export changed, its statement signed again where the
// change needs it. Both verifiers run them by TestStoreVectors and
// verify-ts's corpus test; this test writes them again where
// GATEWAY_WRITE_PROJECTION_VECTORS is 1, and refuses to write a vector
// whose journal findings and observations are not the ones its note names.
func TestProjectionVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_PROJECTION_VECTORS") != "1" {
		t.Skip("writes the corpus's projection vectors where GATEWAY_WRITE_PROJECTION_VECTORS is 1")
	}
	var source storeVector
	readJSON(t, corpusPath("v3", "stores", "v3-cut-two-scopes.json"), &source)
	tmp, root, registryPath, _, err := materializeVector(source)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	key := corpusKey(t)
	walk, err := engineWalk([]byte(readFile(t, registryPath)), key.held())
	if err != nil {
		t.Fatal(err)
	}
	journal, err := beginOperatorJournal(root, registryPath, operatorJournalVersion, key, walk, fixedStamp("2026-08-01T00:00:01Z"))
	if err != nil || journal == nil {
		t.Fatalf("the journal: %v", err)
	}
	for i, scope := range []string{"scope-b", "scope-a", "scope-b"} {
		a := actionAbandonment{entry: strings.Repeat(string(rune('d'+i)), 64), answerDigest: strings.Repeat("c", 64)}
		line, err := journal.entry(abandonmentBody("operator-1", scope, a))
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.appendEntry(line); err != nil {
			t.Fatal(err)
		}
		journal.advance(line)
	}
	saved := projectionSalt
	projectionSalt = bytes.NewReader(fixedSalt(0x5a))
	defer func() { projectionSalt = saved }()
	out := filepath.Join(tmp, "export")
	if _, err := writeExport(exportInputs{authority: source.Authority, keyID: key.keyID, publicKey: key.public, keyAlg: algEd25519,
		kind: newFsKind(fsLayout{store: root, registry: registryPath}), storeRoot: root, scope: "scope-a",
		signer: key, stamp: fixedStamp("2026-08-01T00:00:02Z")}, out); err != nil {
		t.Fatal(err)
	}
	exported := storeFilesOf(t, filepath.Join(out, "store"))
	registry := readFile(t, filepath.Join(out, "registry"))
	projectionPath := journalsDir + "/" + projectionFile
	data := []byte(exported[projectionPath])
	lines := projectionLines(data)
	if len(lines) != 4 {
		t.Fatalf("the projection: %q", lines)
	}
	items := lines[:3]
	join := func(ls ...[]byte) string {
		var out []byte
		for _, l := range ls {
			out = append(append(out, l...), '\n')
		}
		return string(out)
	}
	with := func(projection string) map[string]string {
		files := map[string]string{}
		for path, text := range exported {
			files[path] = text
		}
		if projection == "" {
			delete(files, projectionPath)
		} else {
			files[projectionPath] = projection
		}
		return files
	}
	own, err := parseRecordJSON(items[1])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := own.(*vObject).get("body")
	body.(*vObject).set("registryFrom", vInt(int64(len(registry)+1)))
	pastTheRegistry := canon(own)
	whole := storeFilesOf(t, root)
	whole[projectionPath] = string(data)

	const base = "v3-cut-two-scopes with an operator journal of three abandon-action-key entries, of scope-b, scope-a and scope-b, signed by the corpus's TEST-SEED, exported by scope-a: "
	for _, w := range []struct {
		name, note  string
		files       map[string]string
		registry    string
		scope       bool
		require     bool
		journalSaid []string
		// cut, where set, is the --scope the vector is read with
		cut string
	}{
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
		{"v3-scope-export-projection-absent", "v3-scope-export-projection-holds without its projection, read with --scope-export and --require-journal operator: an export without the file reads as one before it, and the store holds nothing a journaled command writes (ADR-0056 §6), so there is no finding.",
			with(""), registry, true, true, nil, ""},
		{"v3-scope-export-projection-read-whole", "v3-scope-export-projection-holds read as a whole store, without --scope-export: the projection is judged where journals/ holds no operator journal, and holds, so the verdict observes journal-projected; it meets --require-journal operator only for an export by scope (ADR-0096 §5).",
			with(string(data)), registry, false, false, []string{"journal-projected"}, ""},
		{"v3-scope-export-projection-beside-journal", "The store the export was made from, its operator journal and the export's projection beside it, read as a whole store: a projection is read only where journals/ holds no operator journal, so it is journal-unknown, and the journal holds.",
			whole, readFile(t, registryPath), false, false, []string{"journal-from", "journal-unknown"}, ""},
	} {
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
