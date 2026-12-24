package main

// Runs the frozen corpus against this implementation. The corpus is the
// arbiter -- these are not tests of the Go code's own opinions.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

func corpusPath(parts ...string) string {
	return filepath.Join(append([]string{"..", "corpus"}, parts...)...)
}

func TestEd25519Vectors(t *testing.T) {
	var doc struct {
		Vectors []struct {
			Seed      string `json:"seed"`
			Message   string `json:"message"`
			PublicKey string `json:"publicKey"`
			Signature string `json:"signature"`
		} `json:"vectors"`
	}
	readJSON(t, corpusPath("ed25519-vectors.json"), &doc)
	for i, v := range doc.Vectors {
		seed := mustHex(t, v.Seed)
		msg := mustHex(t, v.Message)
		priv := ed25519.NewKeyFromSeed(seed)
		pub := []byte(priv.Public().(ed25519.PublicKey))
		if got := hex.EncodeToString(pub); got != v.PublicKey {
			t.Errorf("vector %d: public key %s, want %s", i, got, v.PublicKey)
		}
		if got := hex.EncodeToString(ed25519.Sign(priv, msg)); got != v.Signature {
			t.Errorf("vector %d: signature %s, want %s", i, got, v.Signature)
		}
		if !ed25519.Verify(pub, msg, mustHex(t, v.Signature)) {
			t.Errorf("vector %d: signature did not verify", i)
		}
	}
	t.Logf("%d/%d ed25519 vectors", len(doc.Vectors), len(doc.Vectors))
}

func TestCanonVectors(t *testing.T) {
	var doc struct {
		Vectors []struct {
			Note        string `json:"note"`
			InputJSON   string `json:"inputJson"`
			ExpectedHex string `json:"expectedHex"`
			Reject      bool   `json:"reject"`
		} `json:"vectors"`
	}
	readJSON(t, corpusPath("canon.json"), &doc)
	passed := 0
	for _, v := range doc.Vectors {
		got, err := canonText([]byte(v.InputJSON))
		switch {
		case v.Reject && err == nil:
			t.Errorf("%s: accepted %s -> %q, want refusal", v.Note, v.InputJSON, got)
		case v.Reject:
			passed++
		case err != nil:
			t.Errorf("%s: refused %s: %v", v.Note, v.InputJSON, err)
		case hex.EncodeToString(got) != v.ExpectedHex:
			t.Errorf("%s: %s\n got %s (%q)\nwant %s", v.Note, v.InputJSON,
				hex.EncodeToString(got), got, v.ExpectedHex)
		default:
			passed++
		}
	}
	t.Logf("%d/%d canon vectors", passed, len(doc.Vectors))
}

func TestStoreVectors(t *testing.T) {
	publicKey := mustHex(t, strings.TrimSpace(readFile(t, corpusPath("TEST-PUBLIC-KEY"))))
	names, err := storeVectorPaths(corpusPath())
	if err != nil {
		t.Fatal(err)
	}
	passed := 0
	for _, name := range names {
		// One materializer, shared with `gateway conform`. This test used to
		// carry its own copy, and the two silently disagreed the moment the
		// vector schema grew a field only one of them knew about.
		var vec storeVector
		readJSON(t, name, &vec)

		tmp, root, registryPath, decisionRecords, err := materializeVector(vec)
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(tmp)

		var p256 heldKey
		pin, err := vectorPin(corpusPath(), vec, publicKey, &p256)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := verifierByReading(vec.OrdinarySealsOnly, vec.Scope, vec.ScopeExport, previousOf(vec, tmp))(root, registryPath, vec.Authority, decisionRecords, suppliedOf(vec, tmp), pin)
		if err != nil {
			t.Errorf("%s: no verdict: %v", vec.Name, err)
			continue
		}
		rep.requireJournals(vec.RequireJournal)
		ok := true
		if rep.OK != vec.Expected.OK {
			t.Errorf("%s: ok=%v, want %v", vec.Name, rep.OK, vec.Expected.OK)
			ok = false
		}
		got := normalizeFindings(t, rep.Findings)
		want := normalizeFindingMaps(vec.Expected.Findings)
		if !equalMultiset(got, want) {
			t.Errorf("%s: findings\n got %v\nwant %v", vec.Name, got, want)
			ok = false
		}
		// A verdict by scope's cut, whole; one of the whole store gives none.
		var cut map[string]any
		if rep.Cut != nil {
			encoded, _ := json.Marshal(rep.Cut)
			_ = json.Unmarshal(encoded, &cut)
		}
		if want, have := rotationsText(vec.Expected.Cut), rotationsText(cut); want != have {
			t.Errorf("%s: cut\n got %s\nwant %s", vec.Name, have, want)
			ok = false
		}
		// What a verdict read as an export by scope says of the operator
		// journal, whole; one read without the option gives none.
		var scopeExport map[string]any
		if rep.ScopeExport != nil {
			encoded, _ := json.Marshal(rep.ScopeExport)
			_ = json.Unmarshal(encoded, &scopeExport)
		}
		if want, have := rotationsText(vec.Expected.ScopeExport), rotationsText(scopeExport); want != have {
			t.Errorf("%s: scopeExport\n got %s\nwant %s", vec.Name, have, want)
			ok = false
		}
		// The observations, as a multiset, where the vector states them
		// (SPEC.md §7); a vector without the member is not compared on them.
		if stated, compared, err := vec.expectedObservations(); err != nil {
			t.Errorf("%s: %v", vec.Name, err)
			ok = false
		} else if compared {
			if got, want := normalizeFindings(t, rep.Observations), normalizeFindingMaps(stated); !equalMultiset(got, want) {
				t.Errorf("%s: observations\n got %v\nwant %v", vec.Name, got, want)
				ok = false
			}
		}
		if ok {
			passed++
		}
	}
	t.Logf("%d/%d store vectors", passed, len(names))
}

// Observations a vector states are compared as a multiset (SPEC.md §7):
// the same observations in another order agree, one given twice or one
// missing does not, a report that leaves the member out reports none, and a
// member that is no array of objects agrees with nothing.
func TestObservationsAreComparedAsAMultiset(t *testing.T) {
	observed := func(session string, index int, name string) map[string]any {
		return map[string]any{"sessionId": session, "callIndex": float64(index), "observation": name}
	}
	stated := []map[string]any{observed("s1", 2, "sealed-after-interruption"), observed("s2", 0, "session-open")}
	for _, c := range []struct {
		what     string
		produced string
		agree    bool
	}{
		{"the same, in order", `[{"sessionId":"s1","callIndex":2,"observation":"sealed-after-interruption"},{"sessionId":"s2","callIndex":0,"observation":"session-open"}]`, true},
		{"the same, in another order and spelling", `[{"observation":"session-open","callIndex":0,"sessionId":"s2"},{"callIndex":2,"sessionId":"s1","observation":"sealed-after-interruption"}]`, true},
		{"one given twice", `[{"sessionId":"s1","callIndex":2,"observation":"sealed-after-interruption"},{"sessionId":"s2","callIndex":0,"observation":"session-open"},{"sessionId":"s2","callIndex":0,"observation":"session-open"}]`, false},
		{"one missing", `[{"sessionId":"s2","callIndex":0,"observation":"session-open"}]`, false},
		{"one on another receipt", `[{"sessionId":"s1","callIndex":1,"observation":"sealed-after-interruption"},{"sessionId":"s2","callIndex":0,"observation":"session-open"}]`, false},
		{"one with a member more", `[{"sessionId":"s1","callIndex":2,"observation":"sealed-after-interruption","more":true},{"sessionId":"s2","callIndex":0,"observation":"session-open"}]`, false},
		{"none", `[]`, false},
		{"no array", `{"sessionId":"s1"}`, false},
	} {
		if agree := observationsDisagree(stated, json.RawMessage(c.produced)) == ""; agree != c.agree {
			t.Errorf("%s: agree=%v, want %v", c.what, agree, c.agree)
		}
	}
	if disagreement := observationsDisagree([]map[string]any{}, nil); disagreement != "" {
		t.Errorf("none stated, the member left out: %s", disagreement)
	}
	if disagreement := observationsDisagree([]map[string]any{}, json.RawMessage(`[]`)); disagreement != "" {
		t.Errorf("none stated, none reported: %s", disagreement)
	}
	if disagreement := observationsDisagree(stated, nil); disagreement == "" {
		t.Error("two stated, the member left out: agreed")
	}
}

// A vector's expected observations are stated or not, and stated as an
// array of objects or not at all: the member absent is no comparison, [] is
// a comparison expecting none, and null, an element given as null, or a
// member that is no array of objects refuses the run, where the member read
// as absent would compare nothing and the element read as an object would
// be one no vector wrote.
func TestExpectedObservationsAreStatedOrNot(t *testing.T) {
	read := func(expected string) (storeVector, error) {
		var vector storeVector
		err := decodeVectorFile([]byte(`{"name": "x", "expected": `+expected+`}`), &vector, true)
		return vector, err
	}
	for _, c := range []struct {
		expected string
		stated   bool
		count    int
		refused  bool
	}{
		{`{"ok": true, "findings": []}`, false, 0, false},
		{`{"ok": true, "findings": [], "observations": []}`, true, 0, false},
		{`{"ok": true, "findings": [], "observations": [{"sessionId": "s1", "callIndex": 0, "observation": "session-open"}]}`, true, 1, false},
		{`{"ok": true, "findings": [], "observations": null}`, false, 0, true},
		{`{"ok": true, "findings": [], "observations": {}}`, false, 0, true},
		{`{"ok": true, "findings": [], "observations": ["session-open"]}`, false, 0, true},
		{`{"ok": true, "findings": [], "observations": [null]}`, false, 0, true},
		{`{"ok": true, "findings": [], "observations": [{"sessionId": "s1", "callIndex": 0, "observation": "session-open"}, null]}`, false, 0, true},
	} {
		vector, err := read(c.expected)
		if err != nil {
			t.Fatalf("%s: %v", c.expected, err)
		}
		observations, stated, err := vector.expectedObservations()
		if (err != nil) != c.refused || stated != c.stated || len(observations) != c.count {
			t.Errorf("%s: stated=%v, %d, %v; want stated=%v, %d, refused=%v", c.expected, stated, len(observations), err, c.stated, c.count, c.refused)
		}
		if c.refused && (err == nil || err.Error() != "expected observations are not an array of objects") {
			t.Errorf("%s: refused with %v", c.expected, err)
		}
	}
	// and the runner refuses such a vector rather than compare nothing
	for _, given := range []struct {
		name  string
		value any
	}{{"null", nil}, {"[null]", []any{nil}}} {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(corpusPath())); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "stores", "observations-interruption-seal.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		expected, _ := doc["expected"].(map[string]any)
		if _, there := expected["observations"]; !there {
			t.Fatal("the vector states no observations")
		}
		expected["observations"] = given.value
		edited, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, edited, 0o600); err != nil {
			t.Fatal(err)
		}
		want := path + ": expected observations are not an array of objects"
		if _, _, err := runStoreVectors(dir, inProcess{}); err == nil || err.Error() != want {
			t.Errorf("expected observations given as %s: the run was not refused with %q: %v", given.name, want, err)
		}
	}
}

// TestWitnessVectors holds this reader to every witness vector, through the
// files the process contract hands an implementation (SPEC.md §8).
func TestWitnessVectors(t *testing.T) {
	failures, count, err := runWitnessVectors(corpusPath(), inProcess{})
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range failures {
		t.Error(failure)
	}
	t.Logf("%d/%d witness vectors", count-len(failures), count)
}

// The corpus holds nothing the runner does not read: an entry of another
// name, a file in place of a directory of vectors, and a vector of a family
// the runner does not know each refuse the run.
func TestTheCorpusHoldsNothingUnread(t *testing.T) {
	if err := corpusEntries(corpusPath()); err != nil {
		t.Fatalf("the corpus: %v", err)
	}
	copyCorpus := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(corpusPath())); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for _, c := range []struct {
		what string
		make func(dir string) error
	}{
		{"a family of vectors with no reader", func(dir string) error {
			return os.Mkdir(filepath.Join(dir, "v4"), 0o755)
		}},
		{"a file beside the witness vectors", func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "witness", "notes.txt"), nil, 0o600)
		}},
		{"a directory under the version 3 vectors", func(dir string) error {
			return os.Mkdir(filepath.Join(dir, "v3", "receipts"), 0o755)
		}},
		{"a directory among the store vectors", func(dir string) error {
			return os.Mkdir(filepath.Join(dir, "v3", "stores", "more"), 0o755)
		}},
		{"a file beside the witness recovery vectors", func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "witness-recovery", "generator.go"), nil, 0o600)
		}},
	} {
		dir := copyCorpus(t)
		if err := c.make(dir); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCorpus(dir, inProcess{}); err == nil {
			t.Errorf("%s: the run was not refused", c.what)
		}
	}
	dir := copyCorpus(t)
	vector := filepath.Join(dir, "witness", "valid-one-statement.json")
	raw, err := os.ReadFile(vector)
	if err != nil {
		t.Fatal(err)
	}
	for what, edit := range map[string][2]string{
		"a family no reader knows":                      {`"family": "valid"`, `"family": "continuation"`},
		"a member no reader knows":                      {`"family": "valid",`, `"family": "valid", "resume": "",`},
		"a name that is not its own":                    {`"name": "valid-one-statement"`, `"name": "valid-two-statements"`},
		"an expected member no runner compares":         {`"expected": {`, `"expected": {"unread-claim": true,`},
		"a latest-checkpoint member no runner compares": {`"latestCheckpoint": {`, `"latestCheckpoint": {"unread-claim": true,`},
		"an expected answer missing a member":           {`"retired": false`, `"retiredd": false`},
	} {
		if err := os.WriteFile(vector, bytes.Replace(raw, []byte(edit[0]), []byte(edit[1]), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCorpus(dir, inProcess{}); err == nil {
			t.Errorf("%s: the run was not refused", what)
		}
	}
	// A store vector, of either directory, holds no member the runner does
	// not read: at the top, an input no run is given, and in expected, an
	// answer no runner compares.
	if err := os.WriteFile(vector, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ what, rel, from, to string }{
		{"a store vector's member no runner reads", "stores/valid-sealed.json", `"authority": `, `"options": {}, "authority": `},
		{"a store vector's expected member no runner compares", "stores/valid-sealed.json", `"expected": {`, `"expected": {"unread-claim": true,`},
		{"a version 3 store vector's member no runner reads", "v3/stores/v3-action-valid.json", `"authority": `, `"decisionRecord": {}, "authority": `},
		{"a version 3 store vector's expected member no runner compares", "v3/stores/v3-action-valid.json", `"expected": {`, `"expected": {"witness": [],`},
	} {
		path := filepath.Join(dir, filepath.FromSlash(c.rel))
		original, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(original, []byte(c.from)) {
			t.Fatalf("%s: %v, or no %q", c.what, err, c.from)
		}
		if err := os.WriteFile(path, bytes.Replace(original, []byte(c.from), []byte(c.to), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCorpus(dir, inProcess{}); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s: the run was not refused: %v", c.what, err)
		}
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A vector's members are read by their exact names (SPEC.md §7), as a
// verdict's are: a member under another case is a member no reader reads.
// In a vector of a family read strictly, stores of both versions, witness
// and witness recovery, it refuses the run as any other such member does,
// where encoding/json, matching names ignoring case, would read it as the
// member it folds to, the last one given winning; at the top, in expected,
// in a file's parts and in a recovery step, and so does a member whose
// value is no object where the runner reads one. canon.json's vectors,
// which may carry members no runner reads, pass it over: a vector read by
// the names it gives exactly agrees.
func TestAVectorsMembersAreItsNamesExactly(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(corpusPath())); err != nil {
		t.Fatal(err)
	}
	// answering is quick to agree or disagree with every vector: what is
	// pinned here is what the runner reads, not what any verifier answers
	quick := answering{verdict: `{"ok":true,"findings":[]}`, answer: `{"refused":"x"}`}
	edit := func(t *testing.T, rel, from, to string) func() {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(rel))
		original, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(original, []byte(from)) {
			t.Fatalf("%s: %v, or no %q", rel, err, from)
		}
		if err := os.WriteFile(path, bytes.Replace(original, []byte(from), []byte(to), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		what, rel, from, to string
		// refused is what the run is refused with, after the vector's path
		refused string
	}{
		{"a store vector's member", "stores/valid-sealed.json", `"authority": `, `"Authority": `, `json: unknown field "Authority"`},
		{"a store vector's option", "stores/valid-sealed.json", `"authority": `, `"OrdinarySealsOnly": true, "authority": `, `json: unknown field "OrdinarySealsOnly"`},
		{"a store vector's expected member beside itself", "stores/valid-sealed.json", `"ok": true,`, `"ok": true, "OK": false,`, `json: unknown field "OK"`},
		{"a version 3 store vector's member", "v3/stores/v3-action-valid.json", `"decisionRecords": {`, `"DecisionRecords": {`, `json: unknown field "DecisionRecords"`},
		{"a witness vector's member", "witness/valid-one-statement.json", `"trail": `, `"Trail": `, `json: unknown field "Trail"`},
		{"a witness file's part's member", "witness/bound-statements-at-limit.json", `"times": `, `"Times": `, `json: unknown field "Times"`},
		{"a witness vector's expected member beside itself", "witness/valid-one-statement.json", `"reading": `, `"Reading": "", "reading": `, `expected: a member "Reading" no runner compares`},
		{"a recovery vector's member", "witness-recovery/mark-a-whole-unmarked-last-statement.json", `"clock": `, `"Clock": `, `json: unknown field "Clock"`},
		{"a recovery step's action", "witness-recovery/mark-a-whole-unmarked-last-statement.json", `"open": {`, `"Open": {`, `json: unknown field "Open"`},
		{"a recovery step's expected member", "witness-recovery/mark-a-whole-unmarked-last-statement.json", `"outcome": "start"`, `"Outcome": "start"`, `json: unknown field "Outcome"`},
	} {
		restore := edit(t, c.rel, c.from, c.to)
		_, _, err := runCorpus(dir, quick)
		if want := filepath.Join(dir, filepath.FromSlash(c.rel)) + ": " + c.refused; err == nil || err.Error() != want {
			t.Errorf("%s: %v\nwant %s", c.what, err, want)
		}
		restore()
	}
	// A member whose value is no object where the runner reads one refuses
	// the run too: a store vector's expected given as an array, as its
	// last member.
	sealed := filepath.Join(dir, "stores", "valid-sealed.json")
	original, err := os.ReadFile(sealed)
	if err != nil {
		t.Fatal(err)
	}
	at := bytes.LastIndex(original, []byte(`"expected": {`))
	if at < 0 {
		t.Fatal("valid-sealed.json gives no expected")
	}
	if err := os.WriteFile(sealed, append(original[:at:at], "\"expected\": []\n}\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = runCorpus(dir, quick)
	if want := sealed + ": json: cannot unmarshal array into Go struct field storeVector.expected of type struct {"; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("a store vector's expected given as an array: %v\nwant %s...", err, want)
	}
	if err := os.WriteFile(sealed, original, 0o600); err != nil {
		t.Fatal(err)
	}
	// canon.json: each of a vector's members under another case, beside the
	// member, giving what would disagree were it read
	canonFailures := func() []string {
		failures, _, err := runCorpus(dir, quick)
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(failures, func(f string) bool { return !strings.HasPrefix(f, "canon ") })
	}
	for what, to := range map[string]string{
		"inputJson":   `"inputJson": "{}", "InputJson": "[]",`,
		"expectedHex": `"inputJson": "{}", "EXPECTEDHEX": "5b5d",`,
		"reject":      `"inputJson": "{}", "Reject": true,`,
	} {
		restore := edit(t, "canon.json", `"inputJson": "{}",`, to)
		if failures := canonFailures(); len(failures) != 0 {
			t.Errorf("canon.json, %s under another case: %q", what, failures)
		}
		restore()
	}
	// and read under its own name, the same edit disagrees: the run reads
	// the vector edited
	restore := edit(t, "canon.json", `"inputJson": "{}",`, `"inputJson": "[]",`)
	if failures := canonFailures(); len(failures) != 1 || !strings.HasPrefix(failures[0], "canon []: expected ") {
		t.Errorf("canon.json, a vector edited: %q", failures)
	}
	restore()
}

// TestWitnessRecoveryVectors holds this implementation's witness to every
// recovery vector (corpus/witness-recovery/; ADR-0013 §4), and holds the
// runner to refusing a vector it cannot read and to running none for
// another implementation.
func TestWitnessRecoveryVectors(t *testing.T) {
	failures, count, err := runRecoveryVectors(corpusPath(), witnessFilesKept)
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range failures {
		t.Error(failure)
	}
	t.Logf("%d/%d witness recovery vectors", count-len(failures), count)

	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(corpusPath())); err != nil {
		t.Fatal(err)
	}
	vector := filepath.Join(dir, "witness-recovery", "refused-a-stale-backup-behind-the-marks.json")
	raw, err := os.ReadFile(vector)
	if err != nil {
		t.Fatal(err)
	}
	wrong := bytes.Replace(raw, []byte(`"outcome": "refused"`), []byte(`"outcome": "start"`), 1)
	if err := os.WriteFile(vector, wrong, 0o600); err != nil {
		t.Fatal(err)
	}
	if failures, _, err := runRecoveryVectors(dir, false); err != nil || len(failures) != 0 {
		t.Errorf("read for another implementation, a vector was run: %v, %d failures", err, len(failures))
	}
	if failures, _, err := runRecoveryVectors(dir, witnessFilesKept); err != nil || len(failures) != map[bool]int{true: 1, false: 0}[witnessFilesKept] {
		t.Errorf("a vector expecting a start where the rules refuse: %v, %d failures", err, len(failures))
	}
	for what, edit := range map[string][2]string{
		"a family no reader knows":         {`"family": "refused"`, `"family": "rollback"`},
		"a member no reader knows":         {`"family": "refused",`, `"family": "refused", "seed": "",`},
		"a name that is not its own":       {`"name": "refused-a-stale-backup-behind-the-marks"`, `"name": "refused-a-stale-backup"`},
		"a file no runner compares":        {`"files": {`, `"files": {"journal": "",`},
		"a step of two actions":            {`"open": {`, `"replace": {}, "open": {`},
		"an expected outcome with nothing": {`"findings": [`, `"findingz": [`},
		"a registration of no kind":        {`"registration": "operator"`, `"registration": "anyone"`},
	} {
		if err := os.WriteFile(vector, bytes.Replace(raw, []byte(edit[0]), []byte(edit[1]), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCorpus(dir, inProcess{}); err == nil {
			t.Errorf("%s: the run was not refused", what)
		}
	}
	if err := os.WriteFile(vector, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// a fault a vector declares and its run never reaches -- a publish
	// fault on a repair, which publishes nothing -- makes it disagree
	unfired := filepath.Join(dir, "witness-recovery", "mark-a-whole-unmarked-last-statement.json")
	unfiredRaw, err := os.ReadFile(unfired)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unfired, bytes.Replace(unfiredRaw, []byte(`"repair": {`), []byte(`"fault": {"step": "publish", "leaves": "whole"}, "repair": {`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if witnessFilesKept {
		if failures, _, err := runRecoveryVectors(dir, true); err != nil || len(failures) != 1 || !strings.Contains(failures[0], "never reached") {
			t.Errorf("a fault never reached: %v, %d failures", err, len(failures))
		}
	}
	if err := os.WriteFile(unfired, unfiredRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	// a statement the test key did not sign refuses the vector before it runs
	writer := filepath.Join(dir, "witness-recovery", "writer-a-sync-failure-stops-another-trail.json")
	raw, err = os.ReadFile(writer)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(writer, bytes.Replace(raw, []byte(`"statements": [
    "{\"checkpoint\":{\"checkpointVersion\":\"1\",\"recordDigest\":\"sha256:`), []byte(`"statements": [
    "{\"checkpoint\":{\"checkpointVersion\":\"1\",\"recordDigest\":\"sha256:0`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runRecoveryVectors(dir, false); err == nil || !strings.Contains(err.Error(), "no statement the test key signed") {
		t.Errorf("a statement no key signed: %v", err)
	}
}

// Every file of every corpus family is exactly one JSON value: a second
// object after a vector, or a stray byte, refuses the run, so no file holds
// material a runner would silently pass over. The loader every family is
// read by (decodeVectorFile) is held to it for each.
func TestEveryCorpusFileIsOneJSONValue(t *testing.T) {
	first := func(pattern ...string) string {
		paths, err := filepath.Glob(corpusPath(pattern...))
		if err != nil || len(paths) == 0 {
			t.Fatalf("no file %v", pattern)
		}
		sort.Strings(paths)
		rel, err := filepath.Rel(corpusPath(), paths[0])
		if err != nil {
			t.Fatal(err)
		}
		return rel
	}
	families := map[string]string{
		"canon":            "canon.json",
		"stores":           first("stores", "*.json"),
		"v3 stores":        first("v3", "stores", "*.json"),
		"witness":          first("witness", "*.json"),
		"witness recovery": first("witness-recovery", "*.json"),
	}
	run := func(family, rel, after string) error {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(corpusPath())); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, rel)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, after...), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err = runCorpus(dir, inProcess{})
		return err
	}
	for family, rel := range families {
		for _, trailing := range []string{"\n{}\n", "x", "\n[]"} {
			if err := run(family, rel, trailing); err == nil {
				t.Errorf("%s: a file with %q after its value did not refuse the run", family, trailing)
			}
		}
		if err := run(family, rel, " \n\t"); err != nil {
			t.Errorf("%s: whitespace after the value refused the run: %v", family, err)
		}
	}
}

// No corpus file gives a member twice in one object, at any depth: in
// every family, a second member of a name at the top of a file, or inside
// one of its objects, refuses the run, where encoding/json would read the
// last and pass the first over.
func TestNoCorpusFileGivesAMemberTwice(t *testing.T) {
	for _, c := range []struct {
		family, rel string
		edits       [][2]string
	}{
		{"canon", "canon.json", [][2]string{{"{", `{"vectors": [],`}, {`"note":`, `"note": "x", "note":`}}},
		{"stores", "stores/absent-registry.json", [][2]string{{"{", `{"name": "x",`}, {`"expected": {`, `"expected": {"ok": true,`}}},
		{"v3 stores", "v3/stores/v2-and-v3-sessions.json", [][2]string{{"{", `{"name": "x",`}, {`"expected": {`, `"expected": {"ok": true,`}}},
		{"witness", "witness/valid-one-statement.json", [][2]string{{"{", `{"name": "x",`}, {`"expected": {`, `"expected": {"ok": false,`}}},
		{"witness recovery", "witness-recovery/mark-a-whole-unmarked-last-statement.json", [][2]string{{"{", `{"steps": [],`}, {`"open": {`, `"open": {"outcome": "start",`}}},
	} {
		for i, edit := range c.edits {
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(corpusPath())); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, filepath.FromSlash(c.rel))
			raw, err := os.ReadFile(path)
			if err != nil || !bytes.Contains(raw, []byte(edit[0])) {
				t.Fatalf("%s: %v, or no %q to give twice", c.family, err, edit[0])
			}
			if err := os.WriteFile(path, bytes.Replace(raw, []byte(edit[0]), []byte(edit[1]), 1), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := runCorpus(dir, inProcess{}); err == nil || !strings.Contains(err.Error(), "given twice") {
				t.Errorf("%s, %s: a member given twice: %v", c.family, []string{"at the top", "inside an object"}[i], err)
			}
		}
	}
}

// normalizeFindings round-trips through the wire encoding, so what is compared
// is what the process contract would actually emit.
func normalizeFindings(t *testing.T, findings []finding) []string {
	t.Helper()
	raw, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	var back []map[string]any
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	return normalizeFindingMaps(back)
}

func normalizeFindingMaps(findings []map[string]any) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		keys := make([]string, 0, len(f))
		for k := range f {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var sb strings.Builder
		for i, k := range keys {
			if i > 0 {
				sb.WriteString(" ")
			}
			fmt.Fprintf(&sb, "%s=%v", k, f[k])
		}
		out = append(out, sb.String())
	}
	sort.Strings(out)
	return out
}

func equalMultiset(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func readJSON(t *testing.T, path string, dst any) {
	t.Helper()
	if err := decodeVectorFile([]byte(readFile(t, path)), dst, false); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// The README states how many vectors each family holds, and `gateway
// conform` refuses a corpus whose README says otherwise: a total of canon,
// store, version 3 store or witness vectors, or a witness family's row.
func TestREADMEVectorCounts(t *testing.T) {
	if err := corpusStatedCounts(corpusPath()); err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile(corpusPath("README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []struct{ what, from, to string }{
		{"the canon count", "**`canon.json`** — 30 vectors", "**`canon.json`** — 31 vectors"},
		{"the store count", "**`stores/*.json`** — 102 vectors", "**`stores/*.json`** — 99 vectors"},
		{"the version 3 count", "**`v3/stores/*.json`** — 382 vectors", "**`v3/stores/*.json`** — 383 vectors"},
		{"the permit-line count", "**`retention-permit/*.json`** — 28 vectors", "**`retention-permit/*.json`** — 27 vectors"},
		{"the dry-run count", "**`dry-run/*.json`** — 12 vectors", "**`dry-run/*.json`** — 11 vectors"},
		{"the witness count", "**`witness/*.json`** — 54 vectors", "**`witness/*.json`** — 55 vectors"},
		{"a family's row", "| `chain` | 10 |", "| `chain` | 11 |"},
		{"a family no runner reads", "| `chain` | 10 |", "| `chain` | 10 |\n| `continuation` | 0 |"},
		{"the witness recovery count", "**`witness-recovery/*.json`** — 25 vectors", "**`witness-recovery/*.json`** — 24 vectors"},
		{"a recovery family's row", "| `new-key` | 8 |", "| `new-key` | 7 |"},
		{"a recovery family no runner reads", "| `writer` | 5 |", "| `writer` | 5 |\n| `continuation` | 0 |"},
		{"a recovery family stated among the witness families", "| `chain` | 10 |", "| `chain` | 10 |\n| `writer` | 0 |"},
	} {
		if !bytes.Contains(readme, []byte(edit.from)) {
			t.Fatalf("%s: the README no longer says %q", edit.what, edit.from)
		}
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(corpusPath())); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "README.md"), bytes.Replace(readme, []byte(edit.from), []byte(edit.to), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCorpus(dir, inProcess{}); err == nil {
			t.Errorf("%s: a README that misstates it did not refuse the run", edit.what)
		}
	}
}
