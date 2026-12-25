package main

// The vectors of a verdict by scope beside a session that holds nothing
// (SPEC.md §4, "A verdict by scope"; §5a, "An export by scope"; ADR-0042,
// decision 10 and its amendment): each over the store of v3-cut-two-scopes,
// cut by scope-a, with a session s4 more. The hand-over record and the
// take-up line are written here from the signed bytes SPEC.md §3h states, by
// the hand-over vectors' signer (handover_vectors_test.go), and the expected
// verdicts are §4's, not what the code under test answers. Both verifiers
// run them by TestStoreVectors and verify-ts's corpus test; this test writes
// them again where GATEWAY_WRITE_EMPTY_SESSION_VECTORS is 1.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// emptySessionVector is a store vector as the corpus writes one.
type emptySessionVector struct {
	Name          string            `json:"name"`
	Note          string            `json:"note"`
	Authority     string            `json:"authority"`
	Files         map[string]string `json:"files"`
	Registry      string            `json:"registry"`
	EmptySessions []string          `json:"emptySessions,omitempty"`
	Scope         string            `json:"scope"`
	Expected      struct {
		OK           bool             `json:"ok"`
		Findings     []map[string]any `json:"findings"`
		Observations []map[string]any `json:"observations"`
		Cut          emptySessionCut  `json:"cut"`
	} `json:"expected"`
}

// emptySessionCut is the cut a vector expects (SPEC.md §4, "A verdict by
// scope"), its members in the order a verdict writes them.
type emptySessionCut struct {
	Scope             string   `json:"scope"`
	Sessions          []string `json:"sessions"`
	Unattributed      []string `json:"unattributed"`
	PassedOverUnnamed int      `json:"passedOverUnnamed,omitempty"`
}

func emptySessionVectors(t *testing.T) []emptySessionVector {
	t.Helper()
	key := ed25519.NewKeyFromSeed(corpusSeed(t))
	c := handoverCorpusOver(t, "v3/stores", "v3-cut-two-scopes", "s4", edSigner(key, keyIDFor(key.Public().(ed25519.PublicKey))))
	var base struct {
		Registry string `json:"registry"`
	}
	readJSON(t, corpusPath("v3", "stores", "v3-cut-two-scopes.json"), &base)
	// a head of a signature's form that no receipt of the store carries
	head := strings.Repeat("ab", 64)
	found := func(status string) map[string]any { return map[string]any{"sessionId": "s4", "status": status} }
	type spec struct {
		name, note   string
		empty        []string
		files        map[string]string
		lines        []string
		findings     []map[string]any
		passed       int
		unattributed []string
	}
	specs := []spec{
		{name: "v3-cut-sessions-holding-nothing",
			note:  "v3-cut-two-scopes with two session directories more, s4 and s5, each holding no receipt file, closed by no seal and named by no line of the registry or of the removal file: each holds nothing (SPEC.md §5a), as a call refused after its admission or a crash before a session's first receipt leaves one. The verdict by --scope scope-a passes both over, as an export by scope does: they are of no scope, in neither list, nothing of them is reported (their unregistered-session, which a verdict of the whole store finds, as in empty-session-directory), and cut.passedOverUnnamed counts them, naming neither, since a store directory shows no scope of a session holding nothing. The verdict is ok.",
			empty: []string{"s4", "s5"}, passed: 2},
		{name: "v3-cut-a-session-holding-nothing-a-hand-over-record-names",
			note:  "v3-cut-two-scopes with a session directory more, s4, holding no receipt file and closed by no seal, and a hand-over record of s4 at count 1 in the registry, signed by the key in force (SPEC.md §3h). A line of the registry names s4, so it does not hold nothing (§5a): it is attributed as any session no seal closes, and with no receipt it is unattributed (§4, item 3). The verdict by --scope scope-a names it unattributed, reports its findings -- handover-rollback, the store holding fewer receipts than the record counts, and unregistered-session -- and is not ok.",
			empty: []string{"s4"}, lines: []string{c.record("s4", 1, head, "A", nil)},
			findings: []map[string]any{found(statusHandoverRollback), found("unregistered-session")}, unattributed: []string{"s4"}},
		{name: "v3-cut-a-session-holding-nothing-a-take-up-line-names",
			note:  "v3-cut-two-scopes with a session directory more, s4, holding no receipt file and closed by no seal, and a take-up line of s4 left open at count 1 in the registry, signed by the key in force (SPEC.md §3h; ADR-0088). A line of the registry names s4, so it does not hold nothing (§5a), and it is unattributed (§4, item 3). The verdict by --scope scope-a names it unattributed, reports handover-rollback and unregistered-session of it, and is not ok.",
			empty: []string{"s4"}, lines: []string{c.leftOpen(1, head, "A")},
			findings: []map[string]any{found(statusHandoverRollback), found("unregistered-session")}, unattributed: []string{"s4"}},
		{name: "v3-cut-a-session-holding-nothing-a-removal-line-names",
			note:  "v3-cut-two-scopes with a session directory more, s4, holding no receipt file and closed by no seal, and a removal file whose only text is an object naming s4 with no line feed after it: a line no append finished, which loads no record (SPEC.md §1.3a). It names s4 all the same, so s4 does not hold nothing (§5a): a line of the removal file names a session whether or not a record on it loads, as one of the registry does. s4 is unattributed (§4, item 3); the verdict by --scope scope-a names it so, reports its unregistered-session, and is not ok.",
			empty: []string{"s4"}, files: map[string]string{removalsFile: `{"callIndex":0,"kind":"artifact-removal","sessionId":"s4"}`},
			findings: []map[string]any{found("unregistered-session")}, unattributed: []string{"s4"}},
		{name: "v3-cut-a-session-holding-an-empty-receipt-file",
			note:  "v3-cut-two-scopes with two sessions more, closed by no seal and named by no line: s4, whose directory holds one receipt file, 0.json, of no bytes, and s5, whose directory holds none. A session listing a receipt file holds something, whatever its bytes (SPEC.md §5a): s4 is attributed as any other, and with no receipt past the signed orders it is unattributed (§4, item 3), while s5 holds nothing and is passed over. The verdict by --scope scope-a names s4 unattributed, reports its file malformed and the session unregistered-session, counts s5 in cut.passedOverUnnamed, and is not ok.",
			empty: []string{"s5"}, passed: 1,
			files:    map[string]string{"receipts/s4/0.json": ""},
			findings: []map[string]any{{"sessionId": "s4", "file": "0.json", "status": "malformed"}, found("unregistered-session")}, unattributed: []string{"s4"}},
	}
	var vectors []emptySessionVector
	for _, s := range specs {
		v := emptySessionVector{Name: s.name, Note: s.note, Authority: c.authority, Files: map[string]string{}, EmptySessions: s.empty, Scope: "scope-a"}
		for path, text := range c.files {
			v.Files[path] = text
		}
		for path, text := range s.files {
			v.Files[path] = text
		}
		v.Registry = base.Registry
		for _, line := range s.lines {
			v.Registry += line + "\n"
		}
		v.Expected.Findings = []map[string]any{
			{"sessionId": "s1", "callIndex": 0, "status": "ok"},
			{"sessionId": "s1", "callIndex": 1, "status": "ok"},
		}
		v.Expected.Findings = append(v.Expected.Findings, s.findings...)
		v.Expected.OK = len(s.findings) == 0
		v.Expected.Observations = []map[string]any{}
		unattributed := s.unattributed
		if unattributed == nil {
			unattributed = []string{}
		}
		v.Expected.Cut = emptySessionCut{Scope: "scope-a", Sessions: []string{"s1"}, Unattributed: unattributed, PassedOverUnnamed: s.passed}
		vectors = append(vectors, v)
	}
	return vectors
}

// The vectors of a verdict by scope beside a session that holds nothing, in
// corpus/v3/stores. Both verifiers run them by TestStoreVectors and
// verify-ts's corpus test; this test writes them again where
// GATEWAY_WRITE_EMPTY_SESSION_VECTORS is 1.
func TestEmptySessionVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_EMPTY_SESSION_VECTORS") != "1" {
		t.Skip("writes the corpus's vectors of sessions that hold nothing where GATEWAY_WRITE_EMPTY_SESSION_VECTORS is 1")
	}
	for _, v := range emptySessionVectors(t) {
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(v); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(corpusPath("v3", "stores", v.Name+".json"), out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
