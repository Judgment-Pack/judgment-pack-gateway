package main

// The corpus must have teeth.
//
// It is easy to ship a conformance suite every implementation passes, which
// proves nothing. These tests check the other direction: implementations wrong in
// the specific, realistic ways a second implementation goes wrong must be CAUGHT.
// Each defect below is the DEFAULT behaviour of some standard library, which is
// why they are worth pinning rather than trusting.
//
// This matters more now than it did with two implementations. The corpus is the
// only thing left standing between this code and silent format drift.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

const corpusDir = "../corpus"

const envConformHelper = "GATEWAY_TEST_CONFORM_HELPER"

// envConformStub makes the test binary an implementation of the process
// contract with canon and witness as the reference's and verify answering
// as the mode names (conformStub).
const envConformStub = "GATEWAY_TEST_CONFORM_STUB"

func init() {
	if mode := os.Getenv(envConformStub); mode != "" {
		os.Exit(conformStub(mode, os.Args[1:]))
	}
	if os.Getenv(envConformHelper) == "1" {
		if len(os.Args) < 2 {
			os.Exit(2)
		}
		switch os.Args[1] {
		case "canon":
			src, _ := io.ReadAll(os.Stdin)
			out, err := canonText(src)
			if err != nil {
				os.Exit(1)
			}
			os.Stdout.Write(append(out, '\n'))
			os.Exit(0)
		case "verify":
			os.Exit(cmdVerify(os.Args[2:]))
		case "witness":
			os.Exit(witnessContract(os.Args[2:], os.Stdout, os.Stderr))
		default:
			os.Exit(2)
		}
	}
}

// defective wraps the real implementation with one injected fault.
type defective struct {
	canonDefect       func([]byte) []byte
	ignoreAnchor      bool
	ignoreActionLinks bool
	// ignoreRecordClaims drops SPEC.md §4 step 8's findings; compareEvery
	// Record makes a finding of every record step 8 does not compare.
	ignoreRecordClaims bool
	compareEveryRecord bool
	// ignoreWitness reads nothing of a receipt's witness member (ADR-0014):
	// no form held, no trail compared, no witness reported.
	ignoreWitness bool
	// followNoRotation is a verifier written before SPEC.md §3b: it reads
	// every rotation statement as a line that is no seal, and follows none.
	followNoRotation bool
}

func (defective) label() string { return "defective" }

// witness is the reference's reading: the defects above are of canon and
// of store verification; the witness reader's own are in witness_test.go.
func (defective) witness(trail string, keyPaths, statementPaths []string, headPath string) (map[string]any, error) {
	return inProcess{}.witness(trail, keyPaths, statementPaths, headPath)
}

func (d defective) canon(source string) ([]byte, bool) {
	out, err := canonText([]byte(source))
	if err != nil {
		return nil, false
	}
	if d.canonDefect != nil {
		out = d.canonDefect(out)
	}
	return out, true
}

// linkFindings are the findings the link of a registry to the one before it
// gives (SPEC.md §3d), as the reference gives them, for a verifier whose
// faults are elsewhere.
func linkFindings(registryPath, previous string, publicKey []byte) ([]finding, error) {
	if previous == "" {
		return nil, nil
	}
	data, _ := os.ReadFile(registryPath)
	walk := walkRegistry(data, publicKey)
	rep := &report{continuation: walk.continuation, continuationRefused: walk.continuationFinding != nil}
	if err := linkPrevious(rep, previous, edKey(publicKey)); err != nil {
		return nil, err
	}
	return rep.Findings, nil
}

func (d defective) verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope string, scopeExport, ordinarySealsOnly bool, requireJournal []string, previous string, pin heldKey) (contractVerdict, error) {
	if pin.alg != algEd25519 {
		// each defect is of a verifier reading Ed25519 stores; a P-256 pin
		// is read as the reference reads it
		return inProcess{}.verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope, scopeExport, ordinarySealsOnly, requireJournal, previous, pin)
	}
	if d.followNoRotation {
		// Read so, the registry is the registry without its rotation
		// statements, and nothing else changes.
		if data, err := os.ReadFile(registryPath); err == nil {
			var kept []string
			for _, line := range strings.Split(string(data), "\n") {
				if kind, _ := rotationKindOf(line); kind == "" {
					kept = append(kept, line)
				}
			}
			if err := os.WriteFile(registryPath, []byte(strings.Join(kept, "\n")), 0o600); err != nil {
				return contractVerdict{}, err
			}
		}
		return inProcess{}.verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope, scopeExport, ordinarySealsOnly, requireJournal, previous, pin)
	}
	// The faults are of ok and the findings; the observations, the
	// witnesses and the rotations are the reference's, but for the witness
	// fault, which names no witness.
	reference, err := inProcess{}.verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope, scopeExport, ordinarySealsOnly, requireJournal, previous, pin)
	if err != nil {
		return contractVerdict{}, err
	}
	if d.ignoreWitness {
		ok, findings, err := d.verifyIgnoringWitness(storeRoot, registryPath, authority, decisionRecords, supplied, scope, ordinarySealsOnly, pin.key)
		return contractVerdict{OK: ok, Findings: findings, Observations: reference.Observations}, err
	}
	ok, findings, err := d.verifyFindings(storeRoot, registryPath, authority, decisionRecords, supplied, scope, ordinarySealsOnly, pin.key)
	if err != nil {
		return contractVerdict{}, err
	}
	reference.OK, reference.Findings = ok, findings
	// the link to the registry before (SPEC.md §3d) is no fault's
	linked, err := linkFindings(registryPath, previous, pin.key)
	if err != nil {
		return contractVerdict{}, err
	}
	for _, f := range linked {
		reference.OK, reference.Findings = false, append(reference.Findings, map[string]any(f))
	}
	return reference, nil
}

// verifyIgnoringWitness is the reference run over a copy of the store whose
// receipts have their witness member taken out before they are judged, and
// judged as if it were not there: a verifier written before the member, as
// far as its form, its trail and the report go.
func (d defective) verifyIgnoringWitness(storeRoot, registryPath, authority, decisionRecords, supplied, scope string, ordinarySealsOnly bool, publicKey []byte) (bool, []map[string]any, error) {
	rep, err := verifierBy(ordinarySealsOnly, scope)(storeRoot, registryPath, authority, decisionRecords, supplied, publicKey)
	if err != nil {
		return false, nil, err
	}
	sessions, err := listSessions(storeRoot)
	if err != nil {
		return false, nil, err
	}
	// A receipt refused only for its witness member's form is graded as the
	// ladder grades it without the member.
	regraded := map[string]string{}
	for _, sessionID := range sessions {
		dir := filepath.Join(storeRoot, "receipts", sessionID)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			v, err := parseJSON(data)
			obj, isObject := v.(*vObject)
			if err != nil || !isObject {
				continue
			}
			if _, named := obj.get("witness"); !named {
				continue
			}
			if _, err := witnessMemberOf(mustGet(obj, "witness")); err == nil {
				continue
			}
			stripped := newObject()
			for _, name := range obj.names {
				if name != "witness" {
					member, _ := obj.get(name)
					stripped.set(name, member)
				}
			}
			r, err := receiptFrom(stripped)
			if err != nil {
				continue
			}
			// the signature covers the member, so without it the receipt
			// is judged by its signature as it stands
			status := "signature-mismatch"
			sig, _ := hex.DecodeString(r.signature)
			r.obj = obj
			if len(sig) == 64 && ed25519.Verify(publicKey, r.signingInput(), sig) {
				status = "ok"
			}
			regraded[sessionID+"/"+e.Name()] = fmt.Sprintf("%d %s", r.callIndex, status)
		}
	}
	ok := true
	var findings []map[string]any
	for _, f := range rep.Findings {
		if f["status"] == "decision-trail-mismatch" {
			continue
		}
		encoded, _ := json.Marshal(f)
		var asMap map[string]any
		_ = json.Unmarshal(encoded, &asMap)
		if file, isFile := asMap["file"].(string); isFile {
			if graded, found := regraded[fmt.Sprint(asMap["sessionId"])+"/"+file]; found {
				var index int64
				var status string
				fmt.Sscanf(graded, "%d %s", &index, &status)
				asMap = map[string]any{"sessionId": asMap["sessionId"], "callIndex": float64(index), "status": status}
			}
		}
		if asMap["status"] != "ok" {
			ok = false
		}
		findings = append(findings, asMap)
	}
	return ok, findings, nil
}

func mustGet(obj *vObject, name string) value {
	v, _ := obj.get(name)
	return v
}

// verifyFindings is the defective verdict of every fault but the witness's.
func (d defective) verifyFindings(storeRoot, registryPath, authority, decisionRecords, supplied, scope string, ordinarySealsOnly bool, publicKey []byte) (bool, []map[string]any, error) {
	if d.ignoreRecordClaims || d.compareEveryRecord {
		// Every other check intact. Ignoring the claims: the record found is
		// never read for what it says of the pack and the citations.
		// Comparing every record: one this verifier does not understand is
		// held to claims it cannot state, and fails.
		rep, err := verifierBy(ordinarySealsOnly, scope)(storeRoot, registryPath, authority, decisionRecords, supplied, publicKey)
		if err != nil {
			return false, nil, err
		}
		var kept []map[string]any
		for _, f := range rep.Findings {
			if d.ignoreRecordClaims && (f["status"] == "decision-pack-mismatch" || f["status"] == "decision-cites-mismatch") {
				continue
			}
			kept = append(kept, f)
		}
		if d.compareEveryRecord {
			for _, o := range rep.Observations {
				kept = append(kept, finding{"sessionId": o["sessionId"], "callIndex": o["callIndex"], "status": "decision-cites-mismatch"})
			}
		}
		ok := true
		var findings []map[string]any
		for _, f := range kept {
			encoded, _ := json.Marshal(f)
			var asMap map[string]any
			_ = json.Unmarshal(encoded, &asMap)
			if asMap["status"] != "ok" {
				ok = false
			}
			findings = append(findings, asMap)
		}
		return ok, findings, nil
	}
	if d.ignoreActionLinks {
		// Every ladder and registry check intact; SPEC.md §4 steps 5 and 6
		// never run -- a verifier that treats an action receipt's citations
		// and decision record as decoration.
		verdict, err := inProcess{}.verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope, false, ordinarySealsOnly, nil, "", edKey(publicKey))
		if err != nil {
			return false, nil, err
		}
		kept := verdict.Findings[:0]
		for _, f := range verdict.Findings {
			if f["status"] == "citation-unresolved" || f["status"] == "decision-record-mismatch" {
				continue
			}
			kept = append(kept, f)
		}
		ok := true
		for _, f := range kept {
			if f["status"] != "ok" {
				ok = false
			}
		}
		return ok, kept, nil
	}
	if !d.ignoreAnchor {
		verdict, err := inProcess{}.verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope, false, ordinarySealsOnly, nil, "", edKey(publicKey))
		return verdict.OK, verdict.Findings, err
	}
	// Every receipt checked, the registry anchor ignored -- the exact gap this
	// gateway exists to close.
	sessions, err := listSessions(storeRoot)
	if err != nil {
		return false, nil, err
	}
	ok := true
	var findings []map[string]any
	for _, sessionID := range sessions {
		result, err := verifySession(storeRoot, sessionID, authority, publicKey)
		if err != nil {
			return false, nil, err
		}
		for _, f := range result.findings {
			encoded, _ := json.Marshal(f)
			var asMap map[string]any
			_ = json.Unmarshal(encoded, &asMap)
			if status, _ := asMap["status"].(string); status != "ok" {
				ok = false
			}
			findings = append(findings, asMap)
		}
	}
	return ok, findings, nil
}

// Go's encoding/json escapes these three by default.
func htmlEscaping(out []byte) []byte {
	replaced := strings.NewReplacer("<", "\\u003c", ">", "\\u003e", "&", "\\u0026")
	return []byte(replaced.Replace(string(out)))
}

// Many JSON encoders default to ASCII-only output.
func asciiEscaping(out []byte) []byte {
	var sb strings.Builder
	for _, r := range string(out) {
		if r < 128 {
			sb.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&sb, `\u%04x`, unit)
		}
	}
	return []byte(sb.String())
}

func failuresFor(t *testing.T, impl implementation) string {
	t.Helper()
	failures, _, err := runCorpus(corpusDir, impl)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(failures, "\n")
}

func TestCorpusCatchesHTMLEscaping(t *testing.T) {
	joined := failuresFor(t, defective{canonDefect: htmlEscaping})
	if !strings.Contains(joined, "<a>&b</a>") {
		t.Fatalf("corpus missed Go-style HTML escaping:\n%s", joined)
	}
}

func TestCorpusCatchesASCIIEscaping(t *testing.T) {
	joined := failuresFor(t, defective{canonDefect: asciiEscaping})
	if joined == "" {
		t.Fatal("corpus missed ASCII-only escaping")
	}
}

func TestCorpusCatchesAVerifierThatIgnoresTheRegistry(t *testing.T) {
	joined := failuresFor(t, defective{ignoreAnchor: true})
	for _, missed := range []string{
		"tail-rollback", "unregistered-session", "count-exceeds-seal", "sealed-session-missing",
	} {
		if !strings.Contains(joined, missed) {
			t.Fatalf("corpus did not catch a verifier ignoring the registry (%s):\n%s",
				missed, joined)
		}
	}
}

// A verifier that ignores an action receipt's citations and decision record
// must be caught: the version 3 vectors for citation-unresolved and
// decision-record-mismatch exist for exactly that verifier.
func TestCorpusCatchesAVerifierThatIgnoresActionLinks(t *testing.T) {
	joined := failuresFor(t, defective{ignoreActionLinks: true})
	for _, missed := range []string{"v3-citation-unresolved", "v3-decision-record-mismatch", "v3-decision-records-absent"} {
		if !strings.Contains(joined, missed) {
			t.Fatalf("corpus did not catch a verifier ignoring action links (%s):\n%s", missed, joined)
		}
	}
}

// A verifier that never reads the record an action names, and one that
// holds every record to the action's claims, understood or not, must each
// be caught: the vectors of SPEC.md §4 step 8 exist for exactly those two.
func TestCorpusCatchesAVerifierThatMisreadsTheRecordAnActionNames(t *testing.T) {
	joined := failuresFor(t, defective{ignoreRecordClaims: true})
	for _, missed := range []string{"v3-decision-pack-mismatch", "v3-decision-cites-mismatch"} {
		if !strings.Contains(joined, missed) {
			t.Fatalf("corpus did not catch a verifier ignoring the record's claims (%s):\n%s", missed, joined)
		}
	}
	joined = failuresFor(t, defective{compareEveryRecord: true})
	for _, missed := range []string{"v3-decision-record-not-compared", "v3-action-valid"} {
		if !strings.Contains(joined, missed) {
			t.Fatalf("corpus did not catch a verifier comparing a record it does not understand (%s):\n%s", missed, joined)
		}
	}
}

// A verifier that reads nothing of a receipt's witness member -- one
// written before the member, as far as the member goes -- must be caught:
// the vectors of ADR-0014 exist for exactly that verifier. It takes a
// member out of its form for one in it, compares no trail, and reports no
// witness.
func TestCorpusCatchesAVerifierThatIgnoresTheWitnessMember(t *testing.T) {
	joined := failuresFor(t, defective{ignoreWitness: true})
	for _, missed := range []string{
		"v3-witness-origin-http-off-loopback", "v3-witness-origin-with-path", "v3-witness-key-id-upper-case",
		"v3-witness-decision-trail-mismatch", "v3-witness-named", "v3-witness-two-for-one-trail",
	} {
		if !strings.Contains(joined, missed+":") {
			t.Fatalf("corpus did not catch a verifier ignoring the witness member (%s):\n%s", missed, joined)
		}
	}
}

// A verifier written before SPEC.md §3b, which follows no rotation, must be
// caught: it grades a rotated store by the first key alone, and it never
// reports the walk's findings.
func TestCorpusCatchesAVerifierThatFollowsNoRotation(t *testing.T) {
	joined := failuresFor(t, defective{followNoRotation: true})
	for _, missed := range []string{
		"rotation-followed-twice", "rotation-forged", "rotation-missing-continuation", "rotation-ordinal-replay",
		"rotation-next-key-small-order", "rotation-old-key-seal-dropped", "rotation-key-goes-back",
		"rotation-continuation-signed-by-another-key", "rotation-registry-ends-in-a-rotation",
		"rotation-back-to-a-key-reached", "rotation-seal-before-its-key", "rotation-hop-names-another-key",
	} {
		if !strings.Contains(joined, "store "+missed+":") {
			t.Fatalf("corpus did not catch a verifier that follows no rotation (%s):\n%s", missed, joined)
		}
	}
}

func TestSessionCountIncludesOnlyJSONFiles(t *testing.T) {
	for _, tc := range []struct {
		name        string
		removeTail  bool
		replacement string
		directory   bool
		wantOK      bool
		want        map[string]int
	}{
		{"stray non-receipt file", false, ".DS_Store", false, true, map[string]int{"ok": 3}},
		{"deleted tail receipt", true, "", false, false, map[string]int{"ok": 2, "tail-rollback": 1}},
		{"junk JSON replaces tail receipt", true, "2.json", false, false, map[string]int{"ok": 2, "malformed": 1}},
		{"junk text replaces tail receipt", true, "2.txt", false, false, map[string]int{"ok": 2, "tail-rollback": 1}},
		{"stray receipt-named directory", false, "9.json", true, true, map[string]int{"ok": 3}},
		{"directory replaces tail receipt", true, "2.json", true, false, map[string]int{"ok": 2, "tail-rollback": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, reg, storeRoot, registryPath := testStore(t)
			const sessionID = "teeth-file-count"
			stampSession(t, st, sessionID, 3)
			if _, err := reg.seal(sessionID, 3, "t"); err != nil {
				t.Fatal(err)
			}

			sessionDir := filepath.Join(storeRoot, "receipts", sessionID)
			if tc.removeTail {
				if err := os.Remove(filepath.Join(sessionDir, "2.json")); err != nil {
					t.Fatal(err)
				}
			}
			if tc.directory {
				if err := os.Mkdir(filepath.Join(sessionDir, tc.replacement), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if tc.replacement != "" {
				if err := os.WriteFile(filepath.Join(sessionDir, tc.replacement), []byte("junk"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			ok, got := statuses(t, storeRoot, registryPath)
			if ok != tc.wantOK || !maps.Equal(got, tc.want) {
				t.Fatalf("verify = (ok=%v, statuses=%v), want (ok=%v, statuses=%v)", ok, got, tc.wantOK, tc.want)
			}
		})
	}
}

// The member-ordering vector must actually discriminate: RFC 8785 and the
// judgment-pack runtime's own internal/jcs order by UTF-16 code unit, this format
// orders by code point, and they disagree outside the BMP. An implementer
// reaching for an existing JCS package gets this wrong, so a vector has to exist
// whose two orderings differ.
func TestOrderingVectorDiscriminatesCodePointFromUTF16(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(corpusDir, "canon.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []canonVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, vector := range file.Vectors {
		if vector.Reject || !strings.Contains(vector.Note, "CODE POINT") {
			continue
		}
		found = true
		expected, err := hex.DecodeString(vector.ExpectedHex)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseJSON([]byte(vector.InputJSON))
		if err != nil {
			t.Fatal(err)
		}
		object, ok := parsed.(*vObject)
		if !ok || len(object.byName) < 2 {
			t.Fatal("the ordering vector is not a multi-member object")
		}
		names := make([]string, 0, len(object.byName))
		for name := range object.byName {
			names = append(names, name)
		}
		byCodePoint := append([]string(nil), names...)
		sort.Strings(byCodePoint)
		byUTF16 := append([]string(nil), names...)
		sort.Slice(byUTF16, func(i, j int) bool {
			left, right := utf16.Encode([]rune(byUTF16[i])), utf16.Encode([]rune(byUTF16[j]))
			for k := 0; k < len(left) && k < len(right); k++ {
				if left[k] != right[k] {
					return left[k] < right[k]
				}
			}
			return len(left) < len(right)
		})
		if strings.Join(byCodePoint, "\x00") == strings.Join(byUTF16, "\x00") {
			t.Fatal("the ordering vector does not discriminate: both orderings agree on it")
		}
		// And the frozen bytes must follow code point, not UTF-16.
		firstCodePoint := strings.Index(string(expected), byCodePoint[0])
		firstUTF16 := strings.Index(string(expected), byUTF16[0])
		if firstCodePoint > firstUTF16 {
			t.Fatalf("the frozen vector is in UTF-16 order, not code point order: %q", expected)
		}
	}
	if !found {
		t.Fatal("no member-ordering vector in the corpus")
	}
}

// A receipt signature covers everything except the signature member, so an
// appended unsigned member invalidates it. An implementation that instead
// verified a fixed list of the known members would accept the smuggled member
// — the exact attack SPEC.md §1.2 calls security-relevant — and this is the
// asserted form of that attack.
func TestAppendedUnsignedMemberInvalidatesTheReceipt(t *testing.T) {
	st, _, _, _ := testStore(t)
	core := newObject()
	core.set("receiptVersion", vString(receiptVersion))
	core.set("sessionId", vString("teeth-append"))
	core.set("callIndex", vInt(0))
	core.set("prevSignature", vNull{})
	core.set("source", vString("s"))
	core.set("argumentsDigest", vString("hmac-sha256:"+strings.Repeat("0", 64)))
	core.set("resultDigest", vString("sha256:"+strings.Repeat("0", 64)))
	core.set("servedAt", vString("t"))
	core.set("authority", vString("gateway:test"))
	stored, signatureHex, err := st.stamp(core)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := hex.DecodeString(signatureHex)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := func(smuggle bool) []byte {
		o := newObject()
		for _, name := range stored.names {
			if name == "signature" {
				continue
			}
			v, _ := stored.get(name)
			o.set(name, v)
		}
		if smuggle {
			o.set("smuggled", vString("x"))
		}
		return append([]byte(receiptContext), canon(o)...)
	}
	if !ed25519.Verify(st.publicKey, unsigned(false), sig) {
		t.Fatal("the untampered receipt must verify")
	}
	if ed25519.Verify(st.publicKey, unsigned(true), sig) {
		t.Fatal("an appended unsigned member must invalidate the signature")
	}
}

// An internally constructed callIndex outside §1.1's integer domain is refused
// at the stamp, not signed: the gateway never signs bytes its own canonical
// form would refuse to parse.
func TestStampRefusesACallIndexOutsideTheCanonicalDomain(t *testing.T) {
	st, _, _, _ := testStore(t)
	core := newObject()
	core.set("receiptVersion", vString(receiptVersion))
	core.set("sessionId", vString("teeth-domain"))
	core.set("callIndex", vInt(9007199254740992))
	core.set("prevSignature", vNull{})
	core.set("source", vString("s"))
	core.set("argumentsDigest", vString("hmac-sha256:"+strings.Repeat("0", 64)))
	core.set("resultDigest", vString("sha256:"+strings.Repeat("0", 64)))
	core.set("servedAt", vString("t"))
	core.set("authority", vString("gateway:test"))
	if _, _, err := st.stamp(core); err == nil {
		t.Fatal("a callIndex beyond 2^53-1 must be refused, not signed")
	}
}

// Each refusal isolates one parser rule. In particular a truncated Unicode
// escape ends before four bytes remain; a closing quote would instead be an
// invalid hex digit and would not exercise the length guard.
func TestCanonTextValueRefusals(t *testing.T) {
	for _, tt := range []struct {
		name, input, want, wantErr string
	}{
		{name: "accepted escaped control", input: `{"k":"a\u0001b"}`, want: `{"k":"a\u0001b"}`},
		{name: "accepted integer", input: `{"n":1}`, want: `{"n":1}`},
		{name: "accepted surrogate pair", input: `"\ud83d\ude00"`, want: `"😀"`},
		{name: "unterminated string", input: `"abc`, wantErr: "unterminated string"},
		{name: "unterminated escape", input: `"abc\`, wantErr: "unterminated escape"},
		{name: "invalid escape", input: `"\q"`, wantErr: `invalid escape \q`},
		{name: "raw control byte", input: "\"a\x01b\"", wantErr: "unescaped control character 0x01 in string"},
		{name: "invalid UTF-8", input: "\"\xff\"", wantErr: "invalid UTF-8 in string"},
		{name: "truncated Unicode escape", input: `"\u12`, wantErr: `truncated \u escape`},
		{name: "invalid Unicode hex", input: `"\u12g4"`, wantErr: `invalid hex digit 'g' in \u escape`},
		{name: "truncated second Unicode escape", input: `"\ud800\u12`, wantErr: `truncated \u escape`},
		{name: "invalid second Unicode hex", input: `"\ud800\u12g4"`, wantErr: `invalid hex digit 'g' in \u escape`},
		{name: "invalid surrogate pair", input: `"\ud800\u0041"`, wantErr: `lone surrogate \ud800 is not encodable`},
		{name: "missing number digits", input: `-`, wantErr: "expected digits at 1"},
		{name: "leading zero", input: `01`, wantErr: "leading zero in number at 0"},
		{name: "integer overflow", input: `9223372036854775808`, wantErr: "integer 9223372036854775808 is outside the canonical domain"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := canonText([]byte(tt.input))
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("canonText(%q): got %q, %v; want error %q", tt.input, got, err, tt.wantErr)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Fatalf("canonText(%q): got %q, %v; want %q", tt.input, got, err, tt.want)
			}
		})
	}
}

// The sign refusal is a statement-only parser mode: canonText accepts signed
// integers. Exercise its public parser entry point separately.
func TestStatementNumberSignRefusals(t *testing.T) {
	for _, tt := range []struct {
		name, input, wantErr string
	}{
		{name: "accepted unsigned zero", input: "0"},
		{name: "negative zero", input: "-0", wantErr: "a number spelled with a sign at 0"},
		{name: "negative integer", input: "-1", wantErr: "a number spelled with a sign at 0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseStatementJSON([]byte(tt.input), 1)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("parseStatementJSON(%q): got %v, %v; want error %q", tt.input, got, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != vInt(0) {
				t.Fatalf("parseStatementJSON(%q): got %v, %v; want zero", tt.input, got, err)
			}
		})
	}
}

// Shape checks precede all signature work. Build the receipt directly so a
// missing member and a retyped member each reach their own refusal.
func TestReceiptFromVersion2ShapeRefusals(t *testing.T) {
	for _, tt := range []struct {
		name, member string
		replacement  value // nil removes the member
		wantErr      string
	}{
		{name: "accepted null predecessor"},
		{name: "accepted string predecessor", member: "prevSignature", replacement: vString("previous")},
		{name: "missing receiptVersion", member: "receiptVersion", wantErr: `missing member "receiptVersion"`},
		{name: "retyped receiptVersion", member: "receiptVersion", replacement: vBool(false), wantErr: `member "receiptVersion" is not a string`},
		{name: "missing sessionId", member: "sessionId", wantErr: `missing member "sessionId"`},
		{name: "retyped sessionId", member: "sessionId", replacement: vBool(false), wantErr: `member "sessionId" is not a string`},
		{name: "missing keyId", member: "keyId", wantErr: `missing member "keyId"`},
		{name: "retyped keyId", member: "keyId", replacement: vBool(false), wantErr: `member "keyId" is not a string`},
		{name: "missing authority", member: "authority", wantErr: `missing member "authority"`},
		{name: "retyped authority", member: "authority", replacement: vBool(false), wantErr: `member "authority" is not a string`},
		{name: "missing resultDigest", member: "resultDigest", wantErr: `missing member "resultDigest"`},
		{name: "retyped resultDigest", member: "resultDigest", replacement: vBool(false), wantErr: `member "resultDigest" is not a string`},
		{name: "missing signature", member: "signature", wantErr: `missing member "signature"`},
		{name: "retyped signature", member: "signature", replacement: vBool(false), wantErr: `member "signature" is not a string`},
		{name: "missing source", member: "source", wantErr: `missing member "source"`},
		{name: "retyped source", member: "source", replacement: vBool(false), wantErr: `member "source" is not a string`},
		{name: "missing servedAt", member: "servedAt", wantErr: `missing member "servedAt"`},
		{name: "retyped servedAt", member: "servedAt", replacement: vBool(false), wantErr: `member "servedAt" is not a string`},
		{name: "missing argumentsDigest", member: "argumentsDigest", wantErr: `missing member "argumentsDigest"`},
		{name: "retyped argumentsDigest", member: "argumentsDigest", replacement: vBool(false), wantErr: `member "argumentsDigest" is not a string`},
		{name: "missing callIndex", member: "callIndex", wantErr: `missing member "callIndex"`},
		{name: "retyped callIndex", member: "callIndex", replacement: vString("0"), wantErr: `member "callIndex" is not an integer`},
		{name: "negative callIndex", member: "callIndex", replacement: vInt(-1), wantErr: `member "callIndex" is negative`},
		{name: "missing prevSignature", member: "prevSignature", wantErr: `missing member "prevSignature"`},
		{name: "retyped prevSignature", member: "prevSignature", replacement: vInt(0), wantErr: `member "prevSignature" is neither a string nor null`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			obj := newObject()
			obj.set("receiptVersion", vString(receiptVersion))
			obj.set("sessionId", vString("shape-test"))
			obj.set("keyId", vString(strings.Repeat("0", 64)))
			obj.set("authority", vString("gateway:test"))
			obj.set("resultDigest", vString("sha256:"+strings.Repeat("0", 64)))
			obj.set("signature", vString(strings.Repeat("0", ed25519.SignatureSize*2)))
			obj.set("source", vString("s"))
			obj.set("servedAt", vString("2026-10-01T00:00:00Z"))
			obj.set("argumentsDigest", vString("hmac-sha256:"+strings.Repeat("0", 64)))
			obj.set("callIndex", vInt(0))
			obj.set("prevSignature", vNull{})
			if tt.member != "" {
				if tt.replacement == nil {
					obj.names = remove(obj.names, tt.member)
					delete(obj.byName, tt.member)
				} else {
					obj.set(tt.member, tt.replacement)
				}
			}
			r, err := receiptFrom(obj)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("receiptFrom: got %v, %v; want error %q", r, err, tt.wantErr)
				}
				return
			}
			if err != nil || r == nil {
				t.Fatalf("receiptFrom: got %v, %v; want accepted receipt", r, err)
			}
			wantPrev := tt.member == "prevSignature"
			if r.hasPrev != wantPrev || (wantPrev && r.prevSignature != "previous") {
				t.Fatalf("predecessor: got %q, present %v; want present %v", r.prevSignature, r.hasPrev, wantPrev)
			}
		})
	}
}

// SPEC §1.4 fixes ONE finding per receipt, at the first failure in a stated
// order. A verifier that reports a later status for a receipt carrying two
// defects is not merely less helpful — it makes the diagnostic depend on its
// own internal ordering, so two conforming implementations disagree about a
// byte-identical receipt. These vectors are built with overlapping defects on
// purpose, because a single-defect suite cannot see an ordering error at all.
func TestReceiptFirstFailureOrderFollowsTheSpec(t *testing.T) {
	st, _, storeRoot, _ := testStore(t)

	// A receipt that verifies, to mutate from. It is deliberately misfiled
	// nowhere and its artifact is absent, so every case below stops before
	// those checks and isolates orders 1 through 4.
	core := newObject()
	core.set("receiptVersion", vString(receiptVersion))
	core.set("sessionId", vString("teeth-order"))
	core.set("callIndex", vInt(0))
	core.set("prevSignature", vNull{})
	core.set("source", vString("s"))
	core.set("argumentsDigest", vString("hmac-sha256:"+strings.Repeat("0", 64)))
	core.set("resultDigest", vString("sha256:"+strings.Repeat("0", 64)))
	core.set("servedAt", vString("t"))
	core.set("authority", vString("gateway:test"))
	// Stamped once: the store is append-only, so re-stamping the same
	// (session, callIndex) is refused. Every case mutates a copy.
	base, _, err := st.stamp(core)
	if err != nil {
		t.Fatal(err)
	}
	build := func(mutate func(o *vObject)) []byte {
		clone := newObject()
		for _, name := range base.names {
			v, _ := base.get(name)
			clone.set(name, v)
		}
		if mutate != nil {
			mutate(clone)
		}
		return canon(clone)
	}

	// A syntactically perfect Ed25519 signature that is simply not the right
	// one: 128 lowercase hex characters, so order 1 has nothing to say.
	wrongSignature := strings.Repeat("ab", ed25519.SignatureSize)

	for _, tt := range []struct {
		name   string
		mutate func(o *vObject)
		want   string
		why    string
	}{
		{
			name:   "non-hex signature and an unsupported version",
			mutate: func(o *vObject) { o.set("signature", vString("zz")); o.set("receiptVersion", vString("1")) },
			want:   "malformed",
			why:    "order 1 (lexical) precedes order 2 (unsupported-version)",
		},
		{
			name: "wrong key id and a signature that does not verify",
			mutate: func(o *vObject) {
				o.set("keyId", vString(strings.Repeat("f", 32)))
				o.set("signature", vString(wrongSignature))
			},
			want: "key-mismatch",
			why:  "order 3 (key-mismatch) precedes order 4 (signature-mismatch)",
		},
		{
			name:   "uppercase resultDigest hex",
			mutate: func(o *vObject) { o.set("resultDigest", vString("sha256:"+strings.Repeat("A", 64))) },
			want:   "malformed",
			why:    "SPEC 1.2 requires 64 LOWERCASE hex; encoding/hex would accept this",
		},
		{
			name:   "well-formed signature bytes that do not verify",
			mutate: func(o *vObject) { o.set("signature", vString(wrongSignature)) },
			want:   "signature-mismatch",
			why:    "correct length and lexically hex, so not malformed",
		},
		{
			name:   "hex signature of the wrong length",
			mutate: func(o *vObject) { o.set("signature", vString("abcd")) },
			want:   "signature-mismatch",
			why:    "lexically hex, so order 1 passes; it cannot verify, which is order 4",
		},
		{
			name:   "odd-length signature is not hex at all",
			mutate: func(o *vObject) { o.set("signature", vString("abc")) },
			want:   "malformed",
			why:    "an odd number of hex characters is not a hex encoding",
		},
		{
			name:   "unsupported version alone",
			mutate: func(o *vObject) { o.set("receiptVersion", vString("1")) },
			want:   "unsupported-version",
			why:    "order 2, with nothing lexical to report first",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, status := checkReceipt(build(tt.mutate), storeRoot, "teeth-order", "0.json",
				"gateway:test", st.publicKey, st.keyID)
			if status != tt.want {
				t.Fatalf("status = %q, want %q -- %s", status, tt.want, tt.why)
			}
		})
	}

	// The unmutated receipt must reach past every status above, so the table is
	// discriminating rather than reporting an early failure for all of them.
	if _, status := checkReceipt(build(nil), storeRoot, "teeth-order", "0.json",
		"gateway:test", st.publicKey, st.keyID); status != "artifact-missing" {
		t.Fatalf("the untampered receipt reports %q; the table above would be vacuous", status)
	}
}

// TestKeyIDForProperties pins the property invariants of keyIDFor:
// exact 32 characters, lowercase hex alphabet, determinism, prefix match against
// an independently computed SHA-256 digest, and collision resistance across distinct keys.
func TestKeyIDForProperties(t *testing.T) {
	cases := []struct {
		name string
		key  []byte
	}{
		{
			name: "32-byte ed25519 public key",
			key:  []byte("0123456789abcdef0123456789abcdef"),
		},
		{
			name: "all zeros 32 bytes",
			key:  make([]byte, ed25519.PublicKeySize),
		},
		{
			name: "arbitrary 64 bytes",
			key:  []byte("arbitrary-length-key-bytes-for-digest-testing-purpose-longer-than-32"),
		},
		{
			name: "single byte",
			key:  []byte{0x42},
		},
		{
			name: "empty key",
			key:  []byte{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id1 := keyIDFor(tc.key)
			id2 := keyIDFor(tc.key)

			// 1. Determinism
			if id1 != id2 {
				t.Fatalf("keyIDFor is not deterministic: %q != %q", id1, id2)
			}

			// 2. Length: exactly 32 hex characters (128 bits)
			if len(id1) != 32 {
				t.Fatalf("len(keyIDFor) = %d, want 32", len(id1))
			}

			// 3. Alphabet: all lowercase hex characters [0-9a-f]
			for i, r := range id1 {
				if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
					t.Fatalf("keyIDFor[%d] = %q is not lowercase hex (full id: %q)", i, r, id1)
				}
			}

			// 4. Prefix relationship against an independently computed digest
			fullDigest := sha256.Sum256(tc.key)
			fullHex := hex.EncodeToString(fullDigest[:])
			if !strings.HasPrefix(fullHex, id1) {
				t.Fatalf("keyIDFor(%q) = %q is not a prefix of independent full digest %q", tc.key, id1, fullHex)
			}
			if id1 != fullHex[:32] {
				t.Fatalf("keyIDFor(%q) = %q, want fullHex[:32] %q", tc.key, id1, fullHex[:32])
			}
		})
	}

	// 5. Collision resistance / distinct keys produce different IDs
	distinctKeys := [][]byte{
		[]byte("key-alpha-1234567890123456789012"),
		[]byte("key-beta--1234567890123456789012"),
		[]byte("key-gamma-1234567890123456789012"),
	}
	seenIDs := make(map[string][]byte)
	for _, key := range distinctKeys {
		id := keyIDFor(key)
		if existingKey, exists := seenIDs[id]; exists {
			t.Fatalf("collision detected for distinct keys: keyIDFor(%q) == keyIDFor(%q) == %q", key, existingKey, id)
		}
		seenIDs[id] = key
	}
}

func TestStoreAppendOnlyRefusesOverwrite(t *testing.T) {
	s, _, root, _ := testStore(t)

	sessionID := "test-session-append-only"
	receiptCore := func(index int64, prev value) *vObject {
		core := newObject()
		core.set("receiptVersion", vString(receiptVersion))
		core.set("sessionId", vString(sessionID))
		core.set("callIndex", vInt(index))
		core.set("prevSignature", prev)
		core.set("source", vString("s"))
		core.set("argumentsDigest", vString("hmac-sha256:"+strings.Repeat("0", 64)))
		core.set("resultDigest", vString("sha256:"+strings.Repeat("1", 64)))
		core.set("servedAt", vString("2026-08-16T00:00:00Z"))
		core.set("authority", vString("gateway:test"))
		return core
	}
	core := receiptCore(0, vNull{})

	_, sig, err := s.stamp(core)
	if err != nil {
		t.Fatalf("first stamp failed: %v", err)
	}
	if sig == "" {
		t.Fatal("stamp returned empty signature")
	}

	receiptPath := filepath.Join(root, "receipts", sessionID, "0.json")
	originalBytes, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("read original receipt at %s: %v", receiptPath, err)
	}

	// 1. Attempting to stamp again with the same callIndex in the same session must fail
	duplicateCore := receiptCore(0, vNull{})
	duplicateCore.set("resultDigest", vString("sha256:"+strings.Repeat("2", 64)))
	_, _, err = s.stamp(duplicateCore)
	if err == nil {
		t.Fatal("expected second stamp with duplicate callIndex to fail, but it succeeded")
	}
	if !strings.Contains(err.Error(), "receipt already exists (append-only)") {
		t.Fatalf("unexpected error message: %v", err)
	}

	// 2. Verify original receipt content is untouched and unmodified
	currentBytes, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("read receipt after failed stamp: %v", err)
	}
	if !bytes.Equal(originalBytes, currentBytes) {
		t.Fatalf("receipt file content altered after failed overwrite: got %s, want %s", currentBytes, originalBytes)
	}

	// 3. A refused stamp must not leave a temporary or partial file behind
	entries, err := os.ReadDir(filepath.Dir(receiptPath))
	if err != nil {
		t.Fatalf("read session directory after failed stamp: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "0.json" {
		t.Fatalf("session directory after failed stamp = %v, want only 0.json", entries)
	}

	// 4. The next callIndex in the same session must still be accepted
	if _, _, err := s.stamp(receiptCore(1, vString(sig))); err != nil {
		t.Fatalf("stamp at next callIndex failed: %v", err)
	}

	// 5. Direct write with exclusive=true must also refuse to overwrite
	err = fsWriteFile(receiptPath, []byte("tampered content"), true)
	if err == nil {
		t.Fatal("expected write with exclusive=true on existing file to fail, but succeeded")
	}
	if !strings.Contains(err.Error(), "receipt already exists (append-only)") {
		t.Fatalf("unexpected write error message: %v", err)
	}

	// 6. Verify file content remains exactly identical to original bytes
	afterWriteBytes, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("read receipt after direct write attempt: %v", err)
	}
	if !bytes.Equal(originalBytes, afterWriteBytes) {
		t.Fatalf("receipt content overwritten: got %s, want %s", afterWriteBytes, originalBytes)
	}
}

func TestUnreadableReceiptsPermissionsRefusal(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("permission fixtures are platform-bound and bypassed by root")
	}

	t.Run("receipts directory is unreadable", func(t *testing.T) {
		_, _, storeRoot, _ := testStore(t)
		receiptsPath := filepath.Join(storeRoot, "receipts")

		if err := os.Chmod(receiptsPath, 0o111); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(receiptsPath, 0o755)

		_, err := listSessions(storeRoot)
		if err == nil {
			t.Fatal("verifier should refuse (return error) when receipts is unreadable")
		}
	})

	t.Run("storeRoot is unreadable", func(t *testing.T) {
		_, _, storeRoot, _ := testStore(t)

		if err := os.Chmod(storeRoot, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(storeRoot, 0o755)

		_, err := listSessions(storeRoot)
		if err == nil {
			t.Fatal("verifier should refuse (return error) when storeRoot is unreadable")
		}
	})
}

func TestLoadSealDropShapes(t *testing.T) {
	st, _, _, _ := testStore(t)
	priv := st.private
	pub := st.publicKey
	session := "drop-shapes"
	kid := keyIDFor(pub)

	for _, tt := range []struct {
		name     string
		lines    string
		wantSeal int // number of seals expected to load
		wantCID  int64
		why      string
	}{
		{
			name:  "not JSON at all",
			lines: "this is not json\n",
			why:   "parseJSON fails; dropped before any member is read",
		},
		{
			name:  "array instead of object",
			lines: `[1,2,3]` + "\n",
			why:   "parseJSON succeeds but the result is not *vObject; dropped",
		},
		{
			name: "missing member (sealedAt dropped)",
			lines: func() string {
				// We sign an empty sealedAt because if missing, a string member query yields "".
				sig := ed25519.Sign(priv, sealSigningInput(session, 5, "", kid))
				obj := map[string]any{
					"sessionId":  session,
					"finalCount": 5,
					"keyId":      kid,
					"signature":  hex.EncodeToString(sig),
				}
				out, _ := json.Marshal(obj)
				return string(out) + "\n"
			}(),
			why: "the ok1…ok5 gate drops it before the signature check",
		},
		{
			name: "finalCount is a string",
			lines: func() string {
				// We sign count 0 because a failed type assertion yields the zero value.
				sig := ed25519.Sign(priv, sealSigningInput(session, 0, "t", kid))
				obj := map[string]any{
					"sessionId":  session,
					"finalCount": "five",
					"sealedAt":   "t",
					"keyId":      kid,
					"signature":  hex.EncodeToString(sig),
				}
				out, _ := json.Marshal(obj)
				return string(out) + "\n"
			}(),
			why: "countV.(vInt) fails; string is not an integer",
		},
		{
			// json.Marshal would write 3, not 3.0, so we write raw JSON.
			name: "finalCount is a float literal",
			lines: func() string {
				// We sign count 3 since the parsed float matches this value.
				sig := ed25519.Sign(priv, sealSigningInput(session, 3, "t", kid))
				return `{"sessionId":"` + session + `","finalCount":3.0,"sealedAt":"t","keyId":"` + kid + `","signature":"` + hex.EncodeToString(sig) + `"}` + "\n"
			}(),
			why: "parseJSON rejects float; never reaches the seal checks",
		},
		{
			// json.Marshal deduplicates map keys, so we write raw JSON.
			name: "duplicate member name",
			lines: func() string {
				// We sign count 5 because that is the valid count in the JSON.
				sig := ed25519.Sign(priv, sealSigningInput(session, 5, "t", kid))
				return `{"sessionId":"` + session + `","sessionId":"` + session + `","finalCount":5,"sealedAt":"t","keyId":"` + kid + `","signature":"` + hex.EncodeToString(sig) + `"}` + "\n"
			}(),
			why: "parseJSON rejects duplicate names (canon.go:254); never reaches the seal checks",
		},
		{
			name: "signature is valid hex but wrong length (4 chars)",
			lines: func() string {
				sig := ed25519.Sign(priv, sealSigningInput(session, 5, "t", kid))
				obj := map[string]any{
					"sessionId":  session,
					"finalCount": 5,
					"sealedAt":   "t",
					"keyId":      kid,
					"signature":  hex.EncodeToString(sig)[:4],
				}
				out, _ := json.Marshal(obj)
				return string(out) + "\n"
			}(),
			// This leg is provably unholdable because Go's ed25519.Verify naturally rejects wrong-size signatures.
			why: "hex.DecodeString succeeds but len(sig) != ed25519.SignatureSize",
		},
		{
			name: "signature has decode error",
			lines: func() string {
				sig := ed25519.Sign(priv, sealSigningInput(session, 5, "t", kid))
				obj := map[string]any{
					"sessionId":  session,
					"finalCount": 5,
					"sealedAt":   "t",
					"keyId":      kid,
					"signature":  hex.EncodeToString(sig) + "ZZ",
				}
				out, _ := json.Marshal(obj)
				return string(out) + "\n"
			}(),
			why: "hex.DecodeString fails because of non-hex chars; dropped at the decode check",
		},
		{
			name: "Foreign keyId",
			lines: func() string {
				_, dummyPriv, _ := ed25519.GenerateKey(nil)
				foreignKid := keyIDFor(dummyPriv.Public().(ed25519.PublicKey))
				return sealLineKeyID(t, priv, session, 5, foreignKid)
			}(),
			why: "signed by correct key but names a foreign keyId",
		},
		{
			name: "Wrong signature",
			lines: func() string {
				obj := map[string]any{
					"sessionId":  session,
					"finalCount": 5,
					"sealedAt":   "t",
					"keyId":      kid,
					"signature":  strings.Repeat("0", 128),
				}
				out, _ := json.Marshal(obj)
				return string(out) + "\n"
			}(),
			why: "signature is well-formed but fails verification",
		},
		{
			name:  "finalCount one below the canonical range, correctly signed",
			lines: sealLine(t, priv, session, minSafeInteger-1),
			why:   "parseJSON refuses an integer outside SPEC.md §1.1's range, so a seal counting -2^53 never reaches the seal checks, while one counting -(2^53-1) loads (below)",
		},

		// must NOT drop
		{
			name:     "correctly signed seal loads",
			lines:    sealLine(t, priv, session, 5),
			wantSeal: 1,
			wantCID:  5,
			why:      "discriminating: the table is not vacuous — a valid seal does load",
		},
		{
			name:     "zero-count seal loads",
			lines:    sealLine(t, priv, session, 0),
			wantSeal: 1,
			wantCID:  0,
			why:      "0 is a valid finalCount",
		},
		{
			name:     "negative finalCount with correct signature loads",
			lines:    sealLine(t, priv, session, -1),
			wantSeal: 1,
			wantCID:  -1,
			why:      "SPEC.md §3 makes finalCount an integer (§1.1) and nothing more, and §4 step 2 drops a seal for its keyId or its signature, never for its count: a validly signed seal counting below zero loads",
		},
		{
			name:     "the least finalCount the canonical parser admits loads",
			lines:    sealLine(t, priv, session, minSafeInteger),
			wantSeal: 1,
			wantCID:  minSafeInteger,
			why:      "a validly signed seal counting -(2^53-1), the least integer SPEC.md §1.1 admits, loads",
		},
		{
			name:     "blank and whitespace lines beside a good seal",
			lines:    "\n   \n	\n" + sealLine(t, priv, session, 5) + "\n\n  \n",
			wantSeal: 1,
			wantCID:  5,
			why:      "blank/whitespace lines must not disturb a valid seal",
		},

		// two loadable seals for one session
		{
			name:     "tie-break: first wins (5 then 3)",
			lines:    sealLine(t, priv, session, 5) + sealLine(t, priv, session, 3),
			wantSeal: 1,
			wantCID:  5,
			why:      "SPEC.md §4 step 2: the first wins; second seal for same session is dropped",
		},
		{
			name:     "tie-break: first wins (3 then 5)",
			lines:    sealLine(t, priv, session, 3) + sealLine(t, priv, session, 5),
			wantSeal: 1,
			wantCID:  3,
			why:      "both orders must agree: the first line's count wins",
		},
		{
			name:     "tie-break: first wins (-1 then 1)",
			lines:    sealLine(t, priv, session, -1) + sealLine(t, priv, session, 1),
			wantSeal: 1,
			wantCID:  -1,
			why:      "a seal counting below zero is loadable, so it is the first loadable seal and the later one is dropped",
		},
		{
			name: "tie-break: first by line, not by sealedAt (3 at :02, 1 at :01, 5 at :03)",
			lines: sealLineAt(t, priv, session, 3, "2026-07-31T00:00:02Z") +
				sealLineAt(t, priv, session, 1, "2026-07-31T00:00:01Z") +
				sealLineAt(t, priv, session, 5, "2026-07-31T00:00:03Z"),
			wantSeal: 1,
			wantCID:  3,
			why:      "the first seal is the first line (§3's registry is append-only, one seal per line); a reader letting the earliest or latest sealedAt, the last line, or the smallest or largest count win loads 1 or 5",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			regPath := filepath.Join(t.TempDir(), "registry.jsonl")
			if err := os.WriteFile(regPath, []byte(tt.lines), 0o600); err != nil {
				t.Fatal(err)
			}

			seals, order, err := loadSeals(regPath, pub)
			if err != nil {
				t.Fatalf("loadSeals returned error: %v", err)
			}

			if len(seals) != tt.wantSeal {
				t.Fatalf("loadSeals loaded %d seal(s), want %d — %s", len(seals), tt.wantSeal, tt.why)
			}
			// The order is what §4 step 4 walks for a sealed session the
			// store lacks, so a loaded seal missing from it is never
			// reported missing.
			if len(order) != len(seals) {
				t.Fatalf("loadSeals ordered %d session(s) for %d seal(s): %v — %s", len(order), len(seals), order, tt.why)
			}
			for _, sessionID := range order {
				if _, ok := seals[sessionID]; !ok {
					t.Fatalf("loadSeals ordered session %q it did not load — %s", sessionID, tt.why)
				}
			}

			for _, s := range seals {
				if s.finalCount != tt.wantCID {
					t.Fatalf("got finalCount=%d, want %d — %s", s.finalCount, tt.wantCID, tt.why)
				}
			}
		})
	}
}

// A seal counting below zero is a session's seal like any other (SPEC.md §3,
// §4 step 2), and the store of issue #131 is judged against it: one receipt
// in s1, and two validly signed seals for s1, counting -1 and then 1. The
// first loadable seal wins, so the session's one receipt exceeds a sealed
// count of -1 -- never ok against the seal that follows it. In the other
// order the seal counting 1 is first, and the session verifies.
func TestASealCountingBelowZeroIsTheSessionsSeal(t *testing.T) {
	for _, tt := range []struct {
		name   string
		counts []int64
		wantOK bool
		want   []map[string]any
	}{
		{
			name:   "-1 then 1",
			counts: []int64{-1, 1},
			wantOK: false,
			want: []map[string]any{
				{"sessionId": "s1", "callIndex": 0, "status": "ok"},
				{"sessionId": "s1", "status": "count-exceeds-seal", "have": 1, "sealed": -1},
			},
		},
		{
			name:   "1 then -1",
			counts: []int64{1, -1},
			wantOK: true,
			want: []map[string]any{
				{"sessionId": "s1", "callIndex": 0, "status": "ok"},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, _, storeRoot, registryPath := testStore(t)
			stampSession(t, st, "s1", 1)
			var lines string
			for _, count := range tt.counts {
				lines += sealLine(t, st.private, "s1", count)
			}
			if err := os.WriteFile(registryPath, []byte(lines), 0o600); err != nil {
				t.Fatal(err)
			}
			rep, err := verifyWithRegistry(storeRoot, registryPath, "gateway:test", st.publicKey)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := rep.marshal()
			if err != nil {
				t.Fatal(err)
			}
			var decoded struct {
				OK       bool             `json:"ok"`
				Findings []map[string]any `json:"findings"`
			}
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			have, want := strings.Join(sortedFindings(decoded.Findings), "|"), strings.Join(sortedFindings(tt.want), "|")
			if decoded.OK != tt.wantOK || have != want {
				t.Fatalf("ok=%v findings %s\nwant ok=%v findings %s", decoded.OK, have, tt.wantOK, want)
			}
		})
	}
}

// A line of the registry that the verifier discards cannot hold a session
// open (SPEC.md §3, issue #138). Whoever can write the registry appends a
// line that names a live session and is no seal under SPEC.md §4 step 2: a
// signature that does not verify under the gateway's own keyId, a keyId not
// the gateway's, a member missing. The session is then sealed as though the
// line were not there: an acquisition into it is admitted (§6), /seal
// answers 200 with the seal at the session's count, the line stays where it
// was with the new seal after it, the verifier loads the new seal and grades
// the session ok, and only then is a second /seal refused, since the
// session now holds a seal that loads. A writer with a reader of its own,
// one that takes any parseable line naming the session for a seal, refuses
// the first /seal here, and the session can never be sealed.
func TestADiscardedRegistryLineDoesNotHoldASessionOpen(t *testing.T) {
	own := ed25519.NewKeyFromSeed(testSeed)
	ownKeyID := keyIDFor(own.Public().(ed25519.PublicKey))
	foreign := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	foreignKeyID := keyIDFor(foreign.Public().(ed25519.PublicKey))
	if foreignKeyID == ownKeyID {
		t.Fatal("the foreign key is the gateway's own: the test tests nothing")
	}
	for _, tt := range []struct {
		name string
		line func(session string) string
	}{
		{
			// the line of the issue's reproduction
			name: "a signature that does not verify, under the gateway's own keyId",
			line: func(session string) string {
				return fmt.Sprintf(`{"finalCount":1,"keyId":"%s","sealedAt":"t","sessionId":"%s","signature":"%s"}`+"\n",
					ownKeyID, session, strings.Repeat("0", 128))
			},
		},
		{
			// the gateway's own key signed it, so only the keyId check drops it
			name: "a foreign keyId, signed by the gateway's own key",
			line: func(session string) string { return sealLineKeyID(t, own, session, 1, foreignKeyID) },
		},
		{
			name: "another gateway's seal, under its own keyId",
			line: func(session string) string { return sealLine(t, foreign, session, 1) },
		},
		{
			name: "a member missing: no signature",
			line: func(session string) string {
				return fmt.Sprintf(`{"finalCount":1,"keyId":"%s","sealedAt":"t","sessionId":"%s"}`+"\n", ownKeyID, session)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			service, server := testService(t)
			const session = "discarded"
			if code, body := post(t, server, "/acquire", `{"session":"discarded","source":"screening","arguments":{"q":"a"}}`); code != http.StatusOK {
				t.Fatalf("the first acquisition: %d %v", code, body)
			}
			line := tt.line(session)
			registry, err := os.OpenFile(service.regPath, os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := registry.WriteString(line); err != nil {
				registry.Close()
				t.Fatal(err)
			}
			if err := registry.Close(); err != nil {
				t.Fatal(err)
			}
			// the line names the session and parses, and the verifier
			// drops it: otherwise the test tests nothing
			if parsed, err := parseJSON([]byte(strings.TrimSuffix(line, "\n"))); err != nil {
				t.Fatalf("the line does not parse: the test tests nothing: %v", err)
			} else if obj, ok := parsed.(*vObject); !ok {
				t.Fatal("the line is not an object: the test tests nothing")
			} else if named, _ := memberString(obj, "sessionId"); named != session {
				t.Fatal("the line does not name the session: the test tests nothing")
			}
			if seals, _, err := loadSeals(service.regPath, service.publicKey); err != nil {
				t.Fatal(err)
			} else if _, loaded := seals[session]; loaded {
				t.Fatal("the verifier loads the line as a seal: the test tests nothing")
			}

			// §6: the line establishes no seal for an acquisition
			if code, body := post(t, server, "/acquire", `{"session":"discarded","source":"screening","arguments":{"q":"b"}}`); code != http.StatusOK {
				t.Fatalf("an acquisition after the discarded line: %d %v", code, body)
			}
			// §3: nor for a seal, which is the session's count, two
			code, sealed := post(t, server, "/seal", `{"session":"discarded"}`)
			if code != http.StatusOK {
				t.Fatalf("a seal of a session only a discarded line names: %d %v", code, sealed)
			}
			if sealed["sessionId"] != session || sealed["finalCount"] != float64(2) || sealed["keyId"] != service.keyID {
				t.Fatalf("the seal answered is not the session's at its count: %v", sealed)
			}
			// the line stays where it was, and the new seal follows it on
			// a line of its own
			data, err := os.ReadFile(service.regPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(data), line) || strings.Count(string(data), "\n") != 2 {
				t.Fatalf("the registry is not the discarded line and then the seal:\n%s", data)
			}
			seals, _, err := loadSeals(service.regPath, service.publicKey)
			if err != nil {
				t.Fatal(err)
			}
			if got, loaded := seals[session]; !loaded || got.finalCount != 2 {
				t.Fatalf("the verifier does not load the new seal at the session's count: %v", seals)
			}
			// §4: the session is sealed at its count, and the store verifies
			resp, err := http.Get(server.URL + "/verify")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var verdict struct {
				OK       bool             `json:"ok"`
				Findings []map[string]any `json:"findings"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&verdict); err != nil {
				t.Fatal(err)
			}
			want := []map[string]any{
				{"sessionId": session, "callIndex": 0, "status": "ok"},
				{"sessionId": session, "callIndex": 1, "status": "ok"},
			}
			have, wanted := strings.Join(sortedFindings(verdict.Findings), "|"), strings.Join(sortedFindings(want), "|")
			if resp.StatusCode != http.StatusOK || !verdict.OK || have != wanted {
				t.Fatalf("verify: %d ok=%v findings %s\nwant ok=true findings %s", resp.StatusCode, verdict.OK, have, wanted)
			}
			// a seal that loads is the one a second seal is refused for
			code, again := post(t, server, "/seal", `{"session":"discarded"}`)
			if code != http.StatusBadRequest || again["error"] != "session already sealed: "+session {
				t.Fatalf("a second seal: %d %v", code, again)
			}
			if _, err := service.registry.seal(session, 1, nowStamp()); err == nil || err.Error() != "session already sealed: "+session {
				t.Fatalf("a second seal through the writer itself, at a smaller count: %v", err)
			}
		})
	}
}

func TestStoreRootShapes(t *testing.T) {
	regPath := filepath.Join(t.TempDir(), "registry.jsonl")
	if err := os.WriteFile(regPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var dummyKey [ed25519.PublicKeySize]byte

	t.Run("missing root falls through", func(t *testing.T) {
		priv := ed25519.NewKeyFromSeed(testSeed)
		regPath := filepath.Join(t.TempDir(), "registry.jsonl")
		if err := os.WriteFile(regPath, []byte(sealLine(t, priv, "ghost", 3)), 0o600); err != nil {
			t.Fatal(err)
		}
		storeRoot := filepath.Join(t.TempDir(), "does-not-exist")
		rep, err := verifyWithRegistry(storeRoot, regPath, "gateway:test", priv.Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatalf("missing root must still grade, got error: %v", err)
		}
		if rep.OK {
			t.Fatal("missing root with a sealed registry graded ok: true")
		}

		// exactly one sealed-session-missing for the ghost session
		if len(rep.Findings) != 1 || rep.Findings[0]["status"] != "sealed-session-missing" {
			t.Fatalf("expected one sealed-session-missing finding, got: %v", rep.Findings)
		}
	})

	t.Run("regular file root refuses", func(t *testing.T) {
		storeRoot := filepath.Join(t.TempDir(), "regular-file")
		if err := os.WriteFile(storeRoot, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := verifyWithRegistry(storeRoot, regPath, "test", dummyKey[:])
		if err == nil || !strings.Contains(err.Error(), "store root is not a directory") {
			t.Fatalf("expected 'store root is not a directory' error, got: %v", err)
		}
	})

	t.Run("unreadable directory root refuses", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Getuid() == 0 {
			t.Skip("permission fixtures are platform-bound and bypassed by root")
		}
		storeRoot := filepath.Join(t.TempDir(), "unreadable-dir")
		if err := os.Mkdir(storeRoot, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(storeRoot, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(storeRoot, 0o755)

		_, err := verifyWithRegistry(storeRoot, regPath, "test", dummyKey[:])
		if err == nil {
			t.Fatal("verifyWithRegistry should return error for unreadable directory root")
		}
	})
}

// TestRegistryPathShapes pins the third instance of the OS-split verdict class,
// at the anchor. A registry the platform cannot reach must never be read as a
// registry that is not there: the first grades every session
// `unregistered-session` from evidence nobody looked at, the second is a fact
// about the store.
func TestRegistryPathShapes(t *testing.T) {
	t.Run("missing registry grades unregistered-session", func(t *testing.T) {
		// A store holding a stamped session is what makes the GRADE assertable.
		// An empty store can still tell a refusal from a verdict — the call
		// either errors or does not — but it grades ok: true with no findings
		// whether or not seals loaded, so it cannot pin what the grade should
		// be, which is the half a fail-open gets wrong.
		st, _, storeRoot, _ := testStore(t)
		stampSession(t, st, "s1", 2)
		regPath := filepath.Join(t.TempDir(), "registry.jsonl") // never written

		ok, counts := statuses(t, storeRoot, regPath)
		if ok {
			t.Fatalf("a stamped session against a missing registry graded ok: true (%v)", counts)
		}
		if counts["unregistered-session"] != 1 || counts["ok"] != 2 || len(counts) != 2 {
			t.Fatalf("expected one unregistered-session over two ok receipts, got: %v", counts)
		}
	})

	// No skips below: these are the legs that prove the fix on Windows, where the
	// error for a non-directory path component is ERROR_PATH_NOT_FOUND at any
	// depth and os.IsNotExist reports it as an absent registry.
	//
	// The depths are separate rows because they fail differently: the direct
	// parent is caught by statting the parent, while a file ANCESTOR is not —
	// Windows answers not-exist for the intermediate directory too, so a
	// parent-only check reports absence and grades. Only the downward walk sees
	// the file.
	for _, tt := range []struct {
		name string
		// suffix is joined onto a path that is a regular file to build the
		// registry path.
		suffix []string
	}{
		{name: "registry parent is a regular file refuses", suffix: []string{"registry.jsonl"}},
		{name: "registry ancestor is a regular file refuses", suffix: []string{"missing", "registry.jsonl"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Same store as the row above, so the rows differ only in the
			// registry path: the missing one grades, these refuse.
			st, _, storeRoot, _ := testStore(t)
			stampSession(t, st, "s1", 2)
			file := filepath.Join(t.TempDir(), "regular-file")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			regPath := filepath.Join(append([]string{file}, tt.suffix...)...)

			_, err := verifyWithRegistry(storeRoot, regPath, "gateway:test", st.publicKey)
			if err == nil {
				t.Fatal("an unreachable registry graded instead of refusing")
			}
			// The refusal must name the component the specification names, not
			// whatever the platform happened to call the failure.
			want := "registry parent path component is not a directory: " + file
			if err.Error() != want {
				t.Fatalf("got %q, want %q", err.Error(), want)
			}
		})
	}

	// A link that leads nowhere is present and unreadable, never absent: a
	// stat that follows it reports not-exist, and taking that for the
	// absence of a registry grades every session from evidence nobody read
	// -- and lets an acquisition into a session the registry would have
	// said was sealed. At the file, and at a directory above it: a directory
	// link made as one (Windows fixes a link's kind when it is made) and, on
	// Windows, a junction. A symbolic link needs a privilege on some Windows
	// hosts; where the platform refuses one for that reason the row says so
	// and stops, and any other failure to make it fails.
	for _, tt := range []struct {
		name string
		// windowsOnly marks a row only Windows can build
		windowsOnly bool
		// build returns the registry path, given a directory to work in
		// and a target that does not exist
		build func(t *testing.T, dir, nowhere string) string
		want  func(regPath string) string
	}{
		{"the registry is a link that leads nowhere refuses", false, func(t *testing.T, dir, nowhere string) string {
			regPath := filepath.Join(dir, "registry.jsonl")
			linkOrSkip(t, nowhere, regPath)
			return regPath
		}, func(regPath string) string { return "the registry is a link that leads nowhere: " + regPath }},
		{"a directory above the registry is a link that leads nowhere refuses", false, func(t *testing.T, dir, nowhere string) string {
			parent := filepath.Join(dir, "anchor")
			dirLinkToNowhere(t, nowhere, parent)
			return filepath.Join(parent, "registry.jsonl")
		}, func(regPath string) string {
			return "registry parent path component is a link that leads nowhere: " + filepath.Dir(regPath)
		}},
		{"a directory above the registry is a junction that leads nowhere refuses", true, func(t *testing.T, dir, nowhere string) string {
			parent := filepath.Join(dir, "anchor")
			junctionToNowhere(t, nowhere, parent)
			return filepath.Join(parent, "registry.jsonl")
		}, func(regPath string) string {
			return "registry parent path component is a link that leads nowhere: " + filepath.Dir(regPath)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.windowsOnly && runtime.GOOS != "windows" {
				t.Skip("a junction is Windows' own")
			}
			st, _, storeRoot, _ := testStore(t)
			stampSession(t, st, "s1", 2)
			dir := t.TempDir()
			regPath := tt.build(t, dir, filepath.Join(dir, "nothing-here"))
			_, err := verifyWithRegistry(storeRoot, regPath, "gateway:test", st.publicKey)
			if err == nil || err.Error() != tt.want(regPath) {
				t.Fatalf("got %v, want %q", err, tt.want(regPath))
			}
			if _, _, err := loadSeals(regPath, st.publicKey); err == nil {
				t.Fatal("loadSeals took a link to nothing for an absent registry")
			}
		})
	}

	// The /registry endpoint hands the anchor to verifiers that never touch this
	// filesystem, so it must classify the registry path the same way the verifier
	// does. Serving 200 with an empty body for a registry that is present and
	// unreachable would tell every one of them "no seals" — the same fail-open,
	// one process further out. Socket-free: the handler is exercised directly.
	t.Run("registry endpoint refuses an unreachable registry", func(t *testing.T) {
		root := t.TempDir()
		regDir := filepath.Join(root, "anchor")
		if err := os.Mkdir(regDir, 0o755); err != nil {
			t.Fatal(err)
		}
		regPath := filepath.Join(regDir, "registry.jsonl")
		service, err := newGatewayService(
			filepath.Join(root, "store"), testSeed, "gateway:test", regPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		handler := service.handler()

		// Swap the registry's directory for a regular file AFTER construction,
		// the way a running gateway's storage can be replaced under it.
		if err := os.RemoveAll(regDir); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(regDir, nil, 0o600); err != nil {
			t.Fatal(err)
		}

		// The status alone cannot show the endpoint and the verifier agree: on
		// POSIX the pre-fix ReadFile also errors here, and it is Windows where
		// the two answers diverge. Pinning the reason pins the classifier, so
		// an endpoint that goes back to reading the path its own way fails this
		// row on every platform rather than only in Windows CI. The reason is
		// said on the engine's stderr, never in the answer (unservedRegistry).
		said := unservedRegistry(t, service, handler)
		want := "serve: /registry answered 500: registry parent path component is not a directory: " + regDir + "\n"
		if said != want {
			t.Fatalf("the engine said %q; want %q — the endpoint is not using the "+
				"classifier the verifier uses", said, want)
		}
	})
}

func TestArgumentsDigest(t *testing.T) {
	// Version 2's keyed digest, pinned as it was: the form a consumer on
	// --receipt-version 2 still receives.
	service, server := testService(t)
	service.receiptVersion = receiptVersion

	// 1. Format: "hmac-sha256:" + exactly 64 lowercase hex characters
	getArgumentsDigest := func(body map[string]any) string {
		t.Helper()
		receipt, ok := body["receipt"].(map[string]any)
		if !ok {
			t.Fatal("response has no receipt")
		}
		d, ok := receipt["argumentsDigest"].(string)
		if !ok {
			t.Fatal("receipt has no argumentsDigest")
		}
		return d
	}

	digestPattern := regexp.MustCompile(`^hmac-sha256:[0-9a-f]{64}$`)

	code, resp := post(t, server, "/acquire",
		`{"session":"args-fmt","source":"screening","arguments":{"q":"alpha"}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire failed: %d %v", code, resp)
	}
	d1 := getArgumentsDigest(resp)
	if !digestPattern.MatchString(d1) {
		t.Fatalf("argumentsDigest = %q, want hmac-sha256: + 64 lowercase hex", d1)
	}

	// 2. Same arguments in different sessions produce the same digest
	code, resp2 := post(t, server, "/acquire",
		`{"session":"args-det-2","source":"screening","arguments":{"q":"alpha"}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire failed: %d %v", code, resp2)
	}
	d2 := getArgumentsDigest(resp2)
	if d1 != d2 {
		t.Fatalf("same arguments in different sessions produced different digests: %q vs %q", d1, d2)
	}

	// 3. Different arguments produce a different digest
	code, resp3 := post(t, server, "/acquire",
		`{"session":"args-diff","source":"screening","arguments":{"q":"bravo"}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire failed: %d %v", code, resp3)
	}
	d3 := getArgumentsDigest(resp3)
	if d1 == d3 {
		t.Fatalf("different arguments produced the same digest: %q", d1)
	}

	// 4. The digest is NOT the plain SHA-256 of the canonical arguments
	obj := &vObject{byName: map[string]value{"q": vString("alpha")},
		names: []string{"q"}}
	canonicalArgs := canon(obj)
	hash := sha256.Sum256(canonicalArgs)
	hexOnly := strings.TrimPrefix(d1, "hmac-sha256:")
	if hexOnly == hex.EncodeToString(hash[:]) {
		t.Fatalf("the hex portion of argumentsDigest matches plain SHA-256 — keyed commitment is broken")
	}

	// 5. Recomputing HMAC under argumentsKey reproduces the digest exactly
	mac := hmac.New(sha256.New, argumentsKey(testSeed))
	mac.Write(append([]byte("args:"), canonicalArgs...))
	expected := "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
	if d1 != expected {
		t.Fatalf("argumentsDigest = %q, recomputed = %q — digest does not reproduce from construction", d1, expected)
	}

	// 6. The derivation itself is pinned with a byte-literal digest
	const pinnedDigest = "hmac-sha256:877dcd76b5c1748c3508592122aad72a2f89276b4980ad18b5e8f6842d4a2add"
	if d1 != pinnedDigest {
		t.Fatalf("argumentsDigest = %q, want byte-literal %q — derivation drifted", d1, pinnedDigest)
	}
}

func TestArgumentsDigestChangesWithSeed(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	seed1 := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") // 32 bytes
	seed2 := []byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") // 32 bytes

	root1 := t.TempDir()
	service1, err := newGatewayService(
		filepath.Join(root1, "store"), seed1, "gateway:test",
		filepath.Join(root1, "registry.jsonl"),
		map[string]sourceSpec{"screening": {argv: []string{os.Args[0]}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	service1.receiptVersion = receiptVersion
	server1 := httptest.NewServer(service1.handler())
	defer server1.Close()

	root2 := t.TempDir()
	service2, err := newGatewayService(
		filepath.Join(root2, "store"), seed2, "gateway:test",
		filepath.Join(root2, "registry.jsonl"),
		map[string]sourceSpec{"screening": {argv: []string{os.Args[0]}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	service2.receiptVersion = receiptVersion
	server2 := httptest.NewServer(service2.handler())
	defer server2.Close()

	args := `{"session":"seed-test","source":"screening","arguments":{"q":"test"}}`

	code1, resp1 := post(t, server1, "/acquire", args)
	if code1 != http.StatusOK {
		t.Fatalf("first acquire failed: %d %v", code1, resp1)
	}
	d1 := resp1["receipt"].(map[string]any)["argumentsDigest"].(string)

	code2, resp2 := post(t, server2, "/acquire", args)
	if code2 != http.StatusOK {
		t.Fatalf("second acquire failed: %d %v", code2, resp2)
	}
	d2 := resp2["receipt"].(map[string]any)["argumentsDigest"].(string)

	if d1 == d2 {
		t.Fatalf("argumentsDigest did not change when seed changed: %q == %q", d1, d2)
	}
}

// TestCmdConformExitStatus pins the exit-status contract: when the corpus
// finds disagreements, cmdConform must return 1. CI gates on this; a
// conformance runner that under-reports is exactly the "suite with no teeth"
// this file exists to guard against. The healthy direction is asserted in the
// same test so it cannot pass by always reporting failure, and 1 is
// distinguished from 2 (corpus could not be run).
//
// The deliberately-wrong implementation is the test binary itself as a helper
// (via GATEWAY_TEST_CONFORM_HELPER), answering canon with a trailing newline
// — the default of nearly every shell pipeline — and delegating verify to
// cmdVerify so store vectors pass and the exit-1 comes from canon
// disagreements, the exact code path under test.
func TestCmdConformExitStatus(t *testing.T) {
	// Healthy: in-process agrees with frozen corpus -> 0 and empty failures.
	if rc := cmdConform([]string{"--corpus", corpusDir}); rc != 0 {
		t.Fatalf("cmdConform healthy returned %d, want 0", rc)
	}
	failures, _, err := runCorpus(corpusDir, inProcess{})
	if err != nil {
		t.Fatalf("runCorpus healthy: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("healthy impl produced %d failures, want 0: %v", len(failures), failures)
	}

	// Wrong: via --impl helper -> non-zero and non-empty, specifically 1 not 2.
	t.Setenv(envConformHelper, "1")
	impl := subprocess{argv: []string{os.Args[0]}}
	failures, _, err = runCorpus(corpusDir, impl)
	if err != nil {
		t.Fatalf("runCorpus wrong impl returned error (would be exit 2): %v", err)
	}
	if len(failures) == 0 {
		t.Fatal("wrong impl produced no failures, want non-empty")
	}
	rc := cmdConform([]string{"--impl", os.Args[0], "--corpus", corpusDir})
	if rc != 1 {
		t.Fatalf("cmdConform --impl wrong returned %d, want 1 (2 is corpus error, not disagreement)", rc)
	}
}

// conformStubUsage is what the stub's refusals write on standard error.
const conformStubUsage = "usage: verify <store-root> <registry-path> <authority> [<decision-records-dir>]"

// conformStub answers the process contract as an implementation that agrees
// with every vector written before observations were compared and the option
// carried (#398), but for the mode's one difference in verify:
//
//   - faithful: none, the reference's verdict, the option taken;
//   - ignore-option: --ordinary-seals-only taken and ignored, as a verifier
//     written before the option that skips what it does not know;
//   - no-observations: the observations left out, as a verifier written
//     before them;
//   - older: both of those;
//   - observations-twice: each observation reported twice;
//   - observations-malformed: an observations member that is no array, on
//     every verdict;
//   - rejects-option: --ordinary-seals-only refused as an option it does not
//     know, the usage on standard error, nothing on standard output, and
//     exit 64, as a verifier written before the option that refuses what it
//     does not know;
//   - rejects-artifacts: --artifacts refused so, as a verifier written
//     before supplied bytes (SPEC.md §4, "Supplied bytes");
//   - no-verdict: every verify refused so, the option or not;
//   - observation-kept-under-option: under --ordinary-seals-only, the
//     finding sealed-after-interruption and, beside it, the observation the
//     verdict without the option carries, which the option takes away;
//   - edit: the reference's verdict and witness answer, the option taken,
//     with the edit the first argument names made to the text
//     (editedAnswer), the contract's arguments after it.
func conformStub(mode string, args []string) int {
	edit := ""
	if mode == "edit" && len(args) > 0 {
		edit, args = args[0], args[1:]
	}
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "canon":
		src, _ := io.ReadAll(os.Stdin)
		out, err := canonText(src)
		if err != nil {
			return 1
		}
		os.Stdout.Write(out)
		return 0
	case "witness":
		if mode != "edit" {
			return witnessContract(args[1:], os.Stdout, os.Stderr)
		}
		var answer bytes.Buffer
		if rc := witnessContract(args[1:], &answer, os.Stderr); rc != 0 {
			return rc
		}
		return writeEdited(answer.Bytes(), edit)
	case "verify":
	default:
		return 2
	}
	args = args[1:]
	if mode == "faithful" {
		return cmdVerify(args)
	}
	if mode == "rejects-option" || mode == "rejects-artifacts" || mode == "rejects-scope" || mode == "no-verdict" {
		if mode == "no-verdict" || (mode == "rejects-option" && len(args) > 0 && args[0] == "--ordinary-seals-only") ||
			(mode == "rejects-artifacts" && slices.Contains(args, "--artifacts")) ||
			(mode == "rejects-scope" && len(args) > 0 && args[0] == "--scope") {
			fmt.Fprintln(os.Stderr, conformStubUsage)
			return 64
		}
		return cmdVerify(args)
	}
	// --public-key-alg ES256 first, as gateway verify takes it: every
	// stub pins the key as the faithful one does.
	pinAlg := algEd25519
	if len(args) > 1 && args[0] == "--public-key-alg" && args[1] == algES256 {
		pinAlg, args = algES256, args[2:]
	}
	// --scope first, as gateway verify takes it: every stub cuts the
	// verdict as the faithful one does.
	scope := ""
	if len(args) > 1 && args[0] == "--scope" {
		scope, args = args[1], args[2:]
	}
	// --scope-export after it, as gateway verify takes it: every stub
	// reads an export by scope as the faithful one does.
	scopeExport := len(args) > 0 && args[0] == "--scope-export"
	if scopeExport {
		args = args[1:]
	}
	option := len(args) > 0 && args[0] == "--ordinary-seals-only"
	if option {
		args = args[1:]
	}
	supplied := ""
	if len(args) > 1 && args[0] == "--artifacts" {
		supplied, args = args[1], args[2:]
	}
	// --require-journal after it, once for each name, as gateway verify
	// takes it (ADR-0056 §6): every stub requires the journal as the
	// faithful one does.
	var requireJournal []string
	for len(args) > 1 && args[0] == "--require-journal" {
		requireJournal, args = append(requireJournal, args[1]), args[2:]
	}
	previous := ""
	if len(args) > 1 && args[0] == "--previous" {
		previous, args = args[1], args[2:]
	}
	if mode == "ignore-option" || mode == "older" {
		option = false
	}
	if len(args) < 3 || len(args) > 4 {
		return 2
	}
	decisionRecords := ""
	if len(args) == 4 {
		decisionRecords = args[3]
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 1
	}
	publicKey, err := readPinnedKey(pinAlg, raw)
	if err != nil {
		return 1
	}
	rep, err := verifierByReading(option, scope, scopeExport, previous)(args[0], args[1], args[2], decisionRecords, supplied, heldKey{alg: pinAlg, key: publicKey})
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify:", err)
		return 1
	}
	rep.requireJournals(requireJournal)
	switch mode {
	case "ignore-option", "edit":
	case "no-observations", "older":
		rep.Observations = nil
	case "observations-twice":
		rep.Observations = append(rep.Observations, rep.Observations...)
	case "observations-malformed":
	case "observation-kept-under-option":
		if option {
			plain, err := verifierByReading(false, scope, scopeExport)(args[0], args[1], args[2], decisionRecords, supplied, heldKey{alg: pinAlg, key: publicKey})
			if err != nil {
				fmt.Fprintln(os.Stderr, "verify:", err)
				return 1
			}
			for _, observed := range plain.Observations {
				if observed["observation"] == "sealed-after-interruption" {
					rep.Observations = append(rep.Observations, observed)
				}
			}
		}
	default:
		return 2
	}
	out, err := rep.marshal()
	if err != nil {
		return 1
	}
	if mode == "observations-malformed" {
		var verdict map[string]any
		if err := json.Unmarshal(out, &verdict); err != nil {
			return 1
		}
		verdict["observations"] = "none"
		if out, err = json.Marshal(verdict); err != nil {
			return 1
		}
	}
	if mode == "edit" {
		return writeEdited(out, edit)
	}
	os.Stdout.Write(out)
	return 0
}

// writeEdited writes an answer with the edit made (editedAnswer).
func writeEdited(answer []byte, edit string) int {
	edited, err := editedAnswer(answer, edit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "edit:", err)
		return 2
	}
	os.Stdout.Write(edited)
	return 0
}

// editedAnswer is an answer, a JSON object, with one of its members written
// otherwise, the edit "how:member" -- or "how:member.inner", a member of the
// object the member is, or of the first object in the array it is. Where
// the answer gives no such member, or it holds no object, the answer is
// unchanged. How:
//
//   - alone: the member under its name in capitals (OK, FINDINGS), its value
//     as it was;
//   - beside: the member as it was, between its name capitalized (Ok,
//     Findings) and its name in capitals, each holding a wrong value
//     (wrongValue), so a reader that took either for the member disagrees;
//   - twice: the member, then the member again, its value the same;
//   - wrong-first: the member with a wrong value, then as it was, which is
//     what a reader keeping the last occurrence reads;
//   - right-first: the member as it was, then with a wrong value;
//   - cut, naming no member: the answer without its last byte, no JSON
//     value.
func editedAnswer(answer []byte, edit string) ([]byte, error) {
	how, path, _ := strings.Cut(edit, ":")
	if how == "cut" {
		whole := bytes.TrimSpace(answer)
		return whole[:len(whole)-1], nil
	}
	outer, inner, nested := strings.Cut(path, ".")
	object := reflect.TypeFor[map[string]any]()
	members, err := objectMembers(answer, object)
	if err != nil {
		return nil, err
	}
	if !nested {
		return objectText(editMember(members, outer, how)), nil
	}
	i := slices.IndexFunc(members, func(m jsonMember) bool { return m.name == outer })
	if i < 0 {
		return answer, nil
	}
	if inside, err := objectMembers(members[i].value, object); err == nil {
		members[i].value = objectText(editMember(inside, inner, how))
		return objectText(members), nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(members[i].value, &items); err != nil || len(items) == 0 {
		return answer, nil
	}
	first, err := objectMembers(items[0], object)
	if err != nil {
		return answer, nil
	}
	items[0] = objectText(editMember(first, inner, how))
	var array bytes.Buffer
	array.WriteByte('[')
	for j, item := range items {
		if j > 0 {
			array.WriteByte(',')
		}
		array.Write(item)
	}
	array.WriteByte(']')
	members[i].value = array.Bytes()
	return objectText(members), nil
}

// editMember is the members with the one named written as how says
// (editedAnswer).
func editMember(members []jsonMember, name, how string) []jsonMember {
	i := slices.IndexFunc(members, func(m jsonMember) bool { return m.name == name })
	if i < 0 {
		return members
	}
	right := members[i].value
	wrong := wrongValue(name, right)
	capitalized := strings.ToUpper(name[:1]) + name[1:]
	var with []jsonMember
	switch how {
	case "alone":
		with = []jsonMember{{strings.ToUpper(name), right}}
	case "beside":
		with = []jsonMember{{capitalized, wrong}, {name, right}, {strings.ToUpper(name), wrong}}
	case "twice":
		with = []jsonMember{{name, right}, {name, right}}
	case "wrong-first":
		with = []jsonMember{{name, wrong}, {name, right}}
	case "right-first":
		with = []jsonMember{{name, right}, {name, wrong}}
	default:
		panic("no edit " + how)
	}
	return slices.Concat(members[:i], with, members[i+1:])
}

// wrongValue is a value of the member other than right, and other than any
// a vector expects: true for false and false for true, and otherwise one
// no vector holds.
func wrongValue(name string, right json.RawMessage) json.RawMessage {
	switch string(right) {
	case "true":
		return json.RawMessage("false")
	case "false":
		return json.RawMessage("true")
	}
	wrong, known := map[string]string{
		// a verdict's
		"findings":     `[{"status":"not-a-finding"}]`,
		"observations": `[{"observation":"not-an-observation"}]`,
		"witnesses":    `[{"trail":"not-a-trail","origin":"","keyId":""}]`,
		"rotations":    `{"count":-1,"keyId":""}`,
		"status":       `"not-a-status"`,
		"observation":  `"not-an-observation"`,
		"trail":        `"not-a-trail"`,
		"count":        `-1`,
		// a witness answer's
		"refused":          `"not-a-reason"`,
		"reading":          `"not-a-reading"`,
		"headIndex":        `-1`,
		"highestIndex":     `-1`,
		"latestCheckpoint": `{"index":-1,"sequence":-1,"witnessedAt":""}`,
		"conflicts":        `[-1]`,
		"index":            `-1`,
		"sequence":         `-1`,
		"witnessedAt":      `""`,
	}[name]
	if !known {
		panic("no wrong value of " + name)
	}
	return json.RawMessage(wrong)
}

// objectText is an object of the members, in order, a name given twice
// written twice.
func objectText(members []jsonMember) json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			b.WriteByte(',')
		}
		name, _ := json.Marshal(m.name)
		b.Write(name)
		b.WriteByte(':')
		b.Write(m.value)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// A verifier that agrees with every vector written before #398 and reports no
// observations, or takes --ordinary-seals-only and ignores it, or both, is
// caught by the vectors that state observations or run under the option, and
// by those alone (SPEC.md §7); so is one that reports an observation twice,
// since they are compared as a multiset. One whose observations member is no
// array disagrees with every vector that states observations and with no
// other: the member is not read where a vector does not state it. One that
// refuses the option, giving no verdict, disagrees with each vector run
// under it, and the run goes on, as does one that refuses --artifacts with
// each vector that supplies bytes (SPEC.md §1.3a); one that gives no verdict
// for a vector run without either option stops the run. One that finds the session so under the
// option and still observes it is caught through the vectors that expect no
// observation under the option. Each is the test binary driven through
// the process contract, as `gateway conform --impl` drives one, and the
// faithful one, which takes the option, agrees with every vector.
func TestCorpusCatchesAVerifierThatReportsNoObservationsOrIgnoresTheOption(t *testing.T) {
	stating := []string{
		// the store continuation (SPEC.md §3d): each states and observes continues-from
		"store-continuation-links", "store-continuation-read-alone", "store-continuation-digest-mismatch", "store-continuation-key-mismatch", "store-continuation-key-not-the-seals",
		"observations-interruption-seal", "ordinary-seals-only-interruption-seal",
		"ordinary-seals-only-interruption-seal-forged", "ordinary-seals-only-interruption-seal-twice",
		"ordinary-seals-only-valid-sealed",
	}
	underTheOption := []string{
		"ordinary-seals-only-interruption-seal", "ordinary-seals-only-interruption-seal-forged",
		"ordinary-seals-only-interruption-seal-twice", "ordinary-seals-only-valid-sealed",
		"ordinary-seals-only-handover-taken-up", "ordinary-seals-only-takeup-left-open",
	}
	// The hand-over vectors (SPEC.md §3h): those whose answer holds a
	// handed-over observation, and the others, which state none. The one
	// under the option states [] and the finding.
	handoverObserving := []string{
		"handover-after-rotation", "handover-not-taken-up-before-a-record", "handover-order-after-the-seal",
		"handover-record-carriage-return", "handover-record-respelled-copy", "handover-sealed-after-interruption",
		"handover-taken-up", "handover-taken-up-twice", "handover-taker-signed-nothing",
		"handover-takeup-by-a-retired-key", "handover-takeup-names-another-key", "p256-handover-taken-up",
		"v3-admission-handover-two-instances",
		// the take-up line of a session left open (ADR-0088): observed
		// taken-up-left-open
		"p256-takeup-left-open", "takeup-left-open", "takeup-left-open-handed-over-after",
		"takeup-left-open-sealed-after-interruption",
	}
	handoverStating := append(slices.Clone(handoverObserving),
		"ordinary-seals-only-handover-taken-up",
		"handover-head-mismatch", "handover-not-taken-up", "handover-order-count-below",
		"handover-order-holder", "handover-record-forged", "handover-record-member-more",
		"handover-rollback", "handover-scope-mismatch", "handover-session-missing",
		"handover-taken-twice", "handover-takeup-forged", "handover-takeup-member-more",
		"handover-takeup-of-an-earlier-record", "handover-takeup-respelled", "handover-takeup-under-the-record-prefix",
		"p256-handover-scope-unnamed", "p256-handover-takeup-alg-stripped", "takeup-mismatch",
		"takeup-without-handover",
		"ordinary-seals-only-takeup-left-open", "p256-takeup-left-open-scope-unnamed",
		"takeup-left-open-after-a-record", "takeup-left-open-after-the-seal", "takeup-left-open-forged",
		"takeup-left-open-head-mismatch", "takeup-left-open-names-a-record", "takeup-left-open-rollback",
		"takeup-left-open-scope-mismatch", "takeup-left-open-twice", "takeup-left-open-under-the-takeup-prefix",
	)
	// The payload-retention vectors (SPEC.md §1.3a): those that state
	// observations, those that state one at least, and those that supply
	// bytes.
	retentionStating := []string{
		"v3-artifact-missing-no-record", "v3-artifact-not-retained-bytes-changed-in-store",
		"v3-artifact-not-retained-bytes-in-store", "v3-artifact-not-retained-shared-digest",
		"v3-artifact-not-retained-supplied-elsewhere", "v3-artifact-not-retained-supplied-mismatch",
		"v3-artifact-not-retained-supplied", "v3-artifact-not-retained",
		"v3-artifact-removal-record-again-under-a-later-key", "v3-artifact-removal-record-at-line-bound",
		"v3-artifact-removal-record-changed-after-signing", "v3-artifact-removal-record-digest-differs",
		"v3-artifact-removal-record-extra-member", "v3-artifact-removal-record-forged",
		"v3-artifact-removal-record-index-differs", "v3-artifact-removal-record-key-after-the-receipt",
		"v3-artifact-removal-record-key-before-the-receipt", "v3-artifact-removal-record-names-another-receipt",
		"v3-artifact-removal-record-other-key", "v3-artifact-removal-record-over-line-bound",
		"v3-artifact-removal-record-removed-at-not-an-instant", "v3-artifact-removal-record-session-differs",
		"v3-artifact-removal-record-torn", "v3-artifact-removal-records-beside-lines-that-load-nothing",
		"v3-artifact-removed-bytes-present",
		"v3-artifact-removed-other-bytes-put-back", "v3-artifact-removed-shared-digest",
		"v3-artifact-removed-supplied-mismatch", "v3-artifact-removed-supplied", "v3-artifact-removed",
	}
	retentionObserving := []string{
		"v3-artifact-not-retained-supplied-elsewhere", "v3-artifact-not-retained",
		"v3-artifact-removal-record-again-under-a-later-key", "v3-artifact-removal-record-at-line-bound",
		"v3-artifact-removal-record-key-after-the-receipt",
		"v3-artifact-removal-record-over-line-bound", "v3-artifact-removal-records-beside-lines-that-load-nothing",
		"v3-artifact-removed-shared-digest", "v3-artifact-removed",
	}
	// The removed-session vectors (SPEC.md §1.3a, "A removed session"):
	// every one states its observations, and four observe a session removed.
	sessionRemovalStating := []string{
		"v3-session-removed", "v3-session-removed-record-changed-after-signing",
		"v3-session-removed-record-count-differs", "v3-session-removed-record-extra-member",
		"v3-session-removed-record-names-another-seal", "v3-session-removed-record-taken-away",
		"v3-session-removed-record-under-a-later-key", "v3-session-removed-record-under-an-earlier-key",
		"v3-session-removed-record-under-another-prefix", "v3-session-removed-session-still-present",
		"v3-session-removed-anchored-by-an-interruption-seal", "v3-session-removed-beside-a-seal-conflict",
		"v3-session-removed-record-names-the-second-seal", "v3-session-removed-record-under-an-unreached-key",
	}
	sessionRemovalObserving := []string{
		"v3-session-removed", "v3-session-removed-record-under-a-later-key",
		"v3-session-removed-anchored-by-an-interruption-seal", "v3-session-removed-beside-a-seal-conflict",
	}
	// The seal-of-a-scope vectors (SPEC.md §3, "A seal of version 2"): the
	// twelve that state observations each observe one, session-open where the
	// seal loads nothing, sealed-after-interruption where §3c's seal loads,
	// session-removed where a record of the seal's scope names the session.
	sealScopeObserving := []string{
		"v3-seal-scope-session-removed", "v3-seal-scope-after-interruption-over-receipts-of-none",
		"v3-seal-scope-after-interruption", "v3-seal-scope-after-interruption-mismatch",
		"v3-seal-scope-after-interruption-under-the-first-prefix", "v3-seal-scope-changed-after-signing",
		"v3-seal-scope-member-more", "v3-seal-scope-other-version", "v3-seal-scope-out-of-form",
		"v3-seal-scope-removed-after-signing", "v3-seal-scope-under-the-ordinary-prefix",
		"v3-seal-scope-version-removed-after-signing",
	}
	// The seal-of-version-3 vectors (SPEC.md §3, "A seal of version 3";
	// ADR-0042): the seven that state observations each observe one, as the
	// seal-of-a-scope vectors do.
	sealSaltedObserving := []string{
		"v3-seal-salted-after-interruption", "v3-seal-salted-after-interruption-other-salt",
		"v3-seal-salted-after-interruption-under-the-second-prefix", "v3-seal-salted-changed-after-signing",
		"v3-seal-salted-other-version", "v3-seal-salted-session-removed", "v3-seal-salted-under-the-second-prefix",
	}
	sealScopeObserving = append(sealScopeObserving, sealSaltedObserving...)
	retentionStating = append(append(retentionStating, sessionRemovalStating...), sealScopeObserving...)
	retentionObserving = append(append(retentionObserving, sessionRemovalObserving...), sealScopeObserving...)
	// the approval observation (ADR-0054), stated beside decision-record-not-compared
	retentionStating = append(retentionStating, "v3-action-single-approval-cited-again")
	retentionObserving = append(retentionObserving, "v3-action-single-approval-cited-again")
	// The operator journal vectors (ADR-0056 §6): each states its
	// observations, and each observes the artifact its removal record
	// removes, beside journal-from and journal-torn-tail where the journal
	// holds.
	journal := []string{
		"v3-journal-command-seal-missing", "v3-journal-entry-forged", "v3-journal-holds", "v3-journal-missing",
		"v3-journal-order-head", "v3-journal-order-middle", "v3-journal-range-mismatch",
		"v3-journal-staged-entry", "v3-journal-torn-tail", "v3-journal-torn-tail-loads", "v3-journal-unknown",
		// the refusal journal vectors (ADR-0059 §8), each beside the
		// operator journal of v3-journal-holds
		"v3-journal-refusal-forged", "v3-journal-refusal-holds", "v3-journal-refusal-kind-crossed",
		"v3-journal-refusal-missing", "v3-journal-refusal-order-middle", "v3-journal-refusal-scope-mismatch",
		"v3-journal-refusal-tally-full", "v3-journal-refusal-torn-tail",
		"v3-journal-refusal-tool-holds", "v3-journal-refusal-digest-without-tool",
		// remove-scope's entry naming the refusal journal it removed
		// (ADR-0059 §8, as built 2026-11-24)
		"v3-journal-remove-scope-refusal-journal", "v3-journal-remove-scope-refusal-half",
		// gateway journal reset --unscoped's entry naming the journal of the
		// sources of no scope it removed (gateway #611)
		"v3-journal-refusal-journal-reset", "v3-journal-refusal-journal-reset-half", "v3-journal-refusal-journal-reset-extra-member",
		// a platform re-read's entry (ADR-0064 §8)
		"v3-journal-platform-reread", "v3-journal-platform-reread-refused",
		"v3-journal-platform-reread-reason-applied", "v3-journal-platform-reread-out-of-order",
		// a re-read of engine configuration version 69, naming the in-flight
		// limits it changed (gateway #783)
		"v3-journal-platform-reread-in-flight", "v3-journal-platform-reread-in-flight-none",
		"v3-journal-platform-reread-in-flight-out-of-order", "v3-journal-platform-reread-in-flight-unknown-name",
		"v3-journal-identity-keys-reread-in-flight",
		// a re-read naming two scopes of one platform (ADR-0077 §6, gateway #722)
		"v3-journal-platform-reread-scopes", "v3-journal-platform-reread-scopes-out-of-order",
		// a seal within the grace after its scope's removal (ADR-0078 §4)
		"v3-journal-removed-scope-seal", "v3-journal-removed-scope-seal-grace-zero",
		// an identity key re-read's entry (ADR-0064's amendment)
		"v3-journal-identity-keys-reread", "v3-journal-identity-keys-reread-out-of-order",
		// a re-read of the MCP front's key file (ADR-0075 §6)
		"v3-journal-front-keys-reread", "v3-journal-front-keys-reread-identity-reason",
		// a repin's entry (ADR-0073 §8)
		"v3-journal-descriptor-repin",
		// an operator's abandonment of an action key (ADR-0097 §9): each of
		// its three forms, and the last changed to name no state, two
		// states, a holder alone or an attempt past the last
		"v3-journal-abandon-action-key", "v3-journal-abandon-action-key-no-state", "v3-journal-abandon-action-key-two-states",
		"v3-journal-abandon-action-key-holder-alone", "v3-journal-abandon-action-key-attempt-past-the-last",
		// an operator's release of a scope identifier marked removed
		// (ADR-0095 §8), and the entry changed to name no scope, a member of
		// another kind or a scope not an identifier, or after signing
		"v3-journal-release-scope", "v3-journal-release-scope-no-scope", "v3-journal-release-scope-member-of-another-kind",
		"v3-journal-release-scope-scope-not-an-identifier", "v3-journal-release-scope-changed-after-signing",
	}
	retentionStating = append(retentionStating, journal...)
	retentionObserving = append(retentionObserving, journal...)
	// The removal-key vectors (ADR-0092 §6): each states its observations,
	// and each observes the statements that load, beside journal-from or
	// session-retained; the two of a verdict by scope are read below.
	removalKey := []string{
		"v3-removal-key-admission-of-a-stated-key", "v3-removal-key-entry-names-another-line",
		"v3-removal-key-line-with-a-float-member",
		"v3-removal-key-lists-an-admitted-key", "v3-removal-key-names-an-acknowledging-key",
		"v3-removal-key-names-an-admitted-key", "v3-removal-key-names-an-earlier-signing-key",
		"v3-removal-key-names-the-signing-key", "v3-removal-key-replaced",
		"v3-removal-key-restated-after-a-rotation", "v3-removal-key-rotation-to-a-stated-key",
		"v3-removal-key-rotation-to-an-acknowledging-key", "v3-removal-key-run-time-line-stops-retention",
		"v3-removal-key-signs-a-platform-reread-entry", "v3-removal-key-signs-a-receipt",
		"v3-removal-key-signs-a-remove-scope-entry", "v3-removal-key-signs-a-rotation",
		"v3-removal-key-signs-a-scope-removal", "v3-removal-key-signs-a-seal", "v3-removal-key-signs-a-statement",
		"v3-removal-key-signs-a-takeup-line", "v3-removal-key-signs-an-artifact-removal",
		"v3-removal-key-signs-records-in-a-remove-scope-range", "v3-removal-key-stated",
		"v3-removal-key-statement-changed-after-signing", "v3-removal-key-statement-extra-member",
		"v3-removal-key-statement-forged", "v3-removal-key-statement-named-by-no-entry",
		"v3-removal-key-statement-out-of-order", "v3-removal-key-statement-replayed",
		"v3-removal-key-statement-window-zero", "v3-removal-key-statement-without-a-journal",
		"v3-removal-key-statement-without-a-window", "v3-removal-key-window-changed", "v3-removal-key-withdrawn",
		"v3-scope-export-holding-its-journal", "v3-scope-export-permit-early", "v3-scope-export-permit-forged",
		"v3-scope-export-permit-missing", "v3-scope-export-projection-beside-journal",
		"v3-scope-export-projection-holds", "v3-scope-export-projection-range-mismatch",
		"v3-scope-export-projection-read-whole", "v3-scope-export-projection-remove-scope-holds",
		"v3-scope-export-projection-release-scope",
		"v3-scope-export-projection-removed-scope-seal", "v3-scope-export-projection-required-absent",
		"v3-scope-export-projection-scope-removal-unheld",
		"v3-scope-export-session-retained", "v3-scope-export-session-retained-without-the-option",
		"v3-session-removed-record-with-a-permit", "v3-session-removed-record-with-an-acknowledgment",
		"v3-session-retained-acknowledgment-as-permit", "v3-session-retained-acknowledgment-before-the-seal",
		"v3-session-retained-acknowledgment-changed-after-signing",
		"v3-session-retained-acknowledgment-of-another-seal",
		"v3-session-retained-acknowledgment-under-an-unlisted-key",
		"v3-session-retained-beside-a-signing-key-record", "v3-session-retained-entry-counts-a-finished-session",
		"v3-session-retained-entry-counts-fewer-sessions",
		"v3-session-retained-entry-names-other-acknowledging-keys",
		"v3-session-retained-entry-range-holds-a-signing-key-record", "v3-session-retained-journal-deleted",
		"v3-session-retained-permit-at-the-window",
		"v3-session-retained-permit-changed-after-signing", "v3-session-retained-permit-early",
		"v3-session-retained-permit-future-dated", "v3-session-retained-permit-missing",
		"v3-session-retained-permit-of-another-seal", "v3-session-retained-permit-p256",
		"v3-session-retained-permit-time-with-offset", "v3-session-retained-permit-under-an-unlisted-key",
		"v3-session-retained-permit-under-another-listed-key",
		"v3-session-retained-permit-under-the-acknowledgment-prefix",
		"v3-session-retained-record-changed-after-signing", "v3-session-retained-record-in-no-retain-range",
		"v3-session-retained-record-of-another-scope", "v3-session-retained-record-under-an-unstated-key",
		"v3-session-retained-record-under-another-prefix", "v3-session-retained-record-without-an-acknowledgment",
		"v3-session-retained-run-after-the-withdrawal", "v3-session-retained-run-past-the-force", "v3-session-retained-run-before-the-statement",
		"v3-session-retained-run-under-a-replaced-key", "v3-session-retained-run-written-in-before-the-withdrawal",
		"v3-session-retained-seal-after-the-run", "v3-session-retained-seal-names-no-scope", "v3-session-retained-seal-of-no-receipt",
		"v3-session-retained-seal-of-section-3-form", "v3-session-retained-seal-time-leap-second",
		"v3-session-retained-seal-time-not-a-date", "v3-session-retained-seal-time-with-offset",
		"v3-session-retained-seal-under-a-later-signing-key", "v3-session-retained-two-records-both-holding",
		"v3-session-retained-two-records-one-early", "v3-session-retained-window-of-an-earlier-statement",
	}
	retentionStating = append(retentionStating, removalKey...)
	retentionObserving = append(retentionObserving, removalKey...)
	supplying := []string{
		"v3-artifact-missing-no-record", "v3-artifact-not-retained-supplied-elsewhere",
		"v3-artifact-not-retained-supplied-mismatch", "v3-artifact-not-retained-supplied",
		"v3-artifact-removed-supplied-mismatch", "v3-artifact-removed-supplied",
	}
	refusal := func(name string) string {
		return "store " + name + ": no verdict under --ordinary-seals-only: " + strconv.Quote(conformStubUsage)
	}
	refusalOfArtifacts := func(name string) string {
		return "store " + name + ": no verdict under --artifacts: " + strconv.Quote(conformStubUsage)
	}
	// the vectors of a verdict by scope, each that gives scope; those that
	// state observations, and those that expect one, are caught as the
	// others that do
	var cutting []string
	paths, err := storeVectorPaths(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		var vector storeVector
		if err := decodeVectorFile([]byte(readFile(t, p)), &vector, false); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if vector.Scope == "" {
			continue
		}
		cutting = append(cutting, vector.Name)
		stated, compared, err := vector.expectedObservations()
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if compared {
			retentionStating = append(retentionStating, vector.Name)
		}
		if len(stated) > 0 {
			retentionObserving = append(retentionObserving, vector.Name)
		}
	}
	if len(cutting) == 0 {
		t.Fatal("no vector of a verdict by scope")
	}
	refusalOfScope := func(name string) string {
		return "store " + name + ": no verdict under --scope: " + strconv.Quote(conformStubUsage)
	}
	// the store-continuation vectors (SPEC.md §3d), which state continues-from
	continuation := []string{"store-continuation-links", "store-continuation-read-alone", "store-continuation-digest-mismatch", "store-continuation-key-mismatch", "store-continuation-key-not-the-seals"}
	withContinuation := func(names ...string) []string { return append(slices.Clone(continuation), names...) }
	kept := func(name string) string {
		return "store " + name + ": observations disagree\n    expected: []\n" +
			`    produced: [{"callIndex":2,"observation":"sealed-after-interruption","sessionId":"s1"}]`
	}
	for _, c := range []struct {
		mode string
		want []string
		// exact, when set, is each failure's whole text, by vector.
		exact func(name string) string
	}{
		{"faithful", nil, nil},
		{"no-observations", slices.Concat(withContinuation("observations-interruption-seal", "ordinary-seals-only-interruption-seal-forged"), retentionObserving, handoverObserving), nil},
		{"ignore-option", []string{"ordinary-seals-only-interruption-seal", "ordinary-seals-only-interruption-seal-twice", "ordinary-seals-only-handover-taken-up", "ordinary-seals-only-takeup-left-open"}, nil},
		{"older", append(withContinuation(
			"observations-interruption-seal", "ordinary-seals-only-interruption-seal",
			"ordinary-seals-only-interruption-seal-forged", "ordinary-seals-only-interruption-seal-twice",
			"ordinary-seals-only-handover-taken-up", "ordinary-seals-only-takeup-left-open",
		), slices.Concat(retentionObserving, handoverObserving)...), nil},
		{"observations-twice", slices.Concat(withContinuation("observations-interruption-seal", "ordinary-seals-only-interruption-seal-forged"), retentionObserving, handoverObserving), nil},
		{"observations-malformed", slices.Concat(stating, retentionStating, handoverStating), nil},
		{"rejects-option", underTheOption, refusal},
		{"rejects-artifacts", supplying, refusalOfArtifacts},
		{"rejects-scope", cutting, refusalOfScope},
		// caught only through the [] the two vectors expect, the finding and
		// ok as the option makes them
		{"observation-kept-under-option", []string{
			"ordinary-seals-only-interruption-seal", "ordinary-seals-only-interruption-seal-twice",
		}, kept},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Setenv(envConformStub, c.mode)
			failures, count, err := runStoreVectors(corpusDir, subprocess{argv: []string{os.Args[0]}})
			if err != nil {
				t.Fatalf("no run: %v", err)
			}
			if count != 538 {
				t.Fatalf("%d store vectors read, want 538", count)
			}
			disagreeing := map[string]bool{}
			for _, failure := range failures {
				name, _, found := strings.Cut(strings.TrimPrefix(failure, "store "), ":")
				if !strings.HasPrefix(failure, "store ") || !found {
					t.Fatalf("a failure of no store vector: %s", failure)
				}
				disagreeing[name] = true
				if c.exact != nil && failure != c.exact(name) {
					t.Fatalf("failure:\n got %q\nwant %q", failure, c.exact(name))
				}
			}
			if c.exact != nil && len(failures) != len(disagreeing) {
				t.Fatalf("%d failures for %d vectors:\n%s", len(failures), len(disagreeing), strings.Join(failures, "\n"))
			}
			got := slices.Sorted(maps.Keys(disagreeing))
			if want := slices.Sorted(slices.Values(c.want)); !slices.Equal(got, want) {
				t.Fatalf("vectors disagreeing:\n got %v\nwant %v\n%s", got, want, strings.Join(failures, "\n"))
			}
			// Through the command itself, the whole corpus: the faithful
			// stub agrees, and the older verifier, and the one refusing the
			// option, get the disagreement exit, never no run.
			if want, run := map[string]int{"faithful": 0, "older": 1, "rejects-option": 1, "rejects-artifacts": 1, "rejects-scope": 1}[c.mode]; run {
				if rc := cmdConform([]string{"--impl", os.Args[0], "--corpus", corpusDir}); rc != want {
					t.Fatalf("gateway conform --impl, the %s stub: exit %d, want %d", c.mode, rc, want)
				}
			}
		})
	}
	// No verdict for a vector run without the option is no answer to it: the
	// run stops, exit 2, as before the option.
	t.Run("no-verdict", func(t *testing.T) {
		t.Setenv(envConformStub, "no-verdict")
		_, _, err := runStoreVectors(corpusDir, subprocess{argv: []string{os.Args[0]}})
		if want := "verify produced no verdict: " + conformStubUsage + "\n"; err == nil || err.Error() != want {
			t.Fatalf("no verdict for a plain vector: %v, want the run stopped with %q", err, want)
		}
		if rc := cmdConform([]string{"--impl", os.Args[0], "--corpus", corpusDir}); rc != 2 {
			t.Fatalf("gateway conform --impl, no verdict for a plain vector: exit %d, want 2", rc)
		}
	})
}

// No verdict is an implementation that ran and exited non-zero, and only
// that: one that could not be started is no answer to a vector, under the
// option or not, and stops the run (SPEC.md §7).
func TestNoVerdictIsAnImplementationThatRanAndExitedNonZero(t *testing.T) {
	store := t.TempDir()
	t.Setenv(envConformStub, "rejects-option")
	_, err := subprocess{argv: []string{os.Args[0]}}.verify(store, filepath.Join(store, "registry"), "a", "", "", "", false, true, nil, "", edKey(make([]byte, 32)))
	var refused noVerdict
	if !errors.As(err, &refused) || refused.stderr != conformStubUsage+"\n" {
		t.Fatalf("an implementation refusing the option: %v, want no verdict with its usage", err)
	}
	absent := filepath.Join(t.TempDir(), "no-such-implementation")
	_, err = subprocess{argv: []string{absent}}.verify(store, filepath.Join(store, "registry"), "a", "", "", "", false, true, nil, "", edKey(make([]byte, 32)))
	if err == nil || errors.As(err, &refused) {
		t.Fatalf("an implementation that could not be started: %v, want an error that is not no verdict", err)
	}
}

// What a disagreement quotes of an implementation's standard error: trimmed,
// quoted, and no more than quotedBound bytes of it, whatever it wrote.
func TestBoundedStderrQuotesAtMostTheBound(t *testing.T) {
	for _, c := range []struct{ stderr, want string }{
		{"", `""`},
		{"  usage: verify\n", `"usage: verify"`},
		{"line one\nline two\x1b[31m", `"line one\nline two\x1b[31m"`},
		{strings.Repeat("a", quotedBound), strconv.Quote(strings.Repeat("a", quotedBound))},
		{strings.Repeat("a", quotedBound+5), strconv.Quote(strings.Repeat("a", quotedBound)) + " and 5 bytes more"},
		// cut inside a character: the bytes kept are quoted, never invalid text
		{strings.Repeat("a", quotedBound-1) + "é", strconv.Quote(strings.Repeat("a", quotedBound-1)+"\xc3") + " and 1 bytes more"},
	} {
		if got := boundedStderr(c.stderr); got != c.want {
			t.Errorf("boundedStderr(%q):\n got %s\nwant %s", c.stderr, got, c.want)
		}
	}
}

// The members of a verdict, and of a witness answer, are read by their
// exact names, and an answer that gives a member twice in one object is no
// conforming answer (SPEC.md §7). For every member the runner compares, of
// both families, the reference answers as it does but for one edit of its
// answer's text (editedAnswer), read as a subprocess's answer is read
// (editing); a few cases, and gateway conform itself, drive the test binary
// so answering through the process contract, as `gateway conform --impl`
// drives an implementation:
//
//   - the member under another case alone is a member the runner does not
//     read: the vectors the member matters to disagree, as they do with an
//     answer that leaves it out, where encoding/json, matching names
//     ignoring case, reads it as the member and agrees;
//   - beside the member, under two other cases holding wrong values, it is
//     passed over and no vector disagrees, where encoding/json keeps the
//     last of the three -- but for a witness refusal, which is compared
//     whole, so that any member more disagrees;
//   - the member twice, with one value or two, in either order, disagrees
//     with every vector whose answer gives it, once each and in the same
//     words, the run going on: neither occurrence is read as the answer;
//   - and so does a member twice inside what is compared whole: a finding,
//     an observation, a witness, the rotations, a witness reading's
//     latestCheckpoint.
//
// Which vectors' answers give a member is read from the vectors, which the
// reference agrees with, but for observations, which a vector that does not
// state them leaves unread: those are the vectors the reference observes
// something in.
func TestCorpusReadsAnAnswersMembersByTheirExactNames(t *testing.T) {
	publicKey, err := corpusPublicKey(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := storeVectorPaths(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	type names = map[string]bool
	stores, okTrue, withFindings, withWitnesses, withRotations, stating, observed := names{}, names{}, names{}, names{}, names{}, names{}, names{}
	for _, path := range paths {
		var vector storeVector
		if err := decodeVectorFile([]byte(readFile(t, path)), &vector, true); err != nil {
			t.Fatal(err)
		}
		stated, _, err := vector.expectedObservations()
		if err != nil {
			t.Fatal(err)
		}
		for set, holds := range map[*names]bool{
			&stores: true, &okTrue: vector.Expected.OK, &withFindings: len(vector.Expected.Findings) > 0,
			&withWitnesses: len(vector.Expected.Witnesses) > 0, &withRotations: vector.Expected.Rotations != nil,
			&stating: len(stated) > 0,
		} {
			if holds {
				(*set)[vector.Name] = true
			}
		}
		root, storeRoot, registryPath, decisionRecords, err := materializeVector(vector)
		if err != nil {
			t.Fatal(err)
		}
		var p256 heldKey
		pin, err := vectorPin(corpusDir, vector, publicKey, &p256)
		if err != nil {
			t.Fatal(err)
		}
		verdict, err := inProcess{}.verify(storeRoot, registryPath, vector.Authority, decisionRecords, suppliedOf(vector, root), vector.Scope, vector.ScopeExport, vector.OrdinarySealsOnly, vector.RequireJournal, previousOf(vector, root), pin)
		os.RemoveAll(root)
		if err != nil {
			t.Fatal(err)
		}
		if verdict.Observations != nil {
			observed[vector.Name] = true
		}
	}
	witnessPaths, err := witnessVectorPaths(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	witnesses, refusals, readings, okReadings, withHead := names{}, names{}, names{}, names{}, names{}
	for _, path := range witnessPaths {
		vector, err := readWitnessVector(path)
		if err != nil {
			t.Fatal(err)
		}
		witnesses[vector.Name] = true
		if _, refused := vector.Expected["refused"]; refused {
			refusals[vector.Name] = true
			continue
		}
		readings[vector.Name] = true
		if vector.Expected["ok"] == true {
			okReadings[vector.Name] = true
			if vector.Expected["headIndex"] != nil {
				withHead[vector.Name] = true
			}
		}
	}
	// What the sets are, by count, so that none of them is empty by
	// accident; and every vector stating observations is one the reference
	// observes in.
	if got, want := []int{len(stores), len(okTrue), len(withFindings), len(withWitnesses), len(withRotations), len(stating),
		len(witnesses), len(refusals), len(readings), len(okReadings), len(withHead)},
		[]int{538, 143, 516, 3, 36, 213, 54, 9, 45, 14, 8}; !slices.Equal(got, want) {
		t.Fatalf("the corpus's vectors, by what their answers give: %v, want %v", got, want)
	}
	for name := range stating {
		if !observed[name] {
			t.Fatalf("%s states observations the reference does not report", name)
		}
	}

	exactly := func(text string) func(name, failure string) bool {
		return func(name, failure string) bool { return failure == name+": "+text }
	}
	shaped := func(prefix, suffix string) func(name, failure string) bool {
		return func(name, failure string) bool {
			return strings.HasPrefix(failure, name+": "+prefix) && strings.HasSuffix(failure, suffix)
		}
	}
	type expectation struct {
		family, edit string
		// want is the vectors that disagree, each once, in words says
		// accepts; with no says, none disagrees.
		want names
		says func(name, failure string) bool
	}
	var cases []expectation
	for _, m := range []struct {
		family, member string
		// given is the vectors whose answers give the member, and alone
		// those disagreeing when it is given only under another case.
		given, alone names
		says         func(name, failure string) bool
		// besideWant, besideSays: the vectors disagreeing when it is given
		// beside its name in other cases; none but for a refusal.
		besideWant names
		besideSays func(name, failure string) bool
	}{
		{"store", "ok", stores, okTrue, exactly("expected ok=true, got ok=false"), nil, nil},
		{"store", "findings", stores, withFindings, shaped("findings disagree\n    expected: [", "]\n    produced: []"), nil, nil},
		{"store", "observations", observed, stating, shaped("observations disagree\n    expected: [", "]\n    produced: []"), nil, nil},
		{"store", "witnesses", withWitnesses, withWitnesses, shaped("witnesses disagree\n    expected: [", "]\n    produced: []"), nil, nil},
		{"store", "rotations", withRotations, withRotations, shaped("rotations disagree\n    expected: {", "}\n    produced: none"), nil, nil},
		{"witness", "refused", refusals, refusals, shaped(`expected {"refused":`, "}"), refusals, shaped(`expected {"refused":`, "}")},
		{"witness", "ok", readings, readings, shaped("expected ok=", "}"), nil, nil},
		{"witness", "findings", readings, readings, exactly("findings are not an array: <nil>"), nil, nil},
		{"witness", "reading", okReadings, okReadings, shaped("reading: expected ", ", produced <nil>"), nil, nil},
		// headIndex is null without a head, and a member not given is
		// compared as null (compareWitness)
		{"witness", "headIndex", okReadings, withHead, shaped("headIndex: expected ", ", produced <nil>"), nil, nil},
		{"witness", "highestIndex", okReadings, okReadings, shaped("highestIndex: expected ", ", produced <nil>"), nil, nil},
		{"witness", "latestCheckpoint", okReadings, okReadings, shaped("latestCheckpoint: expected map[", "], produced <nil>"), nil, nil},
		{"witness", "conflicts", okReadings, okReadings, shaped("conflicts: expected [", "], produced <nil>"), nil, nil},
		{"witness", "retired", okReadings, okReadings, shaped("retired: expected ", ", produced <nil>"), nil, nil},
	} {
		twice := exactly(map[string]string{"store": "the verdict", "witness": "the answer"}[m.family] + " gives a member twice in one object: " + strconv.Quote(m.member))
		cases = append(cases,
			expectation{m.family, "alone:" + m.member, m.alone, m.says},
			expectation{m.family, "beside:" + m.member, m.besideWant, m.besideSays},
			expectation{m.family, "twice:" + m.member, m.given, twice},
			expectation{m.family, "wrong-first:" + m.member, m.given, twice},
			expectation{m.family, "right-first:" + m.member, m.given, twice},
		)
	}
	for _, n := range []struct {
		family, outer, inner string
		given                names
	}{
		{"store", "findings", "status", withFindings},
		{"store", "observations", "observation", observed},
		{"store", "witnesses", "trail", withWitnesses},
		{"store", "rotations", "count", withRotations},
		{"witness", "latestCheckpoint", "index", okReadings},
		{"witness", "latestCheckpoint", "sequence", okReadings},
		{"witness", "latestCheckpoint", "witnessedAt", okReadings},
	} {
		twice := exactly(map[string]string{"store": "the verdict", "witness": "the answer"}[n.family] + " gives a member twice in one object: " + strconv.Quote(n.inner))
		for _, how := range []string{"twice", "wrong-first"} {
			cases = append(cases, expectation{n.family, how + ":" + n.outer + "." + n.inner, n.given, twice})
		}
	}

	check := func(t *testing.T, c expectation, impl implementation) {
		t.Helper()
		run := map[string]func(string, implementation) ([]string, int, error){"store": runStoreVectors, "witness": runWitnessVectors}[c.family]
		failures, _, err := run(corpusDir, impl)
		if err != nil {
			t.Fatalf("no run: %v", err)
		}
		disagreeing := names{}
		for _, failure := range failures {
			name, _, found := strings.Cut(failure, ": ")
			if !strings.HasPrefix(name, c.family+" ") || !found || disagreeing[name] {
				t.Fatalf("a failure of no %s vector, or a second: %s", c.family, failure)
			}
			disagreeing[name] = true
			if c.says == nil || !c.says(name, failure) {
				t.Errorf("failure: %q", failure)
			}
		}
		var want []string
		for name := range c.want {
			want = append(want, c.family+" "+name)
		}
		if got := slices.Sorted(maps.Keys(disagreeing)); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
			t.Fatalf("%d vectors disagreeing, want %d:\n got %v\nwant %v", len(got), len(want), got, slices.Sorted(slices.Values(want)))
		}
	}
	for _, c := range cases {
		t.Run(c.family+"/"+c.edit, func(t *testing.T) {
			t.Parallel()
			check(t, c, editing{edit: c.edit})
		})
	}
	// Through the process contract: the test binary answering so, read as
	// any implementation's answer is, a store and a witness case each.
	t.Setenv(envConformStub, "edit")
	t.Run("process contract", func(t *testing.T) {
		for _, c := range cases {
			if c.edit == "twice:ok" || c.family == "store" && c.edit == "alone:ok" {
				check(t, c, subprocess{argv: []string{os.Args[0], c.edit}})
			}
		}
	})
	// Through the command itself, the whole corpus: a verdict and an
	// answer giving a member twice are disagreements, exit 1, never no
	// run; ones carrying other cases of a member beside it agree, exit 0;
	// and an answer that is no JSON value is no answer, exit 2, a witness's
	// as a verdict's.
	t.Run("gateway conform", func(t *testing.T) {
		for edit, want := range map[string]int{"twice:ok": 1, "beside:ok": 0, "beside:findings": 0, "cut:": 2} {
			if rc := cmdConform([]string{"--impl", os.Args[0] + " " + edit, "--corpus", corpusDir}); rc != want {
				t.Errorf("gateway conform --impl, %s: exit %d, want %d", edit, rc, want)
			}
		}
		// each family stopping on its own: the exit alone would be the
		// witness's, were the verdict cut short read as one
		_, _, err := runStoreVectors(corpusDir, subprocess{argv: []string{os.Args[0], "cut:"}})
		if want := "unexpected end of JSON input"; err == nil || err.Error() != want {
			t.Errorf("a verdict cut short: %v, want %s", err, want)
		}
		_, _, err = runWitnessVectors(corpusDir, subprocess{argv: []string{os.Args[0], "cut:"}})
		if want := "witness begins-late-index-one: witness answered with no JSON object: unexpected end of JSON input"; err == nil || err.Error() != want {
			t.Errorf("a witness answer cut short: %v, want %s", err, want)
		}
	})
}

// decodeVerdict reads a member by its name exactly, not as Unicode's
// simple folding matches it: the Kelvin sign and the long s, which
// encoding/json reads as k and s, are other names. A name given twice is
// the same name however it is escaped. What a disagreement says of a
// member given twice quotes its name, bounded as standard error is. And
// what is no reading of an answer, a text that is not one JSON value, a
// verdict that is not an object, a member the runner reads of the wrong
// type, refuses it as such, never as a member given twice: the run stops.
// A member given twice is found first, before any member is read, so
// beside a member of the wrong type it is still a disagreement.
func TestAVerdictsMembersAreItsNamesExactly(t *testing.T) {
	for _, c := range []struct {
		what, verdict string
		ok            bool
		observations  string
		twice         string
	}{
		{"ok, exactly", `{"ok":true,"findings":[]}`, true, "", ""},
		{"ok with the Kelvin sign", "{\"o\u212a\":true,\"findings\":[]}", false, "", ""},
		{"ok with the Kelvin sign, escaped", `{"o\u212a":true,"findings":[]}`, false, "", ""},
		{"observations with the long s", "{\"ok\":true,\"findings\":[],\"ob\u017fervations\":[{\"observation\":\"session-open\"}]}", true, "", ""},
		{"OBSERVATIONS", `{"ok":true,"findings":[],"OBSERVATIONS":[]}`, true, "", ""},
		{"observations", `{"ok":true,"findings":[],"observations":[]}`, true, "[]", ""},
		{"ok twice, once escaped", `{"ok":true,"findings":[],"\u006fk":true}`, false, "", "ok"},
		{"a member twice inside a finding", `{"ok":true,"findings":[{"status":"ok","status":"ok"}]}`, false, "", "status"},
		{"a member twice in a member no runner reads", `{"ok":true,"findings":[],"more":{"a":1,"a":1}}`, false, "", "a"},
	} {
		verdict, err := decodeVerdict([]byte(c.verdict))
		var twice memberTwice
		switch {
		case c.twice != "":
			if !errors.As(err, &twice) || twice.name != c.twice {
				t.Errorf("%s: %v, want %q given twice", c.what, err, c.twice)
			}
		case err != nil:
			t.Errorf("%s: %v", c.what, err)
		case verdict.OK != c.ok || string(verdict.Observations) != c.observations:
			t.Errorf("%s: ok=%v observations=%s, want ok=%v observations=%s", c.what, verdict.OK, verdict.Observations, c.ok, c.observations)
		}
	}
	long := strings.Repeat("a", quotedBound+44)
	failures, count, err := runStoreVectors(corpusDir, answering{verdict: `{"ok":true,"findings":[],"` + long + `":1,"` + long + `":1}`})
	if err != nil || len(failures) != count || count == 0 {
		t.Fatalf("a member of %d bytes twice: %v, %d failures of %d vectors", len(long), err, len(failures), count)
	}
	if want := `store absent-registry: the verdict gives a member twice in one object: "` + long[:quotedBound] + `" and 44 bytes more`; failures[0] != want {
		t.Errorf("failure:\n got %q\nwant %q", failures[0], want)
	}
	failures, count, err = runWitnessVectors(corpusDir, answering{answer: `{"refused":"x","\u001b[2J":1,"\u001b[2J":1}`})
	if err != nil || len(failures) != count || count == 0 {
		t.Fatalf("a witness answer's member twice: %v, %d failures of %d vectors", err, len(failures), count)
	}
	if want := `witness begins-late-index-one: the answer gives a member twice in one object: "\x1b[2J"`; failures[0] != want {
		t.Errorf("failure:\n got %q\nwant %q", failures[0], want)
	}

	for _, c := range []struct{ verdict, refused string }{
		{`{"ok":true`, "unexpected end of JSON input"},
		{`{"ok":true} {}`, "invalid character '{' after top-level value"},
		{`{"ok":true}x`, "invalid character 'x' after top-level value"},
		{`[]`, "json: cannot unmarshal array into Go value of type main.contractVerdict"},
		{`"x"`, "json: cannot unmarshal string into Go value of type main.contractVerdict"},
		{`1`, "json: cannot unmarshal number into Go value of type main.contractVerdict"},
		{`["ok",true,"findings",[]]`, "json: cannot unmarshal array into Go value of type main.contractVerdict"},
		{`{"ok":"x"}`, "json: cannot unmarshal string into Go struct field contractVerdict.ok of type bool"},
	} {
		verdict, err := decodeVerdict([]byte(c.verdict))
		var twice memberTwice
		if err == nil || errors.As(err, &twice) || err.Error() != c.refused {
			t.Errorf("%s: %v (ok=%v), want %s", c.verdict, err, verdict.OK, c.refused)
		}
	}
	var twice memberTwice
	if _, err := decodeVerdict([]byte(`{"ok":"x","a":1,"a":1}`)); !errors.As(err, &twice) || twice.name != "a" {
		t.Errorf("a member twice beside a member of the wrong type: %v", err)
	}
	// and through the runner, of either family
	for what, run := range map[string]struct {
		run     func(string, implementation) ([]string, int, error)
		answer  answering
		refused string
	}{
		"a verdict cut short":           {runStoreVectors, answering{verdict: `{"ok":true`}, "unexpected end of JSON input"},
		"a verdict and more":            {runStoreVectors, answering{verdict: `{"ok":true,"findings":[]} {}`}, "invalid character '{' after top-level value"},
		"a verdict that is no object":   {runStoreVectors, answering{verdict: `["ok",true,"findings",[]]`}, "json: cannot unmarshal array into Go value of type main.contractVerdict"},
		"a verdict's ok of no type":     {runStoreVectors, answering{verdict: `{"ok":"x","findings":[]}`}, "json: cannot unmarshal string into Go struct field contractVerdict.ok of type bool"},
		"a witness answer cut short":    {runWitnessVectors, answering{answer: `{"refused":"x"`}, "witness begins-late-index-one: unexpected end of JSON input"},
		"a witness answer and more":     {runWitnessVectors, answering{answer: `{"refused":"x"}x`}, "witness begins-late-index-one: invalid character 'x' after top-level value"},
		"a witness answer of no object": {runWitnessVectors, answering{answer: `[]`}, "witness begins-late-index-one: json: cannot unmarshal array into Go value of type map[string]interface {}"},
	} {
		if failures, _, err := run.run(corpusDir, run.answer); err == nil || err.Error() != run.refused {
			t.Errorf("%s: %v, %d failures, want %s", what, err, len(failures), run.refused)
		}
	}
	failures, count, err = runStoreVectors(corpusDir, answering{verdict: `{"ok":"x","findings":[],"a":1,"a":1}`})
	if err != nil || len(failures) != count || count == 0 {
		t.Fatalf("a member twice beside a member of the wrong type: %v, %d failures of %d vectors", err, len(failures), count)
	}
	if want := `store absent-registry: the verdict gives a member twice in one object: "a"`; failures[0] != want {
		t.Errorf("failure:\n got %q\nwant %q", failures[0], want)
	}
}

// editing is the reference answering in process, with the edit made to the
// text of each answer (editedAnswer), read as a subprocess's answer is: the
// verdict and witness answer the conform stub's "edit" mode writes, without
// a process for each.
type editing struct {
	inProcess
	edit string
}

func (e editing) verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope string, scopeExport, ordinarySealsOnly bool, requireJournal []string, previous string, pin heldKey) (contractVerdict, error) {
	rep, err := verifierByReading(ordinarySealsOnly, scope, scopeExport, previous)(storeRoot, registryPath, authority, decisionRecords, supplied, pin)
	if err != nil {
		return contractVerdict{}, err
	}
	// the journals a vector requires, as the conform stub's "edit" mode
	// takes them from --require-journal: without them, a vector stating
	// journal-missing disagrees under every edit, the plain answer too
	rep.requireJournals(requireJournal)
	raw, err := rep.marshal()
	if err != nil {
		return contractVerdict{}, err
	}
	edited, err := editedAnswer(raw, e.edit)
	if err != nil {
		return contractVerdict{}, err
	}
	return decodeVerdict(edited)
}

func (e editing) witness(trail string, keyPaths, statementPaths []string, headPath string) (map[string]any, error) {
	verdict, err := readWitnessFiles(trail, keyPaths, statementPaths, headPath)
	if err != nil {
		return nil, err
	}
	raw, err := verdict.marshal()
	if err != nil {
		return nil, err
	}
	edited, err := editedAnswer(raw, e.edit)
	if err != nil {
		return nil, err
	}
	var decoded map[string]any
	if err := decodeAnswer(edited, &decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}

// answering is an implementation that answers every vector with the same
// text, read as a subprocess's would be.
type answering struct {
	inProcess
	verdict, answer string
}

func (a answering) verify(string, string, string, string, string, string, bool, bool, []string, string, heldKey) (contractVerdict, error) {
	return decodeVerdict([]byte(a.verdict))
}

func (a answering) witness(string, []string, []string, string) (map[string]any, error) {
	var decoded map[string]any
	if err := decodeAnswer([]byte(a.answer), &decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}

// --- source isolation (ADR-0001) --------------------------------------------
//
// Each test below is an attack on the separation the gateway claims between
// itself and a source: something reaching a source that should not, or a
// source holding the gateway to something it should not.

func echoFromSource(t *testing.T, service *gatewayService, session, name string) (string, bool) {
	t.Helper()
	t.Setenv(envSourceEcho, name)
	out, err := service.acquire(session, "screening", vString("x"), nil)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	result := out["result"].(map[string]any)
	value, _ := result["echo"].(string)
	present, _ := result["present"].(bool)
	return value, present
}

// A variable the operator did not declare for a source never reaches it, even
// though this process holds it. PATH is the one exception, copied unless
// declared, because a source that cannot find a shell is not a source.
func TestSourceSeesOnlyTheDeclaredEnvironment(t *testing.T) {
	service, _ := testService(t)
	t.Setenv("GATEWAY_TEST_LEAK", "secret")
	if value, present := echoFromSource(t, service, "env-1", "GATEWAY_TEST_LEAK"); present || value != "" {
		t.Fatalf("an undeclared variable reached the source: present=%v value=%q", present, value)
	}
	if value, present := echoFromSource(t, service, "env-2", "PATH"); !present || value != os.Getenv("PATH") {
		t.Fatalf("PATH must be copied unless declared: present=%v value=%q", present, value)
	}
}

// A declared KEY=VALUE reaches the source as declared, and a declared PATH
// replaces the copied one.
func TestDeclaredEnvironmentReachesTheSource(t *testing.T) {
	service, _ := testService(t)
	spec := service.sources["screening"]
	spec.env = append(append([]string{}, spec.env...), "GATEWAY_TEST_DECLARED=declared-value", "PATH=/declared/path")
	service.sources["screening"] = spec
	if value, present := echoFromSource(t, service, "env-3", "GATEWAY_TEST_DECLARED"); !present || value != "declared-value" {
		t.Fatalf("declared value did not reach the source: present=%v value=%q", present, value)
	}
	if value, _ := echoFromSource(t, service, "env-4", "PATH"); value != "/declared/path" {
		t.Fatalf("a declared PATH must win over the copied one: %q", value)
	}
}

// A bare key names a variable to copy at spawn time; one this process does
// not hold is omitted, not set empty, so a source can tell the two apart.
func TestBareKeyAbsentFromTheGatewayIsOmitted(t *testing.T) {
	service, _ := testService(t)
	spec := service.sources["screening"]
	spec.env = append(append([]string{}, spec.env...), "GATEWAY_TEST_NEVER_SET")
	service.sources["screening"] = spec
	os.Unsetenv("GATEWAY_TEST_NEVER_SET")
	if value, present := echoFromSource(t, service, "env-5", "GATEWAY_TEST_NEVER_SET"); present || value != "" {
		t.Fatalf("an absent variable must be omitted: present=%v value=%q", present, value)
	}
}

// Output past the bound fails the acquisition, kills the source, and leaves
// nothing behind: no receipt, no artifact, no session to seal.
func TestSourceOutputIsBounded(t *testing.T) {
	service, _ := testService(t)
	service.maxSourceOutput = 1024
	t.Setenv(envSourceBig, "4096")
	_, err := service.acquire("big-1", "screening", vString("x"), nil)
	if err == nil {
		t.Fatal("output past the bound must fail the acquisition")
	}
	if !strings.Contains(err.Error(), "exceeds 1024 bytes") {
		t.Fatalf("the failure must name the bound: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(service.storeRoot, "receipts", "big-1")); statErr == nil {
		t.Fatal("a receipt was written for output that was never accepted")
	}
	entries, _ := os.ReadDir(filepath.Join(service.storeRoot, "artifacts"))
	if len(entries) != 0 {
		t.Fatalf("an artifact was retained for output that was never accepted: %d", len(entries))
	}
	if _, sealErr := service.sealSession("big-1"); sealErr == nil {
		t.Fatal("a session whose only acquisition overflowed must not be sealable")
	}

	service.maxSourceOutput = defaultMaxSourceOutput
	if _, err := service.acquire("big-2", "screening", vString("x"), nil); err != nil {
		t.Fatalf("the same output within the bound must be accepted: %v", err)
	}
}

// A declared "Path" is a declared PATH exactly where the platform says so.
// Windows environment names are case-insensitive and os/exec keeps the last
// spelling, so appending the copied PATH there would silently win.
func TestDeclaredPathIsRecognizedByThePlatformRule(t *testing.T) {
	env := sourceEnvironment(sourceSpec{env: []string{"Path=/declared"}})
	var pathEntries []string
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, "PATH") {
			pathEntries = append(pathEntries, entry)
		}
	}
	switch runtime.GOOS {
	case "windows":
		if len(pathEntries) != 1 || pathEntries[0] != "Path=/declared" {
			t.Fatalf("on Windows a declared Path is the PATH; got %v", pathEntries)
		}
	default:
		if len(pathEntries) != 2 {
			t.Fatalf("elsewhere Path and PATH are two variables; got %v", pathEntries)
		}
	}
}

// The one undeclared variable a source receives on Windows, stated as such.
func TestWindowsSystemRootIsTheDocumentedException(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("os/exec adds SYSTEMROOT only on Windows")
	}
	service, _ := testService(t)
	if _, present := echoFromSource(t, service, "env-6", "SYSTEMROOT"); !present {
		t.Fatal("os/exec is documented to add SYSTEMROOT to an explicit environment; it did not")
	}
}

// The bound is exact: output of the bound's size is accepted, one byte more is
// not. The helper's body is the padding plus ten bytes of JSON around it.
func TestOutputBoundIsExact(t *testing.T) {
	service, _ := testService(t)
	const padding = 1000
	t.Setenv(envSourceBig, strconv.Itoa(padding))
	service.maxSourceOutput = padding + 10
	if _, err := service.acquire("exact-1", "screening", vString("x"), nil); err != nil {
		t.Fatalf("output exactly at the bound must be accepted: %v", err)
	}
	service.maxSourceOutput = padding + 9
	if _, err := service.acquire("exact-2", "screening", vString("x"), nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("output one byte past the bound must be refused: %v", err)
	}
}

// A source that overflows and then stays alive is killed: the acquisition
// returns on the overflow, not on the thirty-second timeout.
func TestOverflowingSourceIsKilled(t *testing.T) {
	service, _ := testService(t)
	service.maxSourceOutput = 1024
	t.Setenv(envSourceBig, "4096")
	t.Setenv(envSourceHold, "1")
	started := time.Now()
	_, err := service.acquire("kill-1", "screening", vString("x"), nil)
	elapsed := time.Since(started)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected the overflow failure, got %v", err)
	}
	if elapsed > 20*time.Second {
		t.Fatalf("the source was not killed on overflow; acquire took %s", elapsed)
	}
}

// expectHolder arranges for the helper's grandchild to be killed when the
// test ends, whether or not the gateway reached it, and returns a function
// that reports the grandchild's pid and fails the test if it never started --
// a holder test that ran without a holder tested nothing. A test must not
// leave a process holding the test binary open: Windows refuses to delete it,
// and `go test` then fails after every test passed, so the cleanup kills the
// grandchild and waits until it is gone.
func expectHolder(t *testing.T) func() int {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "holder.pid")
	t.Setenv(envSourceHolderPid, pidFile)
	readPid := func() (int, bool) {
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			return 0, false
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		return pid, err == nil
	}
	t.Cleanup(func() {
		pid, ok := readPid()
		if !ok {
			return
		}
		proc, err := os.FindProcess(pid)
		if err != nil {
			return
		}
		_ = proc.Kill()
		_, _ = proc.Wait() // waits on Windows; not a child on Unix, returns at once
		if !awaitGone(pid, 10*time.Second) {
			t.Errorf("holder %d is still running after cleanup", pid)
		}
	})
	return func() int {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if pid, ok := readPid(); ok {
				return pid
			}
			if time.Now().After(deadline) {
				t.Fatal("the holder grandchild never recorded its pid; the test ran without a descendant")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// awaitGone reports whether pid stops existing within the deadline.
func awaitGone(pid int, within time.Duration) bool {
	deadline := time.Now().Add(within)
	for {
		if processGone(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A source that leaves a descendant holding its stdout cannot strand the
// acquisition. On Unix the whole process group is killed, so the return is
// immediate; where there is no process group the bounded pipe wait is what
// returns, five seconds later. Either way the descendant does not decide.
func TestDescendantHoldingThePipeCannotStrandTheAcquisition(t *testing.T) {
	service, _ := testService(t)
	holderPid := expectHolder(t)
	service.maxSourceOutput = 1024
	// On Unix the pipe wait is set long so that only the group kill can make
	// the acquisition return under the limit; process startup and scheduling
	// then have ten seconds of room, and the alternative would take twenty.
	limit := 10 * time.Second
	if runtime.GOOS == "windows" {
		limit = service.waitDelay + 10*time.Second
	} else {
		service.waitDelay = 20 * time.Second
	}
	t.Setenv(envSourceBig, "4096")
	t.Setenv(envSourceHolder, "1")
	// The parent stays alive after writing, so the overflow is observed while
	// the direct child still exists and the context watcher is still acting:
	// this test is about the kill, and the late-exit ordering has its own.
	t.Setenv(envSourceHold, "1")
	started := time.Now()
	_, err := service.acquire("hold-1", "screening", vString("x"), nil)
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("an overflowing source with a descendant on its pipe must fail the acquisition")
	}
	holderPid()
	if elapsed > limit {
		t.Fatalf("the acquisition was held by a descendant; acquire took %s, limit %s", elapsed, limit)
	}
	if _, sealErr := service.sealSession("hold-1"); sealErr == nil {
		t.Fatal("a session whose only acquisition failed must not be sealable")
	}
}

// The bounded buffers bound memory, not only the verdict: past the limit
// nothing more is retained, however much is written.
func TestBoundedBufferRetainsAtMostItsLimit(t *testing.T) {
	buf := &boundedBuffer{limit: 4096}
	chunk := bytes.Repeat([]byte("x"), 1<<20)
	for i := 0; i < 8; i++ {
		if n, err := buf.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("Write returned (%d, %v); it must never fail", n, err)
		}
	}
	if buf.buf.Len() != 4096 {
		t.Fatalf("retained %d bytes, want exactly the limit", buf.buf.Len())
	}
	if !buf.overflowed {
		t.Fatal("overflow was not recorded")
	}
	calls := 0
	stopping := &boundedBuffer{limit: 8, stop: func() { calls++ }}
	stopping.Write([]byte("0123456789"))
	stopping.Write([]byte("0123456789"))
	if calls != 1 {
		t.Fatalf("stop must be called exactly once, was called %d times", calls)
	}
}

// Shutting the service down cancels a source in flight rather than leaving
// it running past the gateway. The source is held at a barrier so it is
// certainly running when the service's context ends.
func TestShutdownCancelsAnInFlightSource(t *testing.T) {
	service, _ := testService(t)
	ctx, cancel := context.WithCancel(context.Background())
	service.bindLifetime(ctx)
	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	t.Setenv(envSourceReady, started)
	t.Setenv(envSourceWait, filepath.Join(dir, "never-released"))

	result := make(chan error, 1)
	go func() {
		_, err := service.acquire("shutdown-1", "screening", vString("x"), nil)
		result <- err
	}()
	waitForFile(t, started)
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a source cancelled by shutdown must fail the acquisition")
		}
		// Shutdown cancels the source's context rather than expiring it, so
		// the failure is not said to be the source's timeout.
		if strings.Contains(err.Error(), "did not finish within") {
			t.Fatalf("a source cancelled by shutdown was reported as timed out: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("shutdown did not end the in-flight acquisition")
	}
	if _, sealErr := service.sealSession("shutdown-1"); sealErr == nil {
		t.Fatal("a session whose only acquisition was cancelled must not be sealable")
	}
}

// stderr is bounded too: a source that floods it fails with a short message
// and the gateway retains none of the flood.
func TestStderrFloodIsTruncated(t *testing.T) {
	service, _ := testService(t)
	t.Setenv(envSourceStderr, "200000")
	_, err := service.acquire("stderr-1", "screening", vString("x"), nil)
	if err == nil {
		t.Fatal("a failing source must fail the acquisition")
	}
	if len(err.Error()) > 300 {
		t.Fatalf("the failure message must be bounded; got %d bytes", len(err.Error()))
	}
}

// Shutting down over the real HTTP path answers a request in flight before
// serveOn returns: the source is cancelled, the handler writes its refusal,
// the client reads a whole response, and only then does the server come
// down -- so a process that exits when serveOn returns never exits under a
// handler.
func TestShutdownAnswersInFlightRequestsBeforeReturning(t *testing.T) {
	service, _ := testService(t)
	ctx, cancel := context.WithCancel(context.Background())
	service.bindLifetime(ctx)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- service.serveOn(listener) }()

	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	t.Setenv(envSourceReady, started)
	t.Setenv(envSourceWait, filepath.Join(dir, "never-released"))
	type answer struct {
		code int
		body map[string]any
		err  error
	}
	answered := make(chan answer, 1)
	go func() {
		resp, err := http.Post("http://"+listener.Addr().String()+"/acquire", "application/json",
			strings.NewReader(`{"session":"shutdown-http","source":"screening","arguments":{"q":"x"}}`))
		if err != nil {
			answered <- answer{err: err}
			return
		}
		defer resp.Body.Close()
		var body map[string]any
		decodeErr := json.NewDecoder(resp.Body).Decode(&body)
		answered <- answer{code: resp.StatusCode, body: body, err: decodeErr}
	}()
	waitForFile(t, started)
	cancel()

	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serveOn returned an error: %v", err)
		}
	case <-time.After(service.waitDelay + 20*time.Second):
		t.Fatal("serveOn did not return after shutdown")
	}
	// The response was written before serveOn returned; the client's
	// goroutine still has to read and decode it, which on a slow runner
	// can land after serveOn's return is observed here, so the answer is
	// waited for, briefly, rather than demanded at once.
	select {
	case a := <-answered:
		if a.err != nil {
			t.Fatalf("the in-flight request must receive a whole response, got transport error: %v", a.err)
		}
		if a.code != http.StatusBadRequest || a.body["error"] == nil || strings.Contains(fmt.Sprint(a.body["error"]), "did not finish within") {
			t.Fatalf("the in-flight request must be answered with the refusal, not a timeout, got %d %v", a.code, a.body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveOn returned without the in-flight request being answered")
	}
	if _, sealErr := service.sealSession("shutdown-http"); sealErr == nil {
		t.Fatal("a session whose only acquisition was cancelled must not be sealable")
	}
}

// When Serve itself fails -- the listener taken away under it -- the sources
// in flight are still ended and their handlers still answer before serveOn
// returns, carrying the serve error. Without that, the process would exit
// with a source running and a handler mid-flight. The request goes over HTTP
// because that is what Shutdown waits for: a handler, not a bare call.
func TestServeFailureStillEndsSourcesInFlight(t *testing.T) {
	service, _ := testService(t)
	service.bindLifetime(context.Background())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- service.serveOn(listener) }()

	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	t.Setenv(envSourceReady, started)
	t.Setenv(envSourceWait, filepath.Join(dir, "never-released"))
	type answer struct {
		code int
		err  error
	}
	answered := make(chan answer, 1)
	go func() {
		resp, err := http.Post("http://"+listener.Addr().String()+"/acquire", "application/json",
			strings.NewReader(`{"session":"serve-failure","source":"screening","arguments":{"q":"x"}}`))
		if err != nil {
			answered <- answer{err: err}
			return
		}
		resp.Body.Close()
		answered <- answer{code: resp.StatusCode}
	}()
	waitForFile(t, started)
	// Take the listener away: Serve returns an error that is not ErrServerClosed.
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-served:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("serveOn must return the serve error, got %v", err)
		}
	case <-time.After(service.waitDelay + 20*time.Second):
		t.Fatal("serveOn did not return after the listener failed")
	}
	// As above: the response was written before serveOn returned, and
	// the client's read of it is waited for, briefly.
	select {
	case a := <-answered:
		if a.err != nil || a.code != http.StatusBadRequest {
			t.Fatalf("the in-flight request must be answered with the refusal, got %d %v", a.code, a.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveOn returned without the in-flight request being answered")
	}
	if _, sealErr := service.sealSession("serve-failure"); sealErr == nil {
		t.Fatal("a session whose only acquisition was cancelled must not be sealable")
	}
}

// A request that is still open when the grace expires is aborted rather than
// kept forever, and serveOn says so. The client here sends headers and a
// partial body and then stalls, which is what a body read timeout longer
// than the grace lets through to Shutdown.
func TestGraceExpiryAbortsAStalledRequest(t *testing.T) {
	service, _ := testService(t)
	service.waitDelay = time.Second // grace of eleven seconds
	ctx, cancel := context.WithCancel(context.Background())
	service.bindLifetime(ctx)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- service.serveOn(listener) }()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Headers complete, body incomplete, then silence.
	if _, err := conn.Write([]byte("POST /acquire HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"session\":")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-served:
		if err == nil || !strings.Contains(err.Error(), "aborted") {
			t.Fatalf("serveOn must report the aborted request, got %v", err)
		}
	case <-time.After(40 * time.Second):
		t.Fatal("serveOn did not return; the stalled request held it")
	}
}

// --- version 3 minting (SPEC.md §1.2a) ---------------------------------------

// The arguments commitment is salted per receipt: two acquisitions with the
// same arguments commit differently, so no caller can compare across
// receipts; and the salt the caller receives reproduces the commitment
// exactly, so the caller alone can reveal.
func TestArgumentsCommitmentIsSaltedAndReproducible(t *testing.T) {
	_, server := testService(t)
	body := `{"session":"salt-1","source":"screening","arguments":{"q":"acme","n":1}}`
	_, first := post(t, server, "/acquire", body)
	_, second := post(t, server, "/acquire", body)
	c1 := first["receipt"].(map[string]any)["argumentsCommitment"].(string)
	c2 := second["receipt"].(map[string]any)["argumentsCommitment"].(string)
	if c1 == c2 {
		t.Fatal("the same arguments committed identically twice: the salt is not fresh per receipt")
	}
	salt, err := hex.DecodeString(first["salts"].(map[string]any)["args"].(string))
	if err != nil || len(salt) != 32 {
		t.Fatalf("salts.args must decode to 32 bytes: %v", err)
	}
	// Recomputed here from the literal canonical arguments and the returned
	// salt, with no help from the production helper, so a commitment that
	// dropped the arguments or the label would not reproduce.
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte("args:"))
	h.Write([]byte(`{"n":1,"q":"acme"}`))
	if want := "sha256:" + hex.EncodeToString(h.Sum(nil)); want != c1 {
		t.Fatalf("the returned salt does not reproduce the commitment: %s vs %s", want, c1)
	}
	h.Reset()
	h.Write(salt)
	h.Write([]byte("statement:"))
	h.Write([]byte(`{"n":1,"q":"acme"}`))
	if "sha256:"+hex.EncodeToString(h.Sum(nil)) == c1 {
		t.Fatal("labels must separate the commitments of one receipt")
	}
	// Several more draws are all distinct and none is empty. That the draw
	// is unpredictable is crypto/rand's property, which no test observes; a
	// reused salt is the mutation this does catch.
	seen := map[string]bool{first["salts"].(map[string]any)["args"].(string): true,
		second["salts"].(map[string]any)["args"].(string): true}
	for i := 0; i < 4; i++ {
		_, more := post(t, server, "/acquire", body)
		got := more["salts"].(map[string]any)["args"].(string)
		if seen[got] || got == strings.Repeat("0", 64) {
			t.Fatalf("salt %q repeated or empty", got)
		}
		seen[got] = true
	}
}

// observedAt for the command shape is the gateway's own stamp of when it had
// read the source's output in full (SPEC.md §1.2a): of the stamp form, no
// earlier than the request, no later than servedAt.
func TestObservedAtIsTheGatewaysStampOfTheReadInFull(t *testing.T) {
	_, server := testService(t)
	before := nowStamp()
	_, first := post(t, server, "/acquire", `{"session":"obs-1","source":"screening","arguments":{}}`)
	after := nowStamp()
	receipt := first["receipt"].(map[string]any)
	observedAt, _ := receipt["acquisition"].(map[string]any)["observedAt"].(string)
	servedAt, _ := receipt["servedAt"].(string)
	if !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`).MatchString(observedAt) {
		t.Fatalf("observedAt is not a stamp: %q", observedAt)
	}
	// The stamp form is fixed-width UTC, so string order is time order.
	if observedAt < before || servedAt < observedAt || after < servedAt {
		t.Fatalf("observedAt %s must lie between the request (%s) and servedAt %s (request answered by %s)", observedAt, before, servedAt, after)
	}
}

// The digest names the file that was started, resolved as os/exec resolves
// it: a relative command without an extension resolves to the executable on
// Windows, and the same file is what the record digests.
func TestAdapterDigestNamesTheFileStarted(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := "fetch"
	if runtime.GOOS == "windows" {
		name = "fetch.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), image, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv(envSourceHelper, "1")
	configured := "." + string(filepath.Separator) + "fetch"
	root := t.TempDir()
	service, err := newGatewayService(
		filepath.Join(root, "store"), testSeed, "gateway:test", filepath.Join(root, "registry.jsonl"),
		map[string]sourceSpec{"screening": {argv: []string{configured}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(service.handler())
	defer server.Close()
	code, first := post(t, server, "/acquire", `{"session":"rel-1","source":"screening","arguments":{}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire failed: %d %v", code, first)
	}
	adapter := first["receipt"].(map[string]any)["acquisition"].(map[string]any)["adapter"].(map[string]any)
	sum := sha256.Sum256(image)
	if adapter["digest"] != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("the digest must be of the file started (%s): %v", name, adapter["digest"])
	}
	if adapter["name"] != configured {
		t.Fatalf("the adapter is named as configured: %v", adapter["name"])
	}
}

// A command that cannot be resolved or read fails the acquisition before
// anything is started, and leaves the session usable.
func TestAcquisitionFailsCleanlyWhenTheExecutableIsMissing(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	root := t.TempDir()
	service, err := newGatewayService(
		filepath.Join(root, "store"), testSeed, "gateway:test", filepath.Join(root, "registry.jsonl"),
		map[string]sourceSpec{
			"screening": {argv: []string{os.Args[0]}, env: helperEnv},
			"broken":    {argv: []string{filepath.Join(root, "missing")}},
		})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(service.handler())
	defer server.Close()
	code, body := post(t, server, "/acquire", `{"session":"miss-1","source":"broken","arguments":{}}`)
	if code == http.StatusOK || !strings.Contains(fmt.Sprint(body["error"]), "could not be started") {
		t.Fatalf("a missing executable must fail the acquisition as unstartable: %d %v", code, body)
	}
	code, first := post(t, server, "/acquire", `{"session":"miss-1","source":"screening","arguments":{}}`)
	if code != http.StatusOK || first["receipt"].(map[string]any)["callIndex"] != float64(0) {
		t.Fatalf("the session must remain usable at index 0 after the failure: %d %v", code, first)
	}
}

// The salt is in the acquire response and nowhere the gateway writes: not in
// the store, in either form, and not in the registry.
func TestSaltIsRetainedNowhere(t *testing.T) {
	service, server := testService(t)
	_, first := post(t, server, "/acquire", `{"session":"nowhere-1","source":"screening","arguments":{"q":"acme"}}`)
	saltHex := first["salts"].(map[string]any)["args"].(string)
	raw, err := hex.DecodeString(saltHex)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := post(t, server, "/seal", `{"session":"nowhere-1"}`); code != http.StatusOK {
		t.Fatalf("seal failed: %d %v", code, body)
	}
	check := func(path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(saltHex)) || bytes.Contains(data, raw) {
			t.Fatalf("the salt was retained in %s", path)
		}
	}
	files := 0
	err = filepath.WalkDir(service.storeRoot, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			files++
			check(path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 2 {
		t.Fatalf("expected a receipt and an artifact in the store, walked %d files", files)
	}
	check(service.regPath)
}

// The receipt version reaches minting through the command line: the default
// mints version 3, an explicit 3 the same, a 2 the version 2 form; and one
// store holds sessions of both versions across restarts and still verifies.
func TestMintingFollowsTheCommandLineAcrossRestarts(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	root := t.TempDir()
	store, registry := filepath.Join(root, "store"), filepath.Join(root, "registry.jsonl")
	build := func(extra ...string) *gatewayService {
		t.Helper()
		args := append([]string{
			store, "seed-is-loaded-separately", "gateway:test", registry,
			"--source", "screening=" + os.Args[0], "--source-env", "screening=" + envSourceHelper,
		}, extra...)
		opts, msg, ok := parseServeOptions(args)
		if !ok {
			t.Fatal(msg)
		}
		service, err := buildService(store, testSeed, "gateway:test", registry, opts)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	run := func(service *gatewayService, session string) map[string]any {
		t.Helper()
		server := httptest.NewServer(service.handler())
		defer server.Close()
		code, first := post(t, server, "/acquire", `{"session":"`+session+`","source":"screening","arguments":{"q":"x"}}`)
		if code != http.StatusOK {
			t.Fatalf("acquire failed: %d %v", code, first)
		}
		if code, body := post(t, server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal failed: %d %v", code, body)
		}
		return first
	}
	byDefault := run(build(), "by-default")
	if r := byDefault["receipt"].(map[string]any); r["receiptVersion"] != "3" || byDefault["salts"] == nil {
		t.Fatalf("the default mints version 3 with salts: %v", byDefault)
	}
	explicit := run(build("--receipt-version", "3"), "explicit-3")
	if r := explicit["receipt"].(map[string]any); r["receiptVersion"] != "3" {
		t.Fatalf("--receipt-version 3 mints version 3: %v", explicit)
	}
	asked := run(build("--receipt-version", "2"), "asked-2")
	if r := asked["receipt"].(map[string]any); r["receiptVersion"] != "2" || asked["salts"] != nil {
		t.Fatalf("--receipt-version 2 mints the version 2 form without salts: %v", asked)
	}
	last := build()
	report, err := verifyWithRegistry(store, registry, "gateway:test", last.publicKey)
	if err != nil || !report.OK || len(report.Findings) != 3 {
		t.Fatalf("a store holding both versions across sessions must verify, three sessions: %v %v", err, report)
	}
}

// A minted version 3 receipt verifies under the version 3 verifier and
// records the command as its adapter: name, an empty version, and the digest
// of the executable the command resolved to.
func TestMintedVersion3ReceiptVerifiesAndDescribesTheCommand(t *testing.T) {
	service, server := testService(t)
	_, first := post(t, server, "/acquire", `{"session":"mint-1","source":"screening","arguments":{"q":"x"}}`)
	if code, body := post(t, server, "/seal", `{"session":"mint-1"}`); code != http.StatusOK {
		t.Fatalf("seal failed: %d %v", code, body)
	}
	report, err := verifyWithRegistry(service.storeRoot, service.regPath, "gateway:test", service.publicKey)
	if err != nil || !report.OK {
		t.Fatalf("a minted version 3 store must verify: %v %v", err, report)
	}
	acquisition := first["receipt"].(map[string]any)["acquisition"].(map[string]any)
	adapter := acquisition["adapter"].(map[string]any)
	if adapter["name"] != os.Args[0] || adapter["version"] != "" {
		t.Fatalf("the adapter is the command as configured: %v", adapter)
	}
	resolved, err := exec.LookPath(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if adapter["digest"] != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("the adapter digest must be the executable's: %v", adapter["digest"])
	}
	if acquisition["observedAt"] == nil || acquisition["observedAt"] == "" {
		t.Fatal("observedAt must be recorded")
	}
}

// A version 3 receipt signed under the version 2 prefix would verify nowhere;
// the store signs under the prefix the core's version names.
func TestMintedReceiptIsSignedUnderItsVersionsPrefix(t *testing.T) {
	service, server := testService(t)
	_, first := post(t, server, "/acquire", `{"session":"prefix-1","source":"screening","arguments":{}}`)
	raw, _ := json.Marshal(first["receipt"])
	v, err := parseJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err := receiptFrom(v.(*vObject))
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := hex.DecodeString(r.signature)
	if !ed25519.Verify(service.publicKey, r.signingInput(), sig) {
		t.Fatal("the minted receipt does not verify under its own version's prefix")
	}
	if ed25519.Verify(service.publicKey, append([]byte(receiptContext), canon(coveredMembers(r))...), sig) {
		t.Fatal("the minted receipt verifies under the version 2 prefix; the prefix does not carry the version")
	}
}

func coveredMembers(r *receipt) *vObject {
	covered := newObject()
	for _, name := range r.obj.names {
		if name == "signature" {
			continue
		}
		v, _ := r.obj.get(name)
		covered.set(name, v)
	}
	return covered
}

// --- adapter sources (SPEC.md §6, "Adapter sources") ------------------------

// shapedService has one adapter source of the given shape and one bare
// command, both the test helper.
func shapedService(t *testing.T, shape string) (*gatewayService, *httptest.Server) {
	t.Helper()
	t.Setenv(envSourceHelper, "1")
	root := t.TempDir()
	service, err := newGatewayService(
		filepath.Join(root, "store"), testSeed, "gateway:test", filepath.Join(root, "registry.jsonl"),
		map[string]sourceSpec{
			"history":   {argv: []string{os.Args[0]}, env: helperEnv, shape: shape},
			"screening": {argv: []string{os.Args[0]}, env: helperEnv},
		})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(service.handler())
	t.Cleanup(server.Close)
	return service, server
}

func envelopeDigest(label string) string {
	sum := sha256.Sum256([]byte(label))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// goodEnvelope is a complete envelope as an Airbyte adapter would write it:
// a page of two records. The acquisition map is returned too, so a test can
// mutate it in place.
func goodEnvelope() (map[string]any, map[string]any) {
	acquisition := map[string]any{
		"adapter":       map[string]any{"name": "airbyte/source-postgres", "version": "3.6.1", "digest": envelopeDigest("image")},
		"endpoint":      "warehouse.internal:5432",
		"statement":     "SELECT id, status FROM decisions WHERE id > 100",
		"snapshot":      "state:8812041",
		"peerIdentity":  "tls:" + envelopeDigest("peer"),
		"schema":        envelopeDigest("schema"),
		"upstreamToken": nil,
		"observedAt":    "2026-09-12T10:00:00Z",
	}
	env := map[string]any{
		"acquisition": acquisition,
		"result":      []any{map[string]any{"id": 101, "status": "approved"}, map[string]any{"id": 102, "status": "denied"}},
		"page":        true,
	}
	return env, acquisition
}

func envelopeText(t *testing.T, env map[string]any) string {
	t.Helper()
	text, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// An adapter's envelope is recorded as reported, except for what §1.2a gives
// the gateway: the shape it configured, the commitment to the statement, and
// the page items it digests itself. The attested result is the inner one.
func TestAdapterEnvelopeIsRecordedAsReported(t *testing.T) {
	service, server := shapedService(t, "airbyte")
	env, reported := goodEnvelope()
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	code, first := post(t, server, "/acquire", `{"session":"env-1","source":"history","arguments":{"stream":"decisions"}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire failed: %d %v", code, first)
	}
	receipt := first["receipt"].(map[string]any)
	acquisition := receipt["acquisition"].(map[string]any)
	if acquisition["shape"] != "airbyte" {
		t.Fatalf("the shape is the configured one: %v", acquisition["shape"])
	}
	for _, name := range []string{"adapter", "endpoint", "snapshot", "peerIdentity", "schema", "upstreamToken", "observedAt"} {
		if !reflect.DeepEqual(acquisition[name], reported[name]) {
			t.Fatalf("%s recorded as %v, reported %v", name, acquisition[name], reported[name])
		}
	}
	// Exactly §1.2a's members and nothing beside them -- no salt, no text.
	for _, name := range []string{"adapter", "shape", "endpoint", "statement", "snapshot", "peerIdentity", "schema", "upstreamToken", "pageItems", "observedAt"} {
		if _, present := acquisition[name]; !present {
			t.Fatalf("acquisition lacks %q: %v", name, acquisition)
		}
	}
	if len(acquisition) != 10 {
		t.Fatalf("acquisition carries a member §1.2a does not name: %v", acquisition)
	}
	// The statement is committed, not stored, and the salt comes back.
	statement, _ := acquisition["statement"].(string)
	saltHex, _ := first["salts"].(map[string]any)["statement"].(string)
	salt, err := hex.DecodeString(saltHex)
	if err != nil || len(salt) != 32 {
		t.Fatalf("salts.statement must be 32 bytes of hex: %q", saltHex)
	}
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte("statement:"))
	h.Write([]byte(`"SELECT id, status FROM decisions WHERE id > 100"`))
	if want := "sha256:" + hex.EncodeToString(h.Sum(nil)); statement != want {
		t.Fatalf("statement commitment %s does not reproduce from the salt (%s)", statement, want)
	}
	if encoded, _ := json.Marshal(receipt); bytes.Contains(encoded, []byte("SELECT")) {
		t.Fatal("the statement text reached the receipt")
	}
	// Page items are the gateway's own digests of each item's canonical form.
	items, _ := acquisition["pageItems"].([]any)
	want := []string{envelopeDigest(`{"id":101,"status":"approved"}`), envelopeDigest(`{"id":102,"status":"denied"}`)}
	if len(items) != 2 || items[0] != want[0] || items[1] != want[1] {
		t.Fatalf("pageItems %v, want %v", items, want)
	}
	// What is attested is the inner result, and that is what the caller gets.
	if receipt["resultDigest"] != envelopeDigest(`[{"id":101,"status":"approved"},{"id":102,"status":"denied"}]`) {
		t.Fatalf("resultDigest must be over the inner result: %v", receipt["resultDigest"])
	}
	if result, _ := first["result"].([]any); len(result) != 2 {
		t.Fatalf("the response result is the inner result: %v", first["result"])
	}
	if code, body := post(t, server, "/seal", `{"session":"env-1"}`); code != http.StatusOK {
		t.Fatalf("seal failed: %d %v", code, body)
	}
	report, err := verifyWithRegistry(service.storeRoot, service.regPath, "gateway:test", service.publicKey)
	if err != nil || !report.OK {
		t.Fatalf("a store with an adapter receipt must verify: %v %v", err, report)
	}
}

// A null statement has no salt and no page has no pageItems; and the same
// bytes from a bare command are attested whole, envelope and all.
func TestAdapterEnvelopeWithoutStatementOrPageAndTheCommandContrast(t *testing.T) {
	_, server := shapedService(t, "mcp")
	env, acquisition := goodEnvelope()
	acquisition["statement"] = nil
	delete(env, "page")
	env["result"] = map[string]any{"content": "live"}
	text := envelopeText(t, env)
	t.Setenv(envSourceEnvelope, text)
	code, first := post(t, server, "/acquire", `{"session":"env-2","source":"history","arguments":{}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire failed: %d %v", code, first)
	}
	receiptIn := first["receipt"].(map[string]any)
	acq := receiptIn["acquisition"].(map[string]any)
	if acq["shape"] != "mcp" || acq["statement"] != nil {
		t.Fatalf("a null statement stays null under the configured shape: %v", acq)
	}
	if _, present := acq["pageItems"]; present {
		t.Fatal("no page, no pageItems")
	}
	if _, present := first["salts"].(map[string]any)["statement"]; present {
		t.Fatal("a null statement has no salt")
	}
	// The inner result is what is attested and returned, page or not.
	if receiptIn["resultDigest"] != envelopeDigest(`{"content":"live"}`) {
		t.Fatalf("resultDigest must be over the inner result: %v", receiptIn["resultDigest"])
	}
	if !reflect.DeepEqual(first["result"], map[string]any{"content": "live"}) {
		t.Fatalf("the response result is the inner result: %v", first["result"])
	}
	// The bare command writes the same text and is attested whole.
	code, whole := post(t, server, "/acquire", `{"session":"env-2","source":"screening","arguments":{}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire failed: %d %v", code, whole)
	}
	receipt := whole["receipt"].(map[string]any)
	if receipt["acquisition"].(map[string]any)["shape"] != "command" {
		t.Fatal("a bare command is the command shape whatever it writes")
	}
	canonical, err := canonText([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if receipt["resultDigest"] != envelopeDigest(string(canonical)) {
		t.Fatal("a bare command's output is attested whole, envelope and all")
	}
	if _, isObject := whole["result"].(map[string]any)["acquisition"]; !isObject {
		t.Fatal("the caller gets the bare command's whole output")
	}
}

// Every departure from the envelope contract fails the acquisition, with
// nothing minted or retained, and the session stays usable.
func TestAdapterEnvelopeRefusals(t *testing.T) {
	service, server := shapedService(t, "http")
	cases := []struct {
		name   string
		mutate func(env, acq map[string]any)
	}{
		{"missing acquisition", func(env, _ map[string]any) { delete(env, "acquisition") }},
		{"missing result", func(env, _ map[string]any) { delete(env, "result") }},
		{"unknown envelope member", func(env, _ map[string]any) { env["extra"] = 1 }},
		{"acquisition missing observedAt", func(_, acq map[string]any) { delete(acq, "observedAt") }},
		{"acquisition names its own shape", func(_, acq map[string]any) { acq["shape"] = "http" }},
		{"acquisition names pageItems", func(_, acq map[string]any) { acq["pageItems"] = []any{} }},
		{"adapter digest malformed", func(_, acq map[string]any) { acq["adapter"].(map[string]any)["digest"] = "sha256:nope" }},
		{"adapter with an extra member", func(_, acq map[string]any) { acq["adapter"].(map[string]any)["image"] = "x" }},
		{"adapter missing its version", func(_, acq map[string]any) { delete(acq["adapter"].(map[string]any), "version") }},
		{"schema not a digest", func(_, acq map[string]any) { acq["schema"] = "the schema" }},
		{"observedAt not a stamp", func(_, acq map[string]any) { acq["observedAt"] = "2026-09-12 10:00:00" }},
		{"endpoint not a string", func(_, acq map[string]any) { acq["endpoint"] = 5432 }},
		{"statement not a string", func(_, acq map[string]any) { acq["statement"] = 7 }},
		{"upstreamToken absent", func(_, acq map[string]any) { delete(acq, "upstreamToken") }},
		{"page false", func(env, _ map[string]any) { env["page"] = false }},
		{"page with an object result", func(env, _ map[string]any) { env["result"] = map[string]any{"rows": 2} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, acq := goodEnvelope()
			tc.mutate(env, acq)
			t.Setenv(envSourceEnvelope, envelopeText(t, env))
			code, body := post(t, server, "/acquire", `{"session":"env-3","source":"history","arguments":{}}`)
			if code == http.StatusOK || !strings.Contains(fmt.Sprint(body["error"]), "not an envelope") {
				t.Fatalf("must be refused as not an envelope: %d %v", code, body)
			}
		})
	}
	t.Run("not an object", func(t *testing.T) {
		t.Setenv(envSourceEnvelope, `[]`)
		code, body := post(t, server, "/acquire", `{"session":"env-3","source":"history","arguments":{}}`)
		if code == http.StatusOK || !strings.Contains(fmt.Sprint(body["error"]), "not an envelope") {
			t.Fatalf("must be refused as not an envelope: %d %v", code, body)
		}
	})
	// Nothing was retained or minted by any refusal, and the session is
	// neither reserved nor advanced: the next acquisition is index 0 and the
	// session seals.
	if files := regularFilesUnder(t, service.storeRoot); files != 0 {
		t.Fatalf("a refused acquisition left %d file(s) in the store", files)
	}
	env, _ := goodEnvelope()
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	code, first := post(t, server, "/acquire", `{"session":"env-3","source":"history","arguments":{}}`)
	if code != http.StatusOK || first["receipt"].(map[string]any)["callIndex"] != float64(0) {
		t.Fatalf("no refusal minted anything: the session's first receipt is index 0: %d %v", code, first)
	}
	if code, body := post(t, server, "/seal", `{"session":"env-3"}`); code != http.StatusOK {
		t.Fatalf("the session must seal after refusals: %d %v", code, body)
	}
}

func regularFilesUnder(t *testing.T, root string) int {
	t.Helper()
	files := 0
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			files++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// An adapter source has nowhere to put its acquisition in a version 2
// receipt, so a version 2 gateway refuses it rather than attest the
// envelope as a result.
func TestAdapterSourceNeedsVersion3(t *testing.T) {
	service, server := shapedService(t, "airbyte")
	service.receiptVersion = receiptVersion
	env, _ := goodEnvelope()
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	// The helper marks this file once it is running: the refusal must come
	// before any source is started.
	started := filepath.Join(t.TempDir(), "started")
	t.Setenv(envSourceReady, started)
	code, body := post(t, server, "/acquire", `{"session":"env-4","source":"history","arguments":{}}`)
	if code == http.StatusOK || !strings.Contains(fmt.Sprint(body["error"]), "needs receipt version 3") {
		t.Fatalf("an adapter source under version 2 must be refused: %d %v", code, body)
	}
	if _, err := os.Stat(started); err == nil {
		t.Fatal("the source was started before the version guard refused it")
	}
	// The marker proves the source did not get as far as reading stdin; the
	// counter proves it was never started at all.
	if n := service.started.Load(); n != 0 {
		t.Fatalf("the version guard must refuse before any source is started; %d started", n)
	}
	if files := regularFilesUnder(t, service.storeRoot); files != 0 {
		t.Fatalf("the refusal left %d file(s) in the store", files)
	}
}

// A shape outside §1.2a's is refused when the service is built, whatever
// built the configuration, since a receipt minted under it would be
// malformed to every verifier.
func TestUnknownShapeIsRefusedInProcess(t *testing.T) {
	root := t.TempDir()
	_, err := newGatewayService(
		filepath.Join(root, "store"), testSeed, "gateway:test", filepath.Join(root, "registry.jsonl"),
		map[string]sourceSpec{"history": {argv: []string{os.Args[0]}, shape: "ftp"}})
	if err == nil || !strings.Contains(err.Error(), `unknown adapter shape "ftp"`) {
		t.Fatalf("an unknown shape must be refused at construction: %v", err)
	}
}

// The statement commitment is salted per receipt, canonicalizes the text
// per §1.1 before committing, and leaves neither salt nor text anywhere the
// gateway writes.
func TestAdapterStatementCommitmentIsSaltedCanonicalAndUnretained(t *testing.T) {
	service, server := shapedService(t, "mcp")
	env, acquisition := goodEnvelope()
	// A quote, a backslash, a tab, a control character, a non-ASCII rune and
	// a non-BMP one: §1.1 escapes the first four and emits the rest raw.
	text := "SELECT \"a\\b\"\t\u0001 caf\u00e9 \U0001F600"
	acquisition["statement"] = text
	delete(env, "page")
	env["result"] = map[string]any{"rows": 1}
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	_, first := post(t, server, "/acquire", `{"session":"stmt-1","source":"history","arguments":{}}`)
	_, second := post(t, server, "/acquire", `{"session":"stmt-1","source":"history","arguments":{}}`)
	c1 := first["receipt"].(map[string]any)["acquisition"].(map[string]any)["statement"].(string)
	c2 := second["receipt"].(map[string]any)["acquisition"].(map[string]any)["statement"].(string)
	s1 := first["salts"].(map[string]any)["statement"].(string)
	s2 := second["salts"].(map[string]any)["statement"].(string)
	if c1 == c2 || s1 == s2 {
		t.Fatal("the same statement committed twice under one salt")
	}
	// The salts of one receipt are independent (§1.2a): revealing one value
	// must not open the other commitment to guessing.
	if s1 == first["salts"].(map[string]any)["args"].(string) || s2 == second["salts"].(map[string]any)["args"].(string) {
		t.Fatal("a receipt's statement salt is its arguments salt")
	}
	salt, err := hex.DecodeString(s1)
	if err != nil || len(salt) != 32 {
		t.Fatalf("salts.statement must be 32 bytes of hex: %q", s1)
	}
	canonical := "\"SELECT \\\"a\\\\b\\\"\\t\\u0001 caf\u00e9 \U0001F600\""
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte("statement:"))
	h.Write([]byte(canonical))
	if want := "sha256:" + hex.EncodeToString(h.Sum(nil)); c1 != want {
		t.Fatalf("the commitment is not over the canonical string: %s vs %s", c1, want)
	}
	if code, body := post(t, server, "/seal", `{"session":"stmt-1"}`); code != http.StatusOK {
		t.Fatalf("seal failed: %d %v", code, body)
	}
	raw, _ := hex.DecodeString(s2)
	forbidden := [][]byte{[]byte(s1), salt, []byte(s2), raw, []byte(`SELECT `), []byte("caf\u00e9")}
	check := func(path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, needle := range forbidden {
			if bytes.Contains(data, needle) {
				t.Fatalf("%s retains %q", path, needle)
			}
		}
	}
	err = filepath.WalkDir(service.storeRoot, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			check(path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	check(service.regPath)
}

// Page boundaries: an empty page carries an empty pageItems; primitive items
// are digested as their canonical forms; an array without page is one result.
func TestAdapterPageBoundaries(t *testing.T) {
	_, server := shapedService(t, "airbyte")
	run := func(session string, result any, page bool) (map[string]any, map[string]any) {
		t.Helper()
		env, _ := goodEnvelope()
		env["result"] = result
		if page {
			env["page"] = true
		} else {
			delete(env, "page")
		}
		t.Setenv(envSourceEnvelope, envelopeText(t, env))
		code, first := post(t, server, "/acquire", `{"session":"`+session+`","source":"history","arguments":{}}`)
		if code != http.StatusOK {
			t.Fatalf("acquire failed: %d %v", code, first)
		}
		receipt := first["receipt"].(map[string]any)
		return receipt, receipt["acquisition"].(map[string]any)
	}
	receipt, acq := run("page-empty", []any{}, true)
	if items, ok := acq["pageItems"].([]any); !ok || len(items) != 0 {
		t.Fatalf("an empty page carries an empty pageItems: %v", acq["pageItems"])
	}
	if receipt["resultDigest"] != envelopeDigest(`[]`) {
		t.Fatalf("an empty page's result is the empty array: %v", receipt["resultDigest"])
	}
	_, acq = run("page-primitive", []any{1, "a", nil, true}, true)
	want := []string{envelopeDigest(`1`), envelopeDigest(`"a"`), envelopeDigest(`null`), envelopeDigest(`true`)}
	items, _ := acq["pageItems"].([]any)
	if len(items) != 4 {
		t.Fatalf("pageItems %v", items)
	}
	for i := range want {
		if items[i] != want[i] {
			t.Fatalf("pageItems[%d] = %v, want %s", i, items[i], want[i])
		}
	}
	receipt, acq = run("array-no-page", []any{1, 2}, false)
	if _, present := acq["pageItems"]; present {
		t.Fatal("an array without page is one result, not a page")
	}
	if receipt["resultDigest"] != envelopeDigest(`[1,2]`) {
		t.Fatalf("resultDigest must be over the array: %v", receipt["resultDigest"])
	}
}

// The canonical parser refuses the level past its bound before it descends,
// so a source cannot make the gateway recurse through its whole output bound
// in brackets; the level at the bound is parsed.
func TestParserBoundsNestingBeforeDescending(t *testing.T) {
	deep := strings.Repeat("[", maxNesting+1) + strings.Repeat("]", maxNesting+1)
	if _, err := parseJSON([]byte(deep)); err == nil || !strings.Contains(err.Error(), "nesting deeper than") {
		t.Fatalf("a document one level past the bound must be refused as nesting: %v", err)
	}
	atBound := strings.Repeat("[", maxNesting) + strings.Repeat("]", maxNesting)
	if _, err := parseJSON([]byte(atBound)); err != nil {
		t.Fatalf("a document at the bound is parsed: %v", err)
	}
	objects := strings.Repeat(`{"a":`, 1000) + "1" + strings.Repeat("}", 1000)
	if _, err := parseJSON([]byte(objects)); err != nil {
		t.Fatalf("ordinary nesting is parsed: %v", err)
	}
	// What the parser accepts, the response can carry: the bound is
	// encoding/json's, so nothing is refused only on the way out.
	var out any
	if err := json.Unmarshal([]byte(atBound), &out); err != nil {
		t.Fatalf("encoding/json must decode what the parser accepts: %v", err)
	}
}

// A result nested past the bound is refused at parse, before anything is
// retained or minted, and the session stays usable.
func TestDeepNestingIsRefusedAtParseBeforeAnythingPersists(t *testing.T) {
	service, server := testService(t)
	t.Setenv(envSourceEnvelope, strings.Repeat("[", maxNesting+1)+strings.Repeat("]", maxNesting+1))
	code, body := post(t, server, "/acquire", `{"session":"deep-1","source":"screening","arguments":{}}`)
	if code == http.StatusOK || !strings.Contains(fmt.Sprint(body["error"]), "nesting deeper than") {
		t.Fatalf("a result past the nesting bound must be refused by the parser: %d %v", code, body)
	}
	if files := regularFilesUnder(t, service.storeRoot); files != 0 {
		t.Fatalf("the refusal left %d file(s) in the store: nothing may persist for an acquisition the caller cannot receive", files)
	}
	t.Setenv(envSourceEnvelope, `{"ok":true}`)
	code, first := post(t, server, "/acquire", `{"session":"deep-1","source":"screening","arguments":{}}`)
	if code != http.StatusOK || first["receipt"].(map[string]any)["callIndex"] != float64(0) {
		t.Fatalf("the session must be usable at index 0 after the refusal: %d %v", code, first)
	}
}

// actingService is a service whose tickets write source runs the test
// helper, answering a good envelope, with the policies given; an identity
// and a token to act with; and a directory of decision records.
func actingService(t *testing.T, policies map[string]*decisionPolicy) (*gatewayService, *httptest.Server, string, string) {
	t.Helper()
	service, server := testService(t)
	service.sources["tickets/write"] = sourceSpec{argv: []string{os.Args[0], "--tools=update_ticket"}, env: helperEnv, shape: "mcp",
		tools: []string{"update_ticket"}, endpoint: "https://mcp.example/", policies: policies}
	records := filepath.Join(t.TempDir(), "decisions")
	if err := os.MkdirAll(records, 0o700); err != nil {
		t.Fatal(err)
	}
	service.decisionRecords = records
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	service.identity = &id
	env, _ := goodEnvelope()
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	return service, server, records, issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
}

// SPEC.md §4 step 8, as the attack it is there for: an action receipt whose
// claims its decision record does not bear out -- minted through a tool the
// operator holds to no policy, which is what lets the executor mint it --
// is caught after the fact, claim by claim. A record the verifier does not
// understand is not compared: the report says so of the receipt, and fails
// nothing for it.
func TestAnActionIsHeldToTheRecordItNames(t *testing.T) {
	service, server, records, token := actingService(t, nil)
	var signatures []string
	for i := 0; i < 2; i++ {
		code, body := authed(t, server, "/acquire", `{"session":"v-1","source":"screening","arguments":{"n":`+strconv.Itoa(i)+`}}`, token)
		if code != http.StatusOK {
			t.Fatalf("acquire: %d %v", code, body)
		}
		signatures = append(signatures, body["receipt"].(map[string]any)["signature"].(string))
	}
	cite := func(i int) string {
		return `{"sessionId":"v-1","callIndex":` + strconv.Itoa(i) + `,"signature":"` + signatures[i] + `"}`
	}
	// runtimeLine cites one receipt of session act-p; these records cite
	// as each case says.
	record := func(cites string, edits ...string) string {
		line := runtimeLine(t, signatures[0], edits...)
		return strings.Replace(line, `"cites":[{"sessionId":"act-p","callIndex":0,"signature":"`+signatures[0]+`"}]`, `"cites":`+cites, 1)
	}
	composite := `{"recordVersion":"1","run":"r","at":"2026-09-30T10:00:00Z","kind":"graph-composite","surface":"evaluate-graph","tool":{"name":"jpack","version":"0.23.1"},` +
		`"evaluatorSpecVersion":"1.0","graph":{"id":"g","version":"1","digest":"` + packB + `","resultNode":"n"},"cites":[` + cite(0) + `],` +
		`"disposition":{"handoff":{"state":"none"},"kind":"outcome","outcomeId":"approve","reasons":[]}}`
	var lines []string
	for _, tc := range []struct {
		name     string
		record   string
		pack     string
		cites    string
		findings []string // besides the receipt's ok
		observed bool
	}{
		{"claims the record bears out, the citations in another order and one twice", record(`[` + cite(1) + `,` + cite(0) + `,` + cite(1) + `]`), packA, `[` + cite(0) + `,` + cite(1) + `]`, nil, false},
		{"a pack the record was not decided under", record(`[` + cite(0) + `]`), packB, `[` + cite(0) + `]`, []string{"decision-pack-mismatch"}, false},
		{"citations the record does not make", record(`[` + cite(0) + `]`), packA, `[` + cite(0) + `,` + cite(1) + `]`, []string{"decision-cites-mismatch"}, false},
		{"a record that cites nothing", strings.Replace(record(`[]`), `"cites":[],`, ``, 1), packA, `[` + cite(0) + `]`, []string{"decision-cites-mismatch"}, false},
		{"both", record(`[` + cite(1) + `]`), packB, `[` + cite(0) + `]`, []string{"decision-pack-mismatch", "decision-cites-mismatch"}, false},
		{"a record whose cites is not of the shape", record(`[{"sessionId":"v-1","callIndex":"0","signature":"` + signatures[0] + `"}]`), packA, `[` + cite(0) + `]`, []string{"decision-cites-mismatch"}, false},
		{"a record whose citation carries a fraction beside its three members", record(`[{"sessionId":"v-1","callIndex":0,"signature":"` + signatures[0] + `","extra":{"fraction":0.5}}]`), packA, `[` + cite(0) + `]`, []string{"decision-cites-mismatch"}, false},
		{"an opaque record", "an opaque record", packB, `[` + cite(0) + `]`, nil, true},
		{"a graph composite", composite, packB, `[` + cite(1) + `]`, nil, true},
		{"a record of another version", record(`[`+cite(1)+`]`, `"recordVersion":"1"`, `"recordVersion":"2"`), packB, `[` + cite(0) + `]`, nil, true},
		{"a record with no pack digest", record(`[`+cite(1)+`]`, `"digest":"`+packA+`"`, `"id2":"`+packA+`"`), packB, `[` + cite(0) + `]`, nil, true},
		{"a record with a member twice", record(`[`+cite(1)+`]`, `"amount":12.5`, `"amount":12.5,"amount":13`), packB, `[` + cite(0) + `]`, nil, true},
	} {
		lines = append(lines, tc.record)
		if err := os.WriteFile(filepath.Join(records, "evaluations.jsonl"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		act := `{"session":"v-1","platform":"tickets","tool":"update_ticket","arguments":{"id":"T-1"},` +
			`"decision":{"recordDigest":"sha256:` + hexOf([]byte(tc.record)) + `","packDigest":"` + tc.pack + `"},"cites":` + tc.cites + `}`
		code, body := authed(t, server, "/act", act, token)
		if code != http.StatusOK {
			t.Fatalf("%s: a tool with no policy mints whatever its record says: %d %v", tc.name, code, body)
		}
		index := body["receipt"].(map[string]any)["callIndex"].(float64)
		// The session stays open for the next case; what is read here is
		// this receipt's own findings, beside its ok.
		report, err := verifyWithRegistryAndRecords(service.storeRoot, service.regPath, "gateway:test", records, service.publicKey)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range report.Findings {
			if f["callIndex"] == int64(index) && f["status"] != "ok" {
				got = append(got, f["status"].(string))
			}
		}
		// v-1 is not sealed, and is observed session-open on its last
		// receipt (#381): what is read here is the record's observation
		var observed []finding
		for _, o := range report.Observations {
			if o["callIndex"] == int64(index) && o["observation"] != "session-open" {
				observed = append(observed, o)
			}
		}
		if strings.Join(got, ",") != strings.Join(tc.findings, ",") {
			t.Fatalf("%s: findings %v, want %v", tc.name, got, tc.findings)
		}
		if tc.observed != (len(observed) == 1) || (tc.observed && (observed[0]["observation"] != "decision-record-not-compared" || observed[0]["sessionId"] != "v-1" || observed[0]["status"] != nil)) {
			t.Fatalf("%s: observations %v", tc.name, observed)
		}
	}
	// A .jsonl file whole is a candidate and no record: named by the file's
	// digest, the record it holds is not read, where the same bytes as a
	// file of their own are, and are compared.
	line := record(`[` + cite(1) + `]`)
	for _, tc := range []struct {
		file     string
		observed bool
	}{{"single.jsonl", true}, {"single.json", false}} {
		if err := os.WriteFile(filepath.Join(records, tc.file), []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		act := `{"session":"v-1","platform":"tickets","tool":"update_ticket","arguments":{"id":"T-1"},` +
			`"decision":{"recordDigest":"sha256:` + hexOf([]byte(line+"\n")) + `","packDigest":"` + packA + `"},"cites":[` + cite(0) + `]}`
		code, body := authed(t, server, "/act", act, token)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", tc.file, code, body)
		}
		index := int64(body["receipt"].(map[string]any)["callIndex"].(float64))
		report, err := verifyWithRegistryAndRecords(service.storeRoot, service.regPath, "gateway:test", records, service.publicKey)
		if err != nil {
			t.Fatal(err)
		}
		observed, mismatched := false, false
		for _, o := range report.Observations {
			observed = observed || (o["callIndex"] == index && o["observation"] != "session-open")
		}
		for _, f := range report.Findings {
			mismatched = mismatched || (f["callIndex"] == index && f["status"] == "decision-cites-mismatch")
		}
		if observed != tc.observed || mismatched == tc.observed {
			t.Fatalf("%s: observed %v, compared %v", tc.file, observed, mismatched)
		}
		if err := os.Remove(filepath.Join(records, tc.file)); err != nil {
			t.Fatal(err)
		}
	}
}

// An observation fails nothing: a store whose one action names a record the
// verifier does not understand verifies, and says of that receipt that its
// record was not compared.
func TestARecordNotComparedFailsNothing(t *testing.T) {
	service, server, records, token := actingService(t, nil)
	code, body := authed(t, server, "/acquire", `{"session":"v-2","source":"screening","arguments":{}}`, token)
	if code != http.StatusOK {
		t.Fatalf("acquire: %d %v", code, body)
	}
	signature := body["receipt"].(map[string]any)["signature"].(string)
	opaque := []byte("not a record this verifier reads\n")
	if err := os.WriteFile(filepath.Join(records, "notes.txt"), opaque, 0o600); err != nil {
		t.Fatal(err)
	}
	act := `{"session":"v-2","platform":"tickets","tool":"update_ticket","arguments":{},` +
		`"decision":{"recordDigest":"sha256:` + hexOf(opaque) + `","packDigest":"` + packA + `"},"cites":[{"sessionId":"v-2","callIndex":0,"signature":"` + signature + `"}]}`
	if code, body := authed(t, server, "/act", act, token); code != http.StatusOK {
		t.Fatalf("act: %d %v", code, body)
	}
	if _, err := service.sealSession("v-2"); err != nil {
		t.Fatal(err)
	}
	report, err := verifyWithRegistryAndRecords(service.storeRoot, service.regPath, "gateway:test", records, service.publicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || len(report.Observations) != 1 || report.Observations[0]["callIndex"] != int64(1) {
		t.Fatalf("an observation fails nothing: %+v", report)
	}
	for _, f := range report.Findings {
		if f["status"] != "ok" {
			t.Fatalf("a record not compared is no finding: %v", report.Findings)
		}
	}
	text, err := report.marshal()
	if err != nil || !strings.Contains(string(text), `"observations":[{"callIndex":1,"observation":"decision-record-not-compared","sessionId":"v-2"}]`) {
		t.Fatalf("the report carries the observation: %s %v", text, err)
	}
	// A report with none carries no such member: its shape is what it was.
	report.Observations = nil
	if text, _ := report.marshal(); strings.Contains(string(text), "observations") {
		t.Fatalf("a report with no observation: %s", text)
	}
}

// action.policy is signed like every member of a receipt: altered or taken
// out after signing, the receipt no longer verifies.
func TestAnActionsPolicyIsSigned(t *testing.T) {
	policy := mustPolicy(t, policyText)
	service, server, records, token := actingService(t, map[string]*decisionPolicy{"update_ticket": policy})
	code, body := authed(t, server, "/acquire", `{"session":"act-p","source":"screening","arguments":{}}`, token)
	if code != http.StatusOK {
		t.Fatalf("acquire: %d %v", code, body)
	}
	signature := body["receipt"].(map[string]any)["signature"].(string)
	line := runtimeLine(t, signature)
	if err := os.WriteFile(filepath.Join(records, "evaluations.jsonl"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	act := `{"session":"act-p","platform":"tickets","tool":"update_ticket","arguments":{"id":"Q-7","revision":4,"customer":{"name":"Acme","tier":2}},` +
		`"decision":{"recordDigest":"sha256:` + hexOf([]byte(line)) + `","packDigest":"` + packA + `"},"cites":[{"sessionId":"act-p","callIndex":0,"signature":"` + signature + `"}]}`
	if code, body := authed(t, server, "/act", act, token); code != http.StatusOK {
		t.Fatalf("act: %d %v", code, body)
	}
	if _, err := service.sealSession("act-p"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(service.storeRoot, "receipts", "act-p", "1.json")
	minted, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	statusOf := func(t *testing.T) string {
		t.Helper()
		report, err := verifyWithRegistryAndRecords(service.storeRoot, service.regPath, "gateway:test", records, service.publicKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range report.Findings {
			if f["sessionId"] == "act-p" && (f["callIndex"] == int64(1) || f["file"] == "1.json") {
				return f["status"].(string)
			}
		}
		return ""
	}
	if s := statusOf(t); s != "ok" || !strings.Contains(string(minted), `"policy":"`+policy.digest+`"`) {
		t.Fatalf("the minted receipt carries the policy and verifies: %s", s)
	}
	v, err := parseJSON(minted)
	if err != nil {
		t.Fatal(err)
	}
	action := sub(v.(*vObject), "action")
	for _, tc := range []struct {
		name   string
		mutate func()
	}{
		{"altered", func() { action.set("policy", vString(testDigest("another policy"))) }},
		{"taken out", func() { action.names = remove(action.names, "policy"); delete(action.byName, "policy") }},
	} {
		tc.mutate()
		if err := os.WriteFile(path, append(canon(v), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := statusOf(t); s != "signature-mismatch" {
			t.Fatalf("a policy %s after signing: %s", tc.name, s)
		}
	}
}
