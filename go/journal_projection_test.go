package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The operator journal's projection in an export by scope (ADR-0096).

const projectionAt = "2026-09-20T00:00:00Z"

// projectionFixture is a journal of entries signed by key, each over an
// empty registry and removal file, as loaded.
type projectionFixture struct {
	key     *signingKey
	keys    []reachedKey
	lines   [][]byte
	entries []*journalEntry
}

func reachedOf(keys ...*signingKey) []reachedKey {
	var out []reachedKey
	for _, k := range keys {
		out = append(out, reachedKey{key: k.public, keyID: k.keyID, alg: k.alg})
	}
	return out
}

func newProjectionFixture(t *testing.T, key *signingKey, bodies ...*vObject) *projectionFixture {
	t.Helper()
	f := &projectionFixture{key: key, keys: reachedOf(key)}
	previous := ""
	for i, body := range bodies {
		body.set("registryFrom", vInt(0))
		body.set("removalFrom", vInt(0))
		line, err := signedJournalEntry(key, operatorJournal, int64(i), previous, "2026-09-12T00:00:0"+string(rune('0'+i%10))+"Z", body)
		if err != nil {
			t.Fatal(err)
		}
		line = bytes.TrimSuffix(line, []byte{'\n'})
		e, ok := loadJournalEntry(line, operatorJournal, f.keys)
		if !ok {
			t.Fatalf("entry %d does not load: %s", i, line)
		}
		f.lines, f.entries = append(f.lines, line), append(f.entries, e)
		previous = journalDigest(line)
	}
	return f
}

func (f *projectionFixture) project(t *testing.T, scope string, salt []byte) []byte {
	t.Helper()
	data, err := projectOperatorJournal(projectionCut{scope: scope, keys: f.keys, key: f.key, at: projectionAt, lines: f.lines, entries: f.entries}, salt)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func pRetain(scope string) *vObject {
	b := newObject()
	b.set("kind", vString("retain"))
	b.set("by", vString("operator-1"))
	if scope != "" {
		b.set("scope", vString(scope))
	}
	b.set("acknowledgments", vString(strings.Repeat("a", 64)))
	b.set("acknowledgedBy", vArray{vString(strings.Repeat("b", 32))})
	b.set("sessions", vInt(0))
	b.set("removalBytes", vInt(0))
	b.set("removalDigest", vString(journalDigest(nil)))
	return b
}

func pRemoveScope(scope string) *vObject {
	b := removalBody("remove-scope", "operator-1", scope)
	b.set("removalBytes", vInt(0))
	b.set("removalDigest", vString(journalDigest(nil)))
	return b
}

func pRemoveArtifact() *vObject {
	b := removalBody("remove-artifact", "operator-1", "")
	b.set("removalBytes", vInt(0))
	b.set("removalDigest", vString(journalDigest(nil)))
	return b
}

func pScopeSeal(scope string) *vObject {
	b := newObject()
	b.set("kind", vString(removedScopeSealKind))
	b.set("session", vString("s1"))
	b.set("scope", vString(scope))
	b.set("removedAt", vString("2026-09-12T00:00:03Z"))
	b.set("graceSeconds", vInt(60))
	return b
}

func pAbandon(scope string) *vObject {
	return abandonmentBody("operator-1", scope, actionAbandonment{entry: strings.Repeat("e", 64), answerDigest: strings.Repeat("c", 64)})
}

func fixedSalt(b byte) []byte { return bytes.Repeat([]byte{b}, projectionSaltBytes) }

func projectionLines(data []byte) [][]byte {
	lines, _ := journalLines(data)
	return lines
}

// resignedProjection is data's statement over items, changed by change and
// signed again by key: a projection the key's holder could make.
func resignedProjection(t *testing.T, data []byte, items [][]byte, key *signingKey, change func(*vObject)) []byte {
	t.Helper()
	lines := projectionLines(data)
	v, err := parseRecordJSON(lines[len(lines)-1])
	if err != nil {
		t.Fatal(err)
	}
	st := v.(*vObject)
	var joined []byte
	for _, item := range items {
		joined = append(append(joined, item...), '\n')
	}
	st.set("items", vString(journalDigest(joined)))
	st.set("keyId", vString(key.keyID))
	if change != nil {
		change(st)
	}
	signature, err := key.signVerified(recordSigningInput(projectionContext, st))
	if err != nil {
		t.Fatal(err)
	}
	st.set("signature", vString(hex.EncodeToString(signature)))
	return append(append(joined, canon(st)...), '\n')
}

func corpusKey(t *testing.T) *signingKey { return newSigningKey(newSeedSigner(corpusSeed(t))) }

func otherKey() *signingKey { return newSigningKey(newSeedSigner(bytes.Repeat([]byte{7}, 32))) }

// Two journals differing only in how many entries of another scope a run
// holds give projections of equal length and shape: one hidden item for
// each run, whatever it holds.
func TestProjectionHidesTheCountOfOtherEntries(t *testing.T) {
	key := corpusKey(t)
	one := newProjectionFixture(t, key, pRemoveArtifact(), pRetain(testScope), pAbandon(otherScope))
	many := newProjectionFixture(t, key, pRemoveArtifact(), pAbandon(otherScope), pRemoveScope(otherScope), pRemoveArtifact(), pRemoveArtifact(),
		pRetain(testScope), pAbandon(otherScope), pRetain(""), pScopeSeal(otherScope))
	a, b := one.project(t, testScope, fixedSalt(1)), many.project(t, testScope, fixedSalt(1))
	la, lb := projectionLines(a), projectionLines(b)
	if len(a) != len(b) || len(la) != 4 || len(lb) != 4 {
		t.Fatalf("the projections differ in shape: %d and %d bytes, %d and %d lines\n%s\n%s", len(a), len(b), len(la), len(lb), a, b)
	}
	for i := range la {
		if len(la[i]) != len(lb[i]) || bytes.HasPrefix(la[i], []byte(`{"hidden":`)) != bytes.HasPrefix(lb[i], []byte(`{"hidden":`)) {
			t.Fatalf("line %d differs in shape:\n%s\n%s", i, la[i], lb[i])
		}
	}
	for _, data := range [][]byte{a, b} {
		if p := judgeProjection(data, nil, nil, one.keys, testScope); p.status != "" {
			t.Fatalf("the projection: %s", p.status)
		}
	}
}

// Every entry naming the scope by its top-level scope member is an own item,
// in journal order, by its line's digest; every other entry is hidden.
func TestProjectionKeepsEveryOwnEntry(t *testing.T) {
	key := corpusKey(t)
	f := newProjectionFixture(t, key, pRetain(testScope), pAbandon(otherScope), pRemoveScope(testScope), pScopeSeal(otherScope),
		pScopeSeal(testScope), pAbandon(testScope), pRetain(""), pRemoveScope(otherScope), pRemoveArtifact())
	lines := projectionLines(f.project(t, testScope, fixedSalt(2)))
	want := []int{0, -1, 2, -1, 4, 5, -1}
	if len(lines) != len(want)+1 {
		t.Fatalf("%d lines, want %d", len(lines), len(want)+1)
	}
	for i, at := range want {
		item, ok := projectionItemOf(lines[i])
		switch {
		case !ok:
			t.Fatalf("item %d does not load: %s", i, lines[i])
		case at < 0 && !item.hidden:
			t.Fatalf("item %d is not hidden: %s", i, lines[i])
		case at >= 0 && (item.hidden || !bytes.Contains(lines[i], []byte(`"entry":"`+journalDigest(f.lines[at])+`"`))):
			t.Fatalf("item %d is not entry %d: %s", i, at, lines[i])
		}
	}
}

// Every kind whose body can carry a top-level scope is decided: projected,
// or named here as hidden with its record's reason.
func TestEveryKindNamingAScopeIsDecided(t *testing.T) {
	for kind, members := range operatorBodies {
		if _, names := members["scope"]; names != projectedKinds[kind] {
			t.Errorf("kind %s: names a scope %v, projected %v (ADR-0096 §1 must name it)", kind, names, projectedKinds[kind])
		}
	}
}

// The salt is fresh for each projection: two of one journal give their runs
// and their heads different digests.
func TestProjectionRunsAreSalted(t *testing.T) {
	g, config := projectionStore(t)
	var runs, heads []string
	for i := 0; i < 2; i++ {
		out := filepath.Join(t.TempDir(), "scoped")
		if _, err := exportEngine(config, out, nil, testScope); err != nil {
			t.Fatal(err)
		}
		lines := projectionLines([]byte(readFile(t, filepath.Join(out, "store", journalsDir, projectionFile))))
		if !bytes.HasPrefix(lines[0], []byte(`{"hidden":`)) {
			t.Fatalf("the first item is not hidden: %s", lines[0])
		}
		runs = append(runs, string(lines[0]))
		v, _ := parseRecordJSON(lines[len(lines)-1])
		head, _ := memberString(v.(*vObject), "head")
		heads = append(heads, head)
	}
	if runs[0] == runs[1] || heads[0] == heads[1] {
		t.Fatalf("two exports share a run digest or a head: %v %v", runs, heads)
	}
	_ = g
}

func projectionFindingOf(t *testing.T, data, registry, removal []byte, keys []reachedKey, scope string) string {
	t.Helper()
	return judgeProjection(data, registry, removal, keys, scope).status
}

// A projection whose statement does not verify under a key the walk reached
// over exactly its items, in their order, is forged.
func TestVerifyProjectionSignature(t *testing.T) {
	key := corpusKey(t)
	f := newProjectionFixture(t, key, pAbandon(otherScope), pRetain(testScope), pRemoveScope(testScope), pScopeSeal(otherScope))
	data := f.project(t, testScope, fixedSalt(3))
	lines := projectionLines(data)
	join := func(ls ...[]byte) []byte {
		var out []byte
		for _, l := range ls {
			out = append(append(out, l...), '\n')
		}
		return out
	}
	edited := bytes.Replace(lines[1], []byte(`"by":"operator-1"`), []byte(`"by":"operator-9"`), 1)
	signature := bytes.LastIndex(lines[4], []byte(`"signature":"`)) + len(`"signature":"`)
	flipped := append([]byte{}, lines[4]...)
	flipped[signature] ^= 1
	for name, forged := range map[string][]byte{
		"no statement":                     join(lines[:4]...),
		"an unfinished last line":          data[:len(data)-1],
		"items reordered":                  join(lines[2], lines[1], lines[0], lines[3], lines[4]),
		"an item dropped":                  join(lines[0], lines[2], lines[3], lines[4]),
		"an item edited":                   join(lines[0], edited, lines[2], lines[3], lines[4]),
		"the signature changed":            join(lines[0], lines[1], lines[2], lines[3], flipped),
		"signed by an unreached key":       resignedProjection(t, data, lines[:4], otherKey(), nil),
		"a journal entry as its statement": join(lines[0], f.lines[1]),
		"an own item of no own kind":       resignedProjection(t, data, [][]byte{bytes.Replace(lines[1], []byte(`"kind":"retain"`), []byte(`"kind":"remove-artifact"`), 1)}, key, nil),
	} {
		if got := projectionFindingOf(t, forged, nil, nil, f.keys, testScope); got != "journal-projection-forged" {
			t.Errorf("%s: %q, want journal-projection-forged", name, got)
		}
	}
	if got := projectionFindingOf(t, data, nil, nil, f.keys, testScope); got != "" {
		t.Fatalf("the projection itself: %q", got)
	}
}

// Signed by a key the walk reached and rotated from, a projection is stale:
// it is the key in force that signs one.
func TestVerifyProjectionKeyIsTheLast(t *testing.T) {
	key, next := corpusKey(t), newSigningKey(newSeedSigner(corpusRotationKey1()))
	f := newProjectionFixture(t, key, pRetain(testScope))
	data := f.project(t, testScope, fixedSalt(4))
	keys := reachedOf(key, next)
	if got := projectionFindingOf(t, data, nil, nil, keys, testScope); got != "journal-projection-stale" {
		t.Fatalf("signed by the key rotated from: %q", got)
	}
	resigned := resignedProjection(t, data, projectionLines(data)[:1], next, nil)
	if got := projectionFindingOf(t, resigned, nil, nil, keys, testScope); got != "" {
		t.Fatalf("signed by the key in force: %q", got)
	}
}

// Another scope's projection, an own item of another scope, and a
// scope-removal record of another scope in the removal file are each
// journal-projection-scope.
func TestVerifyProjectionScope(t *testing.T) {
	key := corpusKey(t)
	f := newProjectionFixture(t, key, pAbandon(otherScope), pRetain(testScope))
	data := f.project(t, testScope, fixedSalt(5))
	lines := projectionLines(data)
	if got := projectionFindingOf(t, data, nil, nil, f.keys, otherScope); got != "journal-projection-scope" {
		t.Errorf("read by another scope: %q", got)
	}
	other := resignedProjection(t, data, [][]byte{lines[0], bytes.Replace(lines[1], []byte(`"scope":"`+testScope+`"`), []byte(`"scope":"`+otherScope+`"`), 1)}, key, nil)
	if got := projectionFindingOf(t, other, nil, nil, f.keys, ""); got != "journal-projection-scope" {
		t.Errorf("an own item of another scope: %q", got)
	}
	removal := []byte(`{"kind":"scope-removal","scope":"` + otherScope + `"}` + "\n")
	if got := projectionFindingOf(t, data, nil, removal, f.keys, ""); got != "journal-projection-scope" {
		t.Errorf("a scope-removal record of another scope: %q", got)
	}
}

// A projection binds the cut's registry and removal file, and nothing
// else of the export: an earlier export's projection, placed in a later
// export of the same scope whose cut files are byte for byte the earlier
// one's, holds, and the own entry written between the two is not seen.
// Its head is no help to the reader of the two: each export salts it
// afresh, so one journal gives two heads. The limit is ADR-0096 §3's.
func TestProjectionOfAnEarlierExportOfTheSameCutHolds(t *testing.T) {
	key := corpusKey(t)
	earlier := newProjectionFixture(t, key, pAbandon(otherScope), pRetain(testScope))
	later := newProjectionFixture(t, key, pAbandon(otherScope), pRetain(testScope), pAbandon(testScope))
	before, after := earlier.project(t, testScope, fixedSalt(8)), later.project(t, testScope, fixedSalt(9))
	if n, m := len(projectionLines(before)), len(projectionLines(after)); m != n+1 {
		t.Fatalf("the later projection holds %d lines, the earlier %d", m, n)
	}
	if got := projectionFindingOf(t, before, nil, nil, later.keys, testScope); got != "" {
		t.Fatalf("the earlier projection beside the later export's files: %q", got)
	}
	if got := projectionFindingOf(t, before, []byte("{}\n"), nil, later.keys, testScope); got != "journal-projection-stale" {
		t.Fatalf("the earlier projection beside other cut files: %q", got)
	}
	headOf := func(data []byte) string {
		lines := projectionLines(data)
		st, ok := projectionStatementOf(lines[len(lines)-1])
		if !ok {
			t.Fatal("the statement does not load")
		}
		v, _ := st.obj.get("head")
		return string(canon(v))
	}
	if headOf(earlier.project(t, testScope, fixedSalt(8))) == headOf(earlier.project(t, testScope, fixedSalt(9))) {
		t.Fatal("one journal under two salts gives one head")
	}
}

// A projection binds the export's registry and removal file: read against
// any other, it is stale.
func TestVerifyProjectionBinding(t *testing.T) {
	key := corpusKey(t)
	f := newProjectionFixture(t, key, pRetain(testScope))
	data := f.project(t, testScope, fixedSalt(6))
	if got := projectionFindingOf(t, data, []byte("{}\n"), nil, f.keys, testScope); got != "journal-projection-stale" {
		t.Errorf("another registry: %q", got)
	}
	if got := projectionFindingOf(t, data, nil, []byte("{}\n"), f.keys, testScope); got != "journal-projection-stale" {
		t.Errorf("another removal file: %q", got)
	}
}

// Two hidden items side by side are no projection a gateway writes: forged,
// though the key in force signs them.
func TestVerifyProjectionAdjacentHidden(t *testing.T) {
	key := corpusKey(t)
	f := newProjectionFixture(t, key, pAbandon(otherScope), pRetain(testScope), pAbandon(otherScope))
	data := f.project(t, testScope, fixedSalt(7))
	lines := projectionLines(data)
	adjacent := resignedProjection(t, data, [][]byte{lines[0], lines[2]}, key, nil)
	if got := projectionFindingOf(t, adjacent, nil, nil, f.keys, testScope); got != "journal-projection-forged" {
		t.Fatalf("two hidden items side by side: %q", got)
	}
	if got := projectionFindingOf(t, resignedProjection(t, data, [][]byte{lines[0]}, key, nil), nil, nil, f.keys, testScope); got != "" {
		t.Fatalf("one hidden item alone: %q", got)
	}
}

// Signed, bound, but a range that does not hold, or a scope-removal record
// after the journal begins that no own remove-scope item holds, is
// journal-projection-mismatch.
func TestVerifyProjectionMismatch(t *testing.T) {
	key := corpusKey(t)
	f := newProjectionFixture(t, key, pRemoveScope(testScope))
	data := f.project(t, testScope, fixedSalt(8))
	removal := []byte(`{"kind":"scope-removal","scope":"` + testScope + `"}` + "\n")
	bound := func(items [][]byte) []byte {
		return resignedProjection(t, data, items, key, func(st *vObject) { st.set("removals", fileNamed(removal)) })
	}
	item := projectionLines(data)[0]
	if got := projectionFindingOf(t, bound([][]byte{item}), nil, removal, f.keys, testScope); got != "journal-projection-mismatch" {
		t.Errorf("a scope-removal record no own item holds: %q", got)
	}
	holding := bytes.Replace(item, []byte(`"removalBytes":0`), []byte(`"removalBytes":`+itoa(len(removal))), 1)
	holding = bytes.Replace(holding, []byte(journalDigest(nil)), []byte(journalDigest(removal)), 1)
	if got := projectionFindingOf(t, bound([][]byte{holding}), nil, removal, f.keys, testScope); got != "" {
		t.Errorf("the own item holding it: %q", got)
	}
	wrong := bytes.Replace(holding, []byte(journalDigest(removal)), []byte(strings.Repeat("0", 64)), 1)
	if got := projectionFindingOf(t, bound([][]byte{wrong}), nil, removal, f.keys, testScope); got != "journal-projection-mismatch" {
		t.Errorf("a range whose digest does not hold: %q", got)
	}
}

func itoa(n int) string { return string(canon(vInt(n))) }

// An entry's signature does not verify as a statement's, nor a statement's
// as an entry's, and a statement does not load as an entry.
func TestProjectionContextIsNotTheJournals(t *testing.T) {
	key := corpusKey(t)
	f := newProjectionFixture(t, key, pRetain(testScope))
	lines := projectionLines(f.project(t, testScope, fixedSalt(9)))
	statement, _ := parseRecordJSON(lines[len(lines)-1])
	entry, _ := parseRecordJSON(f.lines[0])
	for _, c := range []struct {
		obj    *vObject
		prefix string
	}{{statement.(*vObject), journalContext}, {entry.(*vObject), projectionContext}} {
		keyID, _ := memberString(c.obj, "keyId")
		signature, _ := memberString(c.obj, "signature")
		if signedByReachedKey(c.obj, c.prefix, keyID, signature, f.keys) >= 0 {
			t.Fatalf("a signature verifies under %s", c.prefix)
		}
	}
	if _, ok := loadJournalEntry(lines[len(lines)-1], operatorJournal, f.keys); ok {
		t.Fatal("a statement loads as a journal entry")
	}
}

// projectionStore is journalStore after gateway remove-scope of otherScope
// and gateway retain --scope testScope of a1: the operator journal holds
// another scope's entry, whose records come first in the removal file, and
// then the scope's own.
func projectionStore(t *testing.T) (*gatewayService, string) {
	t.Helper()
	g, config := journalStore(t)
	var stdout, stderr bytes.Buffer
	if code := cmdRemoveScopeAt([]string{"--config", config, "--scope", otherScope, "--by", "operator-2"}, &stdout, &stderr, fixedStamp(removalStamp)); code != 0 {
		t.Fatalf("remove-scope: %d %q", code, stderr.String())
	}
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	acks := writeAcks(t, retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1).Add(time.Hour))))
	if code, _, stderr := runRetain(config, acks, sealTime(t, a1).Add(31*24*time.Hour), "--scope", testScope); code != 0 {
		t.Fatalf("retain: %d %q", code, stderr)
	}
	if entries := journalEntries(t, g); len(entries) != 2 {
		t.Fatalf("the journal: %v", entries)
	}
	return g, config
}

// projectionVerdict is the export's verdict read with --scope-export, and
// with --scope where scope is given: its journal findings and observations.
func projectionVerdict(t *testing.T, g *gatewayService, out, scope string, scopeExport bool, require ...string) (*report, []string) {
	t.Helper()
	var rep *report
	var err error
	if scopeExport {
		rep, err = verifyScopeExportPin(filepath.Join(out, "store"), filepath.Join(out, "registry"), "gateway:test", "", "", heldKey{alg: algEd25519, key: g.publicKey}, false, scope)
	} else {
		rep, err = verifySuppliedPin(filepath.Join(out, "store"), filepath.Join(out, "registry"), "gateway:test", "", "", heldKey{alg: algEd25519, key: g.publicKey}, false, scope)
	}
	if err != nil {
		t.Fatal(err)
	}
	rep.requireJournals(require)
	var said []string
	for _, f := range append(append([]finding{}, rep.Findings...), rep.Observations...) {
		if _, of := f["journal"]; !of {
			continue
		}
		what, _ := f["status"].(string)
		if what == "" {
			what, _ = f["observation"].(string)
		}
		said = append(said, what)
	}
	return rep, said
}

// An export by scope of a store whose other scope's records come before
// the scope's own restates every offset in its own files, and verifies: the
// projection holds; it meets --require-journal operator read as an export by
// scope, and not read as a whole store; the export checks against its
// manifest; and --sealed-only writes it the same way.
func TestProjectionRestatesOffsets(t *testing.T) {
	g, config := projectionStore(t)
	for _, sealedOnly := range []bool{false, true} {
		out := filepath.Join(t.TempDir(), "scoped")
		if _, err := exportEngineAs(config, out, nil, testScope, 0, exportOptions{sealedOnly: sealedOnly}); err != nil {
			t.Fatal(err)
		}
		requireExportChecks(t, out)
		lines := projectionLines([]byte(readFile(t, filepath.Join(out, "store", journalsDir, projectionFile))))
		if len(lines) != 3 || !bytes.HasPrefix(lines[0], []byte(`{"hidden":`)) || !bytes.Contains(lines[1], []byte(`"kind":"retain"`)) {
			t.Fatalf("the projection: %q", lines)
		}
		removals := readFile(t, filepath.Join(out, "store", removalsFile))
		if !bytes.Contains(lines[1], []byte(`"removalFrom":0`)) || !bytes.Contains(lines[1], []byte(`"removalBytes":`+itoa(len(removals)))) {
			t.Fatalf("the own item's range is not restated in the export's removal file of %d bytes: %s", len(removals), lines[1])
		}
		rep, said := projectionVerdict(t, g, out, "", true, operatorJournal)
		if strings.Join(said, ",") != "journal-projected" || rep.ScopeExport.OperatorJournal != "not-checked" {
			t.Fatalf("sealed-only %v: the verdict: %v %+v", sealedOnly, said, rep.ScopeExport)
		}
		if _, said := projectionVerdict(t, g, out, testScope, true); strings.Join(said, ",") != "journal-projected" {
			t.Fatalf("by scope: %v", said)
		}
		// read as a whole store, the projection is judged and is no journal
		if rep, said := projectionVerdict(t, g, out, "", false, operatorJournal); strings.Join(said, ",") != "journal-missing,journal-projected" || rep.ScopeExport != nil {
			t.Fatalf("as a whole store: %v", said)
		}
	}
	// the dry run writes nothing, and signs nothing
	if _, err := exportEngineAs(config, "", nil, testScope, 0, exportOptions{dryRun: true}); err != nil {
		t.Fatal(err)
	}
}

// Without the file, the verdict is today's; --require-journal operator with
// --scope-export finds it missing where the store holds a removal record.
func TestProjectionRequiredAbsent(t *testing.T) {
	g, config := projectionStore(t)
	out := filepath.Join(t.TempDir(), "scoped")
	if _, err := exportEngine(config, out, nil, testScope); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(out, "store", journalsDir, projectionFile)); err != nil {
		t.Fatal(err)
	}
	if _, said := projectionVerdict(t, g, out, "", true); len(said) != 0 {
		t.Fatalf("without the file: %v", said)
	}
	if _, said := projectionVerdict(t, g, out, "", true, operatorJournal); strings.Join(said, ",") != "journal-missing" {
		t.Fatalf("required: %v", said)
	}
}

// configSeed is the seed the gateway's configuration names.
func configSeed(t *testing.T, config string) []byte {
	t.Helper()
	cfg, err := retainConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := loadSeed(cfg.seed)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

// failingSigner signs nothing, as a key service whose sign permission the
// run lacks.
type failingSigner struct{ signer }

func (failingSigner) sign([]byte) ([]byte, error) { return nil, errors.New("permission denied") }

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// An export by scope refuses, writing no manifest, where it cannot sign,
// where its signer is not the key in force, where the random source fails,
// and where the journal has a finding, naming it.
func TestExportByScopeRefusesWhereItCannotSign(t *testing.T) {
	g, config := projectionStore(t)
	seed := configSeed(t, config)
	export := func(signer *signingKey) error {
		out := filepath.Join(t.TempDir(), "scoped")
		_, err := writeExport(exportInputs{authority: "gateway:test", keyID: keyIDFor(g.publicKey), publicKey: g.publicKey, keyAlg: algEd25519,
			kind: newFsKind(fsLayout{store: g.storeRoot, registry: g.regPath}), storeRoot: g.storeRoot, scope: testScope, signer: signer}, out)
		if _, statErr := os.Stat(filepath.Join(out, exportManifestName)); err != nil && statErr == nil {
			t.Fatalf("a refused export wrote its manifest: %v", err)
		}
		return err
	}
	if err := export(newSigningKey(newSeedSigner(seed))); err != nil {
		t.Fatalf("the export: %v", err)
	}
	if err := export(otherKey()); !errors.Is(err, errProjectionSigner) {
		t.Fatalf("signed by another key: %v", err)
	}
	// a signer naming the key in force that signs with another: the
	// export judges the projection it signed against the files it wrote,
	// and refuses it
	impostor := otherKey()
	impostor.keyID = keyIDFor(g.publicKey)
	if err := export(impostor); err == nil || !strings.Contains(err.Error(), "judged against the files it wrote, is journal-projection-forged") {
		t.Fatalf("signed by another key under the key in force's id: %v", err)
	}
	if err := export(newSigningKey(failingSigner{newSeedSigner(seed)})); err == nil || !strings.Contains(err.Error(), "could not be signed") {
		t.Fatalf("a signer that cannot sign: %v", err)
	}
	saved := projectionSalt
	projectionSalt = failingReader{}
	err := export(newSigningKey(newSeedSigner(seed)))
	projectionSalt = saved
	if err == nil || !strings.Contains(err.Error(), "random source") {
		t.Fatalf("a failing random source: %v", err)
	}
	// the journal's last entry changed: the export names the finding
	journal := readFile(t, journalFile(g))
	if err := os.WriteFile(journalFile(g), []byte(strings.Replace(journal, `"by":"operator-1"`, `"by":"operator-9"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := export(newSigningKey(newSeedSigner(seed))); err == nil || !strings.Contains(err.Error(), "journal-entry-forged") {
		t.Fatalf("a journal with a finding: %v", err)
	}
}

// A store holding a projection file, as a restore of an export by scope
// does, is refused by every export, by the file's name.
func TestExportRefusesAStoreHoldingAProjection(t *testing.T) {
	g, config := projectionStore(t)
	if err := os.WriteFile(filepath.Join(g.storeRoot, journalsDir, projectionFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"", testScope} {
		_, err := exportEngine(config, filepath.Join(t.TempDir(), "export"), nil, scope)
		if !errors.Is(err, errUnknownJournal) || !strings.Contains(err.Error(), projectionFile) {
			t.Fatalf("scope %q: %v", scope, err)
		}
	}
	// beside the store's journal, a verifier finds it journal-unknown
	rep, err := verifyWithRegistry(g.storeRoot, g.regPath, "gateway:test", g.publicKey)
	if err != nil || !strings.Contains(journalJSON(rep.Findings), `"file":"`+projectionFile+`"`) {
		t.Fatalf("beside the journal: %v %v", err, rep.Findings)
	}
}

// A reader that does not know the projection's path refuses an export
// holding it, by its path, as a reader of an earlier release does.
func TestProjectionOlderReaderRefuses(t *testing.T) {
	_, config := projectionStore(t)
	out := filepath.Join(t.TempDir(), "scoped")
	if _, err := exportEngine(config, out, nil, testScope); err != nil {
		t.Fatal(err)
	}
	if !exportPathWritten("store/journals/"+projectionFile) || exportPathWritten("store/journals/operator.projection.json") || exportPathWritten("store/journals/refusal.projection.jsonl") {
		t.Fatal("the journal paths an export writes")
	}
	manifest := filepath.Join(out, exportManifestName)
	text := readFile(t, manifest)
	older := strings.Replace(text, `"store/journals/`+projectionFile+`"`, `"store/journals/operator.projection.json"`, 1)
	if older == text {
		t.Fatalf("the manifest names no projection: %s", text)
	}
	if err := os.WriteFile(manifest, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkExport(out); err == nil || !strings.Contains(err.Error(), "not one an export writes") {
		t.Fatalf("a path the reader does not write: %v", err)
	}
}
