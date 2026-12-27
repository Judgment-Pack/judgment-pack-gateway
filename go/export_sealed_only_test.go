package main

// gateway export --scope S --sealed-only (docs/adr/0098) on the filesystem
// kind: an open session of S that could be sealed as it stands is left out
// and named in the manifest's leftOpen, a whole open session of no scope is
// left out and counted, and every other open session refuses the export,
// open-not-whole. Without the option the export is what it was. The test
// obligations of the record's §13 are named by number.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// sealedOnlyInputs is the export by scope of g's store, with --sealed-only
// where sealedOnly.
func sealedOnlyInputs(g *gatewayService, scope string, sealedOnly bool) exportInputs {
	return exportInputs{authority: g.authority, keyID: keyIDFor(g.publicKey), publicKey: g.publicKey,
		kind: newFsKind(fsLayout{store: g.storeRoot, registry: g.regPath}), storeRoot: g.storeRoot, scope: scope, sealedOnly: sealedOnly}
}

// exportOf writes the export of in into a new directory.
func exportOf(t *testing.T, in exportInputs) (string, string, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "export")
	summary, err := writeExport(in, out)
	if err != nil {
		if _, statErr := os.Lstat(out); !os.IsNotExist(statErr) {
			t.Fatalf("the refused export left its directory: %v", statErr)
		}
		return out, "", err
	}
	return out, string(canon(summary)), nil
}

// storeReceiptAt is the receipt file at index of session in g's store.
func storeReceiptAt(t *testing.T, g *gatewayService, session string, index int) *vObject {
	t.Helper()
	v, err := parseJSON([]byte(readFile(t, filepath.Join(g.storeRoot, "receipts", session, fmt.Sprintf("%d.json", index)))))
	if err != nil {
		t.Fatal(err)
	}
	return v.(*vObject)
}

// receiptMember is a string member of a receipt.
func receiptMember(t *testing.T, o *vObject, name string) string {
	t.Helper()
	s, ok := memberString(o, name)
	if !ok {
		t.Fatalf("no %s", name)
	}
	return s
}

// leftOpenItem is the item of leftOpen the record gives a session of count
// receipts in g's store, read from the receipts themselves.
func leftOpenItem(t *testing.T, g *gatewayService, session string, count int) string {
	t.Helper()
	first, last := storeReceiptAt(t, g, session, 0), storeReceiptAt(t, g, session, count-1)
	return fmt.Sprintf(`{"count":%d,"firstServedAt":"%s","headSignature":"%s","lastServedAt":"%s","sessionId":"%s"}`,
		count, receiptMember(t, first, "servedAt"), receiptMember(t, last, "signature"), receiptMember(t, last, "servedAt"), session)
}

// manifestObject is an export's manifest.
func manifestObject(t *testing.T, out string) *vObject {
	t.Helper()
	v, err := parseJSON([]byte(readFile(t, filepath.Join(out, exportManifestName))))
	if err != nil {
		t.Fatal(err)
	}
	return v.(*vObject)
}

// manifestLeftOpen is the canonical text of the manifest's leftOpen, "" where
// it has none.
func manifestLeftOpen(t *testing.T, out string) string {
	t.Helper()
	v, ok := manifestObject(t, out).get("leftOpen")
	if !ok {
		return ""
	}
	return string(canon(v))
}

// scopeExportVerdict is gateway verify --scope scope --scope-export of an
// export.
func scopeExportVerdict(t *testing.T, out, authority, scope string) (*report, string) {
	t.Helper()
	rep, err := verifyReading(filepath.Join(out, "store"), filepath.Join(out, "registry"), authority, "", nil, "",
		edKey(publicOf(ed25519.NewKeyFromSeed(testSeed))), false, false, scope, true)
	if err != nil {
		t.Fatal(err)
	}
	text, err := rep.marshal()
	if err != nil {
		t.Fatal(err)
	}
	return rep, string(text)
}

// appendRegistryLines appends lines to g's registry.
func appendRegistryLines(t *testing.T, g *gatewayService, lines ...*vObject) {
	t.Helper()
	f, err := os.OpenFile(g.regPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, line := range lines {
		if _, err := f.Write(append(canon(line), '\n')); err != nil {
			t.Fatal(err)
		}
	}
}

// restoring puts the store's file at back as it is now when the test ends,
// or removes it where it is not there.
func restoring(t *testing.T, at string) func() {
	t.Helper()
	data, err := os.ReadFile(at)
	held := err == nil
	return func() {
		t.Helper()
		if !held {
			if err := os.Remove(at); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			return
		}
		if err := os.WriteFile(at, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// resignedReceipt is a receipt of g's store with its members changed by
// edit and signed again by the store's key, as the key's holder could.
func resignedReceipt(t *testing.T, g *gatewayService, session string, index int, edit func(*vObject)) {
	t.Helper()
	o := storeReceiptAt(t, g, session, index)
	edit(o)
	key := ed25519.NewKeyFromSeed(testSeed)
	o.set("signature", vString(hex.EncodeToString(ed25519.Sign(key, signedOver(receiptContext3, o)))))
	at := filepath.Join(g.storeRoot, "receipts", session, fmt.Sprintf("%d.json", index))
	if err := os.WriteFile(at, canon(o), 0o600); err != nil {
		t.Fatal(err)
	}
}

// moreCalls makes more calls into g, through a server of its own, each
// {session, source, query} of a source scopeStore names.
func moreCalls(t *testing.T, g *gatewayService, calls ...[3]string) {
	t.Helper()
	server := httptest.NewServer(g.handler())
	defer server.Close()
	scopes := map[string]string{"a": testScope, "b": otherScope}
	for _, c := range calls {
		// as scopeStore makes each call: a session given calls of several
		// scopes holds them as an earlier release's may
		bindAsEarlier(g, c[0], scopes[c[1]])
		body := `{"session":"` + c[0] + `","source":"` + c[1] + `","arguments":{"q":"` + c[2] + `"}}`
		if scope, scoped := scopes[c[1]]; scoped {
			body = `{"session":"` + c[0] + `","source":"` + c[1] + `","scope":` + jsonText(t, scope) + `,"arguments":{"q":"` + c[2] + `"}}`
		}
		if code, out := post(t, server, "/acquire", body); code != 200 {
			t.Fatalf("acquire %s: %d %v", body, code, out)
		}
	}
}

// 1, 2, 3 and 15. The export with the option writes the sealed session of
// S alone and names the open one, with its count, head and times as its
// receipts give them; it verifies ok by the scope and checks against its
// manifest. Without the option the export carries the open session, holds
// no leftOpen, and does not verify ok. Once the session is sealed, the next
// export carries it, its receipt at count-1 the head the earlier one named,
// and its manifest is the one without the option but for "leftOpen":[].
func TestAnExportBySealedOnlyLeavesItsOpenSessionOutAndNamesIt(t *testing.T) {
	g, _ := scopeStore(t, [3]string{"a2", "a", "open-b"})

	// 2: without the option, as before
	without, summary, err := exportOf(t, sealedOnlyInputs(g, testScope, false))
	if err != nil {
		t.Fatal(err)
	}
	if got := exportedSessions(t, without); !slices.Equal(got, []string{"a1", "a2"}) {
		t.Fatalf("the export without the option holds %v", got)
	}
	if strings.Contains(readFile(t, filepath.Join(without, exportManifestName)), "leftOpen") || strings.Contains(summary, "leftOpen") {
		t.Fatalf("the export without the option says leftOpen: %s", summary)
	}
	rep, text := scopeExportVerdict(t, without, g.authority, testScope)
	if rep.OK || !strings.Contains(text, `{"sessionId":"a2","status":"unregistered-session"}`) || !strings.Contains(text, `"observation":"session-open","sessionId":"a2"`) {
		t.Fatalf("the verdict of the export without the option: %s", text)
	}

	// 1: with it, a2 left out and named
	out, summary, err := exportOf(t, sealedOnlyInputs(g, testScope, true))
	if err != nil {
		t.Fatal(err)
	}
	if got := exportedSessions(t, out); !slices.Equal(got, []string{"a1"}) {
		t.Fatalf("the export with the option holds %v", got)
	}
	item := leftOpenItem(t, g, "a2", 2)
	if got := manifestLeftOpen(t, out); got != "["+item+"]" {
		t.Fatalf("leftOpen: %s, want [%s]", got, item)
	}
	if !strings.Contains(summary, `"leftOpen":1,`) || strings.Contains(summary, "leftOpenOfNoScope") {
		t.Fatalf("the summary: %s", summary)
	}
	if rep, text := scopeExportVerdict(t, out, g.authority, testScope); !rep.OK || !slices.Equal(rep.Cut.Sessions, []string{"a1"}) {
		t.Fatalf("the verdict of the export with the option: %s", text)
	}
	check, err := checkExportAs(out, true)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(canon(check)), `{"findings":[],"ok":true,"scopeExport":{"leftOpen":1,"scope":`+jsonText(t, testScope)+`}}`; got != want {
		t.Fatalf("export --check --scope-export: %s, want %s", got, want)
	}
	for rel, data := range readTreeBytes(t, out) {
		if rel != exportManifestName && bytes.Contains(data, []byte(`"a2"`)) {
			t.Fatalf("the export's %s names the session it left open", rel)
		}
	}

	// 15: sealed before the next cut, carried by it
	head := receiptMember(t, storeReceiptAt(t, g, "a2", 1), "signature")
	if _, err := g.sealSession("a2"); err != nil {
		t.Fatal(err)
	}
	next, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true))
	if err != nil {
		t.Fatal(err)
	}
	if got := exportedSessions(t, next); !slices.Equal(got, []string{"a1", "a2"}) {
		t.Fatalf("the next export holds %v", got)
	}
	carried, err := parseJSON([]byte(readFile(t, filepath.Join(next, "store", "receipts", "a2", "1.json"))))
	if err != nil || receiptMember(t, carried.(*vObject), "signature") != head {
		t.Fatalf("the next export's a2/1 is not the head the earlier one named: %v", err)
	}

	// 3: no open session: [] with the option, absent without, and the
	// manifests are the same but for it
	if got := manifestLeftOpen(t, next); got != "[]" {
		t.Fatalf("leftOpen with no open session: %q", got)
	}
	plain, _, err := exportOf(t, sealedOnlyInputs(g, testScope, false))
	if err != nil {
		t.Fatal(err)
	}
	withText, plainText := readFile(t, filepath.Join(next, exportManifestName)), readFile(t, filepath.Join(plain, exportManifestName))
	if strings.Replace(withText, `"leftOpen":[],`, "", 1) != plainText || strings.Contains(plainText, "leftOpen") {
		t.Fatalf("the manifests with and without the option:\n%s\n%s", withText, plainText)
	}
}

// 4. A session whose seal loaded is never named, whole or not: a1, its
// last receipt gone, is carried, as before, and its verdict fails.
func TestAnExportBySealedOnlyNeverNamesASealedSession(t *testing.T) {
	g, _ := scopeStore(t)
	if err := os.Remove(filepath.Join(g.storeRoot, "receipts", "a1", "1.json")); err != nil {
		t.Fatal(err)
	}
	out, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true))
	if err != nil {
		t.Fatal(err)
	}
	if got := exportedSessions(t, out); !slices.Equal(got, []string{"a1"}) {
		t.Fatalf("the export holds %v", got)
	}
	if got, want := manifestLeftOpen(t, out), "["+leftOpenItem(t, g, "a2", 1)+"]"; got != want {
		t.Fatalf("leftOpen: %s, want %s", got, want)
	}
	if rep, text := scopeExportVerdict(t, out, g.authority, testScope); rep.OK {
		t.Fatalf("the verdict of a sealed session missing a receipt: %s", text)
	}
}

// 5, 6, 7 and 8. An open session of S that could not be sealed as it
// stands refuses the export with the option, open-not-whole: a seal line
// that does not load; a hand-over record that does not load, or one whose
// count or head the receipts do not hold; a removal line; a hole; a broken
// chain. Without the option each is carried, as before. A hand-over record
// and a take-up line of either kind that load leave it open, and the export
// holds neither line.
func TestAnExportBySealedOnlyRefusesAnOpenSessionThatCouldNotBeSealedAsItStands(t *testing.T) {
	g, seedPath := scopeStore(t, [3]string{"a2", "a", "open-b"}, [3]string{"a2", "a", "open-c"})
	key := newSigningKey(newSeedSigner(testSeed))
	salt := receiptMember(t, storeReceiptAt(t, g, "a2", 0), "scopeSalt")
	heads := []string{}
	for i := range 3 {
		heads = append(heads, receiptMember(t, storeReceiptAt(t, g, "a2", i), "signature"))
	}
	notWhole := wantRefusal(refusedFor(refusedOpenNotWhole, "a2"))
	refuses := func(what string) {
		t.Helper()
		if _, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true)); err == nil || err.Error() != notWhole {
			t.Fatalf("%s: with the option: %v", what, err)
		}
	}
	carries := func(what string) {
		t.Helper()
		out, _, err := exportOf(t, sealedOnlyInputs(g, testScope, false))
		if err != nil || !slices.Equal(exportedSessions(t, out), []string{"a1", "a2"}) {
			t.Fatalf("%s: without the option: %v", what, err)
		}
	}
	leftOpen := func(what string) string {
		t.Helper()
		out, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true))
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got, want := manifestLeftOpen(t, out), "["+leftOpenItem(t, g, "a2", 3)+"]"; got != want {
			t.Fatalf("%s: leftOpen %s, want %s", what, got, want)
		}
		return out
	}
	leftOpen("no line names it")
	record := func(count int64, head string) *vObject {
		t.Helper()
		r, err := handoverRecord(key, handoverOut{sessionID: "a2", count: count, head: head, scope: testScope, salt: salt}, stopHolder, stopStamp)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	changed := func(line *vObject) *vObject {
		sig, _ := memberString(line, "signature")
		flipped := "0"
		if sig[0] == '0' {
			flipped = "1"
		}
		line.set("signature", vString(flipped+sig[1:]))
		return line
	}

	// 6: a record and its take-up line, each loading: left open, and the
	// export holds neither line; then the take-up line of a session left
	// open, alone
	back := restoring(t, g.regPath)
	r := record(3, heads[2])
	appendRegistryLines(t, g, r)
	took, err := takeupLine(key, handedOverIn(t, []byte(readFile(t, g.regPath)))["a2"], "a2", "instance-fedcba9876543210fedcba9876543210", stopStamp)
	if err != nil {
		t.Fatal(err)
	}
	appendRegistryLines(t, g, took)
	out := leftOpen("a hand-over record and its take-up line")
	for _, line := range strings.Split(readFile(t, filepath.Join(out, "registry")), "\n") {
		if sessionIDOfLine(line) == "a2" {
			t.Fatalf("the export's registry holds a line of the session it left open: %s", line)
		}
	}
	if rep, text := scopeExportVerdict(t, out, g.authority, testScope); !rep.OK || strings.Contains(text, "handover-session-missing") {
		t.Fatalf("the verdict beside a hand-over: %s", text)
	}
	back()
	open, err := takeupLeftOpenLine(key, "a2", 3, heads[2], saltedScopeDigest("a2", testScope, salt), "instance-fedcba9876543210fedcba9876543210", stopStamp)
	if err != nil {
		t.Fatal(err)
	}
	appendRegistryLines(t, g, open)
	leftOpen("a take-up line of a session left open")
	back()

	// 6: a record that does not load; one at a count the receipts no longer
	// reach; one whose head is not the receipt's at its count
	appendRegistryLines(t, g, changed(record(3, heads[2])))
	refuses("a hand-over record that does not load")
	carries("a hand-over record that does not load")
	back()
	appendRegistryLines(t, g, record(3, heads[2]))
	gone := restoring(t, filepath.Join(g.storeRoot, "receipts", "a2", "2.json"))
	if err := os.Remove(filepath.Join(g.storeRoot, "receipts", "a2", "2.json")); err != nil {
		t.Fatal(err)
	}
	refuses("a hand-over record at a count past the receipts")
	carries("a hand-over record at a count past the receipts")
	gone()
	back()
	appendRegistryLines(t, g, record(2, heads[2]))
	refuses("a hand-over record whose head is not the receipt's at its count")
	carries("a hand-over record whose head is not the receipt's at its count")
	back()

	// 5: a seal line that does not load
	if _, err := g.sealSession("a2"); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(readFile(t, g.regPath), "\n"), "\n")
	sealLine, err := parseJSON([]byte(lines[len(lines)-1]))
	if err != nil || sessionIDOfLine(lines[len(lines)-1]) != "a2" {
		t.Fatalf("the registry's last line is not a2's seal: %v", err)
	}
	lines[len(lines)-1] = string(canon(changed(sealLine.(*vObject))))
	if err := os.WriteFile(g.regPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refuses("a seal line that does not load")
	carries("a seal line that does not load")
	back()

	// 7: a removal line naming it
	removals := filepath.Join(g.storeRoot, removalsFile)
	backRemovals := restoring(t, removals)
	var stdout, stderr bytes.Buffer
	if code := cmdRemoveArtifactAt([]string{"--store", g.storeRoot, "--seed", seedPath, "--registry", g.regPath, "--authority", g.authority, "--receipt", "a2/0", "--by", "operator-1", "--scope", testScope},
		&stdout, &stderr, fixedStamp(removalStamp)); code != 0 {
		t.Fatalf("remove-artifact: %d %q %q", code, stdout.String(), stderr.String())
	}
	refuses("a removal record naming it")
	carries("a removal record naming it")
	backRemovals()
	back()

	// 8: a hole, and a prevSignature that is not the receipt's before
	hole := restoring(t, filepath.Join(g.storeRoot, "receipts", "a2", "1.json"))
	if err := os.Remove(filepath.Join(g.storeRoot, "receipts", "a2", "1.json")); err != nil {
		t.Fatal(err)
	}
	refuses("a hole")
	carries("a hole")
	hole()
	chain := restoring(t, filepath.Join(g.storeRoot, "receipts", "a2", "2.json"))
	resignedReceipt(t, g, "a2", 2, func(o *vObject) { o.set("prevSignature", vString(heads[0])) })
	refuses("a broken chain")
	carries("a broken chain")
	chain()
	leftOpen("all of it put back")
}

// 9 and 10. An open session of S with a receipt file that fails the signed
// orders refuses, of-scope-unsigned, with and without the option, though
// its indexes have a hole; one holding a receipt of no scope refuses,
// of-scope-mixed; one none of whose receipts passes refuses,
// open-unsigned.
func TestAnExportBySealedOnlyRefusesWhatItRefusedBefore(t *testing.T) {
	g, _ := scopeStore(t, [3]string{"m1", "a", "x"}, [3]string{"m1", "plain", "y"})
	if err := os.Mkdir(filepath.Join(g.storeRoot, "receipts", "u1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.storeRoot, "receipts", "u1", "0.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	// a2/2, past a hole, a receipt of another scope's session
	other := readFile(t, filepath.Join(g.storeRoot, "receipts", "b1", "0.json"))
	if err := os.WriteFile(filepath.Join(g.storeRoot, "receipts", "a2", "2.json"), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	want := wantRefusal(refusedFor(refusedOpenUnsigned, "u1"), refusedFor(refusedOfScopeUnsigned, "a2"), refusedFor(refusedOfScopeMixed, "m1"))
	for _, sealedOnly := range []bool{false, true} {
		if _, _, err := exportOf(t, sealedOnlyInputs(g, testScope, sealedOnly)); err == nil || err.Error() != want {
			t.Fatalf("with the option %v: %v, want %q", sealedOnly, err, want)
		}
	}
}

// 17. A whole open session of no scope is left out with the option and
// counted, in the manifest and the summary, its id in no file of the export
// and not in the summary; without the option it refuses, open-of-no-scope;
// one with a hole, or a receipt of another version, refuses,
// open-not-whole.
func TestAnExportBySealedOnlyCountsAWholeOpenSessionOfNoScope(t *testing.T) {
	g, _ := scopeStore(t, [3]string{"p9", "plain", "x"}, [3]string{"p9", "plain", "y"})
	if _, _, err := exportOf(t, sealedOnlyInputs(g, testScope, false)); err == nil || err.Error() != wantRefusal(refusedFor(refusedOpenOfNoScope, "p9")) {
		t.Fatalf("without the option: %v", err)
	}
	for _, scope := range []string{testScope, otherScope} {
		out, summary, err := exportOf(t, sealedOnlyInputs(g, scope, true))
		if err != nil {
			t.Fatalf("the export by %s: %v", scope, err)
		}
		manifest := readFile(t, filepath.Join(out, exportManifestName))
		if !strings.Contains(manifest, `"leftOpenOfNoScope":1,`) || !strings.Contains(summary, `"leftOpenOfNoScope":1,`) {
			t.Fatalf("the export by %s does not count it: %s %s", scope, manifest, summary)
		}
		if strings.Contains(summary, "p9") {
			t.Fatalf("the summary of the export by %s names it: %s", scope, summary)
		}
		for rel, data := range readTreeBytes(t, out) {
			if bytes.Contains(data, []byte("p9")) {
				t.Fatalf("the export by %s names it in %s", scope, rel)
			}
		}
		check, err := checkExportAs(out, true)
		if err != nil || !strings.Contains(string(canon(check)), `"leftOpenOfNoScope":1,`) || !strings.Contains(string(canon(check)), `"ok":true`) {
			t.Fatalf("export --check of the export by %s: %v %v", scope, check, err)
		}
	}
	notWhole := wantRefusal(refusedFor(refusedOpenNotWhole, "p9"))
	hole := restoring(t, filepath.Join(g.storeRoot, "receipts", "p9", "0.json"))
	if err := os.Remove(filepath.Join(g.storeRoot, "receipts", "p9", "0.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true)); err == nil || err.Error() != notWhole {
		t.Fatalf("a session of no scope with a hole: %v", err)
	}
	hole()
	// a third receipt of version 2 after two of version 3
	g.receiptVersion = "2"
	moreCalls(t, g, [3]string{"p9", "plain", "z"})
	if v := receiptMember(t, storeReceiptAt(t, g, "p9", 2), "receiptVersion"); v != "2" {
		t.Fatalf("the third receipt is of version %s; the test tests nothing", v)
	}
	if _, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true)); err == nil || err.Error() != notWhole {
		t.Fatalf("a session of no scope changing version: %v", err)
	}
}

// 19. A seal appended after the filesystem kind's cut read the registry
// leaves its session named, and the next export carries it.
func TestAnExportBySealedOnlyNamesASessionSealedAfterTheRegistryWasRead(t *testing.T) {
	g, _ := scopeStore(t)
	sealed := false
	snapshotRead = func(space string) {
		if space == "log" && !sealed {
			sealed = true
			if _, err := g.sealSession("a2"); err != nil {
				t.Error(err)
			}
		}
	}
	out, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true))
	snapshotRead = nil
	if err != nil || !sealed {
		t.Fatalf("the export: %v, sealed %v", err, sealed)
	}
	if got, want := manifestLeftOpen(t, out), "["+leftOpenItem(t, g, "a2", 1)+"]"; got != want {
		t.Fatalf("leftOpen: %s, want %s", got, want)
	}
	next, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true))
	if err != nil || !slices.Equal(exportedSessions(t, next), []string{"a1", "a2"}) || manifestLeftOpen(t, next) != "[]" {
		t.Fatalf("the next export: %v", err)
	}
}

// fsExportConfig is an engine configuration naming g's store, through which
// gateway export runs.
func fsExportConfig(t *testing.T, g *gatewayService, seedPath string) string {
	t.Helper()
	dir := t.TempDir()
	str := func(s string) string { return string(canon(vString(s))) }
	text := `{"engineVersion":"3","authority":` + str(g.authority) + `,"seed":` + str(seedPath) + `,"store":` + str(g.storeRoot) + `,` +
		`"registry":` + str(g.regPath) + `,"decisionRecords":` + str(filepath.Join(dir, "records")) + `,"listen":"127.0.0.1:8787",` +
		`"catalog":` + str(filepath.Join(dir, "catalog")) + `,"platforms":{}}`
	config := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return config
}

// 11 and 12. One store reaches every reason of the refusal a store of the
// filesystem kind this release writes can reach (open-several needs an
// earlier release's receipts, of-scope-in-other-rows the PostgreSQL kind):
// the line gives the counts first, in the record's order, then at most ten
// ids of each, sorted, and how many more; it exits 1, prints nothing on
// standard output, and leaves no directory. The dry run makes no directory
// and no file, exits 0, and lists every id under the same reasons; beside a
// store it would write, its leftOpen is the manifest's.
func TestAnExportBySealedOnlyRefusesOnOneLineAndTheDryRunListsEveryOne(t *testing.T) {
	g, seedPath := scopeStore(t, [3]string{"h1", "a", "x"}, [3]string{"h1", "a", "y"},
		[3]string{"q1", "plain", "x"}, [3]string{"q1", "plain", "y"}, [3]string{"s1", "a", "x"}, [3]string{"e1", "a", "x"})
	config := fsExportConfig(t, g, seedPath)
	// the dry run beside a store it would write: its leftOpen is the
	// manifest's, its refused {}
	run := func(args ...string) (int, string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := cmdExport(args, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	t.Chdir(t.TempDir())
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dry := func() string {
		t.Helper()
		// what the dry run may not change: the store and its registry, and
		// the configuration's directory
		store, beside := namesAndBytesUnder(t, filepath.Dir(g.storeRoot)), namesAndBytesUnder(t, filepath.Dir(config))
		code, stdout, stderr := run("--config", config, "--scope", testScope, "--sealed-only", "--dry-run")
		if code != 0 || stderr != "" {
			t.Fatalf("the dry run: exit %d, %q %q", code, stdout, stderr)
		}
		if left, err := os.ReadDir(here); err != nil || len(left) != 0 {
			t.Fatalf("the dry run made %v: %v", left, err)
		}
		sameNamesAndBytes(t, "the store and its registry by a dry run", namesAndBytesUnder(t, filepath.Dir(g.storeRoot)), store)
		sameNamesAndBytes(t, "the configuration directory by a dry run", namesAndBytesUnder(t, filepath.Dir(config)), beside)
		return stdout
	}
	out := filepath.Join(t.TempDir(), "export")
	if code, _, stderr := run("--config", config, "--scope", testScope, "--sealed-only", "--out", out); code != 0 {
		t.Fatalf("the export: %d %s", code, stderr)
	}
	leftOpen := manifestLeftOpen(t, out)
	if got, want := dry(), `{"dryRun":true,"leftOpen":`+leftOpen+`,"leftOpenOfNoScope":1,"refused":{},"scope":`+jsonText(t, testScope)+`,"sessions":1}`+"\n"; got != want {
		t.Fatalf("the dry run beside a store it would write:\n%s\nwant:\n%s", got, want)
	}
	if want := "[" + leftOpenItem(t, g, "a2", 1) + "," + leftOpenItem(t, g, "e1", 1) + "," + leftOpenItem(t, g, "h1", 2) + "," + leftOpenItem(t, g, "s1", 1) + "]"; leftOpen != want {
		t.Fatalf("leftOpen: %s, want %s", leftOpen, want)
	}
	moreCalls(t, g, [3]string{"m1", "a", "x"}, [3]string{"m1", "plain", "y"})

	// open-of-no-scope: an empty directory a removal line names;
	// open-unsigned: 25 sessions of a receipt file that fails;
	// open-not-whole: h1 with a hole; sealed-not-held: b1 with no receipt;
	// sealed-unsigned: s1 sealed, its receipt failing; sealed-not-whole: q1
	// sealed, a receipt gone; of-scope-unsigned: e1 holding another's
	// receipt; of-scope-mixed: m1
	if err := os.Mkdir(filepath.Join(g.storeRoot, "receipts", "n1"), 0o755); err != nil {
		t.Fatal(err)
	}
	removal := artifactRemovalLine(t, "n1")
	if err := os.WriteFile(filepath.Join(g.storeRoot, removalsFile), []byte(removal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var unsigned []string
	for i := range 25 {
		id := fmt.Sprintf("u-%02d", i)
		unsigned = append(unsigned, id)
		if err := os.Mkdir(filepath.Join(g.storeRoot, "receipts", id), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(g.storeRoot, "receipts", id, "0.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, session := range []string{"s1", "q1"} {
		if _, err := g.sealSession(session); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(g.storeRoot, "receipts", "h1", "0.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(g.storeRoot, "receipts", "b1", "0.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(g.storeRoot, "receipts", "b1", "1.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.storeRoot, "receipts", "s1", "0.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(g.storeRoot, "receipts", "q1", "1.json")); err != nil {
		t.Fatal(err)
	}
	other := readFile(t, filepath.Join(g.storeRoot, "receipts", "a1", "0.json"))
	if err := os.WriteFile(filepath.Join(g.storeRoot, "receipts", "e1", "1.json"), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	want := "export: the export by scope is refused, and nothing was written: " +
		"open-of-no-scope 1, open-unsigned 25, open-not-whole 1, sealed-not-held 1, sealed-unsigned 1, sealed-not-whole 1, of-scope-unsigned 1, of-scope-mixed 1; " +
		"open-of-no-scope: n1; open-unsigned: " + strings.Join(unsigned[:10], ", ") + " and 15 more; open-not-whole: h1; " +
		"sealed-not-held: b1; sealed-unsigned: s1; sealed-not-whole: q1; of-scope-unsigned: e1; of-scope-mixed: m1; " +
		"gateway export --dry-run lists every one, and gateway verify --scope over a whole export says what it finds of each\n"
	refusedOut := filepath.Join(t.TempDir(), "refused")
	code, stdout, stderr := run("--config", config, "--scope", testScope, "--sealed-only", "--out", refusedOut)
	if code != 1 || stdout != "" || stderr != want {
		t.Fatalf("the refused export: exit %d, %q\n%s\nwant:\n%s", code, stdout, stderr, want)
	}
	if _, err := os.Lstat(refusedOut); !os.IsNotExist(err) {
		t.Fatalf("the refused export left its directory: %v", err)
	}
	names := func(ids ...string) string {
		quoted := make([]string, len(ids))
		for i, id := range ids {
			quoted[i] = `"` + id + `"`
		}
		return "[" + strings.Join(quoted, ",") + "]"
	}
	sort.Strings(unsigned)
	refused := `{"of-scope-mixed":["m1"],"of-scope-unsigned":["e1"],"open-not-whole":["h1"],"open-of-no-scope":["n1"],"open-unsigned":` + names(unsigned...) +
		`,"sealed-not-held":["b1"],"sealed-not-whole":["q1"],"sealed-unsigned":["s1"]}`
	if got, want := dry(), `{"dryRun":true,"leftOpen":[`+leftOpenItem(t, g, "a2", 1)+`],"refused":`+refused+`,"scope":`+jsonText(t, testScope)+`,"sessions":1}`+"\n"; got != want {
		t.Fatalf("the dry run beside a store it refuses:\n%s\nwant:\n%s", got, want)
	}
}

// 11. The line of every reason, each count before any id, ten ids of a
// reason and how many more, in the record's words.
func TestTheRefusalOfAnExportByScopeCountsBeforeItNames(t *testing.T) {
	refused := map[string][]string{}
	for _, reason := range exportRefusalReasons {
		refused[reason] = []string{reason + "-1"}
	}
	for i := range 12 {
		refused[refusedOpenOfNoScope] = append(refused[refusedOpenOfNoScope], fmt.Sprintf("s-%04d", i))
	}
	sort.Strings(refused[refusedOpenOfNoScope])
	want := "the export by scope is refused, and nothing was written: " +
		"open-of-no-scope 13, open-unsigned 1, open-several 1, open-not-whole 1, sealed-not-held 1, sealed-unsigned 1, sealed-not-whole 1, of-scope-unsigned 1, of-scope-mixed 1, of-scope-in-other-rows 1; " +
		"open-of-no-scope: open-of-no-scope-1, s-0000, s-0001, s-0002, s-0003, s-0004, s-0005, s-0006, s-0007, s-0008 and 3 more; " +
		"open-unsigned: open-unsigned-1; open-several: open-several-1; open-not-whole: open-not-whole-1; sealed-not-held: sealed-not-held-1; " +
		"sealed-unsigned: sealed-unsigned-1; sealed-not-whole: sealed-not-whole-1; of-scope-unsigned: of-scope-unsigned-1; of-scope-mixed: of-scope-mixed-1; " +
		"of-scope-in-other-rows: of-scope-in-other-rows-1; gateway export --dry-run lists every one, and gateway verify --scope over a whole export says what it finds of each"
	if got := exportRefusal(refused).Error(); got != want {
		t.Fatalf("the line:\n%s\nwant:\n%s", got, want)
	}
}

// 8. The chain an export with --sealed-only holds an open session to is
// the verdict's (SPEC.md §4): the indexes 0 to count-1, each prevSignature
// the signature before, the head's version, no key going back.
func TestTheChainBreakIsReadAsTheVerdictReadsIt(t *testing.T) {
	chain := func(edit func([]*receipt)) []*receipt {
		rs := []*receipt{
			{version: "3", callIndex: 0, signature: "s0"},
			{version: "3", callIndex: 1, signature: "s1", prevSignature: "s0", hasPrev: true, keyPos: 1},
			{version: "3", callIndex: 2, signature: "s2", prevSignature: "s1", hasPrev: true, keyPos: 1},
		}
		if edit != nil {
			edit(rs)
		}
		return rs
	}
	for _, c := range []struct {
		what string
		edit func([]*receipt)
		want string
	}{
		{"whole, the key going forward", nil, ""},
		{"a hole", func(rs []*receipt) { rs[2].callIndex = 3 }, "sequence-broken"},
		{"a prevSignature", func(rs []*receipt) { rs[2].prevSignature = "s0" }, "chain-broken"},
		{"a first receipt naming one", func(rs []*receipt) { rs[0].prevSignature, rs[0].hasPrev = "x", true }, "chain-broken"},
		{"a later one naming none", func(rs []*receipt) { rs[1].hasPrev = false }, "chain-broken"},
		{"a version", func(rs []*receipt) { rs[2].version = "2" }, "chain-broken"},
		{"a key going back", func(rs []*receipt) { rs[2].keyPos = 0 }, "chain-broken"},
	} {
		if got := chainBreak(chain(c.edit)); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

// 20. The option's usage errors, each exit 2 before anything is read.
func TestTheSealedOnlyAndDryRunUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--config", "c.json", "--out", "x", "--sealed-only"},
		{"--config", "c.json", "--scope", "s", "--out", "x", "--sealed-only", "--sealed-only"},
		{"--config", "c.json", "--scope", "s", "--dry-run", "--out", "x"},
		{"--config", "c.json", "--scope", "s", "--dry-run", "--dry-run"},
		{"--config", "c.json", "--dry-run"},
		{"--check", "x", "--sealed-only"},
		{"--check", "x", "--dry-run"},
	} {
		var stdout, stderr bytes.Buffer
		if code := cmdExport(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "usage:") {
			t.Errorf("%q: exit %d, %q %q", args, code, stdout.String(), stderr.String())
		}
	}
}

// namesAndBytesUnder is every name under dir with what it holds, for telling
// a tree unchanged; a dir that is not there is an empty tree. It reads no
// mode, so it holds on every platform the tests run on.
func namesAndBytesUnder(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if d.IsDir() {
			tree[rel] = "dir"
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		tree[rel] = fmt.Sprintf("%x", sha256.Sum256(raw))
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return tree
}

func sameNamesAndBytes(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	if !maps.Equal(got, want) {
		t.Fatalf("%s changed:\n got %v\nwant %v", what, got, want)
	}
}
