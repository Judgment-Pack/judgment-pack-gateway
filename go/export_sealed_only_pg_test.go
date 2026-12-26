package main

// gateway export --scope S --sealed-only (docs/adr/0098) on the PostgreSQL
// kind, over the store newPgScopeExportStore writes: what export_sealed_only
// _test.go holds on the filesystem kind, and what the kind's rows add -- one
// snapshot of names, the rows of no scope beside S's, and what is read.
// Each test skips without a server.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// exportSealedOnly is gateway export of the store by scope, with
// --sealed-only where sealedOnly, into a new directory of its own.
func (s *pgScopeExportStore) exportSealedOnly(t *testing.T, scope string, sealedOnly bool) (string, string, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "export")
	summary, err := exportEngineAs(s.config, out, nil, scope, 0, exportOptions{sealedOnly: sealedOnly})
	if err != nil {
		if _, statErr := os.Lstat(out); !os.IsNotExist(statErr) {
			t.Fatalf("the refused export left its directory: %v", statErr)
		}
		return out, "", err
	}
	return out, string(canon(summary)), nil
}

// pgLeftOpenItem is the item of leftOpen the record gives a session of
// count receipts, read from a whole export's receipts.
func pgLeftOpenItem(t *testing.T, whole, session string, count int) string {
	t.Helper()
	at := func(i int) *vObject {
		v, err := parseJSON([]byte(pgReceiptOf(t, whole, session, fmt.Sprint(i))))
		if err != nil {
			t.Fatal(err)
		}
		return v.(*vObject)
	}
	first, last := at(0), at(count-1)
	return fmt.Sprintf(`{"count":%d,"firstServedAt":"%s","headSignature":"%s","lastServedAt":"%s","sessionId":"%s"}`,
		count, receiptMember(t, first, "servedAt"), receiptMember(t, last, "signature"), receiptMember(t, last, "servedAt"), session)
}

// acquireIn makes calls into the store's service, each {session, source,
// scope, query}.
func (s *pgScopeExportStore) acquireIn(t *testing.T, calls ...[4]string) {
	t.Helper()
	for _, c := range calls {
		body := `{"session":"` + c[0] + `","source":"` + c[1] + `","arguments":{"q":"` + c[3] + `"}}`
		if c[2] != "" {
			body = `{"session":"` + c[0] + `","source":"` + c[1] + `","scope":"` + c[2] + `","arguments":{"q":"` + c[3] + `"}}`
		}
		if code, out := post(t, s.server, "/acquire", body); code != 200 {
			t.Fatalf("acquire %s: %d %v", body, code, out)
		}
	}
}

// 1, 2 and 3 on the PostgreSQL kind. With the option the export by
// scope-a writes a1 alone and names a2, verifies ok by its scope and checks
// against its manifest; the export by scope-b, holding no open session,
// carries "leftOpen":[]; without the option a2 is carried, and no leftOpen
// is written.
func TestAPostgresExportBySealedOnlyLeavesItsOpenSessionOutAndNamesIt(t *testing.T) {
	s := newPgScopeExportStore(t)
	whole, err := s.export(t, "")
	if err != nil {
		t.Fatal(err)
	}
	out, summary, err := s.exportSealedOnly(t, pgExportScopeA, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := exportedSessions(t, out); !slices.Equal(got, []string{"a1"}) {
		t.Fatalf("the export with the option holds %v", got)
	}
	if got, want := manifestLeftOpen(t, out), "["+pgLeftOpenItem(t, whole, "a2", 1)+"]"; got != want {
		t.Fatalf("leftOpen: %s, want %s", got, want)
	}
	if !strings.Contains(summary, `"leftOpen":1,`) {
		t.Fatalf("the summary: %s", summary)
	}
	if rep, text := scopeExportVerdict(t, out, "gateway:test", pgExportScopeA); !rep.OK || !slices.Equal(rep.Cut.Sessions, []string{"a1"}) {
		t.Fatalf("the verdict of the export with the option: %s", text)
	}
	check, err := checkExportAs(out, true)
	if err != nil || string(canon(check)) != `{"findings":[],"ok":true,"scopeExport":{"leftOpen":1,"scope":"scope-a"}}` {
		t.Fatalf("export --check --scope-export: %v %v", check, err)
	}
	other, _, err := s.exportSealedOnly(t, pgExportScopeB, true)
	if err != nil || manifestLeftOpen(t, other) != "[]" || !slices.Equal(exportedSessions(t, other), []string{"b1"}) {
		t.Fatalf("the export by %s with the option: %v", pgExportScopeB, err)
	}
	plain, _, err := s.exportSealedOnly(t, pgExportScopeA, false)
	if err != nil || !slices.Equal(exportedSessions(t, plain), []string{"a1", "a2"}) || strings.Contains(readFile(t, filepath.Join(plain, exportManifestName)), "leftOpen") {
		t.Fatalf("the export by %s without the option: %v", pgExportScopeA, err)
	}
}

// 5, 6 and 7 on the PostgreSQL kind: a hand-over record and its take-up
// line that load leave a2 open, and the export's registry holds neither; a
// seal line that does not load, a hand-over record whose head is not the
// receipt's, and a removal record naming it each refuse the export with the
// option, open-not-whole, and are carried without it.
func TestAPostgresExportBySealedOnlyReadsTheLinesNamingAnOpenSession(t *testing.T) {
	notWhole := wantRefusal(refusedFor(refusedOpenNotWhole, "a2"))
	key := newSigningKey(newSeedSigner(testSeed))
	start := func(t *testing.T) (*pgScopeExportStore, string, string) {
		t.Helper()
		s := newPgScopeExportStore(t)
		whole, err := s.export(t, "")
		if err != nil {
			t.Fatal(err)
		}
		v, err := parseJSON([]byte(pgReceiptOf(t, whole, "a2", "0")))
		if err != nil {
			t.Fatal(err)
		}
		return s, receiptMember(t, v.(*vObject), "signature"), receiptMember(t, v.(*vObject), "scopeSalt")
	}
	refuses := func(t *testing.T, s *pgScopeExportStore, what string) {
		t.Helper()
		if _, _, err := s.exportSealedOnly(t, pgExportScopeA, true); err == nil || err.Error() != notWhole {
			t.Fatalf("%s: with the option: %v", what, err)
		}
		if out, _, err := s.exportSealedOnly(t, pgExportScopeA, false); err != nil || !slices.Equal(exportedSessions(t, out), []string{"a1", "a2"}) {
			t.Fatalf("%s: without the option: %v", what, err)
		}
	}
	record := func(t *testing.T, head, salt string) *vObject {
		t.Helper()
		r, err := handoverRecord(key, handoverOut{sessionID: "a2", count: 1, head: head, scope: pgExportScopeA, salt: salt}, stopHolder, stopStamp)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	t.Run("a hand-over record and its take-up line", func(t *testing.T) {
		s, head, salt := start(t)
		r := record(t, head, salt)
		line := string(canon(r))
		took, err := takeupLine(key, handedOverIn(t, []byte(line+"\n"))["a2"], "a2", "instance-fedcba9876543210fedcba9876543210", stopStamp)
		if err != nil {
			t.Fatal(err)
		}
		appendRecords(t, otherInstanceLog(t, s.db), line, string(canon(took)))
		out, _, err := s.exportSealedOnly(t, pgExportScopeA, true)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(manifestLeftOpen(t, out), `"sessionId":"a2"`) {
			t.Fatalf("leftOpen: %s", manifestLeftOpen(t, out))
		}
		for _, l := range strings.Split(readFile(t, filepath.Join(out, "registry")), "\n") {
			if sessionIDOfLine(l) == "a2" {
				t.Fatalf("the export's registry holds a line of the session it left open: %s", l)
			}
		}
		if rep, text := scopeExportVerdict(t, out, "gateway:test", pgExportScopeA); !rep.OK || strings.Contains(text, "handover-session-missing") {
			t.Fatalf("the verdict beside a hand-over: %s", text)
		}
	})
	t.Run("a hand-over record whose head is not the receipt's", func(t *testing.T) {
		s, _, salt := start(t)
		appendRecords(t, otherInstanceLog(t, s.db), string(canon(record(t, strings.Repeat("ab", 64), salt))))
		refuses(t, s, "a hand-over record whose head is not the receipt's")
	})
	t.Run("a seal line that does not load", func(t *testing.T) {
		s, _, _ := start(t)
		line := unsaltedSealLine(t, "a2", pgExportScopeA, 1)
		at := strings.Index(line, `"signature":"`) + len(`"signature":"`)
		flipped := "0"
		if line[at] == '0' {
			flipped = "1"
		}
		appendRecords(t, otherInstanceLog(t, s.db), line[:at]+flipped+line[at+1:])
		refuses(t, s, "a seal line that does not load")
	})
	t.Run("a removal record naming it", func(t *testing.T) {
		s, _, _ := start(t)
		asOwnerIn(t, s.db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ($1, 0, pg_catalog.convert_to($2, 'UTF8'))`,
			pgNoScope, artifactRemovalLine(t, "a2"))
		refuses(t, s, "a removal record naming it")
	})
}

// 16. The cut's names are read in one snapshot: a receipt committed after
// it is not counted; a receipt the cut listed and removed before its bytes
// are read refuses the export; a seal committed after it leaves its session
// named, and the next export carries it.
func TestAPostgresExportBySealedOnlyReadsOneSnapshot(t *testing.T) {
	s := newPgScopeExportStore(t)
	cfg, err := parseEngineConfig([]byte(readFile(t, s.config)))
	if err != nil {
		t.Fatal(err)
	}
	pg, err := openStorageKind(cfg.storage)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.close()
	export := func(at [2]string, step func()) (string, error) {
		t.Helper()
		in := pgTestExportInputs(pgStepEntryCut{storeKind: pgOneScope{pg, pgExportScopeA}, at: at, step: step}, pgExportScopeA)
		in.sealedOnly = true
		out := filepath.Join(t.TempDir(), "export")
		_, err := writeExport(in, out)
		return out, err
	}
	count := func(out string) string {
		t.Helper()
		v, ok := manifestObject(t, out).get("leftOpen")
		if !ok || len(v.(vArray)) != 1 {
			t.Fatalf("leftOpen: %s", manifestLeftOpen(t, out))
		}
		n, _ := v.(vArray)[0].(*vObject).get("count")
		return string(canon(n))
	}

	// a receipt committed after the snapshot
	out, err := export([2]string{"a2", "0"}, func() { s.acquireIn(t, [4]string{"a2", "a", pgExportScopeA, "after-the-cut"}) })
	if err != nil || count(out) != "1" {
		t.Fatalf("a receipt committed after the snapshot: %v", err)
	}
	if out, _, err := s.exportSealedOnly(t, pgExportScopeA, true); err != nil || count(out) != "2" {
		t.Fatalf("the next export: %v", err)
	}
	// a receipt listed and removed before its bytes are read: a2/1, before
	// the read of a2/0, which reads the page of the series holding both
	_, err = export([2]string{"a2", "0"}, func() {
		asOwnerIn(t, s.db, pgRowScope(pgExportScopeA), `DELETE FROM gateway.entries WHERE series = 'a2' AND name = '1'`)
	})
	if err == nil || !strings.Contains(err.Error(), "a row the export's cut listed was removed while the export read it") {
		t.Fatalf("a receipt removed after the snapshot listed it: %v", err)
	}
	// a seal committed after the snapshot
	out, err = export([2]string{"a2", "0"}, func() {
		if code, answer := post(t, s.server, "/seal", `{"session":"a2"}`); code != 200 {
			t.Errorf("seal a2: %d %v", code, answer)
		}
	})
	if err != nil || count(out) != "1" || !slices.Equal(exportedSessions(t, out), []string{"a1"}) {
		t.Fatalf("a seal committed after the snapshot: %v", err)
	}
	next, _, err := s.exportSealedOnly(t, pgExportScopeA, true)
	if err != nil || !slices.Equal(exportedSessions(t, next), []string{"a1", "a2"}) || manifestLeftOpen(t, next) != "[]" {
		t.Fatalf("the export after the seal: %v", err)
	}
}

// 17 on the PostgreSQL kind. A whole open session in the rows of no scope
// is left out with the option and counted, its id in no file of the export
// and not in the summary; without the option it refuses, open-of-no-scope;
// in scope-a's rows it keeps refusing, open-of-no-scope; with a hole it
// refuses, open-not-whole.
func TestAPostgresExportBySealedOnlyCountsAWholeOpenSessionOfNoScope(t *testing.T) {
	s := newPgScopeExportStore(t)
	s.acquireIn(t, [4]string{"p2", "plain", "", "x"}, [4]string{"p2", "plain", "", "y"})
	if _, _, err := s.exportSealedOnly(t, pgExportScopeA, false); err == nil || err.Error() != wantRefusal(refusedFor(refusedOpenOfNoScope, "p2")) {
		t.Fatalf("without the option: %v", err)
	}
	for _, scope := range []string{pgExportScopeA, pgExportScopeB} {
		out, summary, err := s.exportSealedOnly(t, scope, true)
		if err != nil {
			t.Fatalf("the export by %s: %v", scope, err)
		}
		if !strings.Contains(readFile(t, filepath.Join(out, exportManifestName)), `"leftOpenOfNoScope":1,`) || !strings.Contains(summary, `"leftOpenOfNoScope":1,`) || strings.Contains(summary, "p2") {
			t.Fatalf("the export by %s: %s", scope, summary)
		}
		for rel, data := range readTreeBytes(t, out) {
			if strings.Contains(string(data), "p2") {
				t.Fatalf("the export by %s names it in %s", scope, rel)
			}
		}
	}
	pgMoveSeries(t, s.db, "p2", pgNoScope, pgRowScope(pgExportScopeA))
	if _, _, err := s.exportSealedOnly(t, pgExportScopeA, true); err == nil || err.Error() != wantRefusal(refusedFor(refusedOpenOfNoScope, "p2")) {
		t.Fatalf("in %s's rows: %v", pgExportScopeA, err)
	}
	pgMoveSeries(t, s.db, "p2", pgRowScope(pgExportScopeA), pgNoScope)
	asOwnerIn(t, s.db, pgNoScope, `DELETE FROM gateway.entries WHERE series = 'p2' AND name = '0'`)
	if _, _, err := s.exportSealedOnly(t, pgExportScopeA, true); err == nil || err.Error() != wantRefusal(refusedFor(refusedOpenNotWhole, "p2")) {
		t.Fatalf("with a hole: %v", err)
	}
}

// 18. With the option the export by scope-a reads no payload of the
// session it leaves open, however many it holds, and no receipt of
// another scope's rows, however many they hold: counted on the wire, as
// ADR-0093's test counts.
func TestAPostgresExportBySealedOnlyReadsNothingOfWhatItLeavesOut(t *testing.T) {
	s := newPgScopeExportStore(t)
	tap, via := newPgWireTap(t, s.db.runtime)
	if err := os.WriteFile(filepath.Join(s.dir, "connection"), []byte(pgTestURL(via)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type reading struct {
		statements, blobs int
		rows, bytes       int64
	}
	read := func(what string) (reading, int) {
		t.Helper()
		mark := tap.mark()
		out, _, err := s.exportSealedOnly(t, pgExportScopeA, true)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		var r reading
		for _, u := range tap.since(mark) {
			r.statements++
			r.rows += u.rows
			r.bytes += u.bytes
			if strings.HasPrefix(u.query, "SELECT data FROM gateway.blobs") {
				r.blobs++
			}
		}
		artifacts, err := os.ReadDir(filepath.Join(out, "store", "artifacts"))
		if err != nil {
			t.Fatal(err)
		}
		return r, len(artifacts)
	}
	before, artifacts := read("before an open session of scope-b's")
	if before.blobs != artifacts || artifacts == 0 {
		t.Fatalf("the export read %d payloads and holds %d", before.blobs, artifacts)
	}
	for i := range 12 {
		s.acquireIn(t, [4]string{"b2", "b", pgExportScopeB, fmt.Sprintf("more-b-%d", i)})
	}
	if after, _ := read("beside 12 receipts of an open session of scope-b's"); after != before {
		t.Fatalf("the export read %+v beside more of scope-b's, %+v before", after, before)
	}
	for i := range 6 {
		s.acquireIn(t, [4]string{"a2", "a", pgExportScopeA, fmt.Sprintf("more-a-%d", i)})
	}
	if after, held := read("beside 7 receipts of the session it leaves open"); after.blobs != before.blobs || held != artifacts {
		t.Fatalf("the export read %d payloads beside a2 grown, %d before", after.blobs, before.blobs)
	}
}
