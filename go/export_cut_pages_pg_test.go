package main

// An export of the PostgreSQL kind reads the receipts its cut lists in
// pages, a page a transaction, rather than a transaction a receipt (#826):
// what it writes and what it refuses are the same at every page size. Each
// test skips without a server.

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pgPagedExportStore is pgScopeExportStore's store with z1 beside it, a
// sealed session of scope-b of three receipts, which sorts after every
// other: z1/0 (q z-0), z1/1 (q z-1), z1/2 (q z-2).
func pgPagedExportStore(t *testing.T) *pgScopeExportStore {
	t.Helper()
	s := newPgScopeExportStore(t)
	for i := range 3 {
		body := fmt.Sprintf(`{"session":"z1","source":"b","scope":"%s","arguments":{"q":"z-%d"}}`, pgExportScopeB, i)
		if code, out := post(t, s.server, "/acquire", body); code != 200 {
			t.Fatalf("acquire %s: %d %v", body, code, out)
		}
	}
	if code, out := post(t, s.server, "/seal", `{"session":"z1"}`); code != 200 {
		t.Fatalf("seal z1: %d %v", code, out)
	}
	return s
}

// pagedAt sets pgCutEntryPage for the rest of the test.
func pagedAt(t *testing.T, size int) {
	t.Helper()
	was := pgCutEntryPage
	pgCutEntryPage = size
	t.Cleanup(func() { pgCutEntryPage = was })
}

// The export, whole and by scope, is byte for byte the same whether its
// cut reads the receipts one a page, two or 256; and the whole export reads
// each series' receipts in as many statements as pages of them, the
// series' receipts at 256 in one, where it read each receipt in a
// transaction of its own before.
func TestAPostgresAnExportReadsTheCutsReceiptsInPages(t *testing.T) {
	s := pgPagedExportStore(t)
	tap, via := newPgWireTap(t, s.db.runtime)
	if err := os.WriteFile(filepath.Join(s.dir, "connection"), []byte(pgTestURL(via)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	receipts := map[string]int{"a1": 2, "a2": 1, "b1": 2, "p1": 1, "z1": 3}
	var whole, byScope map[string][]byte
	for _, size := range []int{256, 2, 1} {
		pagedAt(t, size)
		mark := tap.mark()
		out, err := s.export(t, "")
		if err != nil {
			t.Fatalf("the whole export at pages of %d: %v", size, err)
		}
		pages, alone := 0, 0
		for _, u := range tap.since(mark) {
			switch u.query {
			case pgEntriesNamed:
				pages++
			case `SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`:
				alone++
			}
		}
		want := 0
		for _, n := range receipts {
			want += (n + size - 1) / size
		}
		if pages != want || alone != 0 {
			t.Fatalf("the whole export at pages of %d read the receipts in %d pages and %d reads alone, want %d pages", size, pages, alone, want)
		}
		tree := readTreeBytes(t, out)
		if whole == nil {
			whole = tree
		} else {
			requireSameTree(t, fmt.Sprintf("the whole export at pages of %d", size), tree, whole)
		}
		out, err = s.export(t, pgExportScopeB)
		if err != nil {
			t.Fatalf("the export by scope at pages of %d: %v", size, err)
		}
		tree = readTreeBytes(t, out)
		if _, held := tree["store/receipts/z1/2.json"]; !held {
			t.Fatalf("the export by scope at pages of %d holds no z1/2.json", size)
		}
		if byScope == nil {
			byScope = tree
		} else {
			requireSameTree(t, fmt.Sprintf("the export by scope at pages of %d", size), tree, byScope)
		}
	}
}

// pageBytesAt sets pgCutPageBytes for the rest of the test.
func pageBytesAt(t *testing.T, bytes int64) {
	t.Helper()
	was := pgCutPageBytes
	pgCutPageBytes = bytes
	t.Cleanup(func() { pgCutPageBytes = was })
}

// A page of receipts stops at pgCutPageBytes of them as well as at
// pgCutEntryPage: at a bound of one byte, below every receipt's size, each
// receipt is read in a page of its own, the first of a page being read
// whatever its size, and the export, whole and by scope, is byte for byte
// the one of pages of 256 with the bound as shipped.
func TestAPostgresAnExportsPageStopsAtItsBytes(t *testing.T) {
	s := pgPagedExportStore(t)
	tap, via := newPgWireTap(t, s.db.runtime)
	if err := os.WriteFile(filepath.Join(s.dir, "connection"), []byte(pgTestURL(via)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	receipts := map[string]int{"a1": 2, "a2": 1, "b1": 2, "p1": 1, "z1": 3}
	var whole, byScope map[string][]byte
	for _, bound := range []int64{pgCutPageBytes, 1} {
		pageBytesAt(t, bound)
		mark := tap.mark()
		out, err := s.export(t, "")
		if err != nil {
			t.Fatalf("the whole export at a page's bound of %d bytes: %v", bound, err)
		}
		pages, alone := 0, 0
		for _, u := range tap.since(mark) {
			switch u.query {
			case pgEntriesNamed:
				pages++
			case `SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`:
				alone++
			}
		}
		want := 0
		for _, n := range receipts {
			if bound == 1 {
				want += n
			} else {
				want++
			}
		}
		if pages != want || alone != 0 {
			t.Fatalf("the whole export at a page's bound of %d bytes read the receipts in %d pages and %d reads alone, want %d pages", bound, pages, alone, want)
		}
		tree := readTreeBytes(t, out)
		if whole == nil {
			whole = tree
		} else {
			requireSameTree(t, fmt.Sprintf("the whole export at a page's bound of %d bytes", bound), tree, whole)
		}
		out, err = s.export(t, pgExportScopeB)
		if err != nil {
			t.Fatalf("the export by scope at a page's bound of %d bytes: %v", bound, err)
		}
		tree = readTreeBytes(t, out)
		if byScope == nil {
			byScope = tree
		} else {
			requireSameTree(t, fmt.Sprintf("the export by scope at a page's bound of %d bytes", bound), tree, byScope)
		}
	}
}

// pgStepCut is a kind whose cut runs a step once, before the first read of
// a receipt the export read before: where an export by scope, its
// attribution done, reads the receipts it writes.
type pgStepCut struct {
	storeKind
	step func()
}

func (k pgStepCut) snapshot() (*storeCut, error) {
	cut, err := k.storeKind.snapshot()
	if err != nil {
		return nil, err
	}
	asked, done := map[[2]string]bool{}, false
	entry := cut.entry
	cut.entry = func(series, name string) ([]byte, error) {
		if key := [2]string{series, name}; asked[key] && !done {
			done = true
			k.step()
		} else {
			asked[key] = true
		}
		return entry(series, name)
	}
	return cut, nil
}

// An export by scope whose receipt changes between its attribution and its
// write refuses it, as it did when it read each receipt in a transaction of
// its own: a page read for the attribution is never what it writes. z1 is
// the last series the attribution reads, so its page is the one held when
// the export reads b1 and z1 again; z1/0 is changed then, as no gateway
// changes a receipt.
func TestAPostgresAnExportByScopeReadsAgainWhatItWrites(t *testing.T) {
	s := pgPagedExportStore(t)
	cfg, err := parseEngineConfig([]byte(readFile(t, s.config)))
	if err != nil {
		t.Fatal(err)
	}
	pg, err := openStorageKind(cfg.storage)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.close()
	changed := false
	kind := pgStepCut{storeKind: pgOneScope{pg, pgExportScopeB}, step: func() {
		asOwnerIn(t, s.db, pgRowScope(pgExportScopeB), `UPDATE gateway.entries SET data = data || '\x20'::bytea WHERE series = 'z1' AND name = '0'`)
		changed = true
	}}
	out := filepath.Join(t.TempDir(), "export")
	_, err = writeExport(pgTestExportInputs(kind, pgExportScopeB), out)
	if !changed {
		t.Fatalf("the export read no receipt twice: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "receipt z1/0.json changed after the export by scope attributed it; nothing of it was written") {
		t.Fatalf("an export by scope of a receipt changed after its attribution: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(out, "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("the refused export wrote its manifest: %v", err)
	}
}

// The cut gives each receipt a page holds once: asked again, a receipt is
// read from the database again, never from the page. z1/1 is asked after
// the page of z1 that holds it was read, changed, and asked again; and z1/2,
// given from that page, is asked again after it is changed.
func TestAPostgresTheCutGivesAReceiptOfAPageOnce(t *testing.T) {
	s := pgPagedExportStore(t)
	cfg, err := parseEngineConfig([]byte(readFile(t, s.config)))
	if err != nil {
		t.Fatal(err)
	}
	pg, err := openStorageKind(cfg.storage)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.close()
	cut, err := pgEveryScope{pg}.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		t.Helper()
		data, err := cut.entry("z1", name)
		if err != nil {
			t.Fatalf("z1/%s: %v", name, err)
		}
		return string(data)
	}
	change := func(name string) {
		t.Helper()
		asOwnerIn(t, s.db, pgRowScope(pgExportScopeB), `UPDATE gateway.entries SET data = data || '\x20'::bytea WHERE series = 'z1' AND name = $1`, name)
	}
	read("0")
	first := read("1")
	change("1")
	if again := read("1"); again != first+" " {
		t.Fatalf("z1/1 asked again was not read again: %d bytes, want the %d of it changed", len(again), len(first)+1)
	}
	second := read("2")
	change("2")
	if again := read("2"); again != second+" " {
		t.Fatalf("z1/2 asked again was not read again: %d bytes, want the %d of it changed", len(again), len(second)+1)
	}
}

// A receipt the cut listed and a page read after the cut finds gone refuses
// the export, as a receipt read alone and found gone did: at pages of two,
// z1/2 is read in a page of its own, and is removed after z1's first page
// and before that one.
func TestAPostgresAnExportRefusesAReceiptGoneBetweenItsPages(t *testing.T) {
	s := pgPagedExportStore(t)
	pagedAt(t, 2)
	cfg, err := parseEngineConfig([]byte(readFile(t, s.config)))
	if err != nil {
		t.Fatal(err)
	}
	pg, err := openStorageKind(cfg.storage)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.close()
	removed := false
	kind := pgStepEntryCut{storeKind: pgEveryScope{pg}, at: [2]string{"z1", "2"}, step: func() {
		asOwnerIn(t, s.db, pgRowScope(pgExportScopeB), `DELETE FROM gateway.entries WHERE series = 'z1' AND name = '2'`)
		removed = true
	}}
	out := filepath.Join(t.TempDir(), "export")
	_, err = writeExport(pgTestExportInputs(kind, ""), out)
	if !removed {
		t.Fatalf("the export never read z1/2: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "receipt z1/2.json: ") || !strings.Contains(err.Error(), "was removed while the export read it") {
		t.Fatalf("an export of a receipt removed between its pages: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(out, "manifest.json")); !os.IsNotExist(err) {
		t.Fatalf("the refused export wrote its manifest: %v", err)
	}
}

// pgTestExportInputs is an export of kind, by scope or whole, signed for
// by the seed the store's service signs with.
func pgTestExportInputs(kind storeKind, scope string) exportInputs {
	publicKey := ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)
	return exportInputs{authority: "gateway:test", keyID: keyIDFor(publicKey), publicKey: publicKey, kind: kind, scope: scope}
}

// pgStepEntryCut is a kind whose cut runs a step once, before its read of
// the receipt at.
type pgStepEntryCut struct {
	storeKind
	at   [2]string
	step func()
}

func (k pgStepEntryCut) snapshot() (*storeCut, error) {
	cut, err := k.storeKind.snapshot()
	if err != nil {
		return nil, err
	}
	done := false
	entry := cut.entry
	cut.entry = func(series, name string) ([]byte, error) {
		if [2]string{series, name} == k.at && !done {
			done = true
			k.step()
		}
		return entry(series, name)
	}
	return cut, nil
}
