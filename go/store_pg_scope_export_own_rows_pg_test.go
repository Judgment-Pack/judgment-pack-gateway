package main

// An export by scope of the PostgreSQL kind reads the series, entries and
// blobs of the rows of its scope and of the rows of no scope, and of every
// other scope identifier recorded the names alone of the series the
// registry seals that those rows do not hold (docs/adr/0093). Each test
// holds one line of the record's table on the store pgScopeExportStore
// writes, and one holds that what the export reads does not grow with
// another scope's receipts. Each test skips without a server.

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// pgMoveSeries moves the series name and its entries from the rows of the
// row scope from to the rows of to, as the owner, in one transaction: no
// gateway moves a session, but a store whose rows show a session of
// another scope than its receipts holds one so. Each entry keeps its
// bytes; its payload reference, which names a blob of the rows it left, is
// dropped.
func pgMoveSeries(t *testing.T, db *pgTestDB, name, from, to string) {
	t.Helper()
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	exec := func(query string, args ...any) pgRows {
		t.Helper()
		rows, err := c.exec(query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return rows
	}
	if err := c.script("BEGIN; SET LOCAL ROLE " + db.roles.owner); err != nil {
		t.Fatal(err)
	}
	exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, from)
	entries := exec(`SELECT name, data FROM gateway.entries WHERE series = $1 ORDER BY name`, name)
	exec(`DELETE FROM gateway.series_holders WHERE series = $1`, name)
	exec(`DELETE FROM gateway.entries WHERE series = $1`, name)
	if gone := exec(`DELETE FROM gateway.series WHERE name = $1 RETURNING name`, name); len(gone.rows) != 1 {
		t.Fatalf("the rows of %s hold no series %s", from, name)
	}
	exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, to)
	exec(`INSERT INTO gateway.series (scope, name) VALUES ($1, $2)`, to, name)
	for _, e := range entries.rows {
		exec(`INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, $2, $3, $4)`, to, name, string(e[0]), e[1])
	}
	if err := c.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	if len(entries.rows) == 0 {
		t.Fatalf("the series %s held no entry; the move tests nothing", name)
	}
}

// unsaltedSealLine is a seal of version 2 of sessionID, naming scope by the
// digest without a salt (ADR-0036), signed by the seed's key, as a registry
// line without its newline.
func unsaltedSealLine(t *testing.T, sessionID, scope string, count int64) string {
	t.Helper()
	key := newSigningKey(newSeedSigner(testSeed))
	record := newObject()
	record.set("finalCount", vInt(count))
	record.set("keyId", vString(key.keyID))
	setScopeNaming(record, sessionID, scope, "")
	record.set("sealedAt", vString("2026-11-15T00:00:00Z"))
	record.set("sessionId", vString(sessionID))
	setAlg(record, "alg", key.alg)
	signature, err := key.signVerified(signedOver(versionedSealContext(record), record))
	if err != nil {
		t.Fatal(err)
	}
	record.set("signature", vString(hex.EncodeToString(signature)))
	return string(canon(record))
}

// A sealed session of scope-a by its receipts, held in scope-b's rows: the
// export by scope-a reads none of those rows and leaves the session out,
// saying nothing of it; its seal, salted, names no scope the export can
// test, so the rows that hold it attribute it to another scope. The export
// by scope-b reads it and leaves it out by its receipts. The whole export
// holds it, and a verdict by scope-a of that copy finds it of the scope.
func TestAPostgresExportByScopeLeavesOutItsSessionAnotherScopesRowsHold(t *testing.T) {
	s := newPgScopeExportStore(t)
	pgMoveSeries(t, s.db, "a1", pgRowScope(pgExportScopeA), pgRowScope(pgExportScopeB))
	texts := requireExportsByScope(t, "a1 in scope-b's rows", s.config,
		map[string][]string{pgExportScopeA: {"a2"}, pgExportScopeB: {"b1"}}, nil)
	for scope, text := range texts {
		if strings.Contains(text, `"a1"`) || strings.Contains(text, "passedOver") {
			t.Fatalf("the summary of the export by %s names a1: %s", scope, text)
		}
	}
	whole, err := s.export(t, "")
	if err != nil {
		t.Fatalf("the whole export: %v", err)
	}
	v := cutVerdict(t, filepath.Join(whole, "store"), filepath.Join(whole, "registry"), "gateway:test", pgExportScopeA)
	if !slices.Contains(v.Cut.Sessions, "a1") {
		t.Fatalf("the verdict by %s of the whole export: %+v, want a1 among its sessions", pgExportScopeA, v.Cut)
	}
}

// A sealed session whose seal names scope-a by the digest without a salt,
// held in scope-b's rows: it is of scope-a, and the export by scope-a,
// which reads no row of scope-b's, cannot carry it, so it refuses it by
// name and writes nothing. The export by scope-b reads it, finds its seal
// naming another scope, and leaves it out; the whole store exports.
func TestAPostgresExportByScopeRefusesItsSessionAnotherScopesRowsHoldBySeal(t *testing.T) {
	s := newPgScopeExportStore(t)
	row := pgRowScope(pgExportScopeB)
	asOwnerIn(t, s.db, row, `INSERT INTO gateway.series (scope, name) VALUES ($1, 'v2-held')`, row)
	appendRecords(t, otherInstanceLog(t, s.db), unsaltedSealLine(t, "v2-held", pgExportScopeA, 0))
	out, err := s.export(t, pgExportScopeA)
	requireRefused(t, "an export by "+pgExportScopeA+" of its session in scope-b's rows", out, err,
		"the store holds sessions whose seals name the scope and whose series are held in another scope's rows, which an export by scope does not read: v2-held; the whole store exports them, and nothing was written")
	requireExportsByScope(t, "v2-held in scope-b's rows", s.config, map[string][]string{pgExportScopeB: {"b1"}}, nil)
	if _, err := s.export(t, ""); err != nil {
		t.Fatalf("the whole export: %v", err)
	}
}

// A blob under the name of an artifact scope-b's receipts name, held in
// scope-a's rows with other bytes: the export by scope-b reads its own
// rows' bytes and compares none of scope-a's, and its copy checks against
// its manifest; the whole export, which reads both, refuses the two.
func TestAPostgresExportByScopeReadsABlobFromItsOwnRows(t *testing.T) {
	s := newPgScopeExportStore(t)
	rowA, rowB := pgRowScope(pgExportScopeA), pgRowScope(pgExportScopeB)
	ofA := map[string]bool{}
	for _, r := range asOwnerIn(t, s.db, rowA, `SELECT name FROM gateway.blobs WHERE scope = $1`, rowA).rows {
		ofA[string(r[0])] = true
	}
	name, held := "", []byte(nil)
	for _, r := range asOwnerIn(t, s.db, rowB, `SELECT name, data FROM gateway.blobs WHERE scope = $1 ORDER BY name`, rowB).rows {
		if !ofA[string(r[0])] {
			name, held = string(r[0]), r[1]
			break
		}
	}
	if name == "" {
		t.Fatalf("scope-b's rows hold no blob scope-a's do not; the test tests nothing")
	}
	other := []byte(`{"synthetic":"other bytes"}`)
	asOwnerIn(t, s.db, rowA, `INSERT INTO gateway.blobs (scope, name, data) VALUES ($1, $2, $3)`, rowA, name, other)

	out, err := s.export(t, pgExportScopeB)
	if err != nil {
		t.Fatalf("the export by %s beside scope-a's blob of its name: %v", pgExportScopeB, err)
	}
	got, err := os.ReadFile(filepath.Join(out, "store", "artifacts", strings.TrimPrefix(name, "sha256:")))
	if err != nil {
		t.Fatalf("the export by %s holds no %s: %v", pgExportScopeB, name, err)
	}
	if string(got) != string(held) {
		t.Fatalf("the export by %s holds %s as %q, want its own rows' %q", pgExportScopeB, name, got, held)
	}
	requireExportChecks(t, out)
	if _, err := s.export(t, ""); err == nil || !strings.Contains(err.Error(), "two scopes hold different bytes under one blob's name") {
		t.Fatalf("the whole export beside two blobs of one name: %v", err)
	}
}

// A sealed session of scope-b no row holds and no record explains: the
// export by scope-b does not find it in its rows, asks scope-a's by its
// name and does not find it there, and refuses it unattributed, as the
// export by scope-a does; neither takes a session no row holds for one of
// another scope.
func TestAPostgresExportByScopeRefusesItsSealedSessionNoRowHolds(t *testing.T) {
	s := newPgScopeExportStore(t)
	row := pgRowScope(pgExportScopeB)
	asOwnerIn(t, s.db, row, `DELETE FROM gateway.entries WHERE series = 'b1'`)
	asOwnerIn(t, s.db, row, `DELETE FROM gateway.series_holders WHERE series = 'b1'`)
	asOwnerIn(t, s.db, row, `DELETE FROM gateway.series WHERE name = 'b1'`)
	want := "the store holds sessions an export by scope cannot attribute to the scope or to another: b1; gateway verify --scope names what it finds of each, and nothing was written"
	for _, scope := range []string{pgExportScopeA, pgExportScopeB} {
		out, err := s.export(t, scope)
		requireRefused(t, "an export by "+scope+" beside b1 no row holds", out, err, want)
	}
}

// An export by scope reads as many statements, rows and bytes of the
// database beside a scope of three receipts as beside that scope grown by
// two dozen more, and writes the same copy: of scope-a it reads, in one
// statement, whether its rows hold a1, the one session the registry seals
// that scope-b's rows and the rows of no scope do not hold, and no receipt,
// artifact or name of them. The export by scope-b read every receipt of
// scope-a's before.
func TestAPostgresAnExportByScopeReadsTheSameBesideMoreOfAnotherScopesReceipts(t *testing.T) {
	s := newPgScopeExportStore(t)
	tap, via := newPgWireTap(t, s.db.runtime)
	if err := os.WriteFile(filepath.Join(s.dir, "connection"), []byte(pgTestURL(via)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type reading struct {
		statements, probes int
		rows, bytes        int64
	}
	read := func(what string) (reading, map[string][]byte) {
		t.Helper()
		mark := tap.mark()
		out, err := s.export(t, pgExportScopeB)
		if err != nil {
			t.Fatalf("%s: the export by %s: %v", what, pgExportScopeB, err)
		}
		var r reading
		for _, u := range tap.since(mark) {
			r.statements++
			r.rows += u.rows
			r.bytes += u.bytes
			if u.query == pgSeriesOfNames {
				r.probes++
			}
		}
		return r, readTreeBytes(t, out)
	}
	before, tree := read("beside three receipts of scope-a")
	if before.probes != 1 {
		t.Fatalf("the export by %s asked another scope's rows in %d statements, want 1", pgExportScopeB, before.probes)
	}
	for i := range 24 {
		body := fmt.Sprintf(`{"session":"a2","source":"a","scope":"%s","arguments":{"q":"more-a-%d"}}`, pgExportScopeA, i)
		if code, out := post(t, s.server, "/acquire", body); code != 200 {
			t.Fatalf("acquire %s: %d %v", body, code, out)
		}
	}
	after, grown := read("beside 27 receipts of scope-a")
	if after != before {
		t.Fatalf("the export by %s read %+v beside 27 receipts of scope-a, %+v beside three", pgExportScopeB, after, before)
	}
	requireSameTree(t, "the export by "+pgExportScopeB+" beside more of scope-a", grown, tree)
}
