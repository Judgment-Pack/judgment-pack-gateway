package main

// An export by scope of the PostgreSQL kind beside a series that holds
// nothing (#813) passes it over only where nothing signed names it, and the
// removal records of the kind's rows are among what names it: a record of
// gateway.removal_records that names the session holds it for the scope it
// cannot show, and the export by the scope whose rows hold the series
// refuses it by name. An export by another scope reads none of those rows
// (docs/adr/0093) and holds what it held.

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
)

// artifactRemovalLine is a signed artifact-removal record, as the removal
// file keeps it, of the receipt callIndex 0 of sessionID, signed by the
// seed's key.
func artifactRemovalLine(t *testing.T, sessionID string) string {
	t.Helper()
	key := newSigningKey(newSeedSigner(testSeed))
	record := newObject()
	record.set("callIndex", vInt(0))
	record.set("keyId", vString(key.keyID))
	record.set("kind", vString(removalKind))
	record.set("receiptSignature", vString(strings.Repeat("ab", 64)))
	record.set("removedAt", vString(removalStamp))
	record.set("removedBy", vString("operator-1"))
	record.set("resultDigest", vString("sha256:"+strings.Repeat("0", 64)))
	record.set("sessionId", vString(sessionID))
	setAlg(record, "alg", key.alg)
	signature, err := key.signVerified(removalSigningInput(record))
	if err != nil {
		t.Fatal(err)
	}
	record.set("signature", vString(hex.EncodeToString(signature)))
	return string(canon(record))
}

// A series of scope-a holding nothing is passed over by the export by
// scope-a, which names it; the export by scope-b reads no row of scope-a's
// and says nothing of it. Once a removal record of the store's rows names
// its session, the export by scope-a refuses it by name and writes nothing,
// and the export by scope-b holds what it held.
func TestAPostgresExportByScopeRefusesAnEmptySeriesARemovalRecordNames(t *testing.T) {
	b := newPgActionBed(t)
	view, err := b.kind.inScope("scope-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := view.receipts().makeSeries("e-named"); err != nil {
		t.Fatal(err)
	}
	if held, entries := pgSeriesEntries(t, b.db, "scope-a", "e-named"); !held || entries != 0 {
		t.Fatalf("the series: held %v, %d entries; the test tests nothing", held, entries)
	}
	b.release(t, b.kind)
	t.Chdir(b.dir)
	want := map[string][]string{"scope-a": {"s-a"}, "scope-b": {"s-b"}}
	texts := requireExportsByScope(t, "no record names it", b.config, want,
		map[string]string{"scope-a": `"passedOver":["e-named"],`})
	if strings.Contains(texts["scope-b"], "e-named") {
		t.Fatalf("the summary of the export by scope-b prints scope-a's session: %s", texts["scope-b"])
	}

	asOwnerIn(t, b.db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ($1, 0, pg_catalog.convert_to($2, 'UTF8'))`,
		pgNoScope, artifactRemovalLine(t, "e-named"))
	out := filepath.Join(t.TempDir(), "refused")
	_, err = exportEngine(b.config, out, nil, "scope-a")
	requireRefused(t, "an export by scope-a beside its empty series a removal record names", out, err,
		"the store holds sessions an export by scope cannot attribute to the scope or to another: e-named; gateway verify --scope names what it finds of each, and nothing was written")
	requireExportsByScope(t, "a record names scope-a's empty series", b.config, map[string][]string{"scope-b": {"s-b"}}, nil)
}
