package main

// An export by scope of the PostgreSQL kind beside a series that holds
// nothing (#813) passes it over only where nothing signed names it, and the
// removal records of the kind's rows are among what names it: a record of
// gateway.removal_records that names the session holds it for the scope it
// cannot show, and every export by scope refuses it by name.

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

// A series of scope-a holding nothing is passed over by the exports by
// scope, scope-a's naming it and scope-b's counting it. Once a removal
// record of the store's rows names its session, both exports refuse it by
// name and write nothing.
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
	requireExportsByScope(t, "no record names it", b.config, want,
		map[string]string{"scope-a": `"passedOver":["e-named"],`, "scope-b": `"passedOverUnnamed":1,`})

	asOwnerIn(t, b.db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ($1, 0, pg_catalog.convert_to($2, 'UTF8'))`,
		pgNoScope, artifactRemovalLine(t, "e-named"))
	for _, scope := range []string{"scope-a", "scope-b"} {
		out := filepath.Join(t.TempDir(), "refused")
		_, err := exportEngine(b.config, out, nil, scope)
		requireRefused(t, "an export by "+scope+" beside an empty series a removal record names", out, err,
			"the store holds sessions an export by scope cannot attribute to the scope or to another: e-named; gateway verify --scope names what it finds of each, and nothing was written")
	}
}
