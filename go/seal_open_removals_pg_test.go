package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// sealOpenPgRemoved has the session's receipt's payload removed as a
// removal record names it: the record, signed under the registry's first
// key, appended to the removal records, and the payload's bytes deleted
// from the store.
func sealOpenPgRemoved(t *testing.T, db *pgTestDB, sessionID string) {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 ORDER BY name`, pgNoScope, sessionID)
	if len(rows.rows) != 1 {
		t.Fatalf("%s holds %d receipts", sessionID, len(rows.rows))
	}
	v, err := parseJSON(rows.rows[0][0])
	if err != nil {
		t.Fatal(err)
	}
	receipt := v.(*vObject)
	signature, _ := memberString(receipt, "signature")
	digest, _ := memberString(receipt, "resultDigest")
	// what holds the payload's bytes first, as gateway store retain lets go
	// of them
	if held := asOwnerIn(t, db, pgNoScope, `UPDATE gateway.entries SET payload = NULL WHERE scope = $1 AND payload = $2`, pgNoScope, digest); held.tag != "UPDATE 1" {
		t.Fatalf("the payload of %s is held by more than its receipt: %s", sessionID, held.tag)
	}
	asOwnerIn(t, db, pgNoScope, `DELETE FROM gateway.capture_pins WHERE scope = $1 AND blob = $2`, pgNoScope, digest)
	if gone := asOwnerIn(t, db, pgNoScope, `DELETE FROM gateway.blobs WHERE scope = $1 AND name = $2`, pgNoScope, digest); gone.tag != "DELETE 1" {
		t.Fatalf("the payload of %s: %s", sessionID, gone.tag)
	}
	priv := ed25519.NewKeyFromSeed(testSeed)
	record := newObject()
	record.set("callIndex", vInt(0))
	record.set("keyId", vString(keyIDFor(priv.Public().(ed25519.PublicKey))))
	record.set("kind", vString(removalKind))
	record.set("receiptSignature", vString(signature))
	record.set("removedAt", vString("2026-12-01T00:00:00Z"))
	record.set("removedBy", vString("retention-job"))
	record.set("resultDigest", vString(digest))
	record.set("sessionId", vString(sessionID))
	record.set("signature", vString(hex.EncodeToString(ed25519.Sign(priv, removalSigningInput(record)))))
	sealOpenPgRecord(t, db, canon(record))
}

// sealOpenPgRecord appends line to the removal records, at the ordinal
// after the last.
func sealOpenPgRecord(t *testing.T, db *pgTestDB, line []byte) {
	t.Helper()
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line)
		VALUES ($1, (SELECT COALESCE(pg_catalog.max(ordinal) + 1, 0) FROM gateway.removal_records WHERE scope = $1), $2)`, pgNoScope, line)
}

// A start on the PostgreSQL kind with sealOpenAtStart seals a session left
// open whose payload a removal record names, its bytes gone, beside one of
// a scope whose payload is held, among removal records it does not need: the
// records are read where the session read names the payload its scope no
// longer holds (#785), and the session is whole by its record.
func TestAPostgresStartSealsASessionLeftOpenWhosePayloadARecordRemoved(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := sealOpenPgConfig(t, db, dir, "engine.json", false, "")
	_, atStart := sealOpenPgConfig(t, db, dir, "engine-seal-at-start.json", true, "")
	sources := sealOpenPgSources(t)
	stop := sealOpenPgLeaveOpen(t, cfg, sources, []string{
		`{"session":"r-kept","source":"screening-a","scope":"scope-a","arguments":{"q":"kept"}}`,
		`{"session":"r-removed","source":"plain","arguments":{"q":"removed"}}`,
	})
	stop()
	for i := 0; i < 5; i++ {
		sealOpenPgRecord(t, db, []byte(`{"pad":"a record no session needs"}`))
	}
	sealOpenPgRemoved(t, db, "r-removed")
	heads := sealOpenPgHeads(t, db, map[string]string{"r-kept": "scope-a", "r-removed": ""})

	var said bytes.Buffer
	second, err := startEngineOnKind(atStart, testSeed, sources, nil, &said)
	if err != nil {
		t.Fatalf("the start that seals: %v\n%s", err, said.String())
	}
	second.stop(&said)
	got := sealOpenPgSeals(t, strings.Split(said.String(), "\n"), "start: sealed after an interruption: ", sealedViaStart, heads)
	if strings.Join(got, ",") != "r-kept,r-removed" || strings.Contains(said.String(), "not whole") {
		t.Fatalf("the start sealed %v:\n%s", got, said.String())
	}
}

// A start on the PostgreSQL kind with sealOpenAtStart over removal records
// that do not run from 0 with no gap, or one that holds a line feed, is
// refused as reading them whole refused it, whichever comes first in their
// order, where no session needs a record; it seals nothing.
func TestAPostgresStartRefusesRemovalRecordsReadingThemWholeRefused(t *testing.T) {
	gap := errors.New("store: the removal records do not run from 0 with no gap")
	feed := errors.New("store: a removal record holds a line feed")
	for _, c := range []struct {
		name     string
		ordinals []int64
		lines    []string
		want     error
	}{
		{"a gap", []int64{0, 2}, []string{"one", "two"}, gap},
		{"from 1", []int64{1}, []string{"one"}, gap},
		{"a line feed", []int64{0, 1}, []string{"one", "t\nwo"}, feed},
		{"a line feed before a gap", []int64{0, 2}, []string{"o\nne", "two"}, feed},
		{"a gap before a line feed", []int64{0, 2}, []string{"one", "t\nwo"}, gap},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := newPgTestDB(t)
			db.migrate(t)
			dir := tempDirAt(t, 0o700)
			_, cfg := sealOpenPgConfig(t, db, dir, "engine.json", false, "")
			_, atStart := sealOpenPgConfig(t, db, dir, "engine-seal-at-start.json", true, "")
			sources := sealOpenPgSources(t)
			stop := sealOpenPgLeaveOpen(t, cfg, sources, []string{`{"session":"g-open","source":"plain","arguments":{"q":"acme"}}`})
			stop()
			for i, ordinal := range c.ordinals {
				asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ($1, $2, $3)`, pgNoScope, ordinal, []byte(c.lines[i]))
			}
			before, err := db.open(t, nil).registry().readLog(0)
			if err != nil {
				t.Fatal(err)
			}
			var said bytes.Buffer
			started, err := startEngineOnKind(atStart, testSeed, sources, nil, &said)
			if err == nil {
				started.stop(&said)
				t.Fatalf("the start over the removal records was not refused:\n%s", said.String())
			}
			want := "the store's sessions could not be read, and nothing was sealed: " + pgFailure("list-series", false, storeFailure(faultUnreadable, "removal-records", c.want)).Error()
			if !strings.Contains(err.Error(), "sealing the sessions left open: "+want+"; the gateway does not start") {
				t.Fatalf("the start's refusal: %v; want %s", err, want)
			}
			after, err := db.open(t, nil).registry().readLog(0)
			if err != nil || !bytes.Equal(after, before) {
				t.Fatalf("the refused start appended to the registry: %v", err)
			}
		})
	}
}
