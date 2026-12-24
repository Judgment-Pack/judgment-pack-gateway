package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// gateway store retain signs its records before its transaction (#809),
// and they are the bytes it signed inside it: given the same stamps, each
// session-removal record and the operator journal's entry naming them are
// what the signing makes of the store as it was before the run -- the
// seals the registry holds, the keys its walk reaches, the journal's end
// and the lengths the run begins from -- byte for byte, stamped in the
// order the run signed them before: the records in session name order,
// then the entry. The store exported after verifies.
func TestAPostgresStoreRetainSignsTheBytesItSignedInItsTransaction(t *testing.T) {
	f := newBesideFixture(t)
	f.acquire(t, f.server, "s-b")
	f.seal(t, "s-b")
	if err := f.started.service.appendRereadEntry(rereadBody(rereadApplied, nil, nil, rereadDigest([]byte("a synthetic engine configuration")), "")); err != nil {
		t.Fatal(err)
	}
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	sessions := []string{"s-a", "s-b"}
	var ackLines [][]byte
	var last time.Time
	for _, session := range sessions {
		s := sealOf(t, filepath.Join(seals, "registry"), f.pub, session)
		ackLines = append(ackLines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Hour))))
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
	}
	acks := writeAcks(t, ackLines...)

	// what the run signs, made of the store before it with the seed's key
	key := newSigningKey(newSeedSigner(testSeed))
	registry := pgRegistryOf(t, f.db)
	walk, err := engineWalk([]byte(registry), key.held())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := retainConfig(f.retainConfig)
	if err != nil {
		t.Fatal(err)
	}
	journalBefore := pgRowsFile(t, f.db, "journal_records")
	journalRows := strings.Split(strings.TrimSuffix(journalBefore, "\n"), "\n")
	if journalBefore == "" || len(journalRows) != 1 {
		t.Fatalf("the journal before the run: %q", journalBefore)
	}
	removalBefore := pgRowsFile(t, f.db, "removal_records")
	stamps := []string{"2026-11-13T00:00:01Z", "2026-11-13T00:00:02Z", "2026-11-13T00:00:03Z"}
	var records, appended []byte
	for i, session := range sessions {
		s, sealed := walk.seals[session]
		if !sealed {
			t.Fatalf("the walk holds no seal of %s", session)
		}
		salt := ""
		if s.salted {
			salt = firstReceiptSalt(t, f, session)
		}
		_, line, err := signedSessionRemoval(key, walk.keys, session, s, "scope-a", salt, "operator-1", stamps[i])
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, line...)
		appended = append(appended, line...)
	}
	body := removalBody("retain", "operator-1", "")
	body.set("acknowledgments", vString(sha256Hex([]byte(readFile(t, acks)))))
	ids := vArray{}
	for _, id := range cfg.retention.keyIDs {
		ids = append(ids, vString(id))
	}
	body.set("acknowledgedBy", ids)
	body.set("sessions", vInt(len(sessions)))
	body.set("removalBytes", vInt(len(appended)))
	body.set("removalDigest", vString(journalDigest(appended)))
	body.set("registryFrom", vInt(len(registry)))
	body.set("removalFrom", vInt(len(removalBefore)))
	entry, err := signedJournalEntry(key, operatorJournal, 1, journalDigest([]byte(journalRows[0])), stamps[2], body)
	if err != nil {
		t.Fatal(err)
	}

	taken := 0
	stamp := func() string {
		at := stamps[min(taken, len(stamps)-1)]
		taken++
		return at
	}
	var out, errs bytes.Buffer
	code := cmdStoreRetainAt([]string{"--connection-file", writeConnection(t, f.db.migrator), "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
		"--config", f.retainConfig, "--acknowledgments", acks, "--by", "operator-1", "--timeout", "60"},
		&out, &errs, stamp, func() time.Time { return last.Add(31 * 24 * time.Hour) })
	if code != 0 || !strings.Contains(errs.String(), "removed 2 session(s)") {
		t.Fatalf("the removal: %d %q %q", code, out.String(), errs.String())
	}
	if taken != len(stamps) {
		t.Fatalf("the run took %d stamps, not one for each record and one for the entry", taken)
	}
	if out.String() != string(records) {
		t.Fatalf("the records printed:\n%s\nnot\n%s", out.String(), records)
	}
	if got := pgRowsFile(t, f.db, "removal_records"); got != removalBefore+string(records) {
		t.Fatalf("the records kept:\n%s\nnot\n%s", got, records)
	}
	if got, want := pgRowsFile(t, f.db, "journal_records"), journalBefore+string(entry); got != want {
		t.Fatalf("the journal:\n%s\nnot\n%s", got, want)
	}
	rep, _ := pgExportVerdict(t, f.dir, f.retainConfig, "export-after", "")
	rep.requireJournals([]string{operatorJournal})
	if !rep.OK {
		t.Fatalf("the export's verdict: %v", rep.Findings)
	}
}

// firstReceiptSalt is the scope salt the first receipt of session names.
func firstReceiptSalt(t *testing.T, f *besideFixture, session string) string {
	t.Helper()
	c := f.db.runtimeConn(t)
	var data []string
	pgInScopeOn(t, c, f.rowA, func() {
		data = pgColumn(t, c, `SELECT data FROM gateway.entries WHERE series = $1 ORDER BY name LIMIT 1`, session)
	})
	if len(data) != 1 {
		t.Fatalf("%s holds no receipt", session)
	}
	v, err := parseJSON([]byte(data[0]))
	if err != nil {
		t.Fatal(err)
	}
	obj, _ := v.(*vObject)
	salt, ok := memberString(obj, "scopeSalt")
	if !ok {
		t.Fatalf("the first receipt of %s names no scope salt", session)
	}
	return salt
}
