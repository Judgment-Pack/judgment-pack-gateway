package main

// gateway store retain under a removal key (ADR-0092, points 4, 5 and 8;
// gateway #808, slice 3) on the PostgreSQL kind: beside a serving
// instance the records and the entry are signed by the removal key and an
// export verifies; the statement in force changed between the phases
// refuses the run, what it signed discarded; under a key service the
// removal key's version alone is asked for signatures, none under the
// lock (#809); and store remove-scope takes an empty session of its scope,
// sealed or not (gateway #816). Synthetic stores and fixture keys only.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pgKeyedRetain is pgRetainLater under the removal key: session's
// acknowledgment, an hour after its seal, and its permit, 30 days after
// that, given with --permits, at 31 days past the acknowledgment.
func pgKeyedRetain(t *testing.T, f *besideFixture, config, session string) func() (int, string, string) {
	t.Helper()
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	s := sealOf(t, filepath.Join(seals, "registry"), f.pub, session)
	acked := sealTime(t, s).Add(time.Hour)
	acks := writeAcks(t, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(acked)))
	permits := writeAcks(t, retentionPermitLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(acked.Add(30*24*time.Hour))))
	connection := writeConnection(t, f.db.migrator)
	return func() (int, string, string) {
		var out, errs bytes.Buffer
		code := cmdStoreRetainAt([]string{"--connection-file", connection, "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
			"--config", config, "--acknowledgments", acks, "--permits", permits, "--by", "operator-1", "--timeout", "60"},
			&out, &errs, fixedStamp(removalStamp), func() time.Time { return acked.Add(31 * 24 * time.Hour) })
		return code, out.String(), errs.String()
	}
}

// Beside a serving instance: the statement in force withdrawn and stated
// again between a run's phases refuses the run, which writes nothing; run
// again, the record and its entry are signed by the removal key, and the
// export verifies with the three statements.
func TestAPostgresStoreRetainSignsUnderTheRemovalKeyBesideAnInstance(t *testing.T) {
	f := newBesideFixture(t)
	config := statementPgConfig(t, f.retainConfig)
	r1 := statementKey()
	if code, stdout, stderr := pgStatement(t, f.db, config, "--public-key", r1.hex); code != 0 {
		t.Fatalf("the statement: %d %q %q", code, stdout, stderr)
	}
	seed := filepath.Join(t.TempDir(), "removal.seed")
	if err := os.WriteFile(seed, []byte(hex.EncodeToString(rkSeedOf(rkRemovalKeyText1))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteConfig(t, config, `"window":30`, `"removalKey":{"seed":`+jsonText(t, seed)+`,"signingPublicKey":"`+hex.EncodeToString(f.pub)+`"},"window":30`)
	run := pgKeyedRetain(t, f, config, "s-a")

	restated := false
	setHook(t, &retainChosen, func() error {
		if restated {
			return nil
		}
		restated = true
		for _, args := range [][]string{{"--none"}, {"--public-key", r1.hex}} {
			if code, _, stderr := pgStatement(t, f.db, config, args...); code != 0 {
				return fmt.Errorf("the statement %v between the phases: %d %s", args, code, stderr)
			}
		}
		return nil
	})
	code, stdout, stderr := run()
	if code != 1 || stdout != "" || !strings.Contains(stderr, "the statement in force changed between the run's two phases") || !strings.Contains(stderr, "what it signed is discarded") {
		t.Fatalf("the run beside a statement changed between its phases: %d %q %q", code, stdout, stderr)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if pgRowsFile(t, f.db, "removal_records") != "" || len(bodies) != 3 || bodies[2]["kind"] != "removal-key" || bodies[2]["statement"] != 3.0 {
		t.Fatalf("the refused run wrote: %v", bodies)
	}

	code, stdout, stderr = run()
	if code != 0 || strings.Join(removedSessions(stdout), " ") != "s-a" || jsonMembers(t, strings.TrimSuffix(stdout, "\n"))["keyId"] != r1.id {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	if stated, _ := pgStatementVerdict(t, f, "export-keyed"); fmt.Sprint(stated) != fmt.Sprint([]string{"1 " + r1.id + " 30", "2", "3 " + r1.id + " 30"}) {
		t.Fatalf("the statements verify reads: %v", stated)
	}
	_, bodies = journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if last := bodies[len(bodies)-1]; last["kind"] != "retain" || last["sessions"] != 1.0 {
		t.Fatalf("the journal: %v", bodies)
	}
}

// Under a key service, a removal key of another key version signs every
// record and the entry, no signature asked for while the lock is held or
// a transaction open; the signing key's version is not asked for at all:
// the stand-in holds it no longer.
func TestAPostgresStoreRetainUnderAKeyServiceRemovalKeyAsksNoSignatureUnderTheLock(t *testing.T) {
	standIn := standInKeyService(t)
	sessions := []string{"ks-a", "ks-b"}
	db, run := ksRetainStore(t, sessions...)
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	engine := filepath.Join(dir, "engine.json")
	two := mustKeyServiceSigner(t, ksVersion2)
	one := mustKeyServiceSigner(t, ksVersion1)
	if code, stdout, stderr := pgStatement(t, db, statementPgConfig(t, engine), "--public-key", hex.EncodeToString(two.publicKey())); code != 0 {
		t.Fatalf("the statement: %d %q %q", code, stdout, stderr)
	}
	rewriteConfig(t, engine, `"engineVersion":"`+operatorJournalVersion+`"`, `"engineVersion":"`+removalKeyVersion+`"`)
	rewriteConfig(t, engine, `"window":30`, `"removalKey":{"keyVersion":"`+ksVersion2+`","publicKey":"`+hex.EncodeToString(two.publicKey())+`","signingPublicKey":"`+hex.EncodeToString(one.publicKey())+`"},"window":30`)
	var permits [][]byte
	for _, session := range sessions {
		s := sealOf(t, filepath.Join(dir, "before", "registry"), one.publicKey(), session)
		permits = append(permits, retentionPermitLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(30*24*time.Hour))))
	}
	var mu sync.Mutex
	var seen [][2]int64
	var seenErr error
	standIn.set(func(s *keyServiceStandIn) {
		delete(s.keys, ksVersion1)
		s.onSign = func() {
			locks, open, err := pgLockAndTransactions(db)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && seenErr == nil {
				seenErr = err
			}
			seen = append(seen, [2]int64{locks, open})
		}
	})
	t.Cleanup(func() { standIn.set(func(s *keyServiceStandIn) { s.onSign = nil }) })

	code, stdout, stderr := run("60", "--permits", writeAcks(t, permits...))
	if code != 0 || !slices.Equal(removedSessions(stdout), sessions) {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	for _, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
		if m := jsonMembers(t, line); m["keyId"] != keyIDFor(two.publicKey()) || m["permit"] == nil {
			t.Fatalf("a record not under the removal key: %s", line)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if seenErr != nil {
		t.Fatal(seenErr)
	}
	if len(seen) != len(sessions)+1 {
		t.Fatalf("%d signature(s) asked for, not one for each of %d records and one for the entry", len(seen), len(sessions))
	}
	for i, s := range seen {
		if s != [2]int64{0, 0} {
			t.Errorf("signature %d was asked for while %d session(s) held the migration's lock and %d of the migration login were in a transaction", i, s[0], s[1])
		}
	}
	lines := strings.Split(strings.TrimSuffix(pgRowsFile(t, db, "journal_records"), "\n"), "\n")
	if m := jsonMembers(t, lines[len(lines)-1]); m["keyId"] != keyIDFor(two.publicKey()) {
		t.Fatalf("the entry is not under the removal key: %s", lines[len(lines)-1])
	}
}

// store remove-scope takes an empty session of its scope, sealed (its
// finalCount 0) and left open, under the signing key: what remains of the
// sealed one is its seal, naming no scope, and its session-removal record;
// of the open one, the scope-removal record's count (gateway #816).
func TestAPostgresStoreRemoveScopeTakesAnEmptySessionSealedOrOpen(t *testing.T) {
	s := newPgActStore(t, "scope-a")
	g, server, down := s.up(t, "", nil)
	s.prepare(t, g)
	write := g.sources["tickets/write"]
	missing := write
	missing.argv = append([]string{filepath.Join(s.root, "not-installed", "adapter-mcp")}, write.argv[1:]...)
	g.sources["tickets/write"] = missing
	for session, key := range map[string]string{"left-empty": strings.Repeat("4", 64), "sealed-empty": strings.Repeat("5", 64)} {
		if _, err := s.act(g, session, key); !strings.Contains(keyRefusal(err), "action-not-dispatched") {
			t.Fatalf("the write of %s was not refused after its admission: %v", session, err)
		}
	}
	g.sources["tickets/write"] = write
	// a refused write forgets the session it opened (admitActionSeries);
	// its series, left empty, is this instance's own, which a seal of it
	// before the refusal was answered would have found it as
	g.mu.Lock()
	g.sessions["sealed-empty"] = &sessionState{scope: "scope-a", created: true}
	g.mu.Unlock()
	if code, record := post(t, server, "/seal", `{"session":"sealed-empty"}`); code != http.StatusOK || record["finalCount"] != float64(0) || record["scopeDigest"] != nil {
		t.Fatalf("the seal of the empty session: %d %v", code, record)
	}
	down()

	code, out, errs := runStoreRemoveScope("--connection-file", s.connection, "--owner", s.db.roles.owner, "--runtime", s.db.roles.runtime,
		"--config", s.seed, "--scope", "scope-a", "--by", "operator-1", "--timeout", "60")
	if code != 0 || !strings.Contains(errs, "store remove-scope: removed 3 session(s), 1 sealed,") || !strings.Contains(out, `"openSessions":2`) {
		t.Fatalf("the removal: %d %q %q", code, out, errs)
	}
	// the sealed one's session-removal record, and the scope's, counting
	// the open ones, both under the signing key
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(pgRowsFile(t, s.db, "removal_records"), "\n"), "\n") {
		records = append(records, jsonMembers(t, line))
	}
	if len(records) != 2 || records[0]["kind"] != sessionRemovalKind || records[0]["sessionId"] != "sealed-empty" || records[0]["finalCount"] != 0.0 ||
		records[1]["kind"] != "scope-removal" || records[1]["openSessions"] != 2.0 || records[1]["sealedSessions"] != 1.0 ||
		records[0]["keyId"] == nil || records[0]["keyId"] != records[1]["keyId"] {
		t.Fatalf("the removal records: %v", records)
	}
	exported := filepath.Join(t.TempDir(), "export")
	if _, err := exportEngine(s.seed, exported, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	var seals []string
	for _, line := range strings.Split(readFile(t, filepath.Join(exported, "registry")), "\n") {
		if strings.Contains(line, `"sessionId":"sealed-empty"`) {
			seals = append(seals, line)
		}
	}
	if len(seals) != 1 || strings.Contains(seals[0], "scopeDigest") || !strings.Contains(seals[0], `"finalCount":0`) {
		t.Fatalf("what remains of the sealed empty session in the registry: %q", seals)
	}
}
