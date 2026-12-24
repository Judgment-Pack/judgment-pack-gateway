package main

// gateway store retain --acknowledgments-kept on the PostgreSQL kind
// (ADR-0048, amendment of 2026-12-22, §1.6): the kept lines, documents of no
// scope the run-time login writes, read in the run's transaction before the
// registry and checked again; one the run-time login forged removes nothing.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAPostgresStoreRetainBySinkLinesKept(t *testing.T) {
	f := newBesideFixture(t)
	for _, session := range []string{"s-b", "s-c"} {
		f.acquire(t, f.server, session)
		if code, got := post(t, f.server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, got)
		}
	}
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	sB := sealOf(t, filepath.Join(seals, "registry"), f.pub, "s-b")
	sC := sealOf(t, filepath.Join(seals, "registry"), f.pub, "s-c")
	// written as the run-time login writes them: s-b's genuine, s-c's
	// forged under a key no configuration pins, relabelled with the
	// pinned key's id
	keeper := pgRetentionAcks{f.db.open(t, nil).ofNoScope().documents()}
	trim := func(line []byte) []byte { return bytes.TrimSuffix(line, []byte{'\n'}) }
	if err := keeper.keep("s-b", trim(retentionAckLine(retentionAckKey, "s-b", sB.signature, sB.finalCount, stampOf(sealTime(t, sB))))); err != nil {
		t.Fatal(err)
	}
	forged := relabelledAck(t, retentionAckLine(otherAckKey, "s-c", sC.signature, sC.finalCount, stampOf(sealTime(t, sC))), otherAckKey, retentionAckKey)
	if err := keeper.keep("s-c", trim(forged)); err != nil {
		t.Fatal(err)
	}
	later := sealTime(t, sC)
	if sealTime(t, sB).After(later) {
		later = sealTime(t, sB)
	}
	connection := writeConnection(t, f.db.migrator)
	var out, errs bytes.Buffer
	code := cmdStoreRetainAt([]string{"--connection-file", connection, "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
		"--config", f.retainConfig, "--acknowledgments-kept", "--by", "operator-1", "--timeout", "60"},
		&out, &errs, fixedStamp(removalStamp), func() time.Time { return later.Add(31 * 24 * time.Hour) })
	stderr := errs.String()
	if code != retainExitKept || !slices.Equal(removedSessions(out.String()), []string{"s-b"}) ||
		!strings.Contains(stderr, "the acknowledgment kept for session s-c does not verify under retention.acknowledgedBy") || !strings.Contains(lastSaid(stderr), " operator=1 ") {
		t.Fatalf("store retain: %d %q %q", code, out.String(), stderr)
	}
	if held, _ := f.held(t, "s-c"); !held {
		t.Fatal("the session of a forged line was removed")
	}
	if held, _ := f.held(t, "s-b"); held {
		t.Fatal("s-b is held")
	}
	docs := f.db.open(t, nil).ofNoScope().documents()
	if _, _, err := docs.getDocument(pgRetentionAckName("s-b")); faultOf(err) != faultAbsent {
		t.Fatalf("the kept line outlived its session: %v", err)
	}
	if _, _, err := docs.getDocument(pgRetentionAckName("s-c")); err != nil {
		t.Fatalf("the kept session's line: %v", err)
	}
	// store remove-scope takes the scope's kept lines with its sessions
	// (it runs with every instance stopped)
	f.server.Close()
	var said bytes.Buffer
	f.started.stop(&said)
	cfg, err := parseEngineConfig([]byte(readFile(t, f.retainConfig)))
	if err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runStoreRemoveScope("--connection-file", connection, "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
		"--seed", cfg.seed, "--scope", "scope-a", "--by", "operator-2", "--timeout", "60"); code != 0 {
		t.Fatalf("remove-scope: %d %q %q", code, stdout, stderr)
	}
	if _, _, err := docs.getDocument(pgRetentionAckName("s-c")); faultOf(err) != faultAbsent {
		t.Fatalf("a kept line outlived its scope's removal: %v", err)
	}
}

// pgNoScopeKeptStore is a stopped store of the PostgreSQL kind with a sealed
// session of scope-a, s-a, one of scope-b, s-b, and one of no scope
// identifier, s-none, each with the sink's line kept; its configuration at
// the retention version, at its path, and the store retain command over it
// at now.
func pgNoScopeKeptStore(t *testing.T) (db *pgTestDB, run func(now time.Time) (int, string, string), seals map[string]seal, config string) {
	t.Helper()
	db = newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	t.Setenv(envSourceHelper, "1")
	helper := sourceSpec{argv: []string{os.Args[0]}, env: helperEnv}
	scoped := func(scope string) sourceSpec { s := helper; s.scope = scope; return s }
	config, started, server := scopedServiceStart(t, db, dir, map[string]sourceSpec{"screening-a": scoped("scope-a"), "screening-b": scoped("scope-b"), "plain": helper})
	for _, body := range []string{
		`{"session":"s-a","source":"screening-a","scope":"scope-a","arguments":{"q":"acme"}}`,
		`{"session":"s-b","source":"screening-b","scope":"scope-b","arguments":{"q":"acme"}}`,
		`{"session":"s-none","source":"plain","arguments":{"q":"acme"}}`,
	} {
		if code, got := post(t, server, "/acquire", body); code != http.StatusOK {
			t.Fatalf("%s: %d %v", body, code, got)
		}
	}
	for _, session := range []string{"s-a", "s-b", "s-none"} {
		if code, got := post(t, server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, got)
		}
	}
	var said bytes.Buffer
	started.stop(&said)
	server.Close()
	t.Chdir(dir)
	exported := filepath.Join(dir, "seals")
	if _, err := exportEngine(config, exported, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	seals = map[string]seal{}
	for _, session := range []string{"s-a", "s-b", "s-none"} {
		seals[session] = sealOf(t, filepath.Join(exported, "registry"), started.service.publicKey, session)
	}
	text := strings.Replace(readFile(t, config), `"engineVersion":"24"`, `"engineVersion":"`+retentionVersion+`"`, 1)
	text = strings.TrimSuffix(strings.TrimSpace(text), "}") + `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	connection := writeConnection(t, db.migrator)
	run = func(now time.Time) (int, string, string) {
		var out, errs bytes.Buffer
		code := cmdStoreRetainAt([]string{"--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
			"--config", config, "--acknowledgments-kept", "--by", "operator-1", "--timeout", "60"},
			&out, &errs, fixedStamp(removalStamp), func() time.Time { return now })
		return code, out.String(), errs.String()
	}
	return db, run, seals, config
}

// keepPgLine keeps the sink's line for the session as the serving process
// does on the PostgreSQL kind.
func keepPgLine(t *testing.T, db *pgTestDB, session string, s seal) {
	t.Helper()
	line := bytes.TrimSuffix(retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Hour))), []byte{'\n'})
	if err := (pgRetentionAcks{db.open(t, nil).ofNoScope().documents()}).keep(session, line); err != nil {
		t.Fatal(err)
	}
}

// pgRowSeries is the sessions the row scope holds.
func pgRowSeries(t *testing.T, db *pgTestDB, row string) (got []string) {
	t.Helper()
	c := db.runtimeConn(t)
	pgInScopeOn(t, c, row, func() { got = pgColumn(t, c, `SELECT name FROM gateway.series ORDER BY name`) })
	return got
}

// On the PostgreSQL kind as on the filesystem's: a scheduled run whose every
// sealed session has a kept line keeps the session of no scope identifier
// under scope=, with no warning, exits 0, and removes the scoped session
// past the window.
func TestAPostgresScheduledRunKeepsASessionOfNoScopeUnderItsKeptLineWithoutAWarning(t *testing.T) {
	db, run, seals, _ := pgNoScopeKeptStore(t)
	keepPgLine(t, db, "s-a", seals["s-a"])
	keepPgLine(t, db, "s-none", seals["s-none"])
	now := sealTime(t, seals["s-none"]).Add(31 * 24 * time.Hour)
	code, stdout, stderr := run(now)
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-a"}) || strings.Contains(stderr, "the session is kept") ||
		!strings.Contains(stderr, "session s-none is of no scope identifier; it goes only with its whole store, and is kept") ||
		!strings.Contains(lastSaid(stderr), " unacknowledged=1 window=0 scope=1 empty=0 operator=0 ") {
		t.Fatalf("store retain: %d %q %q", code, stdout, stderr)
	}
	if got := pgRowSeries(t, db, pgNoScope); !slices.Equal(got, []string{"s-none"}) {
		t.Fatalf("no scope holds %v", got)
	}
	if got := pgRowSeries(t, db, pgRowScope("scope-a")); len(got) != 0 {
		t.Fatalf("scope-a holds %v", got)
	}
}

// store retain --acknowledgments-kept refuses the whole call, nothing
// removed, while a key it pins is the one its records are signed with.
func TestAPostgresStoreRetainWithKeptLinesRefusesAnAcknowledgingKeyItSignsWith(t *testing.T) {
	db, run, seals, config := pgNoScopeKeptStore(t)
	keepPgLine(t, db, "s-a", seals["s-a"])
	sinkKey := hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey))
	own := hex.EncodeToString(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey))
	text := strings.Replace(readFile(t, config), `"`+sinkKey+`"`, `"`+sinkKey+`","`+own+`"`, 1)
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	print := db.fingerprint(t)
	code, stdout, stderr := run(sealTime(t, seals["s-none"]).Add(31 * 24 * time.Hour))
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, ownKeyRefusal) || !strings.Contains(stderr, "nothing was removed") {
		t.Fatalf("store retain: %d %q %q", code, stdout, stderr)
	}
	if db.fingerprint(t) != print {
		t.Fatal("a refused call changed the database")
	}
}

// A document of the kept form the run-time login wrote past the bound, under
// a name holding control characters, is that one session's problem: read no
// further than the bound, named bounded and escaped, exit 4, and the usable
// line's session removed.
func TestAPostgresStoreRetainBoundsAKeptDocumentAndEscapesItsName(t *testing.T) {
	db, run, seals, _ := pgNoScopeKeptStore(t)
	keepPgLine(t, db, "s-a", seals["s-a"])
	name := retentionAckDocument + "\x1b]0;forged\x07\r\n" + strings.Repeat("n", 200)
	c := db.runtimeConn(t)
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, []any{pgNoScope}},
		{`INSERT INTO gateway.documents (scope, name, revision, data) VALUES ($1, $2, pg_catalog.repeat('0', 32), pg_catalog.decode(pg_catalog.repeat('7b', 5000), 'hex'))`, []any{pgNoScope, name}},
	} {
		if _, err := c.exec(statement.sql, statement.args...); err != nil {
			t.Fatalf("%s: %v", statement.sql, err)
		}
	}
	if err := c.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := run(sealTime(t, seals["s-none"]).Add(31 * 24 * time.Hour))
	escaped := printable(boundedText(name, keptNameBound))
	if code != retainExitKept || !slices.Equal(removedSessions(stdout), []string{"s-a"}) ||
		!strings.Contains(stderr, "the acknowledgment kept as "+escaped+" is larger than 4096 bytes; the session is kept") ||
		!strings.Contains(escaped, `\u001b]0;forged\u0007\r\n`) || !strings.Contains(lastSaid(stderr), " operator=1 ") {
		t.Fatalf("store retain: %d %q %q", code, stdout, stderr)
	}
	for _, b := range []byte(strings.ReplaceAll(stderr, "\n", "")) {
		if b < 0x20 || b == 0x7f {
			t.Fatalf("a control character reached stderr: %q", stderr)
		}
	}
}

// A kept line for a session already removed and gone -- one the run-time
// login kept after the removal, its seal delivered late -- is removed by the
// next run with kept lines, as on the filesystem kind, and not noted again.
func TestAPostgresStoreRetainRemovesAKeptLineOfASessionRemovedAlready(t *testing.T) {
	db, run, seals, _ := pgNoScopeKeptStore(t)
	keepPgLine(t, db, "s-a", seals["s-a"])
	now := sealTime(t, seals["s-none"]).Add(31 * 24 * time.Hour)
	if code, stdout, stderr := run(now); code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-a"}) {
		t.Fatalf("store retain: %d %q %q", code, stdout, stderr)
	}
	docs := db.open(t, nil).ofNoScope().documents()
	if _, _, err := docs.getDocument(pgRetentionAckName("s-a")); faultOf(err) != faultAbsent {
		t.Fatalf("the kept line outlived its session: %v", err)
	}
	// kept again after the removal
	keepPgLine(t, db, "s-a", seals["s-a"])
	const removedAlready = "session s-a was recorded as removed already"
	code, stdout, stderr := run(now)
	if code != 0 || stdout != "" || !strings.Contains(stderr, removedAlready) {
		t.Fatalf("the run after the line was kept again: %d %q %q", code, stdout, stderr)
	}
	if _, _, err := docs.getDocument(pgRetentionAckName("s-a")); faultOf(err) != faultAbsent {
		t.Fatalf("the stale kept line was not removed: %v", err)
	}
	if code, stdout, stderr := run(now); code != 0 || stdout != "" || strings.Contains(stderr, removedAlready) {
		t.Fatalf("a third run: %d %q %q", code, stdout, stderr)
	}
}
