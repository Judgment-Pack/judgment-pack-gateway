package main

// --limit closed under citation on the PostgreSQL kind (ADR-0048,
// amendment §3.6; retain_limit_closure_test.go for the filesystem kind).

import (
	"bytes"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// closurePg is the beside fixture with s-b and s-c, sealed, besides s-a,
// a citation of s-b recorded by a receipt of s-c, and the acknowledgments
// of the three, s-a the oldest and s-c the latest. run runs gateway store
// retain with --limit given, past the window of each.
func closurePg(t *testing.T) (f *besideFixture, run func(limit ...string) (int, string, string)) {
	t.Helper()
	f = newBesideFixture(t)
	for _, session := range []string{"s-b", "s-c"} {
		f.acquire(t, f.server, session)
		if code, got := post(t, f.server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, got)
		}
	}
	asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 's-c', '0', 's-b')`, f.rowA)
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	var lines [][]byte
	var last time.Time
	for i, session := range []string{"s-a", "s-b", "s-c"} {
		s := sealOf(t, filepath.Join(seals, "registry"), f.pub, session)
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
		lines = append(lines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Duration(i+1)*time.Hour))))
	}
	acks := writeAcks(t, lines...)
	connection := writeConnection(t, f.db.migrator)
	return f, func(limit ...string) (int, string, string) {
		var out, errs bytes.Buffer
		args := []string{"--connection-file", connection, "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
			"--config", f.retainConfig, "--acknowledgments", acks, "--by", "operator-1", "--timeout", "60"}
		if len(limit) > 0 {
			args = append(args, "--limit", limit[0])
		}
		code := cmdStoreRetainAt(args, &out, &errs, fixedStamp(removalStamp), func() time.Time { return last.Add(31 * 24 * time.Hour) })
		return code, out.String(), errs.String()
	}
}

// The cut falls between s-b, cited, and s-c, its citer, both past
// retention: a receipt of an open session citing s-b refuses the call by
// today's sentence, though s-c would defer it; that receipt gone, the run
// removes s-a and defers s-b, exit 0, counted; a run of --limit 1 takes s-b
// alone, so removes nothing and exits 4 naming --limit 2; --limit 0 then
// removes the pair; and what the runs removed is what one run with no limit
// removes from a database made alike.
func TestAPostgresStoreRetainLimitDefersACitedSessionWithItsCiter(t *testing.T) {
	f, run := closurePg(t)
	f.acquire(t, f.server, "s-open")
	asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 's-open', '0', 's-b')`, f.rowA)
	print := f.db.fingerprint(t)
	code, stdout, stderr := run("2")
	if code != retainExitRefused || stdout != "" || strings.Contains(stderr, "summary") ||
		!strings.Contains(stderr, "store retain: a receipt of session s-open names session s-b, which the call would remove; its citation would no longer resolve\n") ||
		lastSaid(stderr) != "store retain: nothing was removed" {
		t.Fatalf("a citer not due: %d %q %q", code, stdout, stderr)
	}
	if f.db.fingerprint(t) != print {
		t.Fatal("a refused call changed the database")
	}
	asOwnerIn(t, f.db, f.rowA, `DELETE FROM gateway.entry_citations WHERE series = 's-open'`)

	code, stdout, stderr = run("2")
	union := removedSessions(stdout)
	if code != 0 || !slices.Equal(union, []string{"s-a"}) || !strings.HasSuffix(lastSaid(stderr), "limit=2 due=1 deferred=1 group=0 read=bounded unsettled=0 overdue=0 cleared=0") ||
		!strings.Contains(stderr, "store retain: 1 session(s) --limit 2 took are cited by a session past retention it left, directly or through another; they are left with it for a later run\n") {
		t.Fatalf("the first run, --limit 2: %d %q %q", code, stdout, stderr)
	}
	print = f.db.fingerprint(t)
	code, stdout, stderr = run("1")
	if code != retainExitKept || stdout != "" || !strings.HasSuffix(lastSaid(stderr), "removed=0 receipts=0 payloads=0 kept=0 unacknowledged=0 window=0 scope=0 empty=0 operator=0 limit=1 due=1 deferred=1 group=2 read=bounded unsettled=0 overdue=0 cleared=0") ||
		!strings.Contains(stderr, "store retain: --limit 1 is smaller than every group of sessions past retention that cite one another: each session it took is cited by one it left, directly or through another; --limit 2 takes the first group, or --limit 0 every session; nothing was removed\n") {
		t.Fatalf("a run of --limit 1 on the pair: %d %q %q", code, stdout, stderr)
	}
	if f.db.fingerprint(t) != print {
		t.Fatal("a run that removed nothing changed the database")
	}
	code, stdout, stderr = run("0")
	if code != 0 || !strings.HasSuffix(lastSaid(stderr), "limit=0 due=0 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("--limit 0 on the pair: %d %q %q", code, stdout, stderr)
	}
	union = append(union, removedSessions(stdout)...)
	for _, session := range []string{"s-a", "s-b", "s-c"} {
		if held, _ := f.held(t, session); held {
			t.Fatalf("after the runs, %s is held", session)
		}
	}

	_, whole := closurePg(t)
	code, stdout, stderr = whole()
	unlimited := removedSessions(stdout)
	if code != 0 || !strings.HasSuffix(lastSaid(stderr), "limit=1000 due=0 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("a run with no --limit: %d %q %q", code, stdout, stderr)
	}
	slices.Sort(union)
	slices.Sort(unlimited)
	if !slices.Equal(union, unlimited) || !slices.Equal(unlimited, []string{"s-a", "s-b", "s-c"}) {
		t.Fatalf("the limited runs removed %v, one run with no limit %v", union, unlimited)
	}
}

// The order a limit takes in on the PostgreSQL kind: s-c, recorded as
// removed already with its rows left, first, though its acknowledgment is
// the latest, its rows removed and no record signed again; then s-a, the
// oldest; then s-b, cited by nothing now that s-c's rows and citation are
// gone.
func TestAPostgresStoreRetainLimitTakesARemovalLeftFirst(t *testing.T) {
	f, run := closurePg(t)
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	walk, err := engineWalk([]byte(readFile(t, filepath.Join(seals, "registry"))), edKey(f.pub))
	if err != nil {
		t.Fatal(err)
	}
	var salt string
	if rows := asOwnerIn(t, f.db, f.rowA, `SELECT data FROM gateway.entries WHERE series = 's-c' ORDER BY name LIMIT 1`); len(rows.rows) == 1 {
		v, err := parseJSON(rows.rows[0][0])
		if err != nil {
			t.Fatal(err)
		}
		salt, _ = memberString(v.(*vObject), "scopeSalt")
	}
	_, line, err := signedSessionRemoval(newSigningKey(newSeedSigner(testSeed)), walk.keys, "s-c", walk.seals["s-c"], "scope-a", salt, "operator-1", removalStamp)
	if err != nil {
		t.Fatal(err)
	}
	asOwnerIn(t, f.db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ('none', 0, $1)`, bytes.TrimSuffix(line, []byte{'\n'}))
	records := pgRowsFile(t, f.db, "removal_records")
	for i, want := range []struct{ session, tail string }{
		{"", "limit=1 due=2 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0"},
		{"s-a", "limit=1 due=1 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0"},
		{"s-b", "limit=1 due=0 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0"},
	} {
		code, stdout, stderr := run("1")
		got := removedSessions(stdout)
		if code != 0 || !strings.HasSuffix(lastSaid(stderr), want.tail) || (want.session == "" && len(got) != 0) || (want.session != "" && !slices.Equal(got, []string{want.session})) {
			t.Fatalf("run %d with --limit 1: %d %q %q", i+1, code, stdout, stderr)
		}
		if i == 0 {
			if !strings.Contains(stderr, "store retain: session s-c was recorded as removed already; its files, still there, are removed now\n") || pgRowsFile(t, f.db, "removal_records") != records {
				t.Fatalf("the first run did not finish s-c alone: %q", stderr)
			}
			if held, _ := f.held(t, "s-c"); held {
				t.Fatal("the first run left s-c's rows")
			}
		}
	}
}
