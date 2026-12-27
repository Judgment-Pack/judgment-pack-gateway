package main

// --limit closed under citation on the PostgreSQL kind, the cases
// store_retain_closure_pg_test.go leaves (retain_limit_closure_cases_test.go
// for the filesystem kind): a chain deferred through every step, a whole
// cut deferred whose least --limit lies past limit+1, a citer of another
// scope identifier, and two sessions that cite each other.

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

// citingPg is a database with each of sessions acquired through the
// source of the scope its pair names ("a", scope-a, or "b", scope-b), and
// sealed; each of cites, {citer, cited}, recorded as a citation of the
// citer's receipt 0; and an acknowledgment of each session of acked, the
// first the oldest. run runs gateway store retain with the flags given,
// past the window of each.
func citingPg(t *testing.T, sessions [][2]string, acked []string, cites ...[2]string) (db *pgTestDB, run func(flags ...string) (int, string, string)) {
	t.Helper()
	db = newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	t.Setenv(envSourceHelper, "1")
	helper := sourceSpec{argv: []string{os.Args[0]}, env: helperEnv}
	scoped := func(scope string) sourceSpec { s := helper; s.scope = scope; return s }
	config, started, server := scopedServiceStart(t, db, dir, map[string]sourceSpec{"screening-a": scoped("scope-a"), "screening-b": scoped("scope-b")})
	rowOf := map[string]string{}
	for _, s := range sessions {
		body := `{"session":"` + s[0] + `","source":"screening-` + s[1] + `","scope":"scope-` + s[1] + `","arguments":{"q":"q-` + s[0] + `"}}`
		if code, got := post(t, server, "/acquire", body); code != http.StatusOK {
			t.Fatalf("%s: %d %v", body, code, got)
		}
		if code, got := post(t, server, "/seal", `{"session":"`+s[0]+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", s[0], code, got)
		}
		rowOf[s[0]] = pgRowScope("scope-" + s[1])
	}
	var said bytes.Buffer
	started.stop(&said)
	server.Close()
	pub := started.service.publicKey
	for _, c := range cites {
		asOwnerIn(t, db, rowOf[c[0]], `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, $2, '0', $3)`, rowOf[c[0]], c[0], c[1])
	}

	t.Chdir(dir)
	seals := filepath.Join(dir, "seals")
	if _, err := exportEngine(config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	var lines [][]byte
	var last time.Time
	for i, session := range acked {
		s := sealOf(t, filepath.Join(seals, "registry"), pub, session)
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
		lines = append(lines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Duration(i+1)*time.Hour))))
	}
	acks := writeAcks(t, lines...)
	text := readFile(t, config)
	text = strings.Replace(text, `"engineVersion":"24"`, `"engineVersion":"`+retentionVersion+`"`, 1)
	text = strings.TrimSuffix(strings.TrimSpace(text), "}") + `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	connection := writeConnection(t, db.migrator)
	return db, func(flags ...string) (int, string, string) {
		var out, errs bytes.Buffer
		args := append([]string{"--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
			"--config", config, "--acknowledgments", acks, "--by", "operator-1", "--timeout", "60"}, flags...)
		code := cmdStoreRetainAt(args, &out, &errs, fixedStamp(removalStamp), func() time.Time { return last.Add(31 * 24 * time.Hour) })
		return code, out.String(), errs.String()
	}
}

// pgSeriesOf is the series a row scope holds.
func pgSeriesOf(t *testing.T, db *pgTestDB, scope string) []string {
	t.Helper()
	c := db.runtimeConn(t)
	var got []string
	pgInScopeOn(t, c, pgRowScope(scope), func() {
		got = pgColumn(t, c, `SELECT name FROM gateway.series ORDER BY name`)
	})
	return got
}

// chainPg: s-a and s-u, of no citation, the oldest; then s-c1; s-c2
// citing s-c1; s-c3 citing s-c2.
func chainPg(t *testing.T) (*pgTestDB, func(flags ...string) (int, string, string)) {
	return citingPg(t, [][2]string{{"s-a", "a"}, {"s-u", "a"}, {"s-c1", "a"}, {"s-c2", "a"}, {"s-c3", "a"}},
		[]string{"s-a", "s-u", "s-c1", "s-c2", "s-c3"}, [2]string{"s-c2", "s-c1"}, [2]string{"s-c3", "s-c2"})
}

// The cut falls between s-c2 and s-c3 of the chain s-c1 <- s-c2 <- s-c3:
// both of the first two are deferred, s-a and s-u go, exit 0, deferred=2;
// a run of --limit 3 then removes the chain; what the runs removed is
// what one run with no limit removes.
func TestAPostgresStoreRetainLimitDefersAChainThroughEveryStep(t *testing.T) {
	db, run := chainPg(t)
	code, stdout, stderr := run("--limit", "4")
	union := removedSessions(stdout)
	if code != 0 || !sortedEqual(union, []string{"s-a", "s-u"}) || !strings.HasSuffix(lastSaid(stderr), "limit=4 due=1 deferred=2 group=0 read=bounded unsettled=0 overdue=0 cleared=0") ||
		!strings.Contains(stderr, "store retain: 2 session(s) --limit 4 took are cited by a session past retention it left, directly or through another; they are left with it for a later run\n") {
		t.Fatalf("the first run, --limit 4: %d %q %q", code, stdout, stderr)
	}
	if got := pgSeriesOf(t, db, "scope-a"); !slices.Equal(got, []string{"s-c1", "s-c2", "s-c3"}) {
		t.Fatalf("after the first run, scope-a holds %v", got)
	}
	code, stdout, stderr = run("--limit", "3")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"s-c1", "s-c2", "s-c3"}) || !strings.HasSuffix(lastSaid(stderr), "limit=3 due=0 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("a run of --limit 3 on the chain: %d %q %q", code, stdout, stderr)
	}
	union = append(union, removedSessions(stdout)...)

	_, whole := chainPg(t)
	code, stdout, stderr = whole()
	if unlimited := removedSessions(stdout); code != 0 || !sortedEqual(union, unlimited) || !sortedEqual(unlimited, []string{"s-a", "s-u", "s-c1", "s-c2", "s-c3"}) {
		t.Fatalf("the limited runs removed %v, one run with no limit %d %q %q", union, code, stdout, stderr)
	}
}

// s-d1 <- s-d2 <- s-d3 <- s-d4, the oldest, and s-a after them: --limit 1
// and --limit 3 remove nothing and exit 4 naming --limit 4; --limit 4
// removes the chain and leaves s-a.
func TestAPostgresStoreRetainLimitNamesTheLeastLimitPastTheNext(t *testing.T) {
	db, run := citingPg(t, [][2]string{{"s-a", "a"}, {"s-d1", "a"}, {"s-d2", "a"}, {"s-d3", "a"}, {"s-d4", "a"}},
		[]string{"s-d1", "s-d2", "s-d3", "s-d4", "s-a"}, [2]string{"s-d2", "s-d1"}, [2]string{"s-d3", "s-d2"}, [2]string{"s-d4", "s-d3"})
	print := db.fingerprint(t)
	for _, limit := range []string{"1", "3"} {
		code, stdout, stderr := run("--limit", limit)
		due := map[string]string{"1": "4", "3": "2"}[limit]
		if code != retainExitKept || stdout != "" || !strings.HasSuffix(lastSaid(stderr), "limit="+limit+" due="+due+" deferred="+limit+" group=4 read=bounded unsettled=0 overdue=0 cleared=0") ||
			!strings.Contains(stderr, "store retain: --limit "+limit+" is smaller than every group of sessions past retention that cite one another: each session it took is cited by one it left, directly or through another; --limit 4 takes the first group, or --limit 0 every session; nothing was removed\n") {
			t.Fatalf("a run of --limit %s on the chain: %d %q %q", limit, code, stdout, stderr)
		}
		if db.fingerprint(t) != print {
			t.Fatalf("a run of --limit %s that removed nothing changed the database", limit)
		}
	}
	code, stdout, stderr := run("--limit", "4")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"s-d1", "s-d2", "s-d3", "s-d4"}) || !strings.HasSuffix(lastSaid(stderr), "limit=4 due=1 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the run of the --limit named: %d %q %q", code, stdout, stderr)
	}
	if got := pgSeriesOf(t, db, "scope-a"); !slices.Equal(got, []string{"s-a"}) {
		t.Fatalf("after the run of --limit 4, scope-a holds %v", got)
	}
}

// s-y, of scope-b, cites s-x, of scope-a, and both are past retention: the
// cut between them defers s-x. Under --scope scope-a, s-y is kept, not
// due, and its citation refuses the whole call by today's sentence.
func TestAPostgresStoreRetainLimitDefersForACiterOfAnotherScope(t *testing.T) {
	store := func() (*pgTestDB, func(flags ...string) (int, string, string)) {
		return citingPg(t, [][2]string{{"s-a", "a"}, {"s-x", "a"}, {"s-y", "b"}}, []string{"s-a", "s-x", "s-y"}, [2]string{"s-y", "s-x"})
	}
	db, run := store()
	code, stdout, stderr := run("--limit", "2")
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-a"}) || !strings.HasSuffix(lastSaid(stderr), "limit=2 due=1 deferred=1 group=0 read=bounded unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the first run, --limit 2: %d %q %q", code, stdout, stderr)
	}
	if got := pgSeriesOf(t, db, "scope-a"); !slices.Equal(got, []string{"s-x"}) {
		t.Fatalf("after the first run, scope-a holds %v", got)
	}
	code, stdout, stderr = run("--limit", "0")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"s-x", "s-y"}) {
		t.Fatalf("--limit 0 on the pair: %d %q %q", code, stdout, stderr)
	}

	db, run = store()
	print := db.fingerprint(t)
	code, stdout, stderr = run("--scope", "scope-a", "--limit", "2")
	if code != retainExitRefused || stdout != "" || strings.Contains(stderr, "summary") ||
		!strings.Contains(stderr, "store retain: a receipt of session s-y names session s-x, which the call would remove; its citation would no longer resolve\n") ||
		lastSaid(stderr) != "store retain: nothing was removed" {
		t.Fatalf("a citer kept by --scope: %d %q %q", code, stdout, stderr)
	}
	if db.fingerprint(t) != print {
		t.Fatal("a refused call changed the database")
	}
}

// s-e1 and s-e2 cite each other, s-u after them: --limit 2 takes s-a and
// s-e1, and s-e2, left, defers s-e1; the next run of --limit 2 takes the
// pair whole and removes it.
func TestAPostgresStoreRetainLimitTakesACycleWholeOrDefersIt(t *testing.T) {
	db, run := citingPg(t, [][2]string{{"s-a", "a"}, {"s-e1", "a"}, {"s-e2", "a"}, {"s-u", "a"}},
		[]string{"s-a", "s-e1", "s-e2", "s-u"}, [2]string{"s-e1", "s-e2"}, [2]string{"s-e2", "s-e1"})
	code, stdout, stderr := run("--limit", "2")
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-a"}) || !strings.HasSuffix(lastSaid(stderr), "limit=2 due=2 deferred=1 group=0 read=bounded unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the cut across the cycle: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = run("--limit", "2")
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"s-e1", "s-e2"}) || !strings.HasSuffix(lastSaid(stderr), "limit=2 due=1 deferred=0 group=0 read=bounded unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the cut around the cycle: %d %q %q", code, stdout, stderr)
	}
	if got := pgSeriesOf(t, db, "scope-a"); !slices.Equal(got, []string{"s-u"}) {
		t.Fatalf("after the runs, scope-a holds %v", got)
	}
}
