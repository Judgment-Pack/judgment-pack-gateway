package main

// gateway store retain --dry-run on the PostgreSQL kind (ADR-0094,
// amendment of 2026-12-27): phase one alone and the sweep's count, read
// only, no lock tried or taken, nothing signed. Each test skips without a
// server.

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// pgContents is a digest of every row of every table of the gateway
// schema, read as the owner under each of the row scopes given: what a
// command that writes nothing leaves as it was.
func pgContents(t *testing.T, db *pgTestDB, rows ...string) string {
	t.Helper()
	tables := asOwnerIn(t, db, pgNoScope, `SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'gateway' ORDER BY tablename`)
	if len(tables.rows) == 0 {
		t.Fatal("no table of the gateway schema")
	}
	var parts []string
	for _, r := range tables.rows {
		name := string(r[0])
		parts = append(parts, `SELECT '`+name+`' AS t, pg_catalog.count(*)::text || ':' || coalesce(pg_catalog.md5(pg_catalog.string_agg(x::text, E'\n' ORDER BY x::text)), '') AS d FROM gateway."`+name+`" x`)
	}
	query := `SELECT pg_catalog.string_agg(t || '=' || d, ' ' ORDER BY t) FROM (` + strings.Join(parts, " UNION ALL ") + `) a`
	var sums []string
	for _, row := range rows {
		got := asOwnerIn(t, db, row, query)
		sums = append(sums, row+": "+string(got.rows[0][0]))
	}
	return strings.Join(sums, "\n")
}

// pgLocksOfOthers is the locks held or awaited in db's database by every
// session but the one asking, each as its kind and mode.
func pgLocksOfOthers(t *testing.T, db *pgTestDB, user string) []string {
	t.Helper()
	rows := db.adminQuery(t, `SELECT l.locktype || ' ' || l.mode FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid
		WHERE a.datname = $1 AND l.pid <> pg_catalog.pg_backend_pid() AND ($2 = '' OR a.usename = $2) ORDER BY 1`, db.database, user)
	var locks []string
	for _, r := range rows.rows {
		locks = append(locks, string(r[0]))
	}
	return locks
}

// A dry run under a key service asks the key service nothing, writes no
// row of any table and leaves no lock behind, the configuration's
// directory as it was; it prints nothing on its output and says the run's
// summary with dryRun=true, the counts those of the run that follows on
// the unchanged store: the sessions removed, their receipts, and the
// sweep's rows cleared, among them one only a removed session's receipt
// cited.
func TestAPostgresStoreRetainDryRunWritesNothingAndCountsWhatTheRunDoes(t *testing.T) {
	standIn := standInKeyService(t)
	sessions := []string{"dr-a", "dr-b"}
	db, run := ksRetainStore(t, sessions...)
	rowA := pgRowScope("scope-a")
	sweepRow(t, db, "scope-a", "e-old", "", 40*24*time.Hour)
	sweepRow(t, db, "scope-a", "e-gone", "", 40*24*time.Hour)
	entry := asOwnerIn(t, db, rowA, `SELECT name FROM gateway.entries WHERE scope = $1 AND series = 'dr-a' ORDER BY name LIMIT 1`, rowA)
	asOwnerIn(t, db, rowA, `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 'dr-a', $2, 'e-gone')`, rowA, string(entry.rows[0][0]))
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}

	scopes := []string{pgNoScope, rowA}
	before, files := pgContents(t, db, scopes...), fileState(t, dir)
	signed, asked := 0, 0
	standIn.set(func(s *keyServiceStandIn) {
		asked = s.requests
		s.onSign = func() { signed++ }
	})
	t.Cleanup(func() { standIn.set(func(s *keyServiceStandIn) { s.onSign = nil }) })
	code, stdout, stderr := run("60", "--dry-run")
	if code != 0 || stdout != "" || !retainDrySummaryForm.MatchString(lastSaid(stderr)) || !strings.Contains(lastSaid(stderr), "removed=2 ") {
		t.Fatalf("the dry run: %d %q %q", code, stdout, stderr)
	}
	standIn.set(func(s *keyServiceStandIn) {
		if signed != 0 || s.requests != asked {
			t.Errorf("the dry run asked the key service %d times, for %d signatures", s.requests-asked, signed)
		}
	})
	if after := pgContents(t, db, scopes...); after != before {
		t.Errorf("the dry run changed the rows:\n%s\nthen\n%s", before, after)
	}
	if locks := pgLocksOfOthers(t, db, ""); len(locks) != 0 {
		t.Errorf("locks after the dry run: %v", locks)
	}
	sameFileState(t, files, fileState(t, dir))

	code, stdout, stderr2 := run("60")
	if code != 0 || len(removedSessions(stdout)) != 2 {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr2)
	}
	if got, want := lastSaid(stderr), lastSaid(stderr2)+" dryRun=true"; got != want || !strings.Contains(got, " cleared=2 ") {
		t.Fatalf("the dry run counted %q, the run %q", got, want)
	}
}

// A dry run beside a serving instance holds nothing the instance waits
// for: at the point where a run's sweep holds the registry's append lock
// and its page's rows, the dry run holds no advisory lock, and a seal on
// the instance is answered at once.
func TestAPostgresStoreRetainDryRunBesideALiveInstance(t *testing.T) {
	f := newBesideFixture(t)
	f.acquire(t, f.server, "s-b")
	sweepRow(t, f.db, "scope-a", "e-old", "", 40*24*time.Hour)
	dry := pgRetainLater(t, f.db, f.config, f.retainConfig, f.pub, "s-a", "--dry-run")
	met := 0
	setHook(t, &retainSweepHeld, func(row string, names []string) error {
		met++
		for _, l := range pgLocksOfOthers(t, f.db, f.db.migRole) {
			if strings.HasPrefix(l, "advisory ") {
				t.Errorf("the dry run holds %s", l)
			}
		}
		client := http.Client{Timeout: 5 * time.Second}
		start := time.Now()
		resp, err := client.Post(f.server.URL+"/seal", "application/json", strings.NewReader(`{"session":"s-b"}`))
		if err != nil {
			t.Errorf("a seal beside the dry run: %v", err)
			return nil
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || time.Since(start) > 5*time.Second {
			t.Errorf("a seal beside the dry run: %d after %v", resp.StatusCode, time.Since(start))
		}
		return nil
	})
	code, stdout, stderr := dry()
	if code != 0 || stdout != "" || !strings.Contains(lastSaid(stderr), "removed=1 ") || !strings.Contains(lastSaid(stderr), " cleared=1 dryRun=true") || met != 1 {
		t.Fatalf("the dry run: %d %q %q, the hook met %d times", code, stdout, stderr, met)
	}
	if session, _ := f.held(t, "s-a"); !session {
		t.Fatal("the dry run removed s-a")
	}
	if names := sweepNames(t, f.db, "scope-a"); !strings.Contains(strings.Join(names, " "), "e-old") {
		t.Fatalf("the dry run cleared e-old: %v", names)
	}
}
