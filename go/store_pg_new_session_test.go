package main

// A new session's admission on the PostgreSQL kind, and the statements it
// sends as the scope identifiers recorded grow (docs/postgresql-store.md,
// "What a session this process does not hold costs").

import (
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// newSessionPaths are the ways a new session is admitted: a session id the
// request names (before labelsVersion), a label minted an id on its first
// use (from labelsVersion), and a label of the nonce form that is its own
// id (from nonceLabelVersion).
var newSessionPaths = []string{"id", "label", "nonce"}

// pgAdmissionCounter is a service on a migrated database, in the one-instance
// mode or the several-instances one, whose every statement is counted: its
// kind has one connection, and the test wraps it.
type pgAdmissionCounter struct {
	t          *testing.T
	db         *pgTestDB
	kind       *pgKind
	service    *gatewayService
	statements *atomic.Int64
}

func newPgAdmissionCounter(t *testing.T, several bool) *pgAdmissionCounter {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kind.close)
	kind.instance = instanceFor(&storageSpec{several: several}, testSeed, "gateway:test")
	if several {
		// a renewal far past the test: no statement of the lease's own is
		// sent while one is counted
		pgTakeForTest(t, kind, pgStartLeasePeriod, time.Hour)
	}
	t.Setenv(envSourceHelper, "1")
	scoped := sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"}
	service, err := newGatewayServiceOn(kind, testSeed, "gateway:test", map[string]sourceSpec{"screening-a": scoped})
	if err != nil {
		t.Fatal(err)
	}
	if several != (service.claimer != nil) {
		t.Fatalf("the service claims series: %v, in the several-instances mode: %v", service.claimer != nil, several)
	}
	// from nonceLabelVersion, as the start sets them (setUpLabels)
	service.labels = pgLabels{k: kind}
	service.nonceLabels = true
	if len(kind.pool.idle) != 1 {
		t.Fatalf("the pool holds %d idle connections: the test counts one", len(kind.pool.idle))
	}
	c := &pgAdmissionCounter{t: t, db: db, kind: kind, service: service, statements: &atomic.Int64{}}
	kind.pool.idle[0].conn = &pgCountingConn{Conn: kind.pool.idle[0].conn, statements: c.statements}
	return c
}

// admitNew admits a new session of scope-a by path, as /acquire does up to
// the source's start: the label looked up or minted, the registry's seals,
// the admission, and the minted id's record. It answers the statements
// sent, and releases the session.
func (c *pgAdmissionCounter) admitNew(path, name string) (int64, error) {
	c.t.Helper()
	g := c.service
	before := c.statements.Load()
	id, label, minted := name, name, false
	var err error
	if path != "id" {
		if id, minted, err = g.labelledSession(label, "scope-a"); err != nil {
			return c.statements.Load() - before, err
		}
	}
	if refusal := g.sealedElsewhere(id); refusal != "" {
		return c.statements.Load() - before, fmt.Errorf("%s", refusal)
	}
	if err = g.admit(id, "scope-a"); err != nil {
		return c.statements.Load() - before, err
	}
	if minted {
		if _, err = g.recordMinted(label, "scope-a", id); err != nil {
			g.release(id)
			return c.statements.Load() - before, err
		}
	}
	sent := c.statements.Load() - before
	g.release(id)
	return sent, nil
}

// nameFor is a new session's name by path, for round.
func nameFor(t *testing.T, path, round string) string {
	if path == "nonce" {
		return freshNonce(t)
	}
	return path + "-" + round
}

// recordIdentifiers records scope identifiers until n are, scope-a among
// them, as the starts of gateways fixed to them do (scopeViews).
func (c *pgAdmissionCounter) recordIdentifiers(n int) {
	c.t.Helper()
	identifiers := []string{}
	for i := range n - 1 {
		identifiers = append(identifiers, fmt.Sprintf("scope-%03d", i))
	}
	if _, err := c.kind.scopeViews(identifiers); err != nil {
		c.t.Fatal(err)
	}
}

// A new session's admission sends the statements it sends with one scope
// identifier recorded, and with fifty, by every path and in either mode.
func TestAPostgresNewSessionsAdmissionStatementsAtOneAndFiftyIdentifiers(t *testing.T) {
	for _, several := range []bool{false, true} {
		c := newPgAdmissionCounter(t, several)
		at := map[string][2]int64{}
		for i, n := range []int{1, 50} {
			if n > 1 {
				c.recordIdentifiers(n)
			}
			for _, path := range newSessionPaths {
				sent, err := c.admitNew(path, nameFor(t, path, fmt.Sprint(n)))
				if err != nil {
					t.Fatalf("several %v, %d identifiers, a new session by %s: %v", several, n, path, err)
				}
				counts := at[path]
				counts[i] = sent
				at[path] = counts
			}
		}
		for _, path := range newSessionPaths {
			t.Logf("several %v: a new session by %s sends %d statements at 1 identifier, %d at 50", several, path, at[path][0], at[path][1])
			if at[path][0] == 0 {
				t.Fatalf("several %v, by %s: no statement was counted", several, path)
			}
		}
	}
}
