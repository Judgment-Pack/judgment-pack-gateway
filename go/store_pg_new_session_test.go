package main

// A new session's admission on the PostgreSQL kind, and the statements it
// sends as the scope identifiers recorded grow (docs/postgresql-store.md,
// "What a session this process does not hold costs").

import (
	"errors"
	"fmt"
	"os"
	"sync"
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
	kind.instance = instanceFor(&storageSpec{several: several}, testSeed, "gateway:test", engineVersion)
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
	if refusal := g.sealedElsewhere(id, nil); refusal != "" {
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
// identifier recorded, and with fifty, by every path and in either mode: a
// name no scope holds is answered by the keys of gateway.series and
// gateway.session_labels, never by every scope (#766).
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
			if at[path][0] != at[path][1] {
				t.Fatalf("several %v: a new session by %s sends %d statements at 1 identifier and %d at 50", several, path, at[path][0], at[path][1])
			}
		}
	}
}

// admissionRefusedAs is whether err is the bad request of exactly the sentence want.
func admissionRefusedAs(err error, want string) bool {
	var caller badRequest
	return err != nil && errors.As(err, &caller) && err.Error() == want
}

// A name that another scope identifier holds, or no scope, is refused with
// the sentence and status it had, in either mode and with fifty scope
// identifiers recorded, and so is a label of the nonce form whose value a
// series of any scope holds or a label of any namespace names. A minted id
// that is another scope's session is refused at its admission and its label
// is not recorded. Nothing a refusal read is left in the store.
func TestAPostgresNameAnotherScopeHoldsIsRefusedAsBeforeAtFiftyIdentifiers(t *testing.T) {
	for _, several := range []bool{false, true} {
		c := newPgAdmissionCounter(t, several)
		c.recordIdentifiers(50)
		g := c.service
		other, err := c.kind.inScope("scope-020")
		if err != nil {
			t.Fatal(err)
		}
		held := map[string]string{}
		for _, name := range []string{"of-another", "of-none", freshNonce(t), freshNonce(t)} {
			view := storeKind(other)
			if name == "of-none" || len(held) == 3 {
				view = c.kind.ofNoScope()
			}
			if made, err := view.receipts().makeSeries(name); err != nil || !made {
				t.Fatalf("the series %s: %v %v", name, made, err)
			}
			held[name] = name
		}
		for _, name := range []string{"of-another", "of-none"} {
			if _, err := c.admitNew("id", name); !admissionRefusedAs(err, fmt.Sprintf(refusalOtherScope, name)) {
				t.Fatalf("several %v: the session %s: %v", several, name, err)
			}
		}
		// a nonce another namespace's label names, with no series yet
		labelled := freshNonce(t)
		if got, err := (pgLabels{k: c.kind}).recordLabel("scope-020", labelled, labelled); err != nil || got != labelled {
			t.Fatalf("the label of scope-020: %q %v", got, err)
		}
		for name := range held {
			if !nonceLabelPattern.MatchString(name) {
				continue
			}
			if _, err := c.admitNew("nonce", name); !admissionRefusedAs(err, fmt.Sprintf(refusalNonceTaken, name)) {
				t.Fatalf("several %v: a nonce a series holds: %v", several, err)
			}
		}
		if _, err := c.admitNew("nonce", labelled); !admissionRefusedAs(err, fmt.Sprintf(refusalNonceTaken, labelled)) {
			t.Fatalf("several %v: a nonce another namespace's label names: %v", several, err)
		}
		// a minted id that another scope's series holds, forced
		colliding, err := mintSessionID()
		if err != nil {
			t.Fatal(err)
		}
		if made, err := other.receipts().makeSeries(colliding); err != nil || !made {
			t.Fatalf("the colliding series: %v %v", made, err)
		}
		g.mintID = func() (string, error) { return colliding, nil }
		if _, err := c.admitNew("label", "minted-collides"); !admissionRefusedAs(err, fmt.Sprintf(refusalOtherScope, colliding)) {
			t.Fatalf("several %v: a minted id another scope holds: %v", several, err)
		}
		g.mintID = nil
		for _, label := range append([]string{"minted-collides", labelled}, func() (n []string) {
			for name := range held {
				n = append(n, name)
			}
			return n
		}()...) {
			if id, err := (pgLabels{k: c.kind}).labelSession("scope-a", label); err != nil || id != "" {
				t.Fatalf("several %v: the label %s was recorded in scope-a: %q %v", several, label, id, err)
			}
		}
		if got := pgLabelRowsIn(t, c.db, pgNoScope); len(got) != 0 {
			t.Fatalf("several %v: the labels of no scope: %v", several, got)
		}
		a, err := c.kind.inScope("scope-a")
		if err != nil {
			t.Fatal(err)
		}
		if names, err := a.receipts().listSeries(); err != nil || len(names) != 0 {
			t.Fatalf("several %v: the series of scope-a after the refusals: %v %v", several, names, err)
		}
	}
}

// The keys a new name is offered to never keep it: after a name no scope
// holds and a nonce no label names are answered free, the store holds no
// series and no label, in any scope.
func TestAPostgresANameOfferedToTheKeysIsNeverKept(t *testing.T) {
	c := newPgAdmissionCounter(t, false)
	c.recordIdentifiers(3)
	held, _, _, err := c.kind.seriesHeld("never-kept", "scope-a")
	if err != nil || held {
		t.Fatalf("a name no scope holds: %v %v", held, err)
	}
	nonce := freshNonce(t)
	if named, err := (pgLabels{k: c.kind}).nonceLabelled(nonce); err != nil || named {
		t.Fatalf("a nonce no label names: %v %v", named, err)
	}
	if any, err := c.kind.holdsAnySeries(); err != nil || any {
		t.Fatalf("the store holds a series after the probes: %v %v", any, err)
	}
	for _, row := range []string{pgNoScope, pgRowScope("scope-a")} {
		if got := pgLabelRowsIn(t, c.db, row); len(got) != 0 {
			t.Fatalf("the labels of %s: %v", row, got)
		}
	}
	// a name the keys refuse, one another scope holds, and a nonce another
	// namespace's label names, leave no row in the caller's scope or in none
	other, err := c.kind.inScope("scope-001")
	if err != nil {
		t.Fatal(err)
	}
	if made, err := other.receipts().makeSeries("of-another"); err != nil || !made {
		t.Fatalf("the series of scope-001: %v %v", made, err)
	}
	held, ofScope, _, err := c.kind.seriesHeld("of-another", "scope-a")
	if err != nil || !held || ofScope {
		t.Fatalf("a name another scope holds: held %v, of scope-a %v, %v", held, ofScope, err)
	}
	labelled := freshNonce(t)
	if got, err := (pgLabels{k: c.kind}).recordLabel("scope-001", labelled, labelled); err != nil || got != labelled {
		t.Fatalf("the label of scope-001: %q %v", got, err)
	}
	if named, err := (pgLabels{k: c.kind}).nonceLabelled(labelled); err != nil || !named {
		t.Fatalf("a nonce another namespace's label names: %v %v", named, err)
	}
	a, err := c.kind.inScope("scope-a")
	if err != nil {
		t.Fatal(err)
	}
	if names, err := a.receipts().listSeries(); err != nil || len(names) != 0 {
		t.Fatalf("the series of scope-a after the refused probe: %v %v", names, err)
	}
	if got := pgLabelRowsIn(t, c.db, pgNoScope); len(got) != 0 {
		t.Fatalf("the labels of no scope after the refused probe: %v", got)
	}
	// and the name is free for the session that makes it
	if made, err := a.receipts().makeSeries("never-kept"); err != nil || !made {
		t.Fatalf("the series after its probe: %v %v", made, err)
	}
}

// Two instances racing one new name, in one scope and in two, while a third
// asks whether a scope holds it: one claim holds the series, the other is
// refused as held elsewhere, or as of another scope, and the question,
// which offers the name to the key, neither fails nor keeps it.
func TestTwoPostgresInstancesRacingOneNewNameWhileItIsAsked(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	b, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	for _, k := range []*pgKind{a, b} {
		if err := k.recordScopes([]string{"scope-a", "scope-b"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, second := range []string{"scope-a", "scope-b"} {
		for i := range 12 {
			name := fmt.Sprintf("race-%s-%d", second, i)
			var start, done sync.WaitGroup
			start.Add(1)
			claims := make([]seriesClaim, 2)
			errs := make([]error, 3)
			for j, k := range []*pgKind{a, b} {
				done.Add(1)
				go func() {
					defer done.Done()
					start.Wait()
					claims[j], _, errs[j] = k.claimSeries(name, []string{"scope-a", second}[j])
				}()
			}
			done.Add(1)
			go func() {
				defer done.Done()
				start.Wait()
				_, _, _, errs[2] = a.seriesHeld(name, "scope-a")
			}()
			start.Done()
			done.Wait()
			for j, err := range errs {
				if err != nil {
					t.Fatalf("%s: %d failed: %v", name, j, err)
				}
			}
			lost := seriesHeldElsewhere
			if second != "scope-a" {
				lost = seriesOfOtherScope
			}
			if !(claims[0] == seriesHeldHere && claims[1] == lost) && !(claims[1] == seriesHeldHere && claims[0] == lost) {
				t.Fatalf("%s: the claims answered %v and %v", name, claims[0], claims[1])
			}
			winner, scope := a, "scope-a"
			if claims[1] == seriesHeldHere {
				winner, scope = b, second
			}
			rows := asOwnerIn(t, db, pgRowScope(scope), `SELECT holder FROM gateway.series WHERE name = $1`, name)
			if len(rows.rows) != 1 || string(rows.rows[0][0]) != winner.fence {
				t.Fatalf("%s: the series' rows of %s: %v", name, scope, rows.rows)
			}
		}
	}
}

// pgHoldOpen begins a transaction as the owner on a connection of its own,
// in the rows of row, sends query, which answers tag, and answers the
// connection with the transaction open: the rows it changed are held, as
// gateway store retain holds the rows it deletes until it commits, until the
// caller ends it (the connection's close at the test's end rolls back what
// is left).
func pgHoldOpen(t *testing.T, db *pgTestDB, row, tag, query string, args ...any) *pgConn {
	t.Helper()
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	if err := c.script("BEGIN; SET LOCAL ROLE " + db.roles.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		t.Fatal(err)
	}
	done, err := c.exec(query, args...)
	if err != nil || done.tag != tag {
		t.Fatalf("%s: %q %v", query, done.tag, err)
	}
	return c
}

// withinTheProbesBound runs ask, which offers a name to a key whose row
// another transaction holds, and fails the test where it took less than a
// probe's lock wait -- the key never met the held row -- or longer than that
// wait and a walk of the scopes take, a small part of the operation's bound.
func withinTheProbesBound(t *testing.T, k *pgKind, what string, ask func()) {
	t.Helper()
	if k.operation < 10*time.Second {
		t.Fatalf("the operation's bound is %v: the test tells a probe's wait from it at 10s and more", k.operation)
	}
	start := time.Now()
	ask()
	took := time.Since(start)
	if took < pgProbeLockWait {
		t.Fatalf("%s took %v, less than a probe's lock wait of %v: the key never met the held row", what, took, pgProbeLockWait)
	}
	if took > 3*time.Second {
		t.Fatalf("%s took %v: the probe waited past its bound of %v on the held row (the operation's is %v)", what, took, pgProbeLockWait, k.operation)
	}
}

// A name or a nonce whose row another transaction has deleted or inserted
// and not yet ended -- gateway store retain deletes many sessions' series
// and labels in one transaction, beside the instances -- is answered within
// a probe's own lock wait and a walk of the scopes, never after the
// operation's bound, while the service's lock is held: the walk answers it,
// as it did before the keys were asked, from what is committed. Once the
// other transaction commits, the name's answer is what the commit left.
func TestAPostgresAProbeOfAKeyWaitsOnlyItsOwnBoundOnARowAnotherTransactionHolds(t *testing.T) {
	c := newPgAdmissionCounter(t, false)
	c.recordIdentifiers(3)
	other, err := c.kind.inScope("scope-001")
	if err != nil {
		t.Fatal(err)
	}
	row := pgRowScope("scope-001")
	labels := pgLabels{k: c.kind}

	// a series another scope holds, its deletion not yet committed
	if made, err := other.receipts().makeSeries("being-removed"); err != nil || !made {
		t.Fatalf("the series of scope-001: %v %v", made, err)
	}
	holder := pgHoldOpen(t, c.db, row, "DELETE 1", `DELETE FROM gateway.series WHERE scope = $1 AND name = $2`, row, "being-removed")
	withinTheProbesBound(t, c.kind, "a series being removed", func() {
		held, ofScope, entries, err := c.kind.seriesHeld("being-removed", "scope-a")
		if err != nil || !held || ofScope || entries {
			t.Fatalf("a series being removed: held %v, of scope-a %v, entries %v, %v", held, ofScope, entries, err)
		}
	})
	if err := holder.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	if held, _, _, err := c.kind.seriesHeld("being-removed", "scope-a"); err != nil || held {
		t.Fatalf("a series removed: %v %v", held, err)
	}

	// a series another scope is making, not yet committed
	holder = pgHoldOpen(t, c.db, row, "INSERT 0 1", `INSERT INTO gateway.series (scope, name) VALUES ($1, $2)`, row, "being-made")
	withinTheProbesBound(t, c.kind, "a series being made", func() {
		if held, _, _, err := c.kind.seriesHeld("being-made", "scope-a"); err != nil || held {
			t.Fatalf("a series being made: %v %v", held, err)
		}
	})
	if err := holder.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	if held, ofScope, _, err := c.kind.seriesHeld("being-made", "scope-a"); err != nil || !held || ofScope {
		t.Fatalf("a series made: held %v, of scope-a %v, %v", held, ofScope, err)
	}

	// a label another namespace holds, its deletion not yet committed
	removed := freshNonce(t)
	if got, err := labels.recordLabel("scope-001", removed, removed); err != nil || got != removed {
		t.Fatalf("the label of scope-001: %q %v", got, err)
	}
	holder = pgHoldOpen(t, c.db, row, "DELETE 1", `DELETE FROM gateway.session_labels WHERE scope = $1 AND series = $2`, row, removed)
	withinTheProbesBound(t, c.kind, "a label being removed", func() {
		if named, err := labels.nonceLabelled(removed); err != nil || !named {
			t.Fatalf("a label being removed: %v %v", named, err)
		}
	})
	if err := holder.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	if named, err := labels.nonceLabelled(removed); err != nil || named {
		t.Fatalf("a label removed: %v %v", named, err)
	}

	// a label another namespace is recording, not yet committed
	recorded := freshNonce(t)
	holder = pgHoldOpen(t, c.db, row, "INSERT 0 1", `INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, $2, $2)`, row, recorded)
	withinTheProbesBound(t, c.kind, "a label being recorded", func() {
		if named, err := labels.nonceLabelled(recorded); err != nil || named {
			t.Fatalf("a label being recorded: %v %v", named, err)
		}
	})
	if err := holder.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	if named, err := labels.nonceLabelled(recorded); err != nil || !named {
		t.Fatalf("a label recorded: %v %v", named, err)
	}

	// no probe kept a row, in the caller's scope or in none
	a, err := c.kind.inScope("scope-a")
	if err != nil {
		t.Fatal(err)
	}
	if names, err := a.receipts().listSeries(); err != nil || len(names) != 0 {
		t.Fatalf("the series of scope-a after the probes: %v %v", names, err)
	}
	if got := pgLabelRowsIn(t, c.db, pgNoScope); len(got) != 0 {
		t.Fatalf("the labels of no scope after the probes: %v", got)
	}
}
