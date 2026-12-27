package main

// The PostgreSQL storage kind (docs/adr/0031-a-second-storage-kind-on-postgresql.md,
// docs/postgresql-store.md): the store contract's spaces (store_contract.go)
// kept in tables of the schema `gateway` that its migration makes
// (store_pg/migrations), reached through the client in pgwire.go.
//
// Every operation is one transaction. It sets, for that transaction alone,
// the scope its view of the kind is of (gateway.scope, in the form its rows
// hold it: pgRowScope), the search path, a statement timeout, synchronous
// commit and the messages the server sends the client, so nothing a
// session, a role or a database set before decides what a transaction
// sees, how long it waits, whether its commit is durable or whether a
// warning at the commit is heard (pgCommitNoticed). Row-level security
// keys on the scope setting; the kind also names its scope in every
// statement, so a policy and a filter both hold a transaction to it.
//
// The kind reads no clock of the database: a lease expires by the clock
// the kind is given (store_leases.go), and receipt times are the gateway's.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var _ storeKind = (*pgKind)(nil)

const (
	// pgDefaultConnections bounds the connections a kind holds open at once,
	// unless its configuration says otherwise; pgMaxConnections bounds what
	// a configuration may say.
	pgDefaultConnections = 4
	pgMaxConnections     = 64
	// pgDefaultOperation bounds one operation: waiting for a connection,
	// the transaction's statements and its commit.
	pgDefaultOperation = 30 * time.Second
	// pgLogAppendLock is the transaction advisory lock an append holds
	// to its commit: one append at a time takes the log's end.
	pgLogAppendLock = 0x6761746577617972 // "gatewayr" in ASCII, a constant of this schema
	// pgMinServerVersion is PostgreSQL 16, the major version tested.
	pgMinServerVersion = 160000
	// pgTransactionTimeoutVersion is PostgreSQL 17, the first to bound a
	// whole transaction (transaction_timeout).
	pgTransactionTimeoutVersion = 170000
	// pgIdleInTransaction is how long the server lets a session of the
	// kind sit idle within a transaction before it ends the session, and
	// with it the transaction and every lock it holds: a client that
	// stopped -- paused, partitioned, crashed -- holds nothing longer. The
	// connection's start sets it for the session and every transaction
	// sets it again (pgKind.idle); the client's own work between two
	// statements of one transaction is far shorter.
	pgIdleInTransaction = 10 * time.Second
)

// pgOptions is how a kind is opened.
type pgOptions struct {
	dsn         pgDSN
	connections int
	operation   time.Duration
	clock       func() time.Time
}

// pgPool holds a bounded number of connections, each used by one operation
// at a time. A connection that failed, or that is not idle when its
// operation ends, is closed and never handed out again.
type pgPool struct {
	dsn   pgDSN
	slots chan struct{}
	// now is the clock the idle bound is read by (the kind's); time.Now
	// where a test opens a pool without one
	now  func() time.Time
	mu   sync.Mutex
	idle []*pgConn
	done bool
	// recorded is the scope identifiers the kind over this pool has
	// recorded in gateway.scope_identifiers, shared by its every view
	// (pgKind.recordScopeRows)
	recorded pgRecorded
	// times are the pool's gauges and its transactions' durations
	// (acquisition_times.go, #769)
	times pgPoolTimes
}

// pgRecorded is the scope identifiers, as the scoped tables' rows hold them
// (pgRowScope), that a kind recorded in gateway.scope_identifiers, each
// once its transaction committed. A view inScope makes writes only once its
// identifier is among them (#447).
//
// removed is the identifiers a write found removed from the store while
// this kind served them (faultScopeRemoved, ADR-0095 §6): each is taken out
// of rows at once and never added again, so no view of it writes again
// until the process restarts, and onRemoved, where the service set it, is
// called once for each, outside the lock.
type pgRecorded struct {
	mu        sync.Mutex
	rows      map[string]bool
	removed   map[string]bool
	onRemoved func(row string)
}

func (r *pgRecorded) add(rows []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.rows == nil {
		r.rows = map[string]bool{}
	}
	for _, row := range rows {
		if !r.removed[row] {
			r.rows[row] = true
		}
	}
}

// removedFromStore takes row out of the recorded identifiers for the
// process's life and tells onRemoved, the first time alone.
func (r *pgRecorded) removedFromStore(row string) {
	r.mu.Lock()
	first := !r.removed[row]
	if r.removed == nil {
		r.removed = map[string]bool{}
	}
	r.removed[row] = true
	delete(r.rows, row)
	told := r.onRemoved
	r.mu.Unlock()
	if first && told != nil {
		told(row)
	}
}

// wasRemoved is whether a write found row removed from the store
// (removedFromStore).
func (r *pgRecorded) wasRemoved(row string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.removed[row]
}

// onScopeRemoved sets what the kind calls, once for each scope identifier,
// when a write finds it removed from the store (pgRecorded.removedFromStore):
// the scope identifier, not its row's form.
func (k *pgKind) onScopeRemoved(fn func(scope string)) {
	k.pool.recorded.mu.Lock()
	defer k.pool.recorded.mu.Unlock()
	k.pool.recorded.onRemoved = func(row string) { fn(strings.TrimPrefix(row, pgScopePrefix)) }
}

func (r *pgRecorded) holds(row string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rows[row]
}

func newPgPool(dsn pgDSN, size int) *pgPool {
	return &pgPool{dsn: dsn, slots: make(chan struct{}, size)}
}

var errPgClosed = &pgTransportError{"the store is closed"}

// pgIdleBound is how long a connection may sit idle in the pool before it
// is closed instead of handed out. A proxy, an address translation or a
// firewall between the gateway and the database may end a connection that
// carried nothing for about a minute without either end being told, and the
// keepalive (pgKeepAlive) only finds that out when something is sent; a
// connection that is not handed out after this long is not asked to carry a
// transaction it may not be there to carry. It is also what covers a
// connection dropped silently, where nothing answers and nothing resets:
// that connection holds its BEGIN until the operation's deadline, and the
// retry of transact is then skipped, since none of the deadline is left.
const pgIdleBound = 60 * time.Second

func (p *pgPool) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// acquire hands out a connection by deadline: an idle one that has not sat
// idle past pgIdleBound, marked idleHanded, or a fresh one. A connection
// past the bound is closed here, and so is every one idle longer than it,
// since the idle list is in the order of release.
func (p *pgPool) acquire(deadline time.Time) (*pgConn, error) {
	return p.acquireWithin(deadline, deadline, nil)
}

// acquireWithin is acquire whose wait for a free slot ends at slotBy, at or
// before deadline, with passed, where it is not nil, in place of the
// deadline's failure; a fresh connection is still opened by deadline.
func (p *pgPool) acquireWithin(slotBy, deadline time.Time, passed error) (*pgConn, error) {
	wait := time.NewTimer(time.Until(slotBy))
	defer wait.Stop()
	select {
	case p.slots <- struct{}{}:
	case <-wait.C:
		if passed != nil {
			p.times.waitRefusals.Add(1)
			return nil, passed
		}
		return nil, &pgTransportError{"no connection to the database came free before the operation's deadline"}
	}
	p.mu.Lock()
	if p.done {
		p.mu.Unlock()
		<-p.slots
		return nil, errPgClosed
	}
	var stale []*pgConn
	var handed *pgConn
	now := p.clock()
	for n := len(p.idle); n > 0 && handed == nil; n = len(p.idle) {
		c := p.idle[n-1]
		p.idle = p.idle[:n-1]
		if now.Sub(c.idleSince) > pgIdleBound {
			// everything below it was released before it
			stale = append(append(stale, c), p.idle...)
			p.idle = nil
			break
		}
		c.idleHanded = true
		handed = c
	}
	p.mu.Unlock()
	for _, c := range stale {
		c.close()
	}
	if handed != nil {
		return handed, nil
	}
	c, err := pgConnect(p.dsn, deadline)
	if err != nil {
		<-p.slots
		return nil, err
	}
	return c, nil
}

// replace closes c, a connection acquire handed out, and puts a fresh one
// in its place by deadline, keeping the slot c held. On a failure the slot
// is given back and no connection is returned.
func (p *pgPool) replace(c *pgConn, deadline time.Time) (*pgConn, error) {
	c.close()
	fresh, err := pgConnect(p.dsn, deadline)
	if err != nil {
		<-p.slots
		return nil, err
	}
	return fresh, nil
}

func (p *pgPool) release(c *pgConn) {
	defer func() { <-p.slots }()
	if c.broken || c.status != 'I' {
		c.close()
		return
	}
	p.mu.Lock()
	if p.done {
		p.mu.Unlock()
		c.close()
		return
	}
	c.idleSince, c.idleHanded = p.clock(), false
	p.idle = append(p.idle, c)
	p.mu.Unlock()
}

// dropIdle closes the idle connections, so the next operations open fresh
// ones: after a start's wait for the lease, during which the server may
// have ended a connection that sat idle (handover.go).
func (p *pgPool) dropIdle() {
	p.mu.Lock()
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, c := range idle {
		c.close()
	}
}

func (p *pgPool) close() {
	p.mu.Lock()
	p.done = true
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, c := range idle {
		c.close()
	}
}

// pgKind is the kind, seen as one scope identifier sees it, or as no scope
// does: every row it writes carries that scope, and it reads no other.
// Views of one kind share its connections.
type pgKind struct {
	pool *pgPool
	// handOver is storage.handOver (ADR-0084, decision 3): a session whose
	// holder's row is live and marked as stopping is answered
	// seriesHandingOver rather than seriesHeldElsewhere
	handOver bool
	// takeUpLeftOpen is storage.handOver at engine version 69 or later
	// (ADR-0088): a session left open by an ended instance is taken up from
	// its verified chain (takeup_left_open.go), every chained write holds
	// the series' latest turn to this instance (pgSeriesTurnHeld), and a
	// take-up's claim holds the ended holder's row again (claimTakeUp)
	takeUpLeftOpen bool
	// takeups is what stops this instance's take-ups until it stops
	// (takeup.go): one for the kind and every view of it, which the
	// lease's renewal and the registry's reading stop alike
	takeups *takeupGuard
	// wentBack is set, for the kind and every view of it, once a renewal of
	// the start lease found the database went back (pgStartLease.renew):
	// from then no receipt is written (createIndexed), and the instance
	// stops as a lost lease stops it
	wentBack *atomic.Bool
	// row is the view's scope as its rows hold it and as its transactions
	// set it (pgRowScope)
	row       string
	operation time.Duration
	clock     func() time.Time
	// idle is the transaction's idle_in_transaction_session_timeout,
	// pgIdleInTransaction unless a test shortens it; the start lease's
	// fence leaves a write this much and a second more (fenceMargin).
	idle time.Duration
	// fence is the start lease's holder once this instance holds it
	// (store_pg_lease.go): every write transaction holds the lease last,
	// just before its commit. "" for a kind that holds none, as an export
	// or a test opens it.
	fence string
	// instance is what this instance's row of the start lease records of
	// it, set before the lease is taken (startOnKind); schema is the schema
	// version the kind was held to at its open, which the take reads again.
	instance pgInstance
	schema   int
	// heldToRecord is set on a view inScope makes: its writes are refused
	// until its scope identifier is among those the kind recorded
	// (pgPool.recorded), so no path writes a scope's records that the export
	// and the questions across scopes would not read (#447); a view ofRow
	// makes (a shared limit's rates, which no export reads) is not held
	heldToRecord bool
	// times, on a view timedBy or admissionTimedBy makes, is the part of an
	// acquisition each of the view's transactions adds its durations to
	// (#769, #774); nil adds none
	times *txTimes
	// connectionWait, on a view waitingAtMost makes, is the longest each
	// of the view's transactions waits for a pooled connection before it
	// fails with errConnectionWaitPassed (admission_wait.go); zero waits
	// until the operation's deadline
	connectionWait time.Duration
	// connectionBy, on a view waitingUntil makes, is when each of the
	// view's transactions' wait for a pooled connection ends, failing with
	// errConnectionWaitPassed, where it ends before the other bounds; zero
	// sets none
	connectionBy time.Time
	// endsBy, on a view endingBy makes, is when each of the view's
	// transactions ends, where it ends before the operation's deadline:
	// the connection's deadline is set there; zero sets none
	endsBy time.Time
}

// timedBy is the view that adds each of its transactions' wait for a
// connection and time in statements to t: an acquisition's receipt step
// writes through it (store.timedBy). It is the view in every other way.
func (k *pgKind) timedBy(t *acquisitionTimes) *pgKind {
	view := *k
	view.times = t.receiptTxs()
	return &view
}

// admissionTimedBy is the view that adds them to t's reads before the
// source instead: the label's lookup, the registry read, the session's
// first claim (#774).
func (k *pgKind) admissionTimedBy(t *acquisitionTimes) *pgKind {
	view := *k
	view.times = t.admissionTxs()
	return &view
}

func (b pgBlobs) timedBy(t *acquisitionTimes) blobSpace      { return pgBlobs{b.k.timedBy(t)} }
func (x pgIndexed) timedBy(t *acquisitionTimes) indexedSpace { return pgIndexed{x.k.timedBy(t)} }

// pgRowScope is a scope as the rows of the scoped tables hold it, and as a
// transaction sets gateway.scope: 'none' for no scope, and 'scope:' and the
// identifier for one. Neither is empty, and no form is another's, so a
// transaction that set no scope -- the setting reads as NULL, or as the
// empty string once an earlier transaction on its connection set it --
// matches no row of no scope or of any (store_pg/migrations/0001).
func pgRowScope(scope string) string {
	if scope == "" {
		return pgNoScope
	}
	return pgScopePrefix + scope
}

const (
	pgNoScope     = "none"
	pgScopePrefix = "scope:"
)

// openPgKind opens the kind and holds the database to the conditions the
// kind is run under (pgHoldsItsConditions), refusing to open otherwise.
func openPgKind(o pgOptions) (*pgKind, error) {
	if o.connections == 0 {
		o.connections = pgDefaultConnections
	}
	if o.connections < 1 || o.connections > pgMaxConnections {
		return nil, fmt.Errorf("store: a PostgreSQL store holds 1 to %d connections", pgMaxConnections)
	}
	if o.operation == 0 {
		o.operation = pgDefaultOperation
	}
	if o.operation < time.Second || o.operation > 10*time.Minute {
		return nil, errors.New("store: a PostgreSQL operation's deadline is 1 second to 10 minutes")
	}
	if o.clock == nil {
		o.clock = time.Now
	}
	pool := newPgPool(o.dsn, o.connections)
	pool.now = o.clock
	k := &pgKind{pool: pool, row: pgNoScope, operation: o.operation, clock: o.clock, idle: pgIdleInTransaction, takeups: &takeupGuard{}, wentBack: &atomic.Bool{}}
	if err := k.holdsItsConditions(pgShippedMigrations()); err != nil {
		k.close()
		return nil, err
	}
	return k, nil
}

// inScope is the view of the kind a scope identifier has: it writes rows of
// that scope and reads only those. It reads from the start, and writes only
// once the kind has recorded the identifier in gateway.scope_identifiers
// (scopeViews, recordScopes), whether the record was made before the view or
// after it: a write before then is refused before its transaction begins
// (errScopeNotRecorded). So the gateway writes no row of a scope identifier
// that the export, the start's question and an acquisition's would not read
// (ADR-0033, decision 2; #447).
func (k *pgKind) inScope(scope string) (*pgKind, error) {
	if !isScopeIdentifier(scope) {
		return nil, errors.New("store: a PostgreSQL store's scope is a scope identifier: " + scopeForm)
	}
	view := *k
	view.row = pgRowScope(scope)
	view.heldToRecord = true
	return &view, nil
}

// errScopeNotRecorded refuses a write through a view of a scope identifier
// the kind has not recorded (inScope).
var errScopeNotRecorded = errors.New("store: a view of a scope identifier writes only once the gateway has recorded the identifier; nothing is written")

func (k *pgKind) close() { k.pool.close() }

// pgTx is one transaction's statements.
type pgTx struct{ c *pgConn }

func (t pgTx) exec(query string, args ...any) (pgRows, error) { return t.c.exec(query, args...) }

// pgMode is a transaction's isolation level and access mode. Only these two
// levels are named, and only from here.
type pgMode struct {
	repeatable bool
	write      bool
}

var (
	pgRead           = pgMode{}
	pgReadSnapshot   = pgMode{repeatable: true}
	pgWriteCommitted = pgMode{write: true}
)

func (m pgMode) begin() string {
	level := "READ COMMITTED"
	if m.repeatable {
		level = "REPEATABLE READ"
	}
	access := "READ ONLY"
	if m.write {
		access = "READ WRITE"
	}
	return "BEGIN ISOLATION LEVEL " + level + " " + access
}

// pgCommitUnknown marks a failure after the commit was sent and before its
// answer came, or a commit the server answered with a notice
// (pgCommitNoticed): the transaction may have been made durable or not.
type pgCommitUnknown struct{ error }

func (e pgCommitUnknown) Unwrap() error { return e.error }

// transact runs fn in one transaction of mode, with this view's scope set
// for that transaction alone, and commits it. A failure fn returns rolls it
// back; a commit the server answered other than COMMIT is a failure; a
// commit whose answer never came, or came with a notice, is
// pgCommitUnknown. Its deadline, for the wait for a connection and for
// every statement and the commit, is the operation's bound from its
// asking, or a view's endsBy where that comes first (endingBy).
//
// A connection the pool handed out from its idle list may have been ended
// by the server or by something between, with nothing to tell the client
// until it sends. Where the transaction's first statement, its BEGIN, fails
// as the connection's failure on such a connection, nothing was begun and
// nothing of fn was sent, so the transaction is tried once more on a
// connection opened for it, within the same deadline. Nothing else is tried
// again: not a failure of any later statement, not a commit, not a
// connection the pool opened for this operation.
//
// The wait for the connection and the time from holding it to the end of
// the commit are added to the pool's durations and, on a view timedBy
// made, to its acquisition's (#769), each by the process's monotonic clock.
func (k *pgKind) transact(mode pgMode, fn func(pgTx) error) error {
	// a write of a scope a write found removed is refused before a
	// connection is taken, so it sends nothing (ADR-0095 §6)
	if mode.write && k.heldToRecord && k.pool.recorded.wasRemoved(k.row) {
		return pgScopeRemoved("begin")
	}
	asked := time.Now()
	deadline := asked.Add(k.operation)
	if !k.endsBy.IsZero() && k.endsBy.Before(deadline) {
		deadline = k.endsBy
	}
	slotBy, passed := deadline, error(nil)
	if k.connectionWait > 0 && asked.Add(k.connectionWait).Before(deadline) {
		slotBy, passed = asked.Add(k.connectionWait), errConnectionWaitPassed
	}
	if !k.connectionBy.IsZero() && k.connectionBy.Before(slotBy) {
		slotBy, passed = k.connectionBy, errConnectionWaitPassed
	}
	c, err := func() (*pgConn, error) {
		// deferred, so no way out of the wait leaves the gauge above zero
		k.pool.times.waiting.Add(1)
		defer k.pool.times.waiting.Add(-1)
		return k.pool.acquireWithin(slotBy, deadline, passed)
	}()
	held := time.Now()
	waited := held.Sub(asked)
	k.pool.times.connectionWait.observe(waited)
	k.pool.times.longest.raise(waited.Microseconds())
	if err != nil {
		k.times.add(waited, 0)
		return err
	}
	defer func() {
		ran := time.Since(held)
		k.pool.times.statements.observe(ran)
		k.times.add(waited, ran)
		if c != nil {
			k.pool.release(c)
		}
	}()
	err = k.begin(c, deadline, mode)
	if err != nil && c.idleHanded && isTransportFailure(err) && time.Now().Before(deadline) {
		var fresh *pgConn
		if fresh, err = k.pool.replace(c, deadline); err != nil {
			c = nil
			return err
		}
		c = fresh
		err = k.begin(c, deadline, mode)
	}
	if err != nil {
		return err
	}
	return k.runBegun(c, mode, fn)
}

// isTransportFailure is whether err is a failure of the connection itself
// (pgTransportError).
func isTransportFailure(err error) bool {
	var transport *pgTransportError
	return errors.As(err, &transport)
}

// pgSettings are every transaction's settings: its scope, its search path,
// its bounds, its synchronous commit and the least severity the server
// tells the client of (pgClientMinMessages, which the session's start sets
// too), so a warning at the commit reaches it. $1 is the scope; $2 the
// operation's bound in milliseconds, for a statement and a lock wait (and,
// from PostgreSQL 17, the whole transaction); $3 the idle bound in
// milliseconds. What a role, a database or the server sets decides none of
// them for the transaction. IntervalStyle and quote_all_identifiers are
// pinned because the start compares the schema's definitions as the server
// prints them (pgDefinitions), and they change that text: the interval in
// start_lease_check, and the quoting of every name. No carried definition
// holds a date, a time or a floating-point literal, so DateStyle and
// extra_float_digits change none of them.
const (
	pgSettings = `SELECT pg_catalog.set_config('gateway.scope', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('IntervalStyle', 'postgres', true),
		pg_catalog.set_config('quote_all_identifiers', 'off', true),
		pg_catalog.set_config('statement_timeout', $2, true),
		pg_catalog.set_config('lock_timeout', $2, true),
		pg_catalog.set_config('idle_in_transaction_session_timeout', $3, true),
		pg_catalog.set_config('synchronous_commit', 'on', true),
		pg_catalog.set_config('client_min_messages', '` + pgClientMinMessages + `', true)`
	pgSettingsFrom17 = pgSettings + `,
		pg_catalog.set_config('transaction_timeout', $2, true)`
)

// pgServerFrom is whether c's server is version at least, by the number
// the server answers on c (pgConn.serverVersion).
func pgServerFrom(c *pgConn, version int) (bool, error) {
	n, err := c.serverVersion()
	if err != nil {
		return false, err
	}
	return n >= version, nil
}

// serverVersion is the server's server_version_num as it answers it to a
// query on c, read once and kept on the connection. The checks that depend
// on the version (MAINTAIN, transaction_timeout) use it, never the
// parameters the server reports at the login, which the client takes as
// they come, before the login exchange has ended (#440). The start holds
// the two to agree (pgServerHolds).
func (c *pgConn) serverVersion() (int, error) {
	if c.version > 0 {
		return c.version, nil
	}
	rows, err := c.exec(`SELECT pg_catalog.current_setting('server_version_num')`)
	if err != nil {
		return 0, err
	}
	n := 0
	if len(rows.rows) == 1 && len(rows.rows[0]) == 1 {
		n, err = strconv.Atoi(string(rows.rows[0][0]))
	}
	if err != nil || n <= 0 {
		return 0, errors.New("store: the server's version did not read")
	}
	c.version = n
	return n, nil
}

// pgServerVersion is the server's version as server_version_num writes it
// (170012 for 17.12), read from what the login's parameters report: the
// version the start holds the queried number to (pgServerHolds). A server
// reports server_version, not server_version_num, at the login, so the
// number is read from its leading major and minor: "17.12", "16.15
// (Debian 16.15-1)", "18beta1".
func pgServerVersion(params map[string]string) (int, bool) {
	if n, err := strconv.Atoi(params["server_version_num"]); err == nil {
		return n, true
	}
	text := params["server_version"]
	var parts [2]int
	part, digits := 0, 0
	for i := 0; i < len(text) && part < len(parts); i++ {
		switch b := text[i]; {
		case b >= '0' && b <= '9' && digits < 4:
			parts[part] = parts[part]*10 + int(b-'0')
			digits++
		case b == '.' && digits > 0:
			part, digits = part+1, 0
		default:
			if part == 0 && digits == 0 {
				return 0, false
			}
			part = len(parts)
		}
	}
	if parts[0] < 10 {
		// before PostgreSQL 10 the number is major, minor and patch
		return 0, false
	}
	return parts[0]*10000 + parts[1], true
}

// settings sets this view's settings for the transaction c has begun. A
// view of a scope identifier tries the scope's advisory key, shared, in the
// same statement (pgScopeTry, ADR-0095 §2), so no round trip is added: a try
// refused, while gateway store remove-scope holds the key, is
// faultScopeRemoving, and the caller rolls the transaction back at once.
func (k *pgKind) settings(c *pgConn) error {
	query := pgSettings
	from17, err := pgServerFrom(c, pgTransactionTimeoutVersion)
	if err != nil {
		return err
	}
	if from17 {
		query = pgSettingsFrom17
	}
	args := []any{k.row, strconv.FormatInt(k.operation.Milliseconds(), 10), strconv.FormatInt(k.idle.Milliseconds(), 10)}
	tried := k.row != pgNoScope
	if tried {
		query += pgScopeTry
		args = append(args, pgScopeKeyClass, pgScopeKey(k.row))
	}
	rows, err := c.exec(query, args...)
	if err != nil || !tried {
		return err
	}
	if len(rows.rows) != 1 || len(rows.rows[0]) == 0 {
		return errors.New("store: the transaction's settings did not read")
	}
	if held, ok := pgBool(rows.rows[0][len(rows.rows[0])-1]); !ok || !held {
		return pgScopeRemoving("begin")
	}
	return nil
}

// transactOn is transact on c, a connection the caller holds, by deadline,
// and never tried again on another: a caller's own connection is its own
// (a held lock, a long cursor, a rate's connection), and what it did before
// is not this function's to repeat. A write transaction of a kind that holds
// the start lease holds the lease last, after fn's statements and just
// before the commit (holdFence).
func (k *pgKind) transactOn(c *pgConn, deadline time.Time, mode pgMode, fn func(pgTx) error) error {
	if err := k.begin(c, deadline, mode); err != nil {
		return err
	}
	return k.runBegun(c, mode, fn)
}

// begin sets c's deadline and sends the transaction's BEGIN, its first
// statement. A failure of either marks c broken; nothing else has been sent
// on c for the transaction when it fails.
func (k *pgKind) begin(c *pgConn, deadline time.Time, mode pgMode) error {
	if mode.write && k.heldToRecord && !k.pool.recorded.holds(k.row) {
		// a scope a write found removed is refused here, with no round
		// trip, by the fault that found it (ADR-0095 §6)
		if k.pool.recorded.wasRemoved(k.row) {
			return pgScopeRemoved("begin")
		}
		return errScopeNotRecorded
	}
	if err := c.conn.SetDeadline(deadline); err != nil {
		c.broken = true
		return pgTransport(err)
	}
	if _, err := c.exec(mode.begin()); err != nil {
		c.broken = true
		return err
	}
	return nil
}

// runBegun is the rest of transactOn, on a connection that has begun.
func (k *pgKind) runBegun(c *pgConn, mode pgMode, fn func(pgTx) error) error {
	defer func() {
		if !c.broken {
			if c.conn.SetDeadline(time.Time{}) != nil {
				c.broken = true
			}
		}
	}()
	if err := k.settings(c); err != nil {
		k.rollback(c)
		return err
	}
	if err := fn(pgTx{c}); err != nil {
		k.rollback(c)
		return k.scopeRefusal(c, err)
	}
	if mode.write {
		if err := k.holdFence(pgTx{c}); err != nil {
			k.rollback(c)
			return err
		}
	}
	done, err := c.exec(pgCommit)
	if err != nil {
		// a connection lost at the commit, or a commit answered with a
		// notice (pgCommitNoticed), which unwraps to the same
		var transport *pgTransportError
		if errors.As(err, &transport) {
			return pgCommitUnknown{err}
		}
		k.rollback(c)
		return err
	}
	if done.tag != "COMMIT" {
		// the server answers ROLLBACK to a COMMIT of a transaction that failed
		return &pgTransportError{"the database rolled the transaction back"}
	}
	return nil
}

func (k *pgKind) rollback(c *pgConn) {
	if c.broken {
		return
	}
	if _, err := c.exec("ROLLBACK"); err != nil || c.status != 'I' {
		c.broken = true
	}
}

// pgFailure is a failure of a kind's operation, as a fault: one the kind
// raised itself (a refusal, an absence) as it is; a write that failed
// otherwise is a durability fault, a read an unreadable one.
func pgFailure(op string, write bool, err error) error {
	if faultOf(err) != "" {
		return err
	}
	if write {
		return storeFailure(faultDurability, op, err)
	}
	return storeFailure(faultUnreadable, op, err)
}

func pgRefused(op, what string) error {
	return storeFailure(faultRefused, op, errors.New("store: "+what))
}

func pgAbsent(op string) error { return storeFailure(faultAbsent, op, nil) }

// pgNames reads a statement's first column as names, sorted as the
// contract sorts them (byte order, which COLLATE "C" gives as well).
func pgNames(rows pgRows) []string {
	names := make([]string, 0, len(rows.rows))
	for _, row := range rows.rows {
		names = append(names, string(row[0]))
	}
	sort.Strings(names)
	return names
}

// --- blobs -----------------------------------------------------------------

type pgBlobs struct{ k *pgKind }

func (b pgBlobs) putBlob(data []byte) (string, error) {
	if len(data) > pgMaxValue {
		return "", pgRefused("put-blob", fmt.Sprintf("a blob of %d bytes is past the kind's bound of %d", len(data), pgMaxValue))
	}
	sum := sha256.Sum256(data)
	name := "sha256:" + hex.EncodeToString(sum[:])
	err := b.k.transact(pgWriteCommitted, func(tx pgTx) error {
		_, err := tx.exec(`INSERT INTO gateway.blobs (scope, name, data) VALUES ($1, $2, $3)
			ON CONFLICT (scope, name) DO NOTHING`, b.k.row, name, data)
		return err
	})
	if err != nil {
		return "", pgFailure("put-blob", true, err)
	}
	return name, nil
}

// pinRetries is how many times a capture's pinning runs again where a
// blob it pins was removed between its put and its pin, by gateway store
// retain judging it in the last moments of its run: the next run puts it
// again (ADR-0072 §2).
const pinRetries = 2

// putPinned puts the blobs and inserts their gateway.capture_pins rows in
// one transaction, each ON CONFLICT DO NOTHING, in the blobs' name order;
// each pin's foreign key holds its blob to the commit (capturePinner).
func (b pgBlobs) putPinned(blobs ...[]byte) ([]string, error) {
	names := make([]string, len(blobs))
	byName := map[string][]byte{}
	for i, data := range blobs {
		if len(data) > pgMaxValue {
			return nil, pgRefused("put-blob", fmt.Sprintf("a blob of %d bytes is past the kind's bound of %d", len(data), pgMaxValue))
		}
		sum := sha256.Sum256(data)
		names[i] = "sha256:" + hex.EncodeToString(sum[:])
		byName[names[i]] = data
	}
	sorted := slices.Sorted(maps.Keys(byName))
	var err error
	for range pinRetries + 1 {
		err = b.k.transact(pgWriteCommitted, func(tx pgTx) error {
			for _, name := range sorted {
				if _, err := tx.exec(`INSERT INTO gateway.blobs (scope, name, data) VALUES ($1, $2, $3)
					ON CONFLICT (scope, name) DO NOTHING`, b.k.row, name, byName[name]); err != nil {
					return err
				}
			}
			return pgInsertPins(tx, b.k.row, sorted)
		})
		if pgCode(err) != pgForeignKeyViolation || pgConstraint(err) != "capture_pins_scope_blob_fkey" {
			break
		}
	}
	if err != nil {
		return nil, pgFailure("put-pinned", true, err)
	}
	return names, nil
}

// pin inserts the gateway.capture_pins rows of blobs that are there, in
// one transaction; one that is not there is faultAbsent, and pins nothing.
func (b pgBlobs) pin(names ...string) error {
	for _, name := range names {
		if _, ok := blobHex(name); !ok {
			return pgRefused("pin", "not a blob's name")
		}
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	err := b.k.transact(pgWriteCommitted, func(tx pgTx) error {
		return pgInsertPins(tx, b.k.row, sorted)
	})
	switch {
	case pgCode(err) == pgForeignKeyViolation && pgConstraint(err) == "capture_pins_scope_blob_fkey":
		return pgAbsent("pin")
	case err != nil:
		return pgFailure("pin", true, err)
	}
	return nil
}

// pgInsertPins inserts a pin row for each name, in the order given.
func pgInsertPins(tx pgTx, row string, names []string) error {
	for _, name := range names {
		if _, err := tx.exec(`INSERT INTO gateway.capture_pins (scope, blob) VALUES ($1, $2)
			ON CONFLICT (scope, blob) DO NOTHING`, row, name); err != nil {
			return err
		}
	}
	return nil
}

func (b pgBlobs) getBlob(name string) ([]byte, error) {
	if _, ok := blobHex(name); !ok {
		return nil, pgRefused("get-blob", "not a blob's name")
	}
	var data []byte
	found := false
	err := b.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT data FROM gateway.blobs WHERE scope = $1 AND name = $2`, b.k.row, name)
		if err == nil && len(rows.rows) == 1 {
			data, found = rows.rows[0][0], true
		}
		return err
	})
	if err != nil {
		return nil, pgFailure("get-blob", false, err)
	}
	if !found {
		return nil, pgAbsent("get-blob")
	}
	return data, nil
}

// getBlobAtMost is getBlob of a blob of at most limit bytes
// (boundedBlobSpace): the length is compared in the query, and the bytes of
// a blob past limit are not selected.
func (b pgBlobs) getBlobAtMost(name string, limit int) ([]byte, bool, error) {
	if _, ok := blobHex(name); !ok {
		return nil, false, pgRefused("get-blob", "not a blob's name")
	}
	if limit < 0 || limit > pgMaxValue {
		return nil, false, pgRefused("get-blob", fmt.Sprintf("a bound of %d bytes is not within the kind's bound of %d", limit, pgMaxValue))
	}
	var data []byte
	found, within := false, false
	err := b.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT octet_length(data) <= $3,
			CASE WHEN octet_length(data) <= $3 THEN data ELSE ''::bytea END
			FROM gateway.blobs WHERE scope = $1 AND name = $2`, b.k.row, name, limit)
		if err == nil && len(rows.rows) == 1 {
			found = true
			within = len(rows.rows[0][0]) == 1 && rows.rows[0][0][0] == 1
			if within {
				data = rows.rows[0][1]
			}
		}
		return err
	})
	if err != nil {
		return nil, false, pgFailure("get-blob", false, err)
	}
	if !found {
		return nil, false, pgAbsent("get-blob")
	}
	return data, within, nil
}

func (b pgBlobs) listBlobs() ([]string, error) {
	var names []string
	err := b.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT name FROM gateway.blobs WHERE scope = $1 ORDER BY name`, b.k.row)
		names = pgNames(rows)
		return err
	})
	if err != nil {
		return nil, pgFailure("list-blobs", false, err)
	}
	return names, nil
}

// --- indexed entries -------------------------------------------------------

type pgIndexed struct{ k *pgKind }

// databaseWentBack is whether a renewal of the start lease found the
// database went back (wentBack, wentBackFinder).
func (k *pgKind) databaseWentBack() bool {
	return k.wentBack != nil && k.wentBack.Load()
}

func (x pgIndexed) makeSeries(series string) (bool, error) {
	if !validStoreName(series) {
		return false, pgRefused("make-series", "not a series' name")
	}
	// once the database was found gone back no session is begun: a series
	// made here would be left empty, its first receipt refused (#740)
	if x.k.databaseWentBack() {
		return false, storeFailure(faultNotFollowing, "make-series", fmt.Errorf("store: the series %s is not made: the database was found gone back", series))
	}
	made := false
	err := x.k.transact(pgWriteCommitted, func(tx pgTx) error {
		// a series of any scope holds its name: a session's name is one
		// across scopes, and one another scope made is never this call's.
		// It records the instance that made it, where the kind holds the
		// start lease (store_pg_instances.go).
		rows, err := tx.exec(`INSERT INTO gateway.series (scope, name, holder) VALUES ($1, $2, NULLIF($3, ''))
			ON CONFLICT DO NOTHING RETURNING name`, x.k.row, series, x.k.fence)
		made = err == nil && len(rows.rows) == 1
		return err
	})
	if err != nil {
		return false, pgFailure("make-series", true, err)
	}
	return made, nil
}

// errPgSeriesNotOfScope ends a create's transaction when its series is not
// of the kind's scope, so the citation rows inserted before it go too.
var errPgSeriesNotOfScope = errors.New("store: no series of this name in this scope")

// errPgNotFollowing ends a chained create's transaction when its entry does
// not follow the last one the series holds, or the database was found gone
// back: nothing of the write is kept.
var errPgNotFollowing = errors.New("store: the entry does not follow the last one its series holds")

// errPgNotTurn ends a chained create's transaction, from engine version 69,
// when the series' latest turn is not this instance's: another instance
// took the series up (ADR-0088), or a sealer took its turn. Nothing of the
// write is kept, and it is answered faultNotFollowing, so the writer stops
// the session (gatewayService.writeReceipt).
var errPgNotTurn = errors.New("store: the series' latest turn is not this instance's")

// pgOwnRowHeld holds this instance's own row of the start lease FOR KEY
// SHARE, as its fence does, before a chained create reads the series'
// latest turn (pgSeriesLatestHolder), in a statement of its own: a take-up's
// claim that holds the row FOR UPDATE (claimTakeUp) either waits for this
// write's commit, and then counts its entry, or commits first, and this
// write's next statement, which reads anew, finds its turn.
const pgOwnRowHeld = `SELECT holder FROM gateway.start_lease WHERE holder = $1 FOR KEY SHARE`

// pgSeriesLatestHolder reads, in a transaction of the series' scope ($1),
// the instance that holds the series $2 at its latest turn, as
// pgSeriesHolder reads it.
const pgSeriesLatestHolder = `SELECT h.holder
		FROM gateway.series s CROSS JOIN LATERAL (
			SELECT t.holder, t.turn FROM gateway.series_holders t WHERE t.scope = s.scope AND t.series = s.name
			UNION ALL SELECT s.holder, 0::int8
			ORDER BY 2 DESC LIMIT 1) h
		WHERE s.scope = $1 AND s.name = $2`

// turnFenced is whether a chained write holds the series' latest turn to
// this instance: engine version 69 with storage.handOver, in the
// several-instances mode, once the lease is held.
func (k *pgKind) turnFenced() bool { return k.takeUpLeftOpen && k.claimsSeries() && k.fence != "" }

// pgSeriesTurnHeld is the turn fence of a chained create (ADR-0088): this
// instance's row held, then the series' latest turn read, which must be
// this instance's (a series of no holder is no one's). A row not there is
// left to the fence, which refuses the write, and a series not of the
// view's scope to the insert, which finds it absent.
func (k *pgKind) pgSeriesTurnHeld(tx pgTx, series string) error {
	if _, err := tx.exec(pgOwnRowHeld, k.fence); err != nil {
		return err
	}
	turn, err := tx.exec(pgSeriesLatestHolder, k.row, series)
	if err != nil {
		return err
	}
	if len(turn.rows) == 1 && string(turn.rows[0][0]) != k.fence {
		return errPgNotTurn
	}
	return nil
}

// pgEntryFollowing reads, in a chained create's transaction and after its
// insert, the entry at $3, the index before ("-1" at index 0, which no
// entry is named), and whether an entry is at $4, the index after: two
// point lookups of the entries' primary key (series, name), the scope
// matched as the row-level policy matches it, never a scan of the series
// (entryFollows says what they prove).
const pgEntryFollowing = `SELECT (SELECT p.data FROM gateway.entries p WHERE p.scope = $1 AND p.series = $2 AND p.name = $3),
		EXISTS (SELECT 1 FROM gateway.entries n WHERE n.scope = $1 AND n.series = $2 AND n.name = $4)`

// createIndexed writes the entry and the names it holds in one
// transaction (ADR-0072 §2): a row for each session it cites first, in the
// sessions' name order, then the entry, naming the payload its write
// retained. Each row's foreign key holds what it names (FOR KEY SHARE) to
// the commit, so gateway store retain, which locks a session's row and a
// payload's before it deletes them, either waits for the write or has
// removed what it names -- and then the write is refused and nothing of it
// is kept: faultCitedGone naming the session, or faultPayloadGone, which
// the writer answers by retaining the payload again.
//
// A chained entry, a receipt, is held to follow the last one the series
// holds (#740): after its insert, in the same transaction, the entry at
// index - 1 carries the signature the receipt chains from and none is at
// index + 1 (entryFollows). A database that lost commits it
// acknowledged, at a failover, and an instance that still holds the
// session's count in memory would otherwise write past a gap; the write is
// refused instead, faultNotFollowing, and nothing of it is kept. An entry
// there at the index already is refused by the insert first (faultTaken),
// as before, and one into a series of another scope (faultAbsent).
func (x pgIndexed) createIndexed(series string, index int64, data []byte, held heldNames) error {
	if !validStoreName(series) {
		return pgRefused("create", "not a series' name")
	}
	if len(data) > pgMaxValue {
		return pgRefused("create", fmt.Sprintf("an entry of %d bytes is past the kind's bound of %d", len(data), pgMaxValue))
	}
	if held.payload != "" {
		if _, ok := blobHex(held.payload); !ok {
			return pgRefused("create", "the payload held is not a blob's name")
		}
	}
	cites := append([]string(nil), held.cites...)
	sort.Strings(cites)
	for i, cited := range cites {
		if !validStoreName(cited) {
			return pgRefused("create", "a session cited is not a series' name")
		}
		if i > 0 && cites[i-1] == cited {
			return pgRefused("create", "a session is cited twice")
		}
	}
	name := strconv.FormatInt(index, 10)
	citing := ""
	err := x.k.transact(pgWriteCommitted, func(tx pgTx) error {
		if held.chained && x.k.turnFenced() {
			// from engine version 69 (ADR-0088), first: a series another
			// instance took up, or a sealer took the turn of, is written
			// into by no other, whatever entry the index holds
			if err := x.k.pgSeriesTurnHeld(tx, series); err != nil {
				return err
			}
		}
		for _, cited := range cites {
			citing = cited
			if _, err := tx.exec(`INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, $2, $3, $4)`,
				x.k.row, series, name, cited); err != nil {
				return err
			}
		}
		citing = ""
		rows, err := tx.exec(`INSERT INTO gateway.entries (scope, series, name, data, payload)
			SELECT s.scope, s.name, $3, $4, NULLIF($5, '') FROM gateway.series s WHERE s.scope = $1 AND s.name = $2
			RETURNING name`, x.k.row, series, name, data, held.payload)
		if err != nil {
			return err
		}
		if len(rows.rows) != 1 {
			return errPgSeriesNotOfScope
		}
		if !held.chained {
			return nil
		}
		if x.k.databaseWentBack() {
			return errPgNotFollowing
		}
		following, err := tx.exec(pgEntryFollowing, x.k.row, series, strconv.FormatInt(index-1, 10), strconv.FormatInt(index+1, 10))
		if err != nil {
			return err
		}
		if len(following.rows) != 1 {
			return errors.New("store: the entries around the new one did not read")
		}
		prev := following.rows[0][0]
		next, ok := pgBool(following.rows[0][1])
		if !ok || !entryFollows(index, prev, prev != nil, next, held.head) {
			return errPgNotFollowing
		}
		return nil
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errPgSeriesNotOfScope):
		// no series of this name in this scope: nothing was written
		return pgAbsent("create")
	case errors.Is(err, errPgNotFollowing):
		return storeFailure(faultNotFollowing, "create", fmt.Errorf("store: %s/%s does not follow the last entry the series holds, or the database went back; nothing was written", series, name))
	case errors.Is(err, errPgNotTurn):
		return storeFailure(faultNotFollowing, "create", fmt.Errorf("store: %s/%s is not written: another instance took the series up, or a sealer took its turn; nothing was written", series, name))
	case pgCode(err) == pgUniqueViolation:
		return storeFailure(faultTaken, "create", fmt.Errorf("store: %s/%s is taken", series, name))
	case pgCode(err) == pgForeignKeyViolation && pgConstraint(err) == "entry_citations_cited_fkey" && citing != "":
		return storeFailure(faultCitedGone, "create", fmt.Errorf("the cited session %s was removed while the call ran", citing))
	case pgCode(err) == pgForeignKeyViolation && pgConstraint(err) == "entries_scope_payload_fkey":
		return storeFailure(faultPayloadGone, "create", fmt.Errorf("store: the payload %s was removed while the call ran", held.payload))
	case pgCode(err) == pgForeignKeyViolation:
		return pgAbsent("create")
	default:
		return pgFailure("create", true, err)
	}
}

func (x pgIndexed) listSeries() ([]string, error) {
	var names []string
	err := x.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT name FROM gateway.series WHERE scope = $1 ORDER BY name`, x.k.row)
		names = pgNames(rows)
		return err
	})
	if err != nil {
		return nil, pgFailure("list-series", false, err)
	}
	return names, nil
}

// firstEntries is the first entry of each series of the scope that holds
// one, in one statement: the series in listSeries' order, and of each the
// entry whose name is lowest in byte order, as listEntries sorts them; a
// series of no entry is not among them. The transaction probes by the
// entries' key alone (pgProbeByKey), whatever the table's statistics.
func (x pgIndexed) firstEntries() ([]seriesFirst, error) {
	var firsts []seriesFirst
	err := x.k.transact(pgRead, func(tx pgTx) error {
		if err := pgProbeByKey(tx); err != nil {
			return err
		}
		rows, err := tx.exec(pgFirstEntries, x.k.row)
		if err != nil {
			return err
		}
		for _, row := range rows.rows {
			firsts = append(firsts, seriesFirst{series: string(row[0]), data: row[1]})
		}
		return nil
	})
	if err != nil {
		return nil, pgFailure("first-entries", false, err)
	}
	return firsts, nil
}

func (x pgIndexed) listEntries(series string) ([]string, error) {
	if !validListedSeries(series) {
		return nil, pgRefused("list-entries", "not a series' name")
	}
	var names []string
	there := false
	err := x.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT e.name FROM gateway.series s
			LEFT JOIN gateway.entries e ON e.scope = s.scope AND e.series = s.name
			WHERE s.scope = $1 AND s.name = $2 ORDER BY e.name`, x.k.row, series)
		if err != nil {
			return err
		}
		there = len(rows.rows) > 0
		for _, row := range rows.rows {
			if row[0] != nil {
				names = append(names, string(row[0]))
			}
		}
		sort.Strings(names)
		return nil
	})
	if err != nil {
		return nil, pgFailure("list-entries", false, err)
	}
	if !there {
		return nil, pgAbsent("list-entries")
	}
	return names, nil
}

func (x pgIndexed) getEntry(series, entry string) ([]byte, error) {
	if !validListedSeries(series) {
		return nil, pgRefused("get-entry", "not a series' name")
	}
	if !validListedEntry(entry) {
		return nil, pgRefused("get-entry", "not an entry's name")
	}
	var data []byte
	found := false
	err := x.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`, x.k.row, series, entry)
		if err == nil && len(rows.rows) == 1 {
			data, found = rows.rows[0][0], true
		}
		return err
	})
	if err != nil {
		return nil, pgFailure("get-entry", false, err)
	}
	if !found {
		return nil, pgAbsent("get-entry")
	}
	return data, nil
}

// pgEntriesNamed reads the entries of the series $2 of the row scope $1 named
// in $3, one name a line: one probe of a key for each name. It answers them
// in the names' order (the column's collation is "C", byte order) up to the
// last whose bytes, with those of every one before it, come to $4 at most,
// and the first whatever its size: what is past that is not sent.
const pgEntriesNamed = `SELECT p.name, p.data FROM (
	SELECT e.name, e.data, pg_catalog.row_number() OVER w AS n, pg_catalog.sum(pg_catalog.octet_length(e.data)) OVER w AS running
	FROM gateway.entries e
	WHERE e.scope = $1 AND e.series = $2 AND e.name = ANY (pg_catalog.string_to_array($3, E'\n'))
	WINDOW w AS (ORDER BY e.name)) p
	WHERE p.n = 1 OR p.running <= $4`

// getEntries reads the entries of series named in names, in one transaction
// as getEntry reads one, by name, up to bytes of them (pgEntriesNamed): an
// entry not there, or past the bound, is not in the map, and the first there
// always is, whatever its size. Each name is one getEntry admits and holds no
// line feed (pgPageCarries).
func (x pgIndexed) getEntries(series string, names []string, bytes int64) (map[string][]byte, error) {
	for _, name := range names {
		if !pgPageCarries(series, name) {
			return nil, pgRefused("get-entry", "not an entry's name")
		}
	}
	read := map[string][]byte{}
	err := x.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(pgEntriesNamed, x.k.row, series, strings.Join(names, "\n"), bytes)
		if err != nil {
			return err
		}
		for _, row := range rows.rows {
			if len(row) != 2 || row[0] == nil || row[1] == nil {
				return errors.New("store: the entries' rows did not answer")
			}
			read[string(row[0])] = row[1]
		}
		return nil
	})
	if err != nil {
		return nil, pgFailure("get-entry", false, err)
	}
	return read, nil
}

// --- the log ---------------------------------------------------------------

// pgLogAppendAtEnd appends $2 to the log named $1 at the end it has
// reached, in a transaction that holds the log's append lock
// (pgLogAppendLock): every append of the log -- a record, a judged one, and
// gateway store rotate-key's rotation record -- is this statement.
const pgLogAppendAtEnd = `INSERT INTO gateway.log_records (log, start, data)
	SELECT g.name, COALESCE((SELECT r.stop FROM gateway.log_records r
		WHERE r.log = g.name ORDER BY r.start DESC LIMIT 1), 0), $2
	FROM gateway.logs g WHERE g.name = $1
	RETURNING start`

// pgLog is the log named registry: records of no scope, one chain for every
// scope, appended at the offset the log has reached.
type pgLog struct {
	k    *pgKind
	name string
}

func (l pgLog) appendRecord(data []byte) (int, error) {
	if len(data) > pgMaxValue {
		return 0, &storeError{fault: faultRefused, op: "append", err: fmt.Errorf("store: a record of %d bytes is past the kind's bound of %d", len(data), pgMaxValue)}
	}
	made := false
	err := l.k.transact(pgWriteCommitted, func(tx pgTx) error {
		if len(data) == 0 {
			rows, err := tx.exec(`SELECT 1 FROM gateway.logs WHERE name = $1`, l.name)
			made = err == nil && len(rows.rows) == 1
			return err
		}
		// Appends take the log's end one at a time: the lock is held to the
		// commit, and the statement after it, at READ COMMITTED, reads the
		// end the last append committed. So a record commits only after the
		// one it follows, a reader never sees one past a record not yet
		// committed, and no append loses the end to another and is refused
		// or tried again. From a writer that did not take the lock, the
		// schema (version 4) still refuses a record anywhere but at the
		// log's end: each record starts where another stops, or at 0, and
		// no two start or stop at one offset.
		if _, err := tx.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgLogAppendLock)); err != nil {
			return err
		}
		rows, err := tx.exec(pgLogAppendAtEnd, l.name, data)
		made = err == nil && len(rows.rows) == 1
		return err
	})
	var unknown pgCommitUnknown
	switch {
	case errors.As(err, &unknown):
		// written whole; whether it was made durable is not known
		return len(data), &storeError{fault: faultDurability, op: "append", written: len(data), committing: true, err: err}
	case err != nil:
		return 0, &storeError{fault: faultDurability, op: "append", err: err}
	case !made:
		return 0, &storeError{fault: faultAbsent, op: "append"}
	}
	return len(data), nil
}

// appendJudged appends, as appendRecord does, what build answers for the
// log's bytes as they stand under the append's lock: the lock is taken
// first, and build reads the log, from the cursor it names, in the same
// transaction, at READ COMMITTED, so what build judges is every record
// committed before this append, and none commits after it but this one
// until its commit (judgedAppendLog). A seal's build reads the bytes
// appended since its writer's last reading (registryRead), so the
// transaction stays well within its idle bound, and the lock is held
// briefly, whatever the log's size.
//
// From schema version 22 the append first reads, under the lock, the row of
// each session its line names (pgJudgedRow, ADR-0095 §5): a line of a
// session gateway store remove-scope took, or is taking, is refused, and
// nothing is appended.
func (l pgLog) appendJudged(sessions []judgedSession, build func(read func(from int64) ([]byte, error)) ([]byte, error)) (int, error) {
	var refused error
	var data []byte
	made := false
	err := l.k.transact(pgWriteCommitted, func(tx pgTx) error {
		if _, err := tx.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgLogAppendLock)); err != nil {
			return err
		}
		if err := l.k.pgJudgedRow(tx, sessions); err != nil {
			if faultOf(err) != "" {
				refused = err
			}
			return err
		}
		// a read's failure is the transaction's; what the read answers of
		// the log -- not there, not within it, not one chain -- is build's
		// to answer
		var failed error
		read := func(from int64) ([]byte, error) {
			if from < 0 {
				return nil, pgRefused("read-log", "the cursor is not within the log")
			}
			out, there, err := l.readTx(tx, from)
			switch {
			case err != nil && faultOf(err) == "":
				failed = err
			case err == nil && !there:
				err = pgAbsent("append")
			}
			return out, err
		}
		data, refused = build(read)
		if failed != nil {
			refused = nil
			return failed
		}
		if refused != nil {
			return refused
		}
		if len(data) == 0 || len(data) > pgMaxValue {
			refused = &storeError{fault: faultRefused, op: "append", err: fmt.Errorf("store: a record of %d bytes is not within the kind's bounds of 1 to %d", len(data), pgMaxValue)}
			return refused
		}
		rows, err := tx.exec(pgLogAppendAtEnd, l.name, data)
		made = err == nil && len(rows.rows) == 1
		return err
	})
	var unknown pgCommitUnknown
	switch {
	case refused != nil:
		return 0, refused
	case errors.As(err, &unknown):
		// written whole; whether it was made durable is not known
		return len(data), &storeError{fault: faultDurability, op: "append", written: len(data), committing: true, err: err}
	case err != nil:
		return 0, pgFailure("append", true, err)
	case !made:
		return 0, &storeError{fault: faultAbsent, op: "append"}
	}
	return len(data), nil
}

// readTx reads the log from a cursor within a transaction already open.
func (l pgLog) readTx(tx pgTx, from int64) ([]byte, bool, error) {
	head, err := tx.exec(`SELECT EXISTS (SELECT 1 FROM gateway.logs WHERE name = $1),
		COALESCE((SELECT r.stop FROM gateway.log_records r WHERE r.log = $1 ORDER BY r.start DESC LIMIT 1), 0)`, l.name)
	if err != nil {
		return nil, false, err
	}
	if len(head.rows) != 1 {
		return nil, false, errors.New("store: the log's head did not read")
	}
	present, ok1 := pgBool(head.rows[0][0])
	end, ok2 := pgInt8(head.rows[0][1])
	if !ok1 || !ok2 {
		return nil, false, errors.New("store: the log's head did not read")
	}
	if !present {
		return nil, false, nil
	}
	if from > end {
		return nil, true, pgRefused("read-log", "the cursor is not within the log")
	}
	rows, err := tx.exec(`SELECT start, data FROM gateway.log_records WHERE log = $1 AND stop > $2 ORDER BY start`, l.name, from)
	if err != nil {
		return nil, true, err
	}
	// the records hold the log whole: each starts where the one before it
	// stops, the first at or before the cursor, the last at the end
	var out []byte
	at := from
	for i, row := range rows.rows {
		start, ok := pgInt8(row[0])
		if !ok {
			return nil, true, errors.New("store: a log record did not read")
		}
		data := row[1]
		if i == 0 {
			if start > from {
				return nil, true, storeFailure(faultUnreadable, "read-log", errors.New("store: the log has a gap"))
			}
			data = data[from-start:]
		} else if start != at {
			return nil, true, storeFailure(faultUnreadable, "read-log", errors.New("store: the log's records do not follow one another"))
		}
		out = append(out, data...)
		at = start + int64(len(row[1]))
	}
	if at != end {
		return nil, true, storeFailure(faultUnreadable, "read-log", errors.New("store: the log's records do not reach its end"))
	}
	return out, true, nil
}

func (l pgLog) readLog(from int64) ([]byte, error) {
	if from < 0 {
		return nil, pgRefused("read-log", "the cursor is not within the log")
	}
	var out []byte
	present := false
	err := l.k.transact(pgReadSnapshot, func(tx pgTx) error {
		var err error
		out, present, err = l.readTx(tx, from)
		return err
	})
	if err != nil {
		return nil, pgFailure("read-log", false, err)
	}
	if !present {
		return nil, pgAbsent("read-log")
	}
	return out, nil
}

func (l pgLog) createLog() error {
	made := false
	err := l.k.transact(pgWriteCommitted, func(tx pgTx) error {
		rows, err := tx.exec(`INSERT INTO gateway.logs (name) VALUES ($1) ON CONFLICT DO NOTHING RETURNING name`, l.name)
		made = err == nil && len(rows.rows) == 1
		return err
	})
	if err != nil {
		return pgFailure("create-log", true, err)
	}
	if !made {
		return storeFailure(faultTaken, "create-log", errors.New("store: the log is there"))
	}
	return nil
}

// --- documents -------------------------------------------------------------

type pgDocuments struct{ k *pgKind }

// newRevision is a document revision: random, so a document deleted and
// made again takes a revision of its own, and counted by no sequence, which
// would be one across scopes.
func newRevision() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// getDocument and putDocument are pgDocumentsOn's, each in a transaction
// of its own on a connection of the pool.
func (d pgDocuments) getDocument(name string) ([]byte, string, error) {
	return pgDocumentsOn{row: d.k.row, run: d.k.transact}.getDocument(name)
}

func (d pgDocuments) putDocument(name string, data []byte, expected string) (string, error) {
	return pgDocumentsOn{row: d.k.row, run: d.k.transact}.putDocument(name, data, expected)
}

// pgDocumentsOn is a document's get and its put at a revision, the
// compare-and-set, as the statements on row's documents that run runs: in
// a transaction of its own on a connection of the pool (pgDocuments), on a
// connection of the caller's own, or in the transaction a caller holds
// (pgInTransaction). The revision's rule is here alone, whichever runs it.
type pgDocumentsOn struct {
	row string
	run func(mode pgMode, fn func(pgTx) error) error
}

// pgInTransaction runs fn in tx, the transaction its caller holds, as one
// of its statements, whatever mode it is asked: a put in it needs tx to be
// a write transaction. A failure ends tx, which its caller rolls back.
func pgInTransaction(tx pgTx) func(pgMode, func(pgTx) error) error {
	return func(_ pgMode, fn func(pgTx) error) error { return fn(tx) }
}

func (d pgDocumentsOn) getDocument(name string) ([]byte, string, error) {
	if !validStoreName(name) {
		return nil, noRevision, pgRefused("get-document", "not a document's name")
	}
	var data []byte
	revision := noRevision
	found := false
	err := d.run(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT data, revision FROM gateway.documents WHERE scope = $1 AND name = $2`, d.row, name)
		if err == nil && len(rows.rows) == 1 {
			data, revision, found = rows.rows[0][0], string(rows.rows[0][1]), true
		}
		return err
	})
	if err != nil {
		return nil, noRevision, pgFailure("get-document", false, err)
	}
	if !found {
		return nil, noRevision, pgAbsent("get-document")
	}
	return data, revision, nil
}

func (d pgDocumentsOn) putDocument(name string, data []byte, expected string) (string, error) {
	if !validStoreName(name) {
		return noRevision, pgRefused("put-document", "not a document's name")
	}
	if len(data) > pgMaxValue {
		return noRevision, pgRefused("put-document", fmt.Sprintf("a document of %d bytes is past the kind's bound of %d", len(data), pgMaxValue))
	}
	next, err := newRevision()
	if err != nil {
		return noRevision, storeFailure(faultDurability, "put-document", err)
	}
	put := false
	err = d.run(pgWriteCommitted, func(tx pgTx) error {
		var rows pgRows
		var err error
		if expected == noRevision {
			rows, err = tx.exec(`INSERT INTO gateway.documents (scope, name, revision, data) VALUES ($1, $2, $3, $4)
				ON CONFLICT (scope, name) DO NOTHING RETURNING revision`, d.row, name, next, data)
		} else {
			// the row is locked by the update, and a concurrent writer's
			// update waits and then finds the revision it expected gone
			rows, err = tx.exec(`UPDATE gateway.documents SET revision = $3, data = $4
				WHERE scope = $1 AND name = $2 AND revision = $5 RETURNING revision`, d.row, name, next, data, expected)
		}
		put = err == nil && len(rows.rows) == 1
		return err
	})
	if err != nil {
		return noRevision, pgFailure("put-document", true, err)
	}
	if !put {
		return noRevision, storeFailure(faultConflict, "put-document", fmt.Errorf("store: %s is at another revision", name))
	}
	return next, nil
}

func (d pgDocuments) deleteDocument(name, expected string) error {
	if !validStoreName(name) {
		return pgRefused("delete-document", "not a document's name")
	}
	deleted, there := false, false
	err := d.k.transact(pgWriteCommitted, func(tx pgTx) error {
		if expected != noRevision {
			rows, err := tx.exec(`DELETE FROM gateway.documents WHERE scope = $1 AND name = $2 AND revision = $3 RETURNING name`, d.k.row, name, expected)
			if err != nil {
				return err
			}
			if deleted = len(rows.rows) == 1; deleted {
				return nil
			}
		}
		rows, err := tx.exec(`SELECT 1 FROM gateway.documents WHERE scope = $1 AND name = $2`, d.k.row, name)
		there = err == nil && len(rows.rows) == 1
		return err
	})
	switch {
	case err != nil:
		return pgFailure("delete-document", true, err)
	case deleted:
		return nil
	case there:
		return storeFailure(faultConflict, "delete-document", fmt.Errorf("store: %s is at another revision", name))
	}
	return pgAbsent("delete-document")
}

func (d pgDocuments) listDocuments() ([]string, error) {
	var names []string
	err := d.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT name FROM gateway.documents WHERE scope = $1 ORDER BY name`, d.k.row)
		names = pgNames(rows)
		return err
	})
	if err != nil {
		return nil, pgFailure("list-documents", false, err)
	}
	return names, nil
}

// --- secrets ---------------------------------------------------------------

type pgSecrets struct{ k *pgKind }

func (s pgSecrets) putSecret(name string, value []byte) error {
	if !validStoreName(name) {
		return pgRefused("put-secret", "not a secret's name")
	}
	made := false
	err := s.k.transact(pgWriteCommitted, func(tx pgTx) error {
		rows, err := tx.exec(`INSERT INTO gateway.secrets (name, value) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING name`, name, value)
		made = err == nil && len(rows.rows) == 1
		return err
	})
	if err != nil {
		return pgFailure("put-secret", true, err)
	}
	if !made {
		return storeFailure(faultTaken, "put-secret", errors.New("store: the secret is there"))
	}
	return nil
}

func (s pgSecrets) getSecret(name string) ([]byte, error) {
	if !validStoreName(name) {
		return nil, pgRefused("get-secret", "not a secret's name")
	}
	var value []byte
	found := false
	err := s.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT value FROM gateway.secrets WHERE name = $1`, name)
		if err == nil && len(rows.rows) == 1 {
			value, found = rows.rows[0][0], true
		}
		return err
	})
	if err != nil {
		return nil, pgFailure("get-secret", false, err)
	}
	if !found {
		return nil, pgAbsent("get-secret")
	}
	return value, nil
}

// --- the kind --------------------------------------------------------------

func (k *pgKind) artifacts() blobSpace     { return pgBlobs{k} }
func (k *pgKind) receipts() indexedSpace   { return pgIndexed{k} }
func (k *pgKind) registry() appendLog      { return pgLog{k: k, name: "registry"} }
func (k *pgKind) documents() documentSpace { return leaseDocumentsReserved{pgDocuments{k}} }
func (k *pgKind) secrets() secretSpace     { return pgSecrets{k} }

// leases are documents of the view's scope, read and listed through its
// document space as any other document is (store_leases.go).
func (k *pgKind) leases() leaseSpace {
	return documentLeases{docs: pgDocuments{k}, clock: k.clock}
}

// snapshot lists every space in one transaction at REPEATABLE READ: the cut
// is a state the kind was in, as this view sees it. An entry or a blob is
// never changed once made, so its bytes are read when the cut is asked.
func (k *pgKind) snapshot() (*storeCut, error) {
	cut := &storeCut{documents: map[string][]byte{}, revisions: map[string]string{}, entries: map[string][]string{}}
	err := k.transact(pgReadSnapshot, func(tx pgTx) error {
		log, present, err := pgLog{k: k, name: "registry"}.readTx(tx, 0)
		if err != nil {
			return err
		}
		cut.log, cut.logPresent = log, present
		docs, err := tx.exec(`SELECT name, revision, data FROM gateway.documents WHERE scope = $1`, k.row)
		if err != nil {
			return err
		}
		for _, row := range docs.rows {
			cut.documents[string(row[0])] = row[2]
			cut.revisions[string(row[0])] = string(row[1])
		}
		series, err := tx.exec(`SELECT name FROM gateway.series WHERE scope = $1`, k.row)
		if err != nil {
			return err
		}
		cut.series = pgNames(series)
		for _, s := range cut.series {
			cut.entries[s] = []string{}
		}
		entries, err := tx.exec(`SELECT series, name FROM gateway.entries WHERE scope = $1`, k.row)
		if err != nil {
			return err
		}
		for _, row := range entries.rows {
			cut.entries[string(row[0])] = append(cut.entries[string(row[0])], string(row[1]))
		}
		for _, names := range cut.entries {
			sort.Strings(names)
		}
		blobs, err := tx.exec(`SELECT name FROM gateway.blobs WHERE scope = $1`, k.row)
		if err != nil {
			return err
		}
		cut.blobs = pgNames(blobs)
		return nil
	})
	if err != nil {
		return nil, pgFailure("snapshot", false, err)
	}
	cut.entry = pgIndexed{k}.getEntry
	cut.blob = pgBlobs{k}.getBlob
	return cut, nil
}
