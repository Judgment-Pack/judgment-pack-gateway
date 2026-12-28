package main

// The start lease (docs/postgresql-store.md, "One instance per database" and
// "Several instances on one database";
// docs/adr/0032-a-configuration-names-its-storage-kind.md;
// docs/adr/0035-several-instances-on-one-postgresql-database.md, option C):
// the database says which gateway instances serve it. Each instance takes a
// row of gateway.start_lease at its start under an identifier it draws --
// the row of an instance whose row has expired, or a new one -- and renews
// it while it runs and expires it when it stops cleanly; a crashed
// instance's row expires. The row records the instance's mode, the key id
// it signs under, the authority it names and its engine configuration
// version (schema version 17, ADR-0091). In the one-instance mode (the
// default) a start is refused, by name, while any row is live, and while one
// is, an instance in either mode is refused beside it; in the
// several-instances mode (storage.instances "several", engineVersion 26) a
// start is admitted beside live instances of that mode alone, each signing
// under the same key id for the same authority at the same engine
// configuration version. The takes run one at a time,
// under a transaction advisory lock (pgStartLeaseLock), which gateway store
// remove-scope and gateway store migrate hold for their whole transaction.
//
// The lease's times are the database's clock, read in the statement
// (clock_timestamp()): instances on different hosts agree on no other.
// These statements, and the fence, are the only ones the kind sends that
// read the database's clock (pgwire_test.go). Receipt and seal times stay
// the gateway's (ADR-0031, decision 9).
//
// The fence. Every write transaction of an instance that holds the lease
// holds its row, as its last statement before its commit, FOR KEY SHARE,
// and only while the row is its own with more than the fence's margin
// (the idle bound and a second) left by the clock read once the row is
// held (pgStartLeaseFence). The server ends a session idle within a
// transaction for the idle bound (pgIdleInTransaction), so the commit is
// sent before the lease runs out or the transaction is gone; and the row
// stays held until the transaction ends. A takeover of an expired row
// changes its holder, a key, so it would wait for that hold: it takes the
// row NOWAIT instead (in the one-instance mode, refused at once while a
// write holds it), or SKIP LOCKED (in the several-instances mode, which
// takes another row or a new one). What another instance does with the
// sessions of an instance whose row has expired -- takes up one that holds
// no receipt, seals one after the interruption -- it does once it held that
// row FOR UPDATE (pgStartLeaseSettle), which waits for every write of that
// instance that holds it: so no write of an instance commits after another
// instance acted on its row's expiry. A renewal changes only the times and
// waits for none of the instance's writes; it holds the row before it reads
// the clock, as the fence does, so a renewal that waited for a settle's hold
// past the row's expiry fails, and an expired row never lives again.
//
// The take holds no row when it is refused: it reads the rows first, and
// takes one only where it expired. A refused start leaves nothing the
// running instances wait for, however its connection ends.
//
// The lease is renewed on its own connection, opened at the take and
// opened again within a renewal's bound when it fails, never one of the
// kind's pool: requests that hold every pooled connection delay no
// renewal.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The lease's periods, from s, when the last renewal that took effect was
// sent (docs/postgresql-store.md, "The timing"):
//
//   - the database expires the lease pgStartLeasePeriod after the renewal's
//     statement, which ran within pgStartLeaseBound of s: at s+30 s to
//     s+35 s;
//   - renewals are sent every pgStartLeaseRenewal from s, at s+10 s and
//     s+20 s, each bounded by pgStartLeaseBound, so the second in a row to
//     fail ends by s+25 s; one sent for a move between them (ADR-0100 §7)
//     moves them only where it took effect, and becomes s (keep);
//   - an instance whose renewal failed stops serving once less than one
//     renewal interval of the lease is certainly left, at s+20 s to s+25 s
//     (keep), with 5 s of the lease left at least;
//   - from 11 s before the expiry on (s+19 s at the earliest), every write
//     fails at its fence;
//   - a second instance is admitted from the expiry on, or, when a later
//     renewal stopped between its statement and its commit, once the
//     server ended that session, at most pgIdleInTransaction later: by
//     s+45 s. Before then its start is refused by name, and is started
//     again.
const (
	pgStartLeasePeriod  = 30 * time.Second
	pgStartLeaseRenewal = 10 * time.Second
	pgStartLeaseBound   = pgStartLeaseRenewal / 2
)

// errStartLeaseHeld is a start refused while another instance's lease is
// live in a mode that does not admit it, while a write of an instance whose
// lease ran out still holds its row, or while a removal or a migration holds
// the lease's lock; errStartLeaseLost is a lease an instance no longer
// holds; errInstanceMismatch is a start in the several-instances mode whose
// key id, authority, reading of sessions, key history or engine
// configuration version is not that of the instances serving;
// errDatabaseWentBack is a renewal that found the database lost a commit it
// acknowledged, which stops the instance as a lost lease does (#740).
var (
	errStartLeaseHeld   = errors.New("start-lease-held")
	errStartLeaseLost   = errors.New("start-lease-lost")
	errInstanceMismatch = errors.New("instance-mismatch")
	errDatabaseWentBack = errors.New("database-went-back")
)

// pgStartLeaseLock is the transaction advisory lock every take of a row of
// the lease holds to its commit, and gateway store remove-scope and gateway
// store migrate hold for their whole transaction: takes run one at a time,
// so two starts never each find the other's row not there yet.
const pgStartLeaseLock = 0x6761746577617973 // "gateways" in ASCII, a constant of this schema

// The lease's statements. $1 is the holder; $2 the period as an interval;
// $3 the mode (several); $4 the key id; $5 the authority; $6 whether the
// instance reads sessions by label (labels, schema version 9); $7 the
// version of the key history it answers (key_history, schema version 12);
// $8 its engine configuration version (engine_version, schema version 17;
// ADR-0091), which a take writes in either mode and nothing else changes;
// $9 how it counts the request limits (shared_limits, schema version 24;
// ADR-0100), which a take writes in either mode and a re-read under
// limits.shared that adds a scope alone writes again
// (pgStartLeaseSharedLimits).
// The take of a row, over an expired one or new, writes the stopping mark
// (stopping_since and stopping_seconds, schema version 15; ADR-0084,
// decision 3) NULL, and the mark of counting the request limits alone
// (limits_alone, schema version 26; ADR-0100 §7) NULL: a mark is its
// holder's alone, and a row taken over never carries its last holder's.
// The renewal's $3 is that mark as the instance counts at its sending: 0,
// written NULL, while it counts together or is not under limits.shared, and
// n while it counts each scope's rate alone at ceil(limit/n).
const (
	// pgStartLeaseRows reads every row and holds nothing: its holder, its
	// mode, key id and authority, the whole seconds it has left, whether it
	// is live, whether its instance reads sessions by label, the version of
	// the key history it answers, its engine configuration version (NULL
	// on a row from before schema version 17 not taken since), and how it
	// counts the request limits (NULL on a row from before schema version 24
	// not taken since).
	pgStartLeaseRows = `SELECT l.holder, l.several, l.key_id, l.authority,
			pg_catalog.ceil(pg_catalog.date_part('epoch', l.expires - n.now))::int8, l.expires > n.now, l.labels, l.key_history,
			l.engine_version, l.shared_limits
		FROM gateway.start_lease l, (SELECT pg_catalog.clock_timestamp() AS now) n ORDER BY l.holder`
	// pgStartLeaseHoldExpired holds every expired row, NOWAIT: a write of an
	// instance whose row ran out that still holds it refuses it at once
	// (55P03). The one-instance mode's take makes it first.
	pgStartLeaseHoldExpired = `SELECT holder FROM gateway.start_lease
		WHERE expires <= pg_catalog.clock_timestamp() FOR UPDATE NOWAIT`
	// pgStartLeaseTakeOver takes one expired row that no write holds, and
	// sets each of its columns: its last holder's stopping mark is cleared,
	// and its engine configuration version and its record of the limits are
	// the taker's.
	// It answers the row's renewed as whole microseconds since the epoch
	// (pgMicros), as the take-new and the renewal do.
	pgStartLeaseTakeOver = `WITH old AS MATERIALIZED (SELECT holder FROM gateway.start_lease
			WHERE expires <= pg_catalog.clock_timestamp() ORDER BY holder LIMIT 1 FOR UPDATE SKIP LOCKED)
		UPDATE gateway.start_lease l SET holder = $1, several = $3, key_id = $4, authority = $5, labels = $6, key_history = $7,
			engine_version = $8, shared_limits = $9, renewed = n.now, expires = n.now + $2::interval, stopping_since = NULL, stopping_seconds = NULL,
			limits_alone = NULL
		FROM old, (SELECT pg_catalog.clock_timestamp() AS now) n
		WHERE l.holder = old.holder
		RETURNING l.holder, (EXTRACT(EPOCH FROM l.renewed) * 1000000)::int8`
	// pgStartLeaseTakeNew takes a new row, where no expired one is free,
	// naming each of its columns: the stopping mark and the mark of
	// counting alone are written NULL.
	pgStartLeaseTakeNew = `INSERT INTO gateway.start_lease (holder, several, key_id, authority, labels, key_history, engine_version, shared_limits, renewed, expires, stopping_since, stopping_seconds, limits_alone)
		SELECT $1, $3, $4, $5, $6, $7, $8, $9, n.now, n.now + $2::interval, NULL, NULL, NULL FROM (SELECT pg_catalog.clock_timestamp() AS now) n
		RETURNING holder, (EXTRACT(EPOCH FROM renewed) * 1000000)::int8`
	// pgStartLeaseRenew renews the holder's row while it is live. As the
	// fence, it holds the row first and reads the clock after: a renewal
	// that waited for the row -- held by a settle (pgStartLeaseSettle) or a
	// takeover's hold -- past the row's expiry finds it expired, and never
	// brings it back to life. Each hold and the clock are MATERIALIZED
	// queries, so nothing reads the clock before the row is held. It
	// answers the row's renewed as it read it, before it wrote it, and as
	// it wrote it, each as whole microseconds since the epoch: a renewed
	// read earlier than the one the instance's take or its last
	// acknowledged renewal wrote is a commit the database acknowledged and
	// lost (ADR-0084, decision 4, step 2). It writes the mark of counting
	// the request limits alone as it stands ($3, 0 for NULL; ADR-0100 §7),
	// so a mark whose own renewal failed is written by the next.
	pgStartLeaseRenew = `WITH held AS MATERIALIZED (SELECT holder, expires, renewed FROM gateway.start_lease
			WHERE holder = $1 FOR NO KEY UPDATE),
		n AS MATERIALIZED (SELECT holder, expires, renewed, pg_catalog.clock_timestamp() AS now FROM held)
		UPDATE gateway.start_lease l SET renewed = n.now, expires = n.now + $2::interval, limits_alone = NULLIF($3::int8, 0)::integer
		FROM n
		WHERE l.holder = n.holder AND n.expires > n.now
		RETURNING l.holder, (EXTRACT(EPOCH FROM n.renewed) * 1000000)::int8, (EXTRACT(EPOCH FROM n.now) * 1000000)::int8`
	// pgStartLeaseMarkStopping writes the holder's stopping mark (ADR-0084,
	// decision 3): the database's now and $2, the instance's stop bound in
	// whole seconds. Fenced as a write of the holder is (pgStartLeaseFence):
	// the row is held first and the clock read after, and the row is
	// written only while it has more than the fence's margin ($3) left. A
	// mark is written once, and never cleared by its holder: only a take of
	// the row writes it NULL.
	pgStartLeaseMarkStopping = `WITH held AS MATERIALIZED (SELECT holder, expires FROM gateway.start_lease
			WHERE holder = $1 FOR NO KEY UPDATE),
		n AS MATERIALIZED (SELECT holder, expires, pg_catalog.clock_timestamp() AS now FROM held)
		UPDATE gateway.start_lease l SET stopping_since = n.now, stopping_seconds = $2::integer
		FROM n
		WHERE l.holder = n.holder AND n.expires > n.now + $3::interval AND l.stopping_since IS NULL
		RETURNING l.holder`
	// pgStartLeaseSharedLimits writes the holder's record of how it counts
	// the request limits ($2, ADR-0100 §3): a re-read under limits.shared
	// that adds a scope writes it, under the lease's lock, in a write
	// transaction of the kind, whose fence then holds the row as the
	// holder's and live, so it commits only while it is.
	pgStartLeaseSharedLimits = `UPDATE gateway.start_lease SET shared_limits = $2 WHERE holder = $1 RETURNING holder`
	// pgStartLeaseRelease expires the row; it is never removed.
	pgStartLeaseRelease = `UPDATE gateway.start_lease l SET renewed = n.now, expires = n.now
		FROM (SELECT pg_catalog.clock_timestamp() AS now) n
		WHERE l.holder = $1`
	// pgStartLeaseFence is the last statement of a lease holder's write
	// transaction (pgKind.transactOn); $2 is the fence's margin. The row
	// is held first and the clock read after: a plain subquery's condition
	// is pushed below the hold and reads the clock before a wait for the
	// row, so the hold is a MATERIALIZED query, which nothing is pushed into.
	pgStartLeaseFence = `WITH held AS MATERIALIZED (SELECT holder, expires FROM gateway.start_lease
			WHERE holder = $1 FOR KEY SHARE)
		SELECT holder FROM held WHERE expires > pg_catalog.clock_timestamp() + $2::interval`
	// pgStartLeaseLiveCount counts the live rows, in the form of every
	// schema version that has the table (gateway store migrate reads it
	// before it applies a version).
	pgStartLeaseLiveCount = `SELECT pg_catalog.count(*)::int8 FROM gateway.start_lease
		WHERE expires > pg_catalog.clock_timestamp()`
	// pgStartLeaseLiveMarks reads each live row's holder and its mark of
	// counting the request limits alone (limits_alone, schema version 26;
	// ADR-0100 §7), NULL where its instance counts together, and, of a
	// marked row alone, its record of how it counts them (shared_limits,
	// schema version 24), whose scopes the mark lowers: the count of the
	// instances under limits.shared, at the start (on the kind's pool) and
	// every sharedInstancesInterval (on the refill's connection). It holds
	// no row.
	pgStartLeaseLiveMarks = `SELECT holder, limits_alone::int8, CASE WHEN limits_alone IS NOT NULL THEN shared_limits END
		FROM gateway.start_lease WHERE expires > pg_catalog.clock_timestamp() ORDER BY holder`
	// pgSeriesHolder reads, in a transaction of the series' scope ($1), the
	// series $2: the instance that holds it -- its last take-up's, or the
	// series' own holder (NULL for none) -- and that turn; whether it holds a
	// receipt; whether the holder's row of gateway.start_lease is live; and
	// whether that row is live and its stopping mark counts (ADR-0084,
	// decision 3), by the database's clock alone: written no later than now,
	// and now before stopping_since plus stopping_seconds, read as at most
	// pgStoppingSecondsCap, plus the lease's period. A mark written for a
	// time to come counts for nothing, so no mark outlasts its bound.
	//
	// It also reads, of every instance named at a turn of the series -- its
	// own holder and each later turn's -- other than the reader $3, the one
	// at the highest turn whose row is live (NULL for none), and whether
	// that row's mark counts, as above. The gateway writes a turn only once
	// the instance named before it is not live, and a row that is not live
	// is never renewed; a row of the series' holders the gateway did not
	// write may name, at the latest turn, an instance that never claimed
	// the series while an earlier turn's still holds it (#761).
	pgSeriesHolder = `SELECT h.holder, h.turn,
			EXISTS (SELECT 1 FROM gateway.entries e WHERE e.scope = s.scope AND e.series = s.name),
			EXISTS (SELECT 1 FROM gateway.start_lease l WHERE l.holder = h.holder AND l.expires > pg_catalog.clock_timestamp()),
			EXISTS (SELECT 1 FROM gateway.start_lease l, (SELECT pg_catalog.clock_timestamp() AS now) n
				WHERE l.holder = h.holder AND l.expires > n.now AND l.stopping_since <= n.now
				AND n.now < l.stopping_since + (LEAST(l.stopping_seconds, 1800) + 30) * interval '1 second'),
			o.holder, COALESCE(o.marked, false)
		FROM gateway.series s CROSS JOIN LATERAL (
			SELECT t.holder, t.turn FROM gateway.series_holders t WHERE t.scope = s.scope AND t.series = s.name
			UNION ALL SELECT s.holder, 0::int8
			ORDER BY 2 DESC LIMIT 1) h
		LEFT JOIN LATERAL (
			SELECT t.holder, (l.stopping_since <= n.now
				AND n.now < l.stopping_since + (LEAST(l.stopping_seconds, 1800) + 30) * interval '1 second') AS marked
			FROM (SELECT t.holder, t.turn FROM gateway.series_holders t WHERE t.scope = s.scope AND t.series = s.name
				UNION ALL SELECT s.holder, 0::int8) t
			JOIN gateway.start_lease l ON l.holder = t.holder
			CROSS JOIN (SELECT pg_catalog.clock_timestamp() AS now) n
			WHERE l.expires > n.now AND t.holder <> $3
			ORDER BY t.turn DESC LIMIT 1) o ON true
		WHERE s.scope = $1 AND s.name = $2`
	// pgSeriesHolders lists, in a transaction of the scope $1, each series'
	// name and whether the instance that holds it is live, as pgSeriesHolder
	// reads one.
	pgSeriesHolders = `SELECT s.name, h.holder,
			EXISTS (SELECT 1 FROM gateway.start_lease l WHERE l.holder = h.holder AND l.expires > pg_catalog.clock_timestamp())
		FROM gateway.series s CROSS JOIN LATERAL (
			SELECT t.holder, t.turn FROM gateway.series_holders t WHERE t.scope = s.scope AND t.series = s.name
			UNION ALL SELECT s.holder, 0::int8
			ORDER BY 2 DESC LIMIT 1) h
		WHERE s.scope = $1 ORDER BY s.name`
	// pgSeriesNamed lists, in a transaction of the series' scope ($1), the
	// instances named at a turn of the series $2 -- its own holder and each
	// later turn's -- other than $3, once each: those a take-up holds the
	// rows of (settleNamed).
	pgSeriesNamed = `SELECT DISTINCT t.holder FROM (
			SELECT t.holder FROM gateway.series_holders t WHERE t.scope = $1 AND t.series = $2
			UNION ALL SELECT s.holder FROM gateway.series s WHERE s.scope = $1 AND s.name = $2) t
		WHERE t.holder IS NOT NULL AND t.holder <> $3`
	// pgScopeNamedEnded lists, in a transaction of the scope $1, the
	// instances other than $2 named at a turn of any of its series whose
	// row of the start lease is not live, once each: those seal-open's
	// listing holds the rows of before a session is read (#761).
	pgScopeNamedEnded = `SELECT DISTINCT t.holder FROM (
			SELECT t.holder FROM gateway.series_holders t WHERE t.scope = $1
			UNION ALL SELECT s.holder FROM gateway.series s WHERE s.scope = $1) t
		WHERE t.holder IS NOT NULL AND t.holder <> $2
		AND NOT EXISTS (SELECT 1 FROM gateway.start_lease l WHERE l.holder = t.holder AND l.expires > pg_catalog.clock_timestamp())`
	// pgStartLeaseSettle holds the row of an instance that is not live FOR
	// UPDATE, to the transaction's end, waiting for every write of that
	// instance that holds it; a write of it that comes later fails at its
	// fence. A row taken over meanwhile is no longer that instance's, and
	// the statement answers no row.
	pgStartLeaseSettle = `SELECT holder FROM gateway.start_lease WHERE holder = $1 FOR UPDATE`
)

// pgStoppingSecondsCap is the largest stop bound a configuration allows,
// storage.drainSeconds' 600 and twice operationSeconds' 600: a mark's
// stopping_seconds above it is read as it (pgSeriesHolder, which spells it
// and the lease's period in its text).
const pgStoppingSecondsCap = maxDrain + 2*600

// pgLockNotAvailable is the SQLSTATE of a NOWAIT lock refused, and of a
// lock wait past lock_timeout.
const pgLockNotAvailable = "55P03"

// pgInterval is a period as the statements take it.
func pgInterval(d time.Duration) string {
	return strconv.FormatInt(d.Milliseconds(), 10) + " milliseconds"
}

// newStartLeaseHolder draws an instance's identifier.
func newStartLeaseHolder() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "instance-" + hex.EncodeToString(raw), nil
}

// pgInstance is what an instance's row records of it: its mode, the key id
// it signs under, the authority it names, and whether it reads the session a
// request names as a label (labelsVersion, ADR-0051), the version of the key
// history it answers (ADR-0062): "1" or "2", the version of its engine
// configuration (engineVersion, ADR-0091), and how it counts the request
// limits (ADR-0100): sharedLimitsOff, or under limits.shared its record, with
// the scope key each of the record's key digests is of, which a refusal names.
type pgInstance struct {
	several          bool
	keyID            string
	authority        string
	labels           bool
	keyHistory       string
	engineVersion    string
	sharedLimits     string
	sharedScopeNames map[string]string
}

// instanceFor is the row an instance under spec, signing with seed for
// authority at the engine configuration version version, takes: a seed of
// another length names no key id. It counts each limit alone
// (sharedLimitsOff) until its start sets the record of a configuration
// under limits.shared (startOnKind).
func instanceFor(spec *storageSpec, seed []byte, authority, version string) pgInstance {
	if len(seed) != seedBytes {
		return pgInstance{several: spec.several, authority: authority, engineVersion: version, sharedLimits: sharedLimitsOff}
	}
	return instanceForKey(spec, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), authority, version)
}

// instanceForKey is the row an instance signing under public takes: the
// signer's key, the seed's or a key service's key version's (ADR-0050).
func instanceForKey(spec *storageSpec, public ed25519.PublicKey, authority, version string) pgInstance {
	return pgInstance{several: spec.several, authority: authority, keyID: keyIDFor(public), engineVersion: version, sharedLimits: sharedLimitsOff}
}

// pgStartLease is a lease an instance holds.
type pgStartLease struct {
	kind   *pgKind
	holder string
	period time.Duration
	every  time.Duration
	// bound bounds one renewal, the release, and opening the lease's
	// connection again: half the renewal interval.
	bound time.Duration

	// own is the lease's connection, nil once it failed until it is opened
	// again; one renewal or release at a time uses it.
	ownMu sync.Mutex
	own   *pgConn

	mu sync.Mutex
	// until is this process's clock's time before which the lease is
	// certainly held: the moment a renewal that succeeded was sent, plus the
	// period. The database's expiry is at least as late.
	until time.Time
	// acked is the row's renewed, in whole microseconds since the epoch,
	// that the take or the last acknowledged renewal wrote (ADR-0084,
	// decision 4, step 2); 0 before the take.
	acked int64

	// marker is the shared count of the request limits whose state each
	// renewal writes on the row (limits_alone, ADR-0100 §7); nil where the
	// instance does not count them together, and NULL is written. moved is
	// a move of that count to alone or back, handed over without a wait,
	// which keep writes at once by a renewal (markBy).
	marker atomic.Pointer[sharedCount]
	moved  chan struct{}
}

// fenceMargin is what of the lease a write leaves at its fence: the idle
// bound in which its commit is sent, and a second.
func (k *pgKind) fenceMargin() time.Duration { return k.idle + time.Second }

// pgHolderLive is whether holder's row of the start lease is live by the
// database's clock, read by pgStartLeaseRows in tx: the statement every
// other look at the instances' rows makes, so no further statement reads
// that clock. A row taken over since -- renamed to the instance that took
// it -- is not found, and its holder has ended.
func pgHolderLive(tx pgTx, holder string) (bool, error) {
	rows, err := tx.exec(pgStartLeaseRows)
	if err != nil {
		return false, err
	}
	for _, r := range rows.rows {
		if string(r[0]) != holder {
			continue
		}
		live, ok := pgBool(r[5])
		if !ok {
			return false, errors.New("store: a row of the start lease did not read")
		}
		return live, nil
	}
	return false, nil
}

// pgLeaseRow is a row of the lease as pgStartLeaseRows reads it.
// engineVersion and sharedLimits are "" where the row records none (NULL).
type pgLeaseRow struct {
	holder, keyID, authority, keyHistory, engineVersion, sharedLimits string
	several, live, labels                                             bool
	left                                                              int64
}

// takeStartLease takes a row of the lease for holder, as k.instance, or
// refuses: with errStartLeaseHeld while an instance's row is live in a mode
// that does not admit this one beside it, and with errInstanceMismatch
// where the instances serving sign under another key id, name another
// authority or run another engine configuration version (admitBeside). The
// comparison is made under the lease's lock, after the rows are read and
// before a row is taken, so of two starts at once the second reads the
// first's row, committed. It is taken before the kind's view writes anything, and from
// then on every write transaction of the kind holds it (fence). The take
// reads the schema's version as well, under the lease's lock: a migration
// made since the kind was opened refuses the start.
func (k *pgKind) takeStartLease(holder string, period, every time.Duration) (*pgStartLease, error) {
	as := k.instance
	if as.keyID == "" || as.authority == "" || as.engineVersion == "" {
		return nil, errors.New("store: an instance takes the start lease under its key id, its authority and its engine configuration version, and this one does not name each")
	}
	if _, ok := readSharedLimits(as.sharedLimits); !ok {
		return nil, errors.New("store: an instance takes the start lease recording how it counts the request limits, and this one records none (ADR-0100)")
	}
	l := &pgStartLease{kind: k, holder: holder, period: period, every: every, bound: every / 2, moved: make(chan struct{}, 1)}
	sent := time.Now()
	var refusal error
	taken := false
	// expired is each instance whose row ran out, named in the refusal a
	// write of one of them that still holds its row makes
	var expired []string
	// refusedAtOnce ends the transaction the refused NOWAIT failed
	refusedAtOnce := errors.New("the row is held")
	err := l.onItsConnection(k.operation, func(tx pgTx) error {
		if _, err := tx.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgStartLeaseLock)); err != nil {
			return err
		}
		if k.schema > 0 {
			version, err := tx.exec(`SELECT pg_catalog.max(version)::int8 FROM gateway.schema_migrations`)
			if err != nil {
				return err
			}
			if v, _ := pgInt8(version.rows[0][0]); v != int64(k.schema) {
				refusal = fmt.Errorf("store: the database's schema is at version %d and this gateway's is %d; it was migrated as this instance started (docs/postgresql-store.md)", v, k.schema)
				return nil
			}
		}
		// a store rotated away from starts nothing again: its mark is
		// read before the lease's rows, and refused by name
		mark, err := tx.exec(`SELECT continuation FROM gateway.rotated`)
		if err != nil {
			return err
		}
		if len(mark.rows) > 0 {
			refusal = errStoreRotated(rotatedMarkPrefix + string(mark.rows[0][0]))
			return nil
		}
		read, err := tx.exec(pgStartLeaseRows)
		if err != nil {
			return err
		}
		var live []pgLeaseRow
		for _, row := range read.rows {
			r := pgLeaseRow{holder: string(row[0]), keyID: string(row[2]), authority: string(row[3])}
			r.several, _ = pgBool(row[1])
			r.left, _ = pgInt8(row[4])
			r.live, _ = pgBool(row[5])
			r.labels, _ = pgBool(row[6])
			r.keyHistory = string(row[7])
			r.engineVersion = string(row[8])
			r.sharedLimits = string(row[9])
			if r.live {
				live = append(live, r)
			} else {
				expired = append(expired, r.holder)
			}
		}
		if refusal = admitBeside(as, live); refusal != nil {
			return nil
		}
		if !as.several {
			// the one instance takes the lease only where no write of an
			// instance whose row ran out holds it still
			if _, err := tx.exec(pgStartLeaseHoldExpired); pgCode(err) == pgLockNotAvailable {
				return refusedAtOnce
			} else if err != nil {
				return err
			}
		}
		keyHistory := as.keyHistory
		if keyHistory == "" {
			keyHistory = keyHistoryVersion
		}
		args := []any{holder, pgInterval(period), as.several, as.keyID, as.authority, as.labels, keyHistory, as.engineVersion, as.sharedLimits}
		rows, err := tx.exec(pgStartLeaseTakeOver, args...)
		if err != nil {
			return err
		}
		if len(rows.rows) == 0 {
			if rows, err = tx.exec(pgStartLeaseTakeNew, args...); err != nil {
				return err
			}
		}
		if len(rows.rows) != 1 {
			return errors.New("store: no row of the start lease was taken")
		}
		renewed, ok := pgInt8(rows.rows[0][1])
		if !ok {
			return errors.New("store: the row of the start lease taken did not read")
		}
		l.acked = renewed
		taken = true
		return nil
	})
	if err != nil || !taken {
		l.closeOwn()
	}
	switch {
	case errors.Is(err, refusedAtOnce) && len(expired) == 1:
		return nil, fmt.Errorf("%w: the start lease of gateway instance %s ran out, and a write of that instance still holds it; the server ends that write within %s; start again (docs/postgresql-store.md, \"One instance per database\")", errStartLeaseHeld, expired[0], pgIdleInTransaction)
	case errors.Is(err, refusedAtOnce):
		return nil, fmt.Errorf("%w: the start leases of gateway instances %s ran out, and a write of one of them still holds its row; the server ends that write within %s; start again (docs/postgresql-store.md, \"One instance per database\")", errStartLeaseHeld, strings.Join(expired, ", "), pgIdleInTransaction)
	case pgCode(err) == pgLockNotAvailable:
		// the lease's lock, held by gateway store remove-scope or gateway
		// store migrate for its whole transaction
		return nil, fmt.Errorf("%w: a removal of a scope identifier's rows or a migration holds the start lease; start again once it has ended (docs/postgresql-store.md)", errStartLeaseHeld)
	case err != nil:
		return nil, err
	case refusal != nil:
		return nil, refusal
	}
	l.until = sent.Add(period)
	k.fence = holder
	return l, nil
}

// admitBeside is whether an instance as is admitted beside the instances
// whose rows are live: none, in the one-instance mode; in the
// several-instances mode, instances of that mode alone, each under as's key
// id and authority, and each reading sessions by label where as does and by
// the caller's name where as does not (ADR-0051, point 4), each answering
// the key history of as's version (ADR-0062), and each at as's engine
// configuration version, compared as the configurations spell it
// (ADR-0091): a live row that records no version (NULL, from before schema
// version 17) is refused too, since the version it runs is not known; and
// each counting the request limits as as does (ADR-0100): each with
// limits.shared where as has it and without where as has not, and, under
// it, each scope both serve by one set of values; a live row that records
// none (NULL, from before schema version 24), or a record this gateway does
// not read, is refused too, in either mode of as's limits, since how its
// instance counts is not known. Its refusal names the instance it found, and
// never a limit value. Rows that ran
// out are not compared (ADR-0035, decision 8): once every instance has
// stopped, a start is compared with none, as in the one-instance mode, and
// its key is held by the start's walk of the registry alone, which refuses
// a seed that is not the chain's current key.
func admitBeside(as pgInstance, live []pgLeaseRow) error {
	for _, r := range live {
		switch {
		case !as.several && !r.several:
			return fmt.Errorf("%w: the database is served by gateway instance %s, whose start lease runs %d s more; one instance serves a database (docs/postgresql-store.md, \"One instance per database\")", errStartLeaseHeld, r.holder, r.left)
		case !as.several:
			return fmt.Errorf("%w: the database is served by gateway instance %s in the several-instances mode (storage.instances \"several\"), whose start lease runs %d s more; an instance in the one-instance mode does not start beside it (docs/postgresql-store.md, \"Several instances on one database\")", errStartLeaseHeld, r.holder, r.left)
		case !r.several:
			return fmt.Errorf("%w: the database is served by gateway instance %s in the one-instance mode, whose start lease runs %d s more; an instance in the several-instances mode does not start beside it (docs/postgresql-store.md, \"Several instances on one database\")", errStartLeaseHeld, r.holder, r.left)
		case r.keyID != as.keyID:
			return fmt.Errorf("%w: gateway instance %s serves the database signing under key id %s, and this instance signs under key id %s; every instance serving one database at once signs with one key: a rolling deploy that moves the instances to another key version, or from the seed to a key service, is not made one instance at a time; stop every instance, rotate with gateway store rotate-key, and start them all under the next key (ADR-0050)", errInstanceMismatch, r.holder, r.keyID, as.keyID)
		case r.authority != as.authority:
			return fmt.Errorf("%w: gateway instance %s serves the database for authority %q, and this instance names %q; every instance serving one database at once names one authority (docs/postgresql-store.md, \"Several instances on one database\")", errInstanceMismatch, r.holder, r.authority, as.authority)
		case r.labels != as.labels:
			return fmt.Errorf("%w: gateway instance %s serves the database %s, and this instance %s; every instance serving one database at once reads the session a request names one way: the move to engineVersion %s is not made one instance at a time; stop every instance, seal what is open (gateway seal-open --all), and start them all at the one version (ADR-0051)", errInstanceMismatch, r.holder, labelsReading(r.labels), labelsReading(as.labels), labelsVersion)
		case leaseKeyHistory(r.keyHistory) != leaseKeyHistory(as.keyHistory):
			return fmt.Errorf("%w: gateway instance %s serves the database answering the key history of version %q, and this instance answers version %q; every instance serving one database at once answers one key history: the move to keyHistoryVersion \"2\" is not made one instance at a time; stop every instance, and start them all with one keyHistoryVersion (ADR-0062)", errInstanceMismatch, r.holder, leaseKeyHistory(r.keyHistory), leaseKeyHistory(as.keyHistory))
		case r.engineVersion == "":
			return fmt.Errorf("%w: gateway instance %s serves the database, and its row of the start lease records no engine configuration version, and this instance is at engineVersion %q; an instance is not started beside one whose version is not known: stop every instance, and start them all at one engineVersion (ADR-0091)", errInstanceMismatch, r.holder, as.engineVersion)
		case r.engineVersion != as.engineVersion:
			return fmt.Errorf("%w: gateway instance %s serves the database at engineVersion %q, and this instance is at engineVersion %q; every instance serving one database at once runs one engine configuration version: a move to another version is not made one instance at a time; stop every instance, change engineVersion, and start them all at the one version (ADR-0091)", errInstanceMismatch, r.holder, r.engineVersion, as.engineVersion)
		}
		if err := sharedLimitsRefusal(as, r.holder, r.sharedLimits); err != nil {
			return err
		}
	}
	return nil
}

// leaseKeyHistory is the key-history version a row or an instance records:
// "1" where it names none.
func leaseKeyHistory(version string) string {
	if version == "" {
		return keyHistoryVersion
	}
	return version
}

// labelsReading is how an instance reads the session a request names, as
// admitBeside's refusal says it.
func labelsReading(labels bool) string {
	if labels {
		return "reading the session a request names as a label in its scope (engineVersion " + labelsVersion + " or later)"
	}
	return "reading the session a request names as its id (an engineVersion before " + labelsVersion + ")"
}

// pgHoldEveryInstance is what gateway store remove-scope and gateway store
// migrate hold, in the transaction open on c, for the transaction's whole
// time: the lease's lock, so no start takes a row meanwhile, and every row
// of the lease FOR UPDATE, so a write of an instance whose row ran out fails
// at its fence; refused at once while a write still holds a row, and while
// any row is live. what names the command in its refusal.
func pgHoldEveryInstance(c *pgConn, what string) error {
	if _, err := c.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgStartLeaseLock)); err != nil {
		return err
	}
	if _, err := c.exec(`SELECT 1 FROM gateway.start_lease FOR UPDATE NOWAIT`); pgCode(err) == pgLockNotAvailable {
		return fmt.Errorf("%w: a gateway instance serves the database, or its start lease ran out and a write of that instance still holds it; stop the gateway, then %s", errStartLeaseHeld, what)
	} else if err != nil {
		return err
	}
	rows, err := c.exec(pgStartLeaseLiveCount)
	if err != nil {
		return err
	}
	if n, _ := pgInt8(rows.rows[0][0]); n > 0 {
		return fmt.Errorf("%w: a gateway instance serves the database by a start lease that is live (%d in all); stop the gateway, then %s", errStartLeaseHeld, n, what)
	}
	return nil
}

// pgRefuseRotated refuses, by name, a database a store rotation marked
// rotated away from (gateway.rotated): a removal appended to its registry
// would break the link the new store's continuation names. The commands
// that hold every row of the lease without taking it (store remove-scope)
// call it after pgHoldEveryInstance, in the same transaction.
func pgRefuseRotated(c *pgConn) error {
	mark, err := c.exec(`SELECT continuation FROM gateway.rotated`)
	if err != nil {
		return err
	}
	if len(mark.rows) > 0 {
		return errStoreRotated(rotatedMarkPrefix + string(mark.rows[0][0]))
	}
	return nil
}

// onItsConnection runs fn in a write transaction on the lease's own
// connection, within bound, opening the connection again where it failed.
// The transaction is the kind's (transactOn), with bound for its
// statements, and holds no fence.
func (l *pgStartLease) onItsConnection(bound time.Duration, fn func(pgTx) error) error {
	l.ownMu.Lock()
	defer l.ownMu.Unlock()
	deadline := time.Now().Add(bound)
	if l.own != nil && (l.own.broken || l.own.status != 'I') {
		l.own.close()
		l.own = nil
	}
	if l.own == nil {
		c, err := pgConnect(l.kind.pool.dsn, deadline)
		if err != nil {
			return err
		}
		l.own = c
	}
	view := *l.kind
	view.operation = bound
	view.fence = ""
	return view.transactOn(l.own, deadline, pgWriteCommitted, fn)
}

func (l *pgStartLease) closeOwn() {
	l.ownMu.Lock()
	defer l.ownMu.Unlock()
	if l.own != nil {
		l.own.close()
		l.own = nil
	}
}

// renew renews the lease, each renewal bounded by pgStartLeaseBound. A
// lease no longer held -- expired, or taken by another instance -- is
// errStartLeaseLost; any other failure is the renewal's.
//
// A renewal that reads its row's renewed earlier than the one the take or
// the last acknowledged renewal wrote finds that the database went back: a
// commit it acknowledged is gone (renewedBack).
func (l *pgStartLease) renew() error {
	sent := time.Now()
	held := false
	var before, after int64
	// the mark as the instance counts now: a move after this read is
	// handed to keep, which renews again
	mark := int64(0)
	if c := l.marker.Load(); c != nil {
		mark = c.aloneMark()
	}
	err := l.onItsConnection(l.bound, func(tx pgTx) error {
		rows, err := tx.exec(pgStartLeaseRenew, l.holder, pgInterval(l.period), mark)
		if err != nil {
			return err
		}
		if held = len(rows.rows) == 1; held {
			var ok1, ok2 bool
			before, ok1 = pgInt8(rows.rows[0][1])
			after, ok2 = pgInt8(rows.rows[0][2])
			if !ok1 || !ok2 {
				return errors.New("store: the renewal's times did not read")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !held {
		return fmt.Errorf("%w: gateway instance %s's start lease expired or another instance holds it", errStartLeaseLost, l.holder)
	}
	return l.renewedBack(l.acknowledged(sent, before, after))
}

// renewedBack is what a renewal the database acknowledged answers: nil, or,
// where it found the database went back (acknowledged), errDatabaseWentBack.
// From that finding on, the instance takes up no handed-over session
// (ADR-0084, decision 4, step 2), the kind makes no series and writes no
// receipt (pgKind.wentBack), the gateway admits, seals and hands over
// nothing (gatewayService.kindWentBackRefusal), and keep reports the
// finding as it reports a lost
// lease, so the instance stops serving every session it holds, with or
// without storage.handOver (#740): its count and chain head of each are
// in memory, and the store may no longer hold the receipts they end with.
func (l *pgStartLease) renewedBack(wentBack bool) error {
	if !wentBack {
		return nil
	}
	if l.kind != nil {
		l.kind.takeups.stop(takeupLeaseWentBack)
		if l.kind.wentBack != nil {
			l.kind.wentBack.Store(true)
		}
	}
	return fmt.Errorf("%w: gateway instance %s's renewal read its row of the start lease renewed earlier than a renewal the database acknowledged: the database lost commits it acknowledged; the instance stops, and signs no further receipt", errDatabaseWentBack, l.holder)
}

// acknowledged takes in a renewal the database acknowledged, sent at sent,
// which read its row's renewed as before and wrote after (microseconds
// since the epoch), and answers whether before is earlier than the renewed
// the take or the last acknowledged renewal wrote: the database went back.
func (l *pgStartLease) acknowledged(sent time.Time, before, after int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.until = sent.Add(l.period)
	wentBack := l.acked != 0 && before < l.acked
	l.acked = after
	return wentBack
}

func (l *pgStartLease) heldUntil() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.until
}

// keep renews the lease every interval until ctx ends. It calls lost, and
// returns, when the lease is gone, or when a renewal has failed and less
// than one interval of the lease is certainly left: each renewal ends
// within its bound, half an interval, so the instance stops serving with
// half an interval of the lease left at least.
//
// The interval runs from s, when the last renewal that took effect (the
// take, at first) was sent, the time heldUntil counts the period from: a
// renewal is sent at s plus one interval, and one interval after each so
// sent that failed, and never later than one interval before heldUntil. So
// one is sent once less than one interval of the lease is certainly left,
// at s+20 s, or one sent before then is in flight; either ends within its
// bound, and fails then as a loss: the stop comes by s+25 s.
//
// Nor is one sent sooner than its bound after s, so that they come one per
// bound at most, whatever the period, the interval and the time a renewal
// takes: where the period is not longer than an interval and a bound, a
// renewal can take effect once one interval before heldUntil has passed,
// and the next would then be sent at once, and so on without a pause.
// Where the period is three intervals and the bound half one, as every
// start's are, this moves none: s+10 s and s+20 s both come after s+5 s.
// One that failed is followed by the next of the interval, one interval
// after it, or by the one at the limit above, whose failure is a loss.
//
// A move of the shared count to alone or back (moved, ADR-0100 §7) is
// written at once by one more renewal, which carries the mark, after the
// renewal in flight where one is: within two of the lease's bounds of the
// move. A renewal sent for a move is judged as every renewal is (loss),
// and moves the interval only where it took effect, becoming s: one that
// failed postpones no renewal of the interval, and so neither the stop nor
// the renewal that writes the mark after its failed write, which is sent
// within one interval of the move.
func (l *pgStartLease) keep(ctx context.Context, lost func(error)) {
	l.keepBy(ctx, l.renew, lost)
}

// keepBy is keep over renew, which the tests answer.
func (l *pgStartLease) keepBy(ctx context.Context, renew func() error, lost func(error)) {
	// due is when the next renewal of the interval is sent
	due := l.heldUntil().Add(l.every - l.period)
	timer := time.NewTimer(l.every)
	defer timer.Stop()
	for {
		held := l.heldUntil()
		if last := held.Add(-l.every); last.Before(due) {
			due = last
		}
		if first := held.Add(l.bound - l.period); due.Before(first) {
			due = first
		}
		timer.Reset(time.Until(due))
		ofTheInterval := false
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			ofTheInterval = true
		case <-l.moved:
		}
		sent := time.Now()
		err := renew()
		if loss := l.loss(err); loss != nil {
			lost(loss)
			return
		}
		switch {
		case err == nil:
			// it took effect, and s is its send
			due = l.heldUntil().Add(l.every - l.period)
		case ofTheInterval:
			for !due.After(sent) {
				due = due.Add(l.every)
			}
		}
	}
}

// loss is what keep reports of a renewal's outcome err, nil where the
// renewal goes on: a lease gone, a database found gone back
// (renewedBack), or a renewal that failed with less than one interval of
// the lease certainly left.
func (l *pgStartLease) loss(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errStartLeaseLost), errors.Is(err, errDatabaseWentBack):
		return err
	case !time.Now().Before(l.heldUntil().Add(-l.every)):
		return fmt.Errorf("%w: gateway instance %s's start lease could not be renewed and runs out within %s: %v", errStartLeaseLost, l.holder, l.every, err)
	}
	return nil
}

// markStopping writes this instance's stopping mark on its row, with the
// stop bound seconds (ADR-0084, decision 3), on the lease's connection and
// within its bound, as the release is written. It answers whether the mark
// was written: a row that has run out, or is marked already, is not
// written; a failure is the statement's.
func (l *pgStartLease) markStopping(seconds int64) (bool, error) {
	marked := false
	err := l.onItsConnection(l.bound, func(tx pgTx) error {
		rows, err := tx.exec(pgStartLeaseMarkStopping, l.holder, seconds, pgInterval(l.kind.fenceMargin()))
		marked = err == nil && len(rows.rows) == 1
		return err
	})
	return marked && err == nil, err
}

// release expires the lease, on a clean stop, so the next instance starts
// at once, and closes the lease's connection. A lease already gone is no
// error.
func (l *pgStartLease) release() error {
	defer l.closeOwn()
	return l.onItsConnection(l.bound, func(tx pgTx) error {
		_, err := tx.exec(pgStartLeaseRelease, l.holder)
		return err
	})
}

// markBy has each renewal write how c counts the request limits
// (limits_alone, ADR-0100 §7), and a move of c to alone or back handed to
// keep, which writes it at once by a renewal. The hand-over never waits:
// moved holds one move, and a move made while one is held is written by the
// renewal that one sends, which reads the state as it then stands.
func (l *pgStartLease) markBy(c *sharedCount) {
	l.marker.Store(c)
	moved := func() {
		select {
		case l.moved <- struct{}{}:
		default:
		}
	}
	c.onMove.Store(&moved)
}

// aloneMark is the mark of another live instance counting the request
// limits alone (ADR-0100 §7): its n, and the key digests of the scopes its
// row's record lists (shared_limits, ADR-0100 §1): every scope it serves,
// so every scope it can count alone, since a re-read writes an added scope
// on the row before it serves it, and a removed one stays listed. scopes
// is nil where the record does not read as form 1 listing a scope -- none,
// off, a form this gateway does not read, or form 1 listing nothing -- and
// the mark then lowers every scope. A start under limits.shared is refused
// beside a live row of none, off or an unread form (sharedLimitsRefusal),
// and an instance that counts a scope alone lists it, so only a row
// written outside the gateway carries such a mark; one whose scopes are
// not known admits less, never more.
type aloneMark struct {
	n      int64
	scopes map[string]string
}

// lowers is whether the mark takes its share of the scope whose key digest
// is kd.
func (m aloneMark) lowers(kd string) bool {
	if m.scopes == nil {
		return true
	}
	_, listed := m.scopes[kd]
	return listed
}

// pgLiveMarks reads the rows pgStartLeaseLiveMarks answers: the live
// instances, own among them, and the mark of each other one counting the
// request limits alone, its n and the scopes its record lists (ADR-0100
// §7). A row with no mark (NULL) counts together, or is not under
// limits.shared. A mark that does not read as a whole number of 1 or more
// fails the read: the count that made it keeps the last N and the last
// marks, and the start's count fails the start, as every count that fails
// does. A marked row's record that does not read as form 1 lowers every
// scope (aloneMark).
func pgLiveMarks(rows pgRows, own string) (int, []aloneMark, error) {
	var alone []aloneMark
	for _, r := range rows.rows {
		if len(r) != 3 || r[0] == nil {
			return 0, nil, errors.New("store: the live instances did not read")
		}
		if string(r[0]) == own || r[1] == nil {
			continue
		}
		n, ok := pgInt8(r[1])
		if !ok || n < 1 {
			return 0, nil, fmt.Errorf("store: the mark of gateway instance %s counting the request limits alone did not read", r[0])
		}
		mark := aloneMark{n: n}
		if r[2] != nil {
			if record, ok := readSharedLimits(string(r[2])); ok && !record.off && len(record.scopes) > 0 {
				mark.scopes = record.scopes
			}
		}
		alone = append(alone, mark)
	}
	return len(rows.rows), alone, nil
}

// recordSharedLimits writes record, with the scope key each of its key
// digests is of, on this instance's row of the start lease (ADR-0100 §3):
// under the lease's lock, where no other live row counts a scope record
// lists by other values (sharedLimitsRefusal), in a write transaction of the
// kind, fenced as each is. A row that records none, or a record this gateway
// does not read, refuses it too. Of a re-read here and a start or another
// re-read elsewhere, the second reads the first's row, committed.
func (k *pgKind) recordSharedLimits(record string, names map[string]string) error {
	if k.fence == "" {
		return errors.New("store: an instance that holds no start lease records no limits on it")
	}
	if _, ok := readSharedLimits(record); !ok {
		return errors.New("store: the record of how this instance counts the request limits did not read")
	}
	as := k.instance
	as.sharedLimits, as.sharedScopeNames = record, names
	holder := k.fence
	return k.ofNoScope().transact(pgWriteCommitted, func(tx pgTx) error {
		if _, err := tx.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgStartLeaseLock)); err != nil {
			return err
		}
		read, err := tx.exec(pgStartLeaseRows)
		if err != nil {
			return err
		}
		for _, row := range read.rows {
			if live, _ := pgBool(row[5]); !live || string(row[0]) == holder {
				continue
			}
			if err := sharedLimitsRefusal(as, string(row[0]), string(row[9])); err != nil {
				return err
			}
		}
		wrote, err := tx.exec(pgStartLeaseSharedLimits, holder, record)
		if err != nil {
			return err
		}
		if len(wrote.rows) != 1 {
			return fmt.Errorf("%w: gateway instance %s holds no row of the start lease; nothing is written", errStartLeaseLost, holder)
		}
		return nil
	})
}

// holdFence is the fence of a write transaction of a kind that holds the
// lease: the lease's row, this instance's with more than the fence's
// margin left, held FOR KEY SHARE until the transaction ends.
func (k *pgKind) holdFence(tx pgTx) error {
	if k.fence == "" {
		return nil
	}
	rows, err := tx.exec(pgStartLeaseFence, k.fence, pgInterval(k.fenceMargin()))
	if err != nil {
		return err
	}
	if len(rows.rows) != 1 {
		return fmt.Errorf("%w: gateway instance %s no longer holds the start lease with %s of it to spare; nothing is written", errStartLeaseLost, k.fence, k.fenceMargin())
	}
	return nil
}
