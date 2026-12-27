package main

// `gateway store abandon-action-key` (ADR-0097 §9, option B; gateway #839):
// an action key of a scope identifier's journal on the PostgreSQL kind that
// will never settle, abandoned by an operator. The transaction is the
// migration login acting as the owner, under the migration's lock, tried
// and never waited for, as gateway store record-references takes it: a
// migration, a removal or a retention run beside it refuses it (exit 3).
// Instances may serve meanwhile: a key whose last attempt's claim a live
// instance holds within the longest bound a dispatch may run is refused,
// since its dispatch may still be under way.
//
// The abandonment is a row of gateway.action_abandonments, which the owner
// alone writes (schema version 21): the row is the authority, so an
// instance, whose login may read its own scope's rows and write none,
// cannot abandon a key. The row is made from the journal's own row of the state it names,
// in the statement that inserts it -- the answer by the SHA-256 of its
// bytes, or the dispatch claim by its attempt, holder and time written --
// so it names the state the transaction read. The operator journal's entry
// naming the same, signed by the key in force as remove-scope's entry is,
// is inserted in the same transaction: the trail, not the authority.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const storeAbandonActionKeyUsage = `usage:
  gateway store abandon-action-key (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> (--seed <file> | --config <engine.json>) --scope <identifier> --key <key> --by <label> [--timeout <seconds>]
Abandons an action key of the scope identifier's action journal on the
PostgreSQL kind that will never settle (ADR-0097 §9): a key answered uncertain
that no read-back resolves, or whose answer does not read, named by the SHA-256
of its answer's bytes; or a key dispatched without an answer, named by its last
begun attempt, the holder and the time written of its dispatch claim. --key is
the key, or its entry's name. As the migration login acting as the owner role,
under the migration's lock, tried: exit 3 while another command holds it. The
abandonment is a row of gateway.action_abandonments, which no instance can
write, and an entry of the operator journal, signed by the key in force, in
one transaction. It counts while the key's state is the one it names; gateway
store remove-scope removes it with the scope's journal. Retention and gateway
store remove-scope and rotate then read the key as not pending, and name it;
a rotation carries no abandonment. Refused where the key is not pending, where
the journal holds no such key, where its state is abandoned already, and where
its dispatch claim is held by a live instance within the longest bound a
dispatch may run. Check the key's target, through the write source itself,
first: a caller that sends the key again may write twice. --by is a label,
recorded and not checked. Prints the entry inserted, as its line.`

// abandonHeldBound is the longest a dispatch may still run at the instance
// that holds its claim, after the claim's time, under any configuration
// (actionHeldBound): the kind's longest operation bound, the longest source
// timeout --source-timeout admits, the wait for its process, and the
// margin. A claim a live instance holds within it is refused; a stopped
// instance's is not.
const abandonHeldBound = 600*time.Second + maxSourceTimeout + sourceWaitDelay + actionHeldMargin

// errAbandonLockHeld is the migration's lock held by another command.
var errAbandonLockHeld = errors.New("the migration's lock on the database is held: gateway store migrate, retain, remove-scope, rotate-key, rotate, record-references or another abandon-action-key is running there; nothing was abandoned")

// storeAbandonOptions is the command line, the connection apart.
type storeAbandonOptions struct {
	roles          pgRoles
	seed, config   string
	scope, key, by string
	timeout        time.Duration
	now            func() time.Time
	stamp          func() string
	// keyVersion, keyPub and keyAlg are the configuration's key service's,
	// "" where the seed signs (ADR-0050)
	keyVersion, keyPub, keyAlg string
}

func cmdStoreAbandonActionKey(args []string, stdout, stderr io.Writer) int {
	return cmdStoreAbandonActionKeyAt(args, stdout, stderr, nowStamp, time.Now)
}

// cmdStoreAbandonActionKeyAt is the command, its entry stamped by stamp and
// a claim's age read against now.
func cmdStoreAbandonActionKeyAt(args []string, stdout, stderr io.Writer, stamp func() string, now func() time.Time) int {
	const command = "store abandon-action-key"
	usage := storeAbandonActionKeyUsage
	flags, code := storeFlags(args, []string{"--connection-file", "--connection-env", "--owner", "--runtime", "--seed", "--config", "--scope", "--key", "--by", "--timeout"}, command, usage, stderr)
	if code != 0 {
		return code
	}
	if (flags["--seed"] == "") == (flags["--config"] == "") || flags["--scope"] == "" || flags["--key"] == "" || flags["--by"] == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if msg := abandonFlagsRefusal(flags["--scope"], flags["--key"], flags["--by"]); msg != "" {
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, msg, usage)
		return 2
	}
	timeout, ok := storeTimeout(flags, command, usage, stderr)
	if !ok {
		return 2
	}
	spec, code := storeConnectionSpec(flags, command, stderr)
	if code != 0 {
		return code
	}
	o := storeAbandonOptions{
		roles: pgRoles{owner: flags["--owner"], runtime: flags["--runtime"]},
		seed:  flags["--seed"], config: flags["--config"], scope: flags["--scope"], key: flags["--key"], by: flags["--by"],
		timeout: timeout, now: now, stamp: stamp,
	}
	line, note, err := storeAbandonActionKey(spec, o)
	if err != nil {
		fmt.Fprintln(stderr, command+":", err)
		if errors.Is(err, errAbandonLockHeld) {
			return 3
		}
		return 1
	}
	stdout.Write(line)
	fmt.Fprintln(stderr, command+":", note)
	return 0
}

// abandonFlagsRefusal is the refusal of a scope, a key or a label that is
// not of its form, "" where each is.
func abandonFlagsRefusal(scope, key, by string) string {
	switch {
	case !isScopeIdentifier(scope):
		return "--scope is a scope identifier: " + scopeForm
	case scope == unscopedMarker:
		return `--scope may not be "unscoped": a key of the action journal of no scope is not abandoned`
	case len(key) > 1024:
		return "--key is at most 1024 bytes"
	case strings.ContainsFunc(key, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		// the key is said back in a refusal, one line of standard error
		return "--key holds a control character; name the key by its entry instead"
	case !isScopeIdentifier(by):
		return "--by is a label of the form of a scope identifier: " + scopeForm
	}
	return ""
}

// storeAbandonActionKey reads the seed, or the configuration naming it and
// the key version, and the connection string, and abandons the key, the
// entry signed by the key in force (commandSigner, ADR-0050).
func storeAbandonActionKey(spec *storageSpec, o storeAbandonOptions) ([]byte, string, error) {
	seedPath := o.seed
	if o.config != "" {
		data, err := readBounded(o.config, maxEngineConfigBytes)
		if err != nil {
			return nil, "", fmt.Errorf("engine configuration: %v", err)
		}
		cfg, err := parseEngineConfig(data)
		if err != nil {
			return nil, "", err
		}
		if cfg.storage == nil {
			return nil, "", errors.New("the engine configuration names the filesystem kind; gateway abandon-action-key abandons a key of its store")
		}
		seedPath, o.keyVersion, o.keyPub, o.keyAlg = cfg.seed, cfg.signingKeyVersion, cfg.signingPublicKey, cfg.signingKeyAlgorithm
	}
	seed, err := loadSeed(seedPath)
	if err != nil {
		return nil, "", fmt.Errorf("seed: %w", err)
	}
	dsn, err := storageConnection(spec)
	if err != nil {
		return nil, "", err
	}
	sig, err := commandSigner(o.keyVersion, o.keyPub, o.keyAlg, seed)
	if err != nil {
		return nil, "", err
	}
	return pgAbandonActionKey(dsn, o, newSigningKey(sig))
}

// pgAbandonActionKey is the command's transaction: the row and the entry
// committed together, or neither.
func pgAbandonActionKey(dsn pgDSN, o storeAbandonOptions, priv *signingKey) (line []byte, note string, err error) {
	if !pgRoleName(o.roles.owner) || !pgRoleName(o.roles.runtime) {
		return nil, "", errors.New("store: a role's name is 1 to 63 bytes with no NUL and no double quote")
	}
	if o.roles.owner == o.roles.runtime {
		return nil, "", errors.New("store: the owner role and the run-time role are two roles")
	}
	deadline := time.Now().Add(o.timeout)
	c, err := pgConnect(dsn, deadline)
	if err != nil {
		return nil, "", err
	}
	defer c.close()
	if err := c.conn.SetDeadline(deadline); err != nil {
		return nil, "", pgTransport(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', false)`); err != nil {
		return nil, "", err
	}
	if err := pgServerHolds(c); err != nil {
		return nil, "", err
	}
	if err := pgMigrationRolesHold(c, o.roles); err != nil {
		return nil, "", err
	}
	failed := func(err error) ([]byte, string, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return nil, "", err
	}
	refused := func(err error) ([]byte, string, error) {
		return failed(fmt.Errorf("%v; nothing was abandoned", err))
	}
	if _, err := c.exec("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE"); err != nil {
		return nil, "", err
	}
	locked, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $2, true),
		pg_catalog.pg_try_advisory_xact_lock($3)`, o.roles.owner, pgNoScope, int64(pgMigrationLock))
	if err != nil {
		return failed(err)
	}
	if len(locked.rows) != 1 || len(locked.rows[0]) != 4 {
		return failed(errors.New("store: the migration's lock did not answer"))
	}
	if got, ok := pgBool(locked.rows[0][3]); !ok {
		return failed(errors.New("store: the migration's lock did not answer"))
	} else if !got {
		return failed(errAbandonLockHeld)
	}
	set := pgShippedMigrations()
	recorded, err := pgAppliedMigrations(c, o.roles.owner)
	if err != nil {
		return failed(err)
	}
	if err := pgRecordedMatch(recorded, set); err != nil {
		return failed(err)
	}
	if len(recorded) != len(set.versions) {
		return refused(fmt.Errorf("store: the database's schema is at version %d and this gateway's is %d; gateway store migrate raises it first", len(recorded), len(set.versions)))
	}
	if err := pgRefuseRotated(c); err != nil {
		return failed(err)
	}
	tx := pgTx{c}
	// the registry, the removal records and the operator journal, of no
	// scope, read in the transaction that inserts the entry (ADR-0056 §5)
	registry, present, err := pgLog{name: "registry"}.readTx(tx, 0)
	if err != nil {
		return failed(err)
	}
	if !present {
		return refused(errors.New("the registry is not there; a gateway makes it when it starts, and its walk names the key the entry is signed under"))
	}
	walk, err := engineWalk(registry, priv.held())
	if err != nil {
		return failed(err)
	}
	if err := heldUnderAnotherKey(registry, walk.keys, priv.public, nil, nil); err != nil {
		return refused(err)
	}
	removals, _, err := pgRemovalFile(tx)
	if err != nil {
		return failed(err)
	}
	journalRows, err := pgJournalFile(tx, operatorJournal)
	if err != nil {
		return failed(err)
	}
	// the entry is the abandonment's trail whatever the configuration's
	// version: the journal is begun here if it is not there yet
	journal := beginPgOperatorJournalFrom(journalRows, operatorJournalVersion, priv, walk, registry, removals, o.stamp)
	admitted, err := pgAdmissionLines(tx)
	if err != nil {
		return failed(err)
	}
	admissions := onceAdmissions(func() []byte { return admitted })
	walk.admitStatements(admissions)

	// the scope's journal, its read-backs and its abandonments
	row := pgRowScope(o.scope)
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		return failed(err)
	}
	read, err := pgReadJournal(tx, row)
	if err != nil {
		return failed(fmt.Errorf("the scope identifier's action journal could not be read: %v", err))
	}
	k, err := abandonedKey(read.keysRead(), o.key, o.scope)
	if err != nil {
		return failed(err)
	}
	var all []*storedReceipt
	if k.pending == "" && k.uncertain && k.at != nil {
		records, _, err := scanRecords(bytes.NewReader(removals), walk.keys)
		if err != nil {
			return failed(err)
		}
		ret := &retention{removals: records.artifacts, sessions: records.sessions}
		if all, err = pgScopeReadBacks(tx, row, []*vObject{k.at}, walk.keys, admissions, ret); err != nil {
			return failed(err)
		}
	}
	already, err := pgActionAbandonments(tx, row)
	if err != nil {
		return failed(err)
	}
	a, err := abandonmentOf(k, all, already, o.scope)
	if err != nil {
		return failed(err)
	}
	var made pgRows
	if a.answerDigest != "" {
		made, err = c.exec(`INSERT INTO gateway.action_abandonments (scope, entry, answer_digest)
			SELECT scope, entry, pg_catalog.encode(pg_catalog.sha256(data), 'hex') FROM gateway.action_records
			WHERE scope = $1 AND entry = $2 AND name = 'answer' AND pg_catalog.encode(pg_catalog.sha256(data), 'hex') = $3`, row, a.entry, a.answerDigest)
	} else {
		// a claim a live instance holds within the bound may be a dispatch
		// still under way (ADR-0097 §9; actionHeldBound)
		live, err := pgHolderLive(tx, a.begun.holder)
		if err != nil {
			return failed(err)
		}
		if age := o.now().Sub(time.UnixMicro(a.begun.written)); live && age < abandonHeldBound {
			return refused(fmt.Errorf("action %s in the action journal of scope identifier %s is claimed for its attempt %d by %s, an instance that is live, %s ago, within the longest bound a dispatch may run (%s): its dispatch may be under way; stop that instance, or wait for the bound to pass",
				k.named, o.scope, a.begun.n, a.begun.holder, age.Round(time.Second), abandonHeldBound))
		}
		made, err = c.exec(`INSERT INTO gateway.action_abandonments (scope, entry, attempt, holder, written)
			SELECT scope, namespace, attempt, holder, written FROM gateway.action_attempts
			WHERE scope = $1 AND namespace = $2 AND attempt = $3 AND holder = $4 AND NOT closed
				AND (EXTRACT(EPOCH FROM written) * 1000000)::int8 = $5`, row, a.entry, int64(a.begun.n), a.begun.holder, a.begun.written)
	}
	if err != nil {
		return failed(err)
	}
	if made.tag != "INSERT 0 1" {
		return refused(errors.New("the key's state changed while the call read it"))
	}
	// the entry, of no scope, in the same transaction
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
		return failed(err)
	}
	if err := journal.atEnd(tx); err != nil {
		return refused(fmt.Errorf("journal: %w", err))
	}
	if line, err = journal.entryLine(abandonmentBody(o.by, o.scope, a)); err != nil {
		return refused(fmt.Errorf("journal: %w", err))
	}
	if err := pgInsertJournalRow(tx, journal.ordinal, line); err != nil {
		return failed(err)
	}
	if journalCutOff != nil {
		if err := journalCutOff(); err != nil {
			return refused(err)
		}
	}
	done, err := c.exec("COMMIT")
	if err != nil {
		return nil, "", fmt.Errorf("the commit's answer did not arrive, or came with a warning, so whether the key was abandoned is not known: %v; a second run says whether it is", err)
	}
	if done.tag != "COMMIT" {
		return nil, "", errors.New("the database rolled the abandonment back; nothing was abandoned")
	}
	return line, fmt.Sprintf("action %s in the action journal of scope identifier %s is abandoned at %s; check the key's target, through the write source itself, for whether its write took effect: a caller that sends the key again may write twice", k.named, o.scope, abandonedState(a)), nil
}
