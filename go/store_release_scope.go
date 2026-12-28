package main

// `gateway store release-scope` (ADR-0095 §8; gateway #767): a scope
// identifier that gateway store remove-scope marked removed on the
// PostgreSQL kind released by an operator, so that the next start or
// re-read naming it records it anew. The transaction is the migration login
// acting as the owner, under the migration's lock, tried and never waited
// for, as gateway store abandon-action-key takes it: a migration, a
// removal, a retention run or another owner command beside it refuses it
// (exit 3). Instances may serve meanwhile.
//
// The mark is the identifier's row of gateway.scope_identifiers in the
// state 'removed', which the run-time role can neither change nor delete:
// the row is the authority. The release deletes the identifier's rows of
// gateway.scope_removal_holders and then that row, each held to the count
// read, and inserts the operator journal's release-scope entry, signed by
// the key in force as remove-scope's entry is, in the same transaction: the
// trail, not the authority. It is refused while an instance whose row of
// the start lease was live at the removal still runs (a holder whose row is
// live now), since such an instance may hold the scope's old sessions in
// memory, and its writes would pass the keys once the identifier is
// recorded again (ADR-0095 §14, threat 4).

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// releaseScopeKind is the operator journal's body of a release (ADR-0056
// §4, amended by ADR-0095 §8).
const releaseScopeKind = "release-scope"

const storeReleaseScopeUsage = `usage:
  gateway store release-scope (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> (--seed <file> | --config <engine.json>) --scope <identifier> --by <label> [--timeout <seconds>]
Releases a scope identifier that gateway store remove-scope marked removed
on the PostgreSQL kind (ADR-0095 §8): its record is deleted, so the next start
or re-read that names it records it anew, with no session, label, action key
or abandonment of the scope removed. As the migration login acting as the
owner role, under the migration's lock, tried: exit 3 while another command
holds it. Refused, nothing released, where the identifier is not marked
removed, and while an instance whose row of the start lease was live at the
removal still runs: stop it first. The release is an entry of the operator
journal, signed by the key in force, in the same transaction. --by is a
label, recorded and not checked. Prints the entry inserted, as its line.`

// errReleaseOnTheFilesystemKind is the refusal of a configuration of the
// filesystem kind, whose gateway store remove-scope marks nothing (gateway
// #852).
var errReleaseOnTheFilesystemKind = errors.New("the engine configuration names the filesystem kind, which marks no scope identifier removed: a start there begins a removed scope anew; nothing was released")

// configOfTheFilesystemKind is whether the configuration at path reads and
// names the filesystem kind; one that does not read is left to the call.
func configOfTheFilesystemKind(path string) bool {
	data, err := readBounded(path, maxEngineConfigBytes)
	if err != nil {
		return false
	}
	cfg, err := parseEngineConfig(data)
	return err == nil && cfg.storage == nil
}

// errReleaseLockHeld is the migration's lock held by another command.
var errReleaseLockHeld = errors.New("the migration's lock on the database is held: gateway store migrate, retain, remove-scope, rotate-key, rotate, record-references, abandon-action-key or another release-scope is running there; nothing was released")

// storeReleaseOptions is the command line, the connection apart.
type storeReleaseOptions struct {
	roles        pgRoles
	seed, config string
	scope, by    string
	timeout      time.Duration
	stamp        func() string
	// keyVersion, keyPub and keyAlg are the configuration's key service's,
	// "" where the seed signs (ADR-0050)
	keyVersion, keyPub, keyAlg string
}

func cmdStoreReleaseScope(args []string, stdout, stderr io.Writer) int {
	return cmdStoreReleaseScopeAt(args, stdout, stderr, nowStamp)
}

// cmdStoreReleaseScopeAt is the command, its entry stamped by stamp.
func cmdStoreReleaseScopeAt(args []string, stdout, stderr io.Writer, stamp func() string) int {
	const command = "store release-scope"
	usage := storeReleaseScopeUsage
	flags, code := storeFlags(args, []string{"--connection-file", "--connection-env", "--owner", "--runtime", "--seed", "--config", "--scope", "--by", "--timeout"}, command, usage, stderr)
	if code != 0 {
		return code
	}
	if (flags["--seed"] == "") == (flags["--config"] == "") || flags["--scope"] == "" || flags["--by"] == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	switch {
	case !isScopeIdentifier(flags["--scope"]):
		fmt.Fprintf(stderr, "%s: --scope is a scope identifier: %s\n%s\n", command, scopeForm, usage)
		return 2
	case flags["--scope"] == unscopedMarker:
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, removeUnscopedRefusal, usage)
		return 2
	case !isScopeIdentifier(flags["--by"]):
		fmt.Fprintf(stderr, "%s: --by is a label of the form of a scope identifier: %s\n%s\n", command, scopeForm, usage)
		return 2
	}
	timeout, ok := storeTimeout(flags, command, usage, stderr)
	if !ok {
		return 2
	}
	// a configuration of the filesystem kind is refused before the
	// connection is read, which it does not name
	if flags["--config"] != "" && configOfTheFilesystemKind(flags["--config"]) {
		fmt.Fprintln(stderr, command+":", errReleaseOnTheFilesystemKind)
		return 1
	}
	spec, code := storeConnectionSpec(flags, command, stderr)
	if code != 0 {
		return code
	}
	o := storeReleaseOptions{
		roles: pgRoles{owner: flags["--owner"], runtime: flags["--runtime"]},
		seed:  flags["--seed"], config: flags["--config"], scope: flags["--scope"], by: flags["--by"],
		timeout: timeout, stamp: stamp,
	}
	line, note, err := storeReleaseScope(spec, o)
	if err != nil {
		fmt.Fprintln(stderr, command+":", err)
		if errors.Is(err, errReleaseLockHeld) {
			return 3
		}
		return 1
	}
	stdout.Write(line)
	fmt.Fprintln(stderr, command+":", note)
	return 0
}

// storeReleaseScope reads the seed, or the configuration naming it and the
// key version, and the connection string, and releases the identifier, the
// entry signed by the key in force (commandSigner, ADR-0050).
func storeReleaseScope(spec *storageSpec, o storeReleaseOptions) ([]byte, string, error) {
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
			return nil, "", errReleaseOnTheFilesystemKind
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
	return pgReleaseScope(dsn, o, newSigningKey(sig))
}

// releaseScopeBody is the operator journal's body of the release of scope.
func releaseScopeBody(by, scope string) *vObject {
	body := newObject()
	body.set("kind", vString(releaseScopeKind))
	body.set("by", vString(by))
	body.set("scope", vString(scope))
	return body
}

// releaseRaced, where a test sets it, runs in the release's transaction
// once everything is written and before the commit.
var releaseRaced func() error

// pgReleaseScope is the command's transaction: the record and the holders
// deleted and the entry inserted together, or none of them.
func pgReleaseScope(dsn pgDSN, o storeReleaseOptions, priv *signingKey) (line []byte, note string, err error) {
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
		return failed(fmt.Errorf("%v; nothing was released", err))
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
		return failed(errReleaseLockHeld)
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
		return refused(err)
	}
	tx := pgTx{c}
	// the identifier's own row, of no scope, held to the commit: no other
	// owner command runs beside this one, and the run-time role changes no
	// row of the table
	row := pgRowScope(o.scope)
	mark, err := pgReadScopeMark(tx, row)
	if err != nil {
		return failed(err)
	}
	if !mark.removed {
		return failed(fmt.Errorf("the scope identifier %s is not marked removed in this store; nothing was released", o.scope))
	}
	if _, err := c.exec(`SELECT 1 FROM gateway.scope_identifiers WHERE scope = $1 AND identifier = $2 AND state = 'removed' FOR UPDATE`, pgNoScope, row); err != nil {
		return failed(err)
	}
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
	// the entry is the release's trail whatever the configuration's
	// version: the journal is begun here if it is not there yet
	journal := beginPgOperatorJournalFrom(journalRows, operatorJournalVersion, priv, walk, registry, removals, o.stamp)
	// the entry, signed here, before the start lease's lock: a signer that
	// is a key service makes a network call (keyServiceDeadline), and none
	// is made while starts and re-reads wait for that lock, as gateway
	// store remove-scope signs before its shared locks. What the entry
	// binds -- the journal's end, the registry's and the removal file's
	// lengths, the body -- is read above; the journal's end is read again
	// under the lock, before the insert
	if line, err = journal.entryLine(releaseScopeBody(o.by, o.scope)); err != nil {
		return refused(fmt.Errorf("journal: %w", err))
	}

	// the holders, each an instance live at the removal, read under the
	// start lease's lock held to the commit: a holder whose row of the
	// lease is live now refuses the release, naming it; one stopped, or
	// whose row ran out after a crash, does not. The wait for the lock,
	// and every wait after it, is bounded on the server by
	// removalSharedLockBound (lock_timeout), not by --timeout, so a start
	// or a re-read waits behind this release no longer than behind a
	// removal: past the bound the release gives up, nothing released
	if _, err := c.exec(`SELECT pg_catalog.set_config('lock_timeout', $1, true)`, strconv.FormatInt(removalSharedLockBound.Milliseconds(), 10)); err != nil {
		return failed(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgStartLeaseLock)); err != nil {
		if pgCode(err) == pgLockNotAvailable {
			return refused(fmt.Errorf("the start lease's lock was held by another transaction for %s, and starts and re-reads would wait behind this release; run it again", removalSharedLockBound))
		}
		return failed(err)
	}
	holders, err := c.exec(`SELECT holder FROM gateway.scope_removal_holders WHERE scope = $1 AND identifier = $2 ORDER BY holder`, pgNoScope, row)
	if err != nil {
		return failed(err)
	}
	var running []string
	for _, h := range holders.rows {
		live, err := pgHolderLive(tx, string(h[0]))
		if err != nil {
			return failed(err)
		}
		if live {
			running = append(running, fmt.Sprintf("gateway instance %s, live when the scope identifier was removed, still runs; stop it first: it may hold the scope's old sessions in memory", h[0]))
		}
	}
	if len(running) > 0 {
		return failed(fmt.Errorf("%s; nothing was released", strings.Join(running, "; ")))
	}
	// the holders, then the record, each held to what was read: no row of
	// gateway.scope_rows refers to a marked record, and no row of the
	// scope is there, so nothing else is deleted (ADR-0095 §7, §8)
	gone, err := c.exec(`DELETE FROM gateway.scope_removal_holders WHERE scope = $1 AND identifier = $2`, pgNoScope, row)
	if err != nil {
		return failed(err)
	}
	if gone.tag != fmt.Sprintf("DELETE %d", len(holders.rows)) {
		return refused(errors.New("the holders of the removal changed while the call read them"))
	}
	gone, err = c.exec(`DELETE FROM gateway.scope_identifiers WHERE scope = $1 AND identifier = $2 AND state = 'removed'`, pgNoScope, row)
	if err != nil {
		return failed(err)
	}
	if gone.tag != "DELETE 1" {
		return refused(errors.New("the scope identifier's record changed while the call read it"))
	}
	// the entry, of no scope, in the same transaction, at the end it was
	// signed at
	if err := journal.atEnd(tx); err != nil {
		return refused(fmt.Errorf("journal: %w", err))
	}
	if err := pgInsertJournalRow(tx, journal.ordinal, line); err != nil {
		return failed(err)
	}
	if releaseRaced != nil {
		if err := releaseRaced(); err != nil {
			return refused(err)
		}
	}
	done, err := c.exec("COMMIT")
	if err != nil {
		return nil, "", fmt.Errorf("the commit's answer did not arrive, or came with a warning, so whether the scope identifier was released is not known: %v; a second run says whether it is still marked", err)
	}
	if done.tag != "COMMIT" {
		return nil, "", errors.New("the database rolled the release back; nothing was released")
	}
	return line, fmt.Sprintf("the scope identifier %s is released; the next start or re-read that names it begins it with no session, label, action key or abandonment. An action key the removal named as retired or abandoned may be sent again by its caller: check its target, through the write source itself, first", o.scope), nil
}
