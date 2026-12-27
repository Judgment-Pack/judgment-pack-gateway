package main

// `gateway store remove-scope` (gateway #434; ADR-0034, option 1; SPEC.md
// §6, "Removing one scope identifier's records"; docs/postgresql-store.md,
// "Removing one scope identifier's rows"): one scope identifier's rows
// removed from the PostgreSQL storage kind -- its sessions, receipts,
// payloads and documents -- its row of gateway.scope_identifiers marked
// removed (ADR-0095 §3), and the removal recorded, in one transaction. A
// start, a re-read or a descriptor capture naming a marked identifier is
// refused by name until gateway store release-scope releases it
// (store_release_scope.go); a second removal of it changes nothing.
//
// The transaction is the migration's: the migration login, SET ROLE to the
// owner for the transaction alone, under the migration's advisory lock, so
// no migration runs beside it. It runs beside live instances (ADR-0095 §3):
// the scope's advisory key, exclusive, ends every transaction of the
// scope's views first and refuses every later one at once; the scope's row
// of gateway.scope_rows holds back every write of a row of the scope; and
// the instances live at its commit, read under the start lease's lock
// late, are recorded as its holders, each of which gateway store
// release-scope waits for until it has stopped. Row security stays forced: the scope's
// rows are read and removed with gateway.scope set to the scope's form, and
// named in every statement besides; the records and the scope identifier's
// row with it set to 'none'. The owner holds DELETE as the tables' owner;
// the run-time role's privileges do not change, and it holds no DELETE on
// a table but documents.
//
// On this kind a session's receipts are of one scope (the foreign key of
// gateway.entries to gateway.series names both), so no session is of mixed
// scopes. A citation may cross scopes in the schema -- a receipt of no
// scope may cite a session of a scope identifier (gateway.entry_citations,
// schema version 13) -- but the write that cites one (/act) cites only
// receipts of its own scope (ADR-0054), so no such row is written: what
// the filesystem kind's command refuses for a citation cannot be here, and
// a row that named a removed session would refuse the removal by its
// foreign key. The scope's action journal goes with its sessions, and the
// call is refused while a key there is pending (store_remove_scope_actions.go;
// ADR-0086, slice 5). A descriptor capture gateway connect
// retained for a platform of the scope is among the scope's blobs and goes
// with them (ADR-0071); a receipt carries the provenance of its own scope's
// capture alone, since the gateway reads it from the source's scope's view.
//
// The records are the filesystem kind's, signed by the key in force (the
// seed's, or a key service's given --config), which is the key the
// registry's walk ends at: a session-removal record for each
// sealed session and a scope-removal record for the call, each read back as
// a verifier reads the removal file before it is kept, and kept in
// gateway.removal_records, whose rows an export writes as the store's
// artifact-removals.jsonl. The transaction commits the records and the
// removal together, or neither.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const storeRemoveScopeUsage = `usage:
  gateway store remove-scope (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> (--seed <file> | --config <engine.json>) --scope <identifier> --by <label> [--timeout <seconds>]
Removes one scope identifier's rows from the PostgreSQL storage kind -- its
sessions, receipts, payloads, documents and action journal -- and marks its
record removed, so no start or re-read records it again until gateway store
release-scope releases it, as the migration login acting as the owner role, in
one transaction that holds the migration's lock. Gateways may serve the
database meanwhile: from its start, a call of the scope is answered that the
scope is being removed, to be sent again, and from its commit that it is
removed; other scopes are served throughout. The instances live at the
removal are recorded, and release-scope waits until each has stopped. Every
lock it waits for is bounded by --timeout. The removal is recorded in the same
transaction, signed by the key in force: given --config, the key service's
key version the configuration names, held to signingPublicKey, or else the
configuration's seed (ADR-0050); given --seed, that seed's key. A registry
holding records under a key the walk does not reach is refused. A
session-removal record for each sealed session and a scope-removal record
for the call, which an export writes as the store's artifact-removals.jsonl
(SPEC.md §1.3a, §6). Refused, naming each key, while a key of the scope's
action journal is pending. The run-time role's privileges do not change.
--by is a label, recorded and not checked. Prints each record kept, as its
line.`

// storeRemoveScopeOptions is the command line, the connection apart.
type storeRemoveScopeOptions struct {
	roles pgRoles
	seed  string
	// config, where it is given in place of --seed, is the engine
	// configuration whose seed and key version sign (ADR-0050)
	config    string
	scope, by string
	timeout   time.Duration
	// engineVersion is the configuration's engineVersion, "" where --seed
	// is given: it gates the operator journal (ADR-0056 §7)
	engineVersion string
}

// storeFlags reads a store command's flags, each given once with a value:
// what is not one of names, or is given twice, or names not exactly one
// reference to the connection and both roles, is a usage error (2). The
// reference is read by storeConnectionSpec, after every other argument is
// checked.
func storeFlags(args []string, names []string, command, usage string, stderr io.Writer) (map[string]string, int) {
	flags := map[string]string{}
	for rest := args; len(rest) > 0; rest = rest[2:] {
		if !contains(names, rest[0]) || len(rest) < 2 || rest[1] == "" {
			fmt.Fprintln(stderr, usage)
			return nil, 2
		}
		if _, given := flags[rest[0]]; given {
			fmt.Fprintf(stderr, "%s: %s is given twice\n%s\n", command, rest[0], usage)
			return nil, 2
		}
		flags[rest[0]] = rest[1]
	}
	file, environment := flags["--connection-file"], flags["--connection-env"]
	if (file == "") == (environment == "") || flags["--owner"] == "" || flags["--runtime"] == "" {
		fmt.Fprintln(stderr, usage)
		return nil, 2
	}
	if environment != "" && !storageEnvironmentName.MatchString(environment) {
		fmt.Fprintf(stderr, "%s: --connection-env is a variable's name: capital letters, digits and _, not starting with a digit, at most 128\n", command)
		return nil, 2
	}
	return flags, 0
}

// storeConnectionSpec holds the connection's reference storeFlags checked:
// a file is held as the seed's is (1 when it cannot be). Where --config
// names the engine configuration, the connection is held to its storage
// member as the start holds it (#671): its engineVersion decides whether
// the socket form is admitted, and its connectorUser and the users it holds
// apart who may own the socket. Without --config, no version is stated, so
// a host over TCP and a password alone, as before.
func storeConnectionSpec(flags map[string]string, command string, stderr io.Writer) (*storageSpec, int) {
	file, environment := flags["--connection-file"], flags["--connection-env"]
	spec := &storageSpec{kind: storagePostgreSQL, environment: environment}
	if file != "" {
		abs, err := filepath.Abs(file)
		if err != nil {
			fmt.Fprintf(stderr, "%s: --connection-file: %v\n", command, err)
			return nil, 1
		}
		// the way to the file held as the seed's is, as serve holds the
		// run-time login's (engineRefusals)
		euid := os.Geteuid()
		resolved, err := trustedFile(abs, euid, linkOwners{other: euid}, osEngineHost())
		if err != nil {
			fmt.Fprintf(stderr, "%s: --connection-file: %v\n", command, err)
			return nil, 1
		}
		spec.file = resolved
	}
	if path, given := flags["--config"]; given {
		configured, err := storeConfiguredStorage(path)
		if err != nil {
			fmt.Fprintf(stderr, "%s: --config: %v\n", command, err)
			return nil, 1
		}
		spec.holdAs(configured)
	}
	return spec, 0
}

// storeTimeout is --timeout, 1 to 3600 seconds, or the default.
func storeTimeout(flags map[string]string, command, usage string, stderr io.Writer) (time.Duration, bool) {
	text, given := flags["--timeout"]
	if !given {
		return storeMigrateDefaultTimeout, true
	}
	seconds, err := strconv.Atoi(text)
	if err != nil || seconds < 1 || seconds > 3600 {
		fmt.Fprintf(stderr, "%s: --timeout is a number of seconds from 1 to 3600\n%s\n", command, usage)
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

func cmdStoreRemoveScope(args []string, stdout, stderr io.Writer) int {
	return cmdStoreRemoveScopeAt(args, stdout, stderr, nowStamp)
}

// cmdStoreRemoveScopeAt is the command, each record stamped by stamp.
func cmdStoreRemoveScopeAt(args []string, stdout, stderr io.Writer, stamp func() string) int {
	const command = "store remove-scope"
	usage := storeRemoveScopeUsage
	flags, code := storeFlags(args, []string{"--connection-file", "--connection-env", "--owner", "--runtime", "--seed", "--config", "--scope", "--by", "--timeout"}, command, usage, stderr)
	if code != 0 {
		return code
	}
	if (flags["--seed"] == "") == (flags["--config"] == "") || flags["--scope"] == "" || flags["--by"] == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if !isScopeIdentifier(flags["--scope"]) {
		fmt.Fprintf(stderr, "%s: --scope is a scope identifier: %s\n%s\n", command, scopeForm, usage)
		return 2
	}
	if flags["--scope"] == unscopedMarker {
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, removeUnscopedRefusal, usage)
		return 2
	}
	if !isScopeIdentifier(flags["--by"]) {
		fmt.Fprintf(stderr, "%s: --by is a label of the form of a scope identifier: %s\n%s\n", command, scopeForm, usage)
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
	o := storeRemoveScopeOptions{
		roles: pgRoles{owner: flags["--owner"], runtime: flags["--runtime"]},
		seed:  flags["--seed"], config: flags["--config"], scope: flags["--scope"], by: flags["--by"], timeout: timeout,
	}
	out, err := storeRemoveScope(spec, o, stamp)
	for _, record := range out.appended {
		fmt.Fprintf(stdout, "%s\n", canon(record))
	}
	for _, note := range out.notes {
		fmt.Fprintln(stderr, command+":", note)
	}
	for _, refusal := range out.refused {
		fmt.Fprintln(stderr, command+":", refusal)
	}
	if err != nil {
		fmt.Fprintln(stderr, command+":", err)
		return 1
	}
	if len(out.refused) > 0 {
		return 1
	}
	return 0
}

// storeRemoveScope reads the seed, or the configuration naming it and the
// key version, and the connection string, and removes the scope's rows,
// signed by the key in force (commandSigner, ADR-0050).
func storeRemoveScope(spec *storageSpec, o storeRemoveScopeOptions, stamp func() string) (removalOutcome, error) {
	seedPath, version, public, alg := o.seed, "", "", ""
	if o.config != "" {
		data, err := readBounded(o.config, maxEngineConfigBytes)
		if err != nil {
			return removalOutcome{}, fmt.Errorf("engine configuration: %v", err)
		}
		cfg, err := parseEngineConfig(data)
		if err != nil {
			return removalOutcome{}, err
		}
		if cfg.storage == nil {
			return removalOutcome{}, errors.New("the engine configuration names the filesystem kind; gateway remove-scope removes its files")
		}
		seedPath, version, public, alg = cfg.seed, cfg.signingKeyVersion, cfg.signingPublicKey, cfg.signingKeyAlgorithm
		o.engineVersion = cfg.version
	}
	seed, err := loadSeed(seedPath)
	if err != nil {
		return removalOutcome{}, fmt.Errorf("seed: %w", err)
	}
	dsn, err := storageConnection(spec)
	if err != nil {
		return removalOutcome{}, err
	}
	sig, err := commandSigner(version, public, alg, seed)
	if err != nil {
		return removalOutcome{}, err
	}
	return removeScopeRows(dsn, o, newSigningKey(sig), stamp)
}

// pgScopeRows is what one scope identifier holds in the scoped tables.
type pgScopeRows struct {
	series                    []string
	entries, blobs, documents int64
	// takeUps are the rows of gateway.series_holders: the instances that
	// took up a session of the scope (schema version 6), removed with it
	takeUps int64
	// labels are the rows of gateway.session_labels of the scope's
	// namespace (schema version 9, ADR-0051), removed with its sessions or,
	// where it holds none, alone
	labels int64
	// citations are the rows of gateway.entry_citations of the scope's
	// receipts, and pins those of gateway.capture_pins of its captures
	// (schema version 13, ADR-0072), each removed before the rows it names
	citations, pins int64
	// actionEntries, actionRecords, actionAttempts and actionIndex are the
	// rows of the scope's action journal (schema version 16, ADR-0086):
	// its entries, their answers, marks and not-dispatched answers, their
	// dispatch claims, and its keys' first scopes
	actionEntries, actionRecords, actionAttempts, actionIndex int64
	// actionAbandonments are the rows of gateway.action_abandonments of
	// the scope (schema version 21, ADR-0097 §9), which go with its journal
	actionAbandonments int64
}

// none is whether the scope holds no session and no row of one; its labels
// and its action journal are not counted, and go whether or not it does.
func (h pgScopeRows) none() bool {
	return len(h.series) == 0 && h.entries == 0 && h.blobs == 0 && h.documents == 0
}

// actions is whether the scope holds a row of its action journal.
func (h pgScopeRows) actions() bool {
	return h.actionEntries != 0 || h.actionRecords != 0 || h.actionAttempts != 0 || h.actionIndex != 0 || h.actionAbandonments != 0
}

// pgOwnerRemoval is a removal's transaction on this kind, begun: the
// migration login acting as the owner, under the migration's lock and the
// start lease, at the schema's version, with gateway.scope 'none'; the
// registry's walk, the removal records as an export writes them and the
// ordinal the next takes, and the operator journal's hold, read in it.
// store remove-scope and store journal-reset run in it.
type pgOwnerRemoval struct {
	c       *pgConn
	tx      pgTx
	walk    *registryWalk
	journal *pgOperatorJournalCall
	next    int64
	// removals is the removal file as read, which a receipt a removal
	// judges is read beside
	removals []byte
	// registry and journalRows are the registry and the operator journal's
	// rows as read in the transaction: what the records under a removal key
	// are read against (keyed)
	registry, journalRows []byte
}

// keyed is the reading of the records under a removal key of the removal
// file, against the registry's walk and the operator journal's rows as the
// transaction read them, nil where no statement loaded (keyedReadingOf).
// The statements are loaded through the key admissions first, as every
// reader loads them (admitStatements), so a statement naming an admitted
// key, which verify refuses, counts for nothing here either.
func (r *pgOwnerRemoval) keyed(admissions admissionLoader) *keyedReading {
	r.walk.admitStatements(admissions)
	return keyedReadingOf(r.walk, r.registry, r.removals, r.journalRows, true)
}

// beginPgOwnerRemoval begins the transaction; what is the command's verb
// in the start lease's refusal ("stop the gateway, then <what>"), where
// holdInstances holds every row of the lease (pgHoldEveryInstance): store
// journal-reset does, and store remove-scope runs beside the instances
// (ADR-0095 §3) and does not. Every lock the transaction waits for is
// bounded by timeout on the server too (lock_timeout), so a run whose
// caller gave up queues for no lock after it. The caller closes r.c.
func beginPgOwnerRemoval(dsn pgDSN, roles pgRoles, timeout time.Duration, priv *signingKey, engineVersion, what string, holdInstances bool, stamp func() string) (*pgOwnerRemoval, error) {
	if !pgRoleName(roles.owner) || !pgRoleName(roles.runtime) {
		return nil, errors.New("store: a role's name is 1 to 63 bytes with no NUL and no double quote")
	}
	if roles.owner == roles.runtime {
		return nil, errors.New("store: the owner role and the run-time role are two roles")
	}
	deadline := time.Now().Add(timeout)
	c, err := pgConnect(dsn, deadline)
	if err != nil {
		return nil, err
	}
	begun := false
	defer func() {
		if !begun {
			c.close()
		}
	}()
	r := &pgOwnerRemoval{c: c, tx: pgTx{c}}
	if err := c.conn.SetDeadline(deadline); err != nil {
		return nil, pgTransport(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', false)`); err != nil {
		return nil, err
	}
	if err := pgServerHolds(c); err != nil {
		return nil, err
	}
	if err := pgMigrationRolesHold(c, roles); err != nil {
		return nil, err
	}
	if _, err := c.exec("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE"); err != nil {
		return nil, err
	}
	// Row security stays forced on the owner: a statement reads and
	// changes the rows of the scope gateway.scope names alone.
	if _, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $2, true),
		pg_catalog.set_config('lock_timeout', $4, true),
		pg_catalog.pg_advisory_xact_lock($3)`, roles.owner, pgNoScope, int64(pgMigrationLock), strconv.FormatInt(max(1, timeout.Milliseconds()), 10)); err != nil {
		return nil, r.fail(err)
	}
	set := pgShippedMigrations()
	recorded, err := pgAppliedMigrations(c, roles.owner)
	if err != nil {
		return nil, r.fail(err)
	}
	if err := pgRecordedMatch(recorded, set); err != nil {
		return nil, r.fail(err)
	}
	if len(recorded) != len(set.versions) {
		return nil, r.fail(fmt.Errorf("store: the database's schema is at version %d and this gateway's is %d; gateway store migrate raises it first", len(recorded), len(set.versions)))
	}
	// the lease's lock and every row of the lease, to the commit, where
	// the command holds them: no start takes a row meanwhile, and the
	// command is refused while an instance serves (ADR-0034, option 1;
	// ADR-0035, option C). A removal of a scope takes the lease's lock
	// late instead, and reads the instances live under it (ADR-0095 §3)
	if holdInstances {
		if err := pgHoldEveryInstance(c, what); err != nil {
			return nil, r.fail(err)
		}
	}
	if err := pgRefuseRotated(c); err != nil {
		return nil, r.fail(err)
	}
	data, present, err := pgLog{name: "registry"}.readTx(r.tx, 0)
	if err != nil {
		return nil, r.fail(err)
	}
	if !present {
		return nil, r.fail(errors.New("the registry is not there; a gateway makes it when it starts, and its walk names the key the records are signed under"))
	}
	if r.walk, err = engineWalk(data, priv.held()); err != nil {
		return nil, r.fail(err)
	}
	// the seed signs here: a registry holding records under a key the walk
	// did not reach, a key service's among them, is refused (ADR-0050)
	if err := heldUnderAnotherKey(data, r.walk.keys, priv.public, nil, nil); err != nil {
		return nil, r.fail(err)
	}
	file, next, err := pgRemovalFile(r.tx)
	if err != nil {
		return nil, r.fail(err)
	}
	r.next, r.removals, r.registry = next, file, data
	// the operator journal, read in the transaction that inserts its entry
	// with the records (ADR-0056 §5)
	if r.journalRows, err = pgJournalFile(r.tx, operatorJournal); err != nil {
		return nil, r.fail(err)
	}
	r.journal = beginPgOperatorJournalFrom(r.journalRows, engineVersion, priv, r.walk, data, file, stamp)
	begun = true
	return r, nil
}

// fail rolls the transaction back, where the connection still carries one,
// and says nothing was removed.
func (r *pgOwnerRemoval) fail(err error) error {
	if !r.c.broken {
		r.c.exec("ROLLBACK")
	}
	return fmt.Errorf("%v; nothing was removed", err)
}

// abandon rolls the transaction back, where the connection still carries
// one, for a call refused with nothing removed.
func (r *pgOwnerRemoval) abandon() {
	if !r.c.broken {
		r.c.exec("ROLLBACK")
	}
}

// commit runs journalCutOff where a test set it, and commits.
func (r *pgOwnerRemoval) commit() error {
	if journalCutOff != nil {
		if err := journalCutOff(); err != nil {
			return r.fail(err)
		}
	}
	done, err := r.c.exec("COMMIT")
	if err != nil {
		return fmt.Errorf("the commit's answer did not arrive, or came with a warning, so whether the removal was made is not known: %v; a second run removes what is left", err)
	}
	if done.tag != "COMMIT" {
		return errors.New("the database rolled the removal back; nothing was removed")
	}
	return nil
}

// removalRuns is how many runs a removal makes, a run that met a change
// running again (ADR-0095 §3), as retain's do (retainRuns).
const removalRuns = 3

// errRemovalChanged is a run of the removal that met a change, rolled back
// with nothing removed and run again: a line naming one of the scope's
// sessions appended to the registry after its first read (step 7), an
// entry of the operator journal inserted meanwhile (step 8), the scope
// identifier recorded after the scope's row was held (step 2), or a
// deadlock the database found.
var errRemovalChanged = errors.New("the store changed while the removal ran")

// removalStep is set by tests alone: called in the removal's transaction
// once each numbered step of its order is done (ADR-0095 §3), with the
// step's number and the run's connection, which a test may close to end the
// run as a dropped connection would. An error it answers fails the run
// there, as a failure of that step would.
var removalStep func(step int, c *pgConn) error

func removalAt(step int, c *pgConn) error {
	if removalStep != nil {
		return removalStep(step, c)
	}
	return nil
}

// removeScopeRows is the command: a run of the removal's transaction, run
// again where it met a change, three runs in all. Out carries the records
// only once a run committed them.
func removeScopeRows(dsn pgDSN, o storeRemoveScopeOptions, priv *signingKey, stamp func() string) (removalOutcome, error) {
	for run := 1; ; run++ {
		out, err := removeScopeRun(dsn, o, priv, stamp)
		if !errors.Is(err, errRemovalChanged) {
			return out, err
		}
		if run == removalRuns {
			return removalOutcome{}, errors.New("the registry or the operator journal changed in each of three runs; nothing was removed; run it again")
		}
	}
}

// removeScopeRun is one run of the removal's transaction, in the order of
// ADR-0095 §3, beside live instances: the migration's lock (step 1, in
// beginPgOwnerRemoval); the scope's advisory key, exclusive, and its row of
// gateway.scope_rows (2); its sessions' rows (3); the counts and the
// action journal, read after the holds (4); the rows (5); the refusal
// journal (6); the records (7); the start lease's lock, then the registry
// again under the log's lock, and the operator journal's entry (8); the
// instances live at the removal (9); and the identifier (10), before the
// commit (11). From step 7 every lock wait is bounded by
// removalSharedLockBound (§3, as built). A change met is
// errRemovalChanged, with nothing removed.
func removeScopeRun(dsn pgDSN, o storeRemoveScopeOptions, priv *signingKey, stamp func() string) (out removalOutcome, err error) {
	r, err := beginPgOwnerRemoval(dsn, o.roles, o.timeout, priv, o.engineVersion, "remove", false, stamp)
	if err != nil {
		return out, err
	}
	defer r.c.close()
	c, tx, walk, journal, next := r.c, r.tx, r.walk, r.journal, r.next
	failed := func(err error) (removalOutcome, error) {
		if pgCode(err) == pgDeadlock || errors.Is(err, errJournalChanged) || errors.Is(err, errRemovalChanged) {
			r.abandon()
			if errors.Is(err, errRemovalChanged) {
				return removalOutcome{}, err
			}
			return removalOutcome{}, fmt.Errorf("%w: %v", errRemovalChanged, err)
		}
		return removalOutcome{}, r.fail(err)
	}
	if err := removalAt(1, c); err != nil {
		return failed(err)
	}

	// the key admissions of no scope, read while gateway.scope is 'none':
	// a receipt of the scope's journal is judged under them
	admitted, err := pgAdmissionLines(tx)
	if err != nil {
		return failed(err)
	}
	row := pgRowScope(o.scope)
	// step 2, the scope first: its advisory key exclusive, waited for, so a
	// transaction of the scope's views that holds it shared ends first and
	// every later one is refused at once (faultScopeRemoving); then its row
	// of gateway.scope_rows, which every insert of a row of the scope
	// checks by its key, so a write that held it first has committed and
	// every later one waits, and fails once the removal commits
	if _, err := c.exec(`SELECT pg_catalog.pg_advisory_xact_lock(($1)::int4, ($2)::int4)`, pgScopeKeyClass, pgScopeKey(row)); err != nil {
		return failed(err)
	}
	locked, err := c.exec(`SELECT 1 FROM gateway.scope_rows WHERE scope = $1 AND "row" = $2 FOR UPDATE`, pgNoScope, row)
	if err != nil {
		return failed(err)
	}
	rowHeld := len(locked.rows) == 1
	// the identifier's own row, of no scope, read after the holds: whether
	// the call marks it is decided here, not from a read a start could
	// have recorded the identifier after (ADR-0095 §17, item 4)
	mark, err := pgReadScopeMark(tx, row)
	if err != nil {
		return failed(err)
	}
	switch {
	case rowHeld && (!mark.recorded || mark.removed):
		return failed(errors.New("the scope's row is there and its identifier's record is not live, which its key admits for no row"))
	case !rowHeld && mark.recorded && !mark.removed:
		// recorded after the scope's row was read for the hold: the next
		// run holds it
		return failed(fmt.Errorf("%w: the scope identifier was recorded as the removal held its row", errRemovalChanged))
	}
	marks := rowHeld
	if err := removalAt(2, c); err != nil {
		return failed(err)
	}

	// step 3, the sessions: the row of each, in name order, the order
	// retain and a write citing several take them in; a receipt, a take-up
	// or a citation of one waits from here
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		return failed(err)
	}
	sessions, err := c.exec(`SELECT name FROM gateway.series WHERE scope = $1 ORDER BY name FOR UPDATE`, row)
	if err != nil {
		return failed(err)
	}
	if err := removalAt(3, c); err != nil {
		return failed(err)
	}

	// step 4, the counts and the action journal, read after the holds
	held, err := pgScopeHeld(tx, row)
	if err != nil {
		return failed(err)
	}
	if len(held.series) != len(sessions.rows) {
		return failed(errors.New("the scope's rows changed while they were read"))
	}
	for i, s := range sessions.rows {
		if held.series[i] != string(s[0]) {
			return failed(errors.New("the scope's rows changed while they were read"))
		}
	}
	holds := !held.none() || held.actions() || held.labels > 0 || held.citations > 0 || held.pins > 0
	// an identifier marked removed already: a second removal changes
	// nothing -- the mark, its time and its holders stay, no entry is
	// written -- and never releases it. The keys refuse every row of a
	// marked scope, so it holds none; one that holds any is refused. No
	// path reaches this refusal, since every key refuses a row of an
	// identifier whose record is not live, so it stays untested
	if mark.removed {
		if holds {
			return failed(errors.New("the scope identifier is marked removed and yet the store holds rows of it, which no key admits"))
		}
		r.abandon()
		return removalOutcome{notes: []string{fmt.Sprintf("the scope identifier was removed from this store at %s and is not released; nothing was removed", markStamp(mark.removedAt))}}, nil
	}
	// an identifier not recorded holds no row the gateway wrote, since
	// every key refers to the scope's row: where its row is there now, it
	// was recorded after the hold, and the next run holds it. Rows with no
	// scope's row at all were written past the keys, and go unmarked, as
	// before the keys
	if !marks && holds {
		there, err := pgScopeRowThere(c, row)
		if err != nil {
			return failed(err)
		}
		if there {
			return failed(fmt.Errorf("%w: the scope identifier was recorded as the removal held its row", errRemovalChanged))
		}
	}
	// the scope's action journal, read after its rows were counted, so
	// every row a DELETE below removes was judged here: the call is
	// refused, naming each key, while one is pending (ADR-0054, "Removal");
	// a key retired (ADR-0097 §7), its action's session removed under a
	// record and its rows gone, is named and holds nothing back, as is a
	// key abandoned at the state it is in (§9), by a row of the owner's
	// gateway.action_abandonments read here, held to the count. Every row
	// it reads is held from step 2 or written under the migration's lock
	// (ADR-0095 §4), so the one read is the judgment
	var retired []string
	if held.actions() {
		var pending []string
		abandoned, err := pgActionAbandonments(tx, row)
		if err != nil {
			return failed(fmt.Errorf("the scope identifier's action journal could not be read: %v", err))
		}
		if int64(len(abandoned)) != held.actionAbandonments {
			return failed(errors.New("the scope's rows changed while they were read"))
		}
		admissions := onceAdmissions(func() []byte { return admitted })
		pending, retired, err = pgScopeActionsPending(tx, row, walk, r.removals, r.keyed(admissions), admissions, removalPending, abandoned)
		if err != nil {
			return failed(fmt.Errorf("the scope identifier's action journal could not be read: %v", err))
		}
		if len(pending) > 0 {
			r.abandon()
			return removalOutcome{notes: retired, refused: append(pending, "nothing was removed")}, nil
		}
	}
	if err := removalAt(4, c); err != nil {
		return failed(err)
	}

	// step 5, the rows
	var lines [][]byte
	notes := retired
	if !held.none() {
		var sealed int64
		for _, session := range held.series {
			s, ok := walk.seals[session]
			if !ok {
				continue
			}
			sealed++
			// a seal of version 3 is named over the scope salt the
			// session's receipts carry (ADR-0042); one that is not the
			// seal's makes a record that does not name it, refused below
			var salt string
			if s.salted {
				if salt, err = pgSeriesSalt(tx, row, session); err != nil {
					return failed(err)
				}
			}
			record, line, err := signedSessionRemoval(priv, walk.keys, session, s, o.scope, salt, o.by, stamp())
			if err != nil {
				return failed(err)
			}
			lines = append(lines, line)
			out.appended = append(out.appended, record)
		}
		record, line, err := signedScopeRemoval(priv, walk.keys, o.scope, o.by, stamp(), scopeRemovalCounts{
			open: int64(len(held.series)) - sealed, sealed: sealed, receipts: held.entries, payloads: held.blobs,
		})
		if err != nil {
			return failed(err)
		}
		lines = append(lines, line)
		out.appended = append(out.appended, record)
		// the rows of the scope, named in each statement, and each count
		// held to what was read: its labels first, before its receipts, as
		// on the filesystem kind (ADR-0051, amended); the one transaction
		// commits all of them with the records, or none
		if err := pgRemoveScopeLabels(c, row, held.labels); err != nil {
			return failed(err)
		}
		for _, d := range []struct {
			table string
			want  int64
		}{{"entry_citations", held.citations}, {"entries", held.entries}, {"series_holders", held.takeUps}, {"series", int64(len(held.series))}, {"capture_pins", held.pins}, {"blobs", held.blobs}} {
			done, err := c.exec(`DELETE FROM gateway.`+d.table+` WHERE scope = $1`, row)
			if err != nil {
				return failed(err)
			}
			if done.tag != fmt.Sprintf("DELETE %d", d.want) {
				return failed(errors.New("the scope's rows changed while they were removed"))
			}
		}
		// the documents go uncounted: the run-time role replaces and
		// removes a document without inserting, which no key holds, and no
		// record counts them, so the note says what the DELETE removed
		documents, err := pgDeleteCounted(c, `DELETE FROM gateway.documents WHERE scope = $1`, row)
		if err != nil {
			return failed(err)
		}
		notes = append(notes, fmt.Sprintf("removed %d session(s), %d sealed, holding %d receipt(s), %d payload(s), and %d document(s)", len(held.series), sealed, held.entries, held.blobs, documents))
	} else if held.labels > 0 || held.citations > 0 {
		// a scope that holds labels and no session, as where a label was
		// minted and its source failed: its labels go, and no record is
		// made, since no session is removed
		if err := pgRemoveScopeLabels(c, row, held.labels); err != nil {
			return failed(err)
		}
		if held.labels > 0 {
			notes = append(notes, fmt.Sprintf("no session of the scope identifier is in the store; its %d session label(s), naming no session, are removed", held.labels))
		}
		// and a citation of the scope where it holds no receipt, so one
		// from a receipt of another scope: no gateway writes one, since a
		// write cites from its own receipt, but the run-time login can. It
		// goes before the scope's row, whose key it holds (schema version
		// 22), held to the count read, and no record is made for it
		if held.citations > 0 {
			done, err := c.exec(`DELETE FROM gateway.entry_citations WHERE scope = $1`, row)
			if err != nil {
				return failed(err)
			}
			if done.tag != fmt.Sprintf("DELETE %d", held.citations) {
				return failed(errors.New("the scope's rows changed while they were removed"))
			}
			notes = append(notes, fmt.Sprintf("no session of the scope identifier is in the store; its %d citation(s), each from a receipt of another scope, are removed", held.citations))
		}
	}
	// the scope's action journal, after its sessions (ADR-0054), each count
	// held to what was read and judged above; the takes of single-use
	// records carry no scope and stay (ADR-0085)
	if held.actions() {
		for _, d := range []struct {
			table string
			want  int64
		}{{"action_abandonments", held.actionAbandonments}, {"action_records", held.actionRecords}, {"action_attempts", held.actionAttempts}, {"action_key_index", held.actionIndex}, {"action_entries", held.actionEntries}} {
			done, err := c.exec(`DELETE FROM gateway.`+d.table+` WHERE scope = $1`, row)
			if err != nil {
				return failed(err)
			}
			if done.tag != fmt.Sprintf("DELETE %d", d.want) {
				return failed(errors.New("the scope's rows changed while they were removed"))
			}
		}
		if held.actionAbandonments > 0 {
			notes = append(notes, fmt.Sprintf("removed the scope identifier's action journal, with its %d abandonment(s)", held.actionAbandonments))
		} else {
			notes = append(notes, "removed the scope identifier's action journal")
		}
	}
	// the scope's shared request rate (schema version 11, ADR-0061): a
	// bucket's time and nothing a record names, so its row goes uncounted;
	// a lease in flight on it is waited for, and a lease after it makes the
	// row again, which the key refuses
	if _, err := c.exec(`DELETE FROM gateway.limit_rates WHERE scope = $1`, row); err != nil {
		return failed(err)
	}
	if err := removalAt(5, c); err != nil {
		return failed(err)
	}

	// step 6, of no scope from here: the scope's refusal journal, its key
	// and its cursor, under the journal's lock, and their trace in the
	// entry (ADR-0059 §8). Where the scope holds no record, a journal
	// holding entries goes alone, under an entry naming no record and the
	// journal, and a key beside no entry stays, as before (as built
	// 2026-11-24).
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
		return failed(err)
	}
	body := removalBody("remove-scope", o.by, o.scope)
	removed, err := pgRemoveRefusalJournal(tx, limitScopeKey(o.scope), true)
	if err != nil {
		return failed(err)
	}
	describeRefusalRemoval(body, removed)
	if err := removalAt(6, c); err != nil {
		return failed(err)
	}

	// From here the removal takes locks other scopes' writers need: the
	// start lease's (a start), the log's (every seal, hand-over and take-up
	// line) and the operator journal's next ordinal (a re-read's entry).
	// Each wait is bounded by removalSharedLockBound, not by --timeout, so
	// no holder of one of them keeps another scope's writers waiting
	// behind this removal: past the bound the run gives up, nothing
	// removed, naming what it waited for (ADR-0095 §3, as built).
	waiting := "a row another transaction writes"
	bounded := func(err error) (removalOutcome, error) {
		if pgCode(err) == pgLockNotAvailable {
			err = fmt.Errorf("%s was held by another transaction for %s, and other scopes' writers would wait behind this removal; run it again", waiting, removalSharedLockBound)
		}
		return failed(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('lock_timeout', $1, true)`, strconv.FormatInt(removalSharedLockBound.Milliseconds(), 10)); err != nil {
		return failed(err)
	}

	// step 7, before the shared locks, so what the removal does under the
	// log's lock does not grow with the scope's records: the records, and
	// the kept acknowledgment lines the sink signed for the scope's
	// sessions, documents of no scope (sink_retention_ack.go)
	for _, line := range lines {
		if _, err := c.exec(`INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ($1, $2, $3)`, pgNoScope, next, bytes.TrimSuffix(line, []byte{'\n'})); err != nil {
			return bounded(err)
		}
		next++
	}
	if err := pgDeleteKeptAcks(c, held.series); err != nil {
		return bounded(err)
	}
	if err := removalAt(7, c); err != nil {
		return bounded(err)
	}
	// the operator journal's entry, signed here, before the shared locks: a
	// signer that is a key service makes a network call
	// (keyServiceDeadline), and none is made while a lock another scope's
	// writer needs is held. What the entry binds is fixed before this
	// point -- the journal's end, ordinal and previous digest, and the
	// registry's and removal file's lengths, as read at step 1; the
	// records; the body, its refusal journal's part from step 6 -- and the
	// registry read again under the log's lock adds nothing to it. Under
	// the locks insertLine reads the journal's end again: one another
	// writer moved runs the removal again, as an entry inserted meanwhile
	// does (ADR-0095 §3, as built)
	journaled := len(lines) > 0 || len(removed) > 0 || marks
	var entry []byte
	if journaled {
		signed, signErr := journal.removalLine(lines, body)
		if signErr != nil {
			return failed(fmt.Errorf("journal: %w", signErr))
		}
		entry = signed
	}

	// step 8: the start lease's lock where the call marks, taken before
	// the log's so a holder of it delays no seal; the registry re-read
	// under the log's lock, held to the commit; the operator journal's
	// entry, whenever the call records or marks, with removalBytes 0 where
	// no record is made (ADR-0095 §3); an entry another writer inserted
	// meanwhile runs the removal again
	if marks {
		waiting = "the start lease's lock"
		if _, err := tx.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgStartLeaseLock)); err != nil {
			return bounded(err)
		}
	}
	waiting = "the log's lock"
	if err := pgRegistryUnchangedFor(tx, r.registry, held.series); err != nil {
		return bounded(err)
	}
	waiting = "a row another transaction writes"
	if journaled {
		// the entry naming the records, in their transaction (ADR-0056 §5)
		if err := journal.insertLine(tx, entry); err != nil {
			if pgCode(err) == pgUniqueViolation {
				return failed(fmt.Errorf("%w: %v", errJournalChanged, err))
			}
			return bounded(err)
		}
	}
	if len(removed) > 0 {
		notes = append(notes, fmt.Sprintf("the scope's refusal journal, %d bytes, its key and its cursor are removed", len(removed)))
	}
	if err := removalAt(8, c); err != nil {
		return bounded(err)
	}

	if marks {
		// step 9, the instances, late: the start lease's lock, held to the
		// commit, and the live rows of the lease read under it, each
		// recorded as a holder of the removal, which gateway store
		// release-scope waits for until it has stopped (ADR-0095 §8). A
		// start in these moments waits for the lock; one whose row is live
		// is a holder, and one taken after the commit reads the mark
		holders, err := pgRecordRemovalHolders(tx, row)
		if err != nil {
			return bounded(err)
		}
		if len(holders) > 0 {
			notes = append(notes, fmt.Sprintf("the gateway instances live at the removal, each of which gateway store release-scope waits for until it has stopped: %s", strings.Join(holders, ", ")))
		}
		if err := removalAt(9, c); err != nil {
			return bounded(err)
		}
		// step 10, the identifier: the scope's row of gateway.scope_rows,
		// before its identifier's mark, whose key it holds (schema version
		// 22): every key of the scope's rows checks this delete, so a row
		// of the scope left in any of their tables refuses it, and the
		// removal rolls back whole
		if _, err := c.exec(`DELETE FROM gateway.scope_rows WHERE scope = $1 AND "row" = $2`, pgNoScope, row); err != nil {
			return bounded(err)
		}
		if err := removalAt(10, c); err != nil {
			return bounded(err)
		}
		// the identifier marked, not deleted: its row stays, removed, with
		// the time of the removal by the database's clock, until gateway
		// store release-scope (ADR-0095 §3, step 10)
		done, err := c.exec(`UPDATE gateway.scope_identifiers SET state = 'removed', removed_at = pg_catalog.clock_timestamp()
			WHERE scope = $1 AND identifier = $2 AND state = 'live'`, pgNoScope, row)
		if err != nil {
			return bounded(err)
		}
		if done.tag != "UPDATE 1" {
			return failed(errors.New("the scope identifier's record changed while it was removed"))
		}
	}
	switch {
	case held.none() && (held.labels > 0 || held.citations > 0):
	case held.none() && held.actions() && marks:
		notes = append(notes, "no session of the scope identifier is in the store; its record is marked removed beside its action journal")
	case held.none() && held.actions() && len(removed) > 0:
		notes = append(notes, "no session of the scope identifier is in the store, and no record of it; its action journal and its refusal journal are removed, and nothing else was")
	case held.none() && held.actions():
		notes = append(notes, "no session of the scope identifier is in the store, and no record of it; its action journal is removed, and nothing else was")
	case held.none() && marks && len(removed) > 0:
		notes = append(notes, "the scope identifier was recorded and held no row; its record is marked removed, beside its refusal journal")
	case held.none() && marks:
		notes = append(notes, "the scope identifier was recorded and held no row; its record is marked removed, and nothing else was")
	case held.none() && len(removed) > 0:
		notes = append(notes, "no row of the scope identifier is in the store; nothing else was removed")
	case held.none():
		notes = append(notes, "no row of the scope identifier is in the store; nothing was removed")
	}
	// step 11
	if err := r.commit(); err != nil {
		return removalOutcome{}, err
	}
	out.notes = notes
	return out, nil
}

// pgScopeRowThere is whether the scope's row of gateway.scope_rows is
// there, read under no scope in the removal's transaction, whose setting
// is then the scope's again.
// removalSharedLockBound is the longest the removal waits for a lock other
// scopes' writers need, once it holds the scope (ADR-0095 §3, as built).
const removalSharedLockBound = 2 * time.Second

func pgScopeRowThere(c *pgConn, row string) (bool, error) {
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
		return false, err
	}
	there, err := c.exec(`SELECT 1 FROM gateway.scope_rows WHERE scope = $1 AND "row" = $2`, pgNoScope, row)
	if err != nil {
		return false, err
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		return false, err
	}
	return len(there.rows) == 1, nil
}

// pgDeleteCounted runs a DELETE of one parameter and answers how many rows
// it removed.
func pgDeleteCounted(c *pgConn, statement, row string) (int64, error) {
	done, err := c.exec(statement, row)
	if err != nil {
		return 0, err
	}
	n, ok := strings.CutPrefix(done.tag, "DELETE ")
	if !ok {
		return 0, errors.New("store: a DELETE answered no count")
	}
	return strconv.ParseInt(n, 10, 64)
}

// pgRegistryUnchangedFor is the removal's step 7 (ADR-0095 §3): the log's
// append lock, taken in tx and held to its commit, and the registry read
// again. The registry read first is its prefix, since it is appended to
// alone; a line after it that names one of sessions, the scope's -- a
// seal, a hand-over record or a take-up line, each naming its session by
// sessionId -- is errRemovalChanged, as the records were made from the
// first read. Lines of other sessions change nothing the removal made.
func pgRegistryUnchangedFor(tx pgTx, first []byte, sessions []string) error {
	if _, err := tx.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgLogAppendLock)); err != nil {
		return err
	}
	data, _, err := pgLog{name: "registry"}.readTx(tx, 0)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(data, first) {
		return errors.New("the registry read under the log's lock does not begin with the registry read first")
	}
	if len(sessions) == 0 || len(data) == len(first) {
		return nil
	}
	ofScope := map[string]bool{}
	for _, s := range sessions {
		ofScope[s] = true
	}
	for line := range bytes.SplitSeq(data[len(first):], []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		v, err := parseJSON(line)
		if err != nil {
			continue
		}
		obj, isObject := v.(*vObject)
		if !isObject {
			continue
		}
		if id, _ := memberString(obj, "sessionId"); ofScope[id] {
			return fmt.Errorf("%w: a line naming one of the scope's sessions was appended to the registry as the removal ran", errRemovalChanged)
		}
	}
	return nil
}

// pgRecordRemovalHolders is the removal's step 9 (ADR-0095 §3): the start
// lease's lock, taken in tx and held to its commit, and one row of
// gateway.scope_removal_holders for the scope's identifier row for each
// live row of the lease, read under it; the holders, in name order.
func pgRecordRemovalHolders(tx pgTx, row string) ([]string, error) {
	if _, err := tx.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgStartLeaseLock)); err != nil {
		return nil, err
	}
	live, err := tx.exec(`SELECT holder FROM gateway.start_lease WHERE expires > pg_catalog.clock_timestamp() ORDER BY holder`)
	if err != nil {
		return nil, err
	}
	var holders []string
	for _, h := range live.rows {
		if _, err := tx.exec(`INSERT INTO gateway.scope_removal_holders (scope, identifier, holder) VALUES ($1, $2, $3)`, pgNoScope, row, string(h[0])); err != nil {
			return nil, err
		}
		holders = append(holders, string(h[0]))
	}
	return holders, nil
}

// pgRemoveScopeLabels removes, in the removal's transaction, the session
// labels of the scope whose rows gateway.scope names, held to the count
// read; and then runs removalCutOff where a test set it, so a run cut off
// between the labels and the receipts is seen to roll back whole.
func pgRemoveScopeLabels(c *pgConn, row string, want int64) error {
	done, err := c.exec(`DELETE FROM gateway.session_labels WHERE scope = $1`, row)
	if err != nil {
		return err
	}
	if done.tag != fmt.Sprintf("DELETE %d", want) {
		return errors.New("the scope's rows changed while they were removed")
	}
	if removalCutOff != nil {
		return removalCutOff()
	}
	return nil
}

// pgSeriesSalt is the scope salt the first receipt of the session carries
// (ADR-0042), "" where it carries none or the session holds no receipt. It
// is not judged here: the record made over it is read back as a verifier
// reads it, and one that does not name the seal is refused.
func pgSeriesSalt(tx pgTx, row, session string) (string, error) {
	rows, err := tx.exec(`SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 ORDER BY name LIMIT 1`, row, session)
	if err != nil {
		return "", err
	}
	if len(rows.rows) != 1 {
		return "", nil
	}
	v, err := parseJSON(rows.rows[0][0])
	if err != nil {
		return "", nil
	}
	obj, isObject := v.(*vObject)
	if !isObject {
		return "", nil
	}
	salt, _ := memberString(obj, "scopeSalt")
	return salt, nil
}

// pgScopeHeld reads, with gateway.scope set to row, the scope's series and
// how many entries, blobs and documents it holds, the rows of each that go
// with them, and the rows of its action journal, in one statement.
func pgScopeHeld(tx pgTx, row string) (pgScopeRows, error) {
	var h pgScopeRows
	series, err := tx.exec(`SELECT name FROM gateway.series WHERE scope = $1 ORDER BY name`, row)
	if err != nil {
		return h, err
	}
	for _, s := range series.rows {
		h.series = append(h.series, string(s[0]))
	}
	counts, err := tx.exec(`SELECT (SELECT count(*) FROM gateway.entries WHERE scope = $1),
		(SELECT count(*) FROM gateway.blobs WHERE scope = $1),
		(SELECT count(*) FROM gateway.documents WHERE scope = $1),
		(SELECT count(*) FROM gateway.series_holders WHERE scope = $1),
		(SELECT count(*) FROM gateway.session_labels WHERE scope = $1),
		(SELECT count(*) FROM gateway.entry_citations WHERE scope = $1),
		(SELECT count(*) FROM gateway.capture_pins WHERE scope = $1),
		(SELECT count(*) FROM gateway.action_entries WHERE scope = $1),
		(SELECT count(*) FROM gateway.action_records WHERE scope = $1),
		(SELECT count(*) FROM gateway.action_attempts WHERE scope = $1),
		(SELECT count(*) FROM gateway.action_key_index WHERE scope = $1),
		(SELECT count(*) FROM gateway.action_abandonments WHERE scope = $1)`, row)
	if err != nil {
		return h, err
	}
	if len(counts.rows) != 1 {
		return h, errors.New("store: the scope's rows did not count")
	}
	for i, n := range []*int64{&h.entries, &h.blobs, &h.documents, &h.takeUps, &h.labels, &h.citations, &h.pins,
		&h.actionEntries, &h.actionRecords, &h.actionAttempts, &h.actionIndex, &h.actionAbandonments} {
		v, ok := pgInt8(counts.rows[0][i])
		if !ok {
			return h, errors.New("store: the scope's rows did not count")
		}
		*n = v
	}
	return h, nil
}

// pgRemovalFile reads the removal records, with gateway.scope set to
// 'none', as the store's removal file holds them: each row's line and a
// line feed, in the order of their ordinals, which run from 0 with no gap;
// and the ordinal the next record takes. A gap, or a line holding a line
// feed, is refused: the file would not be the one the records were kept as.
func pgRemovalFile(tx pgTx) ([]byte, int64, error) {
	rows, err := tx.exec(`SELECT ordinal, line FROM gateway.removal_records WHERE scope = $1 ORDER BY ordinal`, pgNoScope)
	if err != nil {
		return nil, 0, err
	}
	var file []byte
	for i, r := range rows.rows {
		ordinal, ok := pgInt8(r[0])
		if !ok || ordinal != int64(i) {
			return nil, 0, storeFailure(faultUnreadable, "removal-records", errors.New("store: the removal records do not run from 0 with no gap"))
		}
		if bytes.IndexByte(r[1], '\n') >= 0 {
			return nil, 0, storeFailure(faultUnreadable, "removal-records", errors.New("store: a removal record holds a line feed"))
		}
		file = append(append(file, r[1]...), '\n')
	}
	return file, int64(len(rows.rows)), nil
}

// storeConfiguredStorage is the storage member of the engine configuration
// at path, loaded as the start loads it; refused where it names no
// PostgreSQL store, which a store command's connection is held to.
func storeConfiguredStorage(path string) (*storageSpec, error) {
	cfg, _, err := loadEngineConfig(path, osEngineHost().account)
	if err != nil {
		return nil, err
	}
	if cfg.storage == nil || cfg.storage.kind != storagePostgreSQL {
		return nil, errors.New("the engine configuration names no PostgreSQL storage, whose engineVersion and connectorUser the connection is held to")
	}
	return cfg.storage, nil
}

// holdAs holds the connection to a configuration's storage member: its
// engineVersion, its connectorUser and the users it holds apart from the
// socket, as storageConnection reads them for the start.
func (s *storageSpec) holdAs(configured *storageSpec) {
	s.version, s.connectorUser, s.heldApart, s.groupMembers = configured.version, configured.connectorUser, configured.heldApart, configured.groupMembers
	s.byCommand = true
}
