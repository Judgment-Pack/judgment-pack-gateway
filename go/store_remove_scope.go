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
// no migration runs beside it. It holds the start lease's lock and every
// row of the lease to its commit (pgHoldEveryInstance), so no instance
// starts while it runs, and it refuses while any instance's row is live. Row security stays forced: the scope's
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
	"time"
)

const storeRemoveScopeUsage = `usage:
  gateway store remove-scope (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> (--seed <file> | --config <engine.json>) --scope <identifier> --by <label> [--timeout <seconds>]
Removes one scope identifier's rows from the PostgreSQL storage kind -- its
sessions, receipts, payloads, documents and action journal -- and marks its
record removed, so no start or re-read records it again until gateway store
release-scope releases it, as the migration login acting as the owner role, in
one transaction that holds the migration's lock and the start lease: a
gateway serving the database refuses it. The removal is recorded in the same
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
// in the start lease's refusal ("stop the gateway, then <what>"). The
// caller closes r.c.
func beginPgOwnerRemoval(dsn pgDSN, roles pgRoles, timeout time.Duration, priv *signingKey, engineVersion, what string, stamp func() string) (*pgOwnerRemoval, error) {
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
		pg_catalog.pg_advisory_xact_lock($3)`, roles.owner, pgNoScope, int64(pgMigrationLock)); err != nil {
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
	// the lease's lock and every row of the lease, to the commit: no start
	// takes a row meanwhile, and the removal is refused while an instance
	// serves (ADR-0034, option 1; ADR-0035, option C)
	if err := pgHoldEveryInstance(c, what); err != nil {
		return nil, r.fail(err)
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

// removeScopeRows is the command's transaction. Out carries the records
// only once the transaction committed them.
func removeScopeRows(dsn pgDSN, o storeRemoveScopeOptions, priv *signingKey, stamp func() string) (out removalOutcome, err error) {
	r, err := beginPgOwnerRemoval(dsn, o.roles, o.timeout, priv, o.engineVersion, "remove", stamp)
	if err != nil {
		return out, err
	}
	defer r.c.close()
	c, tx, walk, journal, next := r.c, r.tx, r.walk, r.journal, r.next
	failed := func(err error) (removalOutcome, error) {
		return removalOutcome{}, r.fail(err)
	}

	// the key admissions of no scope, read while gateway.scope is 'none':
	// a receipt of the scope's journal is judged under them
	admitted, err := pgAdmissionLines(tx)
	if err != nil {
		return failed(err)
	}
	row := pgRowScope(o.scope)
	// the identifier's own row, of no scope, read under the migration's
	// lock, which every writer of the mark holds (ADR-0095 §3, §7)
	mark, err := pgReadScopeMark(tx, row)
	if err != nil {
		return failed(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		return failed(err)
	}
	held, err := pgScopeHeld(tx, row)
	if err != nil {
		return failed(err)
	}
	// an identifier marked removed already: a second removal changes
	// nothing -- the mark, its time and its holders stay, no entry is
	// written -- and never releases it. The keys refuse every row of a
	// marked scope, so it holds none; one that holds any is refused. No
	// path reaches this refusal: the first removal deleted the rows under
	// the migration lock this removal holds, and every key refuses a row of
	// an identifier whose record is not live, so it stays untested
	if mark.removed {
		if !held.none() || held.actions() || held.labels > 0 || held.citations > 0 {
			return failed(errors.New("the scope identifier is marked removed and yet the store holds rows of it, which no key admits"))
		}
		r.abandon()
		return removalOutcome{notes: []string{fmt.Sprintf("the scope identifier was removed from this store at %s and is not released; nothing was removed", markStamp(mark.removedAt))}}, nil
	}
	// the scope's action journal, read after its rows were counted, so
	// every row a DELETE below removes was judged here: the call is
	// refused, naming each key, while one is pending (ADR-0054, "Removal");
	// a key retired (ADR-0097 §7), its action's session removed under a
	// record and its rows gone, is named and holds nothing back, as is a
	// key abandoned at the state it is in (§9), by a row of the owner's
	// gateway.action_abandonments read here, held to the count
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
		}{{"entry_citations", held.citations}, {"entries", held.entries}, {"series_holders", held.takeUps}, {"series", int64(len(held.series))}, {"capture_pins", held.pins}, {"blobs", held.blobs}, {"documents", held.documents}} {
			done, err := c.exec(`DELETE FROM gateway.`+d.table+` WHERE scope = $1`, row)
			if err != nil {
				return failed(err)
			}
			if done.tag != fmt.Sprintf("DELETE %d", d.want) {
				return failed(errors.New("the scope's rows changed while they were removed"))
			}
		}
		notes = append(notes, fmt.Sprintf("removed %d session(s), %d sealed, holding %d receipt(s), %d payload(s), and %d document(s)", len(held.series), sealed, held.entries, held.blobs, held.documents))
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
	// bucket's time and nothing a record names, so its row goes uncounted
	if _, err := c.exec(`DELETE FROM gateway.limit_rates WHERE scope = $1`, row); err != nil {
		return failed(err)
	}

	// the records and the scope identifier's row, of no scope
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
		return failed(err)
	}
	for _, line := range lines {
		if _, err := c.exec(`INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ($1, $2, $3)`, pgNoScope, next, bytes.TrimSuffix(line, []byte{'\n'})); err != nil {
			return failed(err)
		}
		next++
	}
	// the lines the sink signed and the gateway kept for the scope's
	// sessions, documents of no scope, go with them (sink_retention_ack.go)
	if err := pgDeleteKeptAcks(c, held.series); err != nil {
		return failed(err)
	}
	// the scope's refusal journal, its key and its cursor, under the
	// journal's lock, and their trace in the entry (ADR-0059 §8). Where the
	// scope holds no record, a journal holding entries goes alone, under an
	// entry naming no record and the journal, and a key beside no entry
	// stays, as before (as built 2026-11-24).
	body := removalBody("remove-scope", o.by, o.scope)
	removed, err := pgRemoveRefusalJournal(tx, limitScopeKey(o.scope), len(lines) > 0)
	if err != nil {
		return failed(err)
	}
	describeRefusalRemoval(body, removed)
	// the identifier is marked where it is recorded live, and the entry is
	// written whenever it is, with removalBytes 0 where no record is made
	// (ADR-0095 §3, step 8)
	marks := mark.recorded
	if len(lines) > 0 || len(removed) > 0 || marks {
		// the entry naming the records, in their transaction (ADR-0056 §5)
		if err := journal.removalEntry(tx, lines, body); err != nil {
			return failed(err)
		}
	}
	if len(removed) > 0 {
		notes = append(notes, fmt.Sprintf("the scope's refusal journal, %d bytes, its key and its cursor are removed", len(removed)))
	}
	if marks {
		// the scope's row of gateway.scope_rows, before its identifier's
		// mark, whose key it holds (schema version 22): every key of the
		// scope's rows checks this delete, so a row of the scope left in
		// any of their tables refuses it, and the removal rolls back whole
		if _, err := c.exec(`DELETE FROM gateway.scope_rows WHERE scope = $1 AND "row" = $2`, pgNoScope, row); err != nil {
			return failed(err)
		}
		// the identifier marked, not deleted: its row stays, removed, with
		// the time of the removal by the database's clock, until gateway
		// store release-scope (ADR-0095 §3, step 10)
		done, err := c.exec(`UPDATE gateway.scope_identifiers SET state = 'removed', removed_at = pg_catalog.clock_timestamp()
			WHERE scope = $1 AND identifier = $2 AND state = 'live'`, pgNoScope, row)
		if err != nil {
			return failed(err)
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
	if err := r.commit(); err != nil {
		return removalOutcome{}, err
	}
	out.notes = notes
	return out, nil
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
