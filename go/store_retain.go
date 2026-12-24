package main

// `gateway store retain` (ADR-0048, A1 and R1; gateway #535): retention by
// signed acknowledgment on the PostgreSQL storage kind. It is gateway retain
// (retain.go) over rows: run as the migration login acting as the owner role,
// in one transaction that holds the migration's lock, beside the instances
// serving the database (ADR-0072): what their writes name is held by the
// schema's foreign keys (version 13), not by a hold of the start lease. Each
// session it removes gets ADR-0034's session-removal record, kept in the same
// transaction, and nothing else.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

const storeRetainUsage = `  gateway store retain (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> --config <engine.json> (--acknowledgments <file> | --acknowledgments-kept | both) [--scope <identifier>] --by <label> [--limit <sessions>] [--timeout <seconds>]
Removes, beside the instances serving the database, the rows of each sealed
session of a scope identifier whose seal an acknowledgment names exactly, once
the configuration's retention.window has passed since the later of the seal's
time and the acknowledgment's, as the migration login acting as the owner role,
under the migration's lock. A session-removal record for each is kept
in the same transaction, signed by the key in force (signingKeyVersion, else the seed). It refuses as
gateway retain does, and nothing is removed. It exits as gateway retain does; 3
where the migration's lock is held (store migrate, retain, remove-scope,
rotate-key or rotate running), tried without waiting, nothing done. --limit
bounds the sessions a run removes as gateway retain's does.
--acknowledgments-kept reads the lines the receipt sink signed and the
gateway kept, in the run's transaction before the registry, and checks each
again as gateway retain does.`

func cmdStoreRetain(args []string, stdout, stderr io.Writer) int {
	return cmdStoreRetainAt(args, stdout, stderr, nowStamp, time.Now)
}

func cmdStoreRetainAt(args []string, stdout, stderr io.Writer, stamp func() string, now func() time.Time) int {
	const command = "store retain"
	usage := "usage:\n" + storeRetainUsage
	args, kept, why := withoutKeptFlag(args)
	if why != "" {
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, why, usage)
		return 2
	}
	flags, code := storeFlags(args, []string{"--connection-file", "--connection-env", "--owner", "--runtime", "--config", "--acknowledgments", "--scope", "--by", "--limit", "--timeout"}, command, usage, stderr)
	if code != 0 {
		return code
	}
	if flags["--config"] == "" || (flags["--acknowledgments"] == "" && !kept) || flags["--by"] == "" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if scope, given := flags["--scope"]; given && !isScopeIdentifier(scope) {
		fmt.Fprintf(stderr, "%s: --scope is a scope identifier: %s\n%s\n", command, scopeForm, usage)
		return 2
	}
	if !isScopeIdentifier(flags["--by"]) {
		fmt.Fprintf(stderr, "%s: --by is a label of the form of a scope identifier: %s\n%s\n", command, scopeForm, usage)
		return 2
	}
	limit, why := retainLimitOf(flags)
	if why != "" {
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, why, usage)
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
	o := retainOptions{config: flags["--config"], acks: flags["--acknowledgments"], scope: flags["--scope"], by: flags["--by"], limit: limit, kept: kept}
	out, err := storeRetain(spec, pgRoles{owner: flags["--owner"], runtime: flags["--runtime"]}, o, timeout, stamp, now().UTC())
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
	}
	return retainSaid(out, err, command, stderr)
}

func storeRetain(spec *storageSpec, roles pgRoles, o retainOptions, timeout time.Duration, stamp func() string, now time.Time) (removalOutcome, error) {
	cfg, err := retainConfig(o.config)
	if err != nil {
		return removalOutcome{}, err
	}
	if cfg.storage == nil {
		return removalOutcome{}, errors.New("the engine configuration names the filesystem kind; gateway retain removes its files")
	}
	var acks []retentionAck
	var sum string
	if o.acks != "" {
		var refused []string
		acks, o.ackData, sum, refused, err = readRetentionAckFile(o.acks, cfg.retention)
		if err != nil {
			return removalOutcome{}, fmt.Errorf("%v; nothing was removed", err)
		}
		if len(refused) > 0 {
			return removalOutcome{refused: append(refused, "nothing was removed")}, nil
		}
	}
	seed, err := loadSeed(cfg.seed)
	if err != nil {
		return removalOutcome{}, fmt.Errorf("seed: %w", err)
	}
	dsn, err := storageConnection(spec)
	if err != nil {
		return removalOutcome{}, err
	}
	// the key in force signs the records: the key service's key version the
	// configuration names, held to signingPublicKey, or else the seed's
	// (ADR-0050)
	sig, err := commandSigner(cfg.signingKeyVersion, cfg.signingPublicKey, cfg.signingKeyAlgorithm, seed)
	if err != nil {
		return removalOutcome{}, err
	}
	key := newSigningKey(sig)
	// the sink's kept lines remove sessions unattended: none is taken while
	// an acknowledging key is one this gateway signs with, the seed's key
	// among them; the keys the registry's walk reached are held to it in the
	// run (retainRun)
	if o.kept {
		o.signsWith = keysSignedWith(seed, key.held(), nil)
		if err := acknowledgedByOwnKey(cfg.retention, o.signsWith); err != nil {
			return removalOutcome{refused: []string{err.Error(), "nothing was removed"}}, nil
		}
	}
	// the operator journal's entry names the acknowledgments and the
	// configuration's version gates it (ADR-0056 §4, §7)
	o.engineVersion, o.ackDigest = cfg.version, strings.TrimPrefix(sum, "sha256:")
	out, err := retainRows(dsn, roles, o, cfg.retention, retainCapturePins(cfg.platforms), acks, key, timeout, stamp, now)
	if out.ackSum != "" {
		// the kept lines read in the run's transaction, after the file
		sum = out.ackSum
	}
	if err == nil && len(out.refused) == 0 {
		out.notes = append(out.notes, retentionSummary(out.removed, sum, cfg.retention.keyIDs))
	}
	return out, err
}

// pgRetainEntry is one receipt row the call read.
// retainPageRows bounds the receipt rows gateway store retain holds at
// once: it reads them in keyset pages of this many, by (series, name), so
// what it holds is bounded by the page and by the largest session it
// removes, not by the store. A test makes it small.
var retainPageRows = 256

// retainEachEntry calls fn on each receipt row of the row scope -- of the
// one series where series is not "", of every series otherwise -- in
// (series, name) order, retainPageRows rows at a time, in the transaction
// the caller holds under the row scope's row security.
func retainEachEntry(tx pgTx, row, series string, fn func(series string, data []byte)) error {
	// the key's columns are COLLATE "C", so ('', '') is below every row
	afterSeries, afterName := "", ""
	for {
		var page pgRows
		var err error
		if series != "" {
			page, err = tx.exec(`SELECT series, name, data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name > $3 ORDER BY name LIMIT $4`,
				row, series, afterName, int64(retainPageRows))
		} else {
			page, err = tx.exec(`SELECT series, name, data FROM gateway.entries WHERE scope = $1 AND (series, name) > ($2, $3) ORDER BY series, name LIMIT $4`,
				row, afterSeries, afterName, int64(retainPageRows))
		}
		if err != nil {
			return err
		}
		for _, e := range page.rows {
			fn(string(e[0]), e[2])
		}
		if len(page.rows) < retainPageRows {
			return nil
		}
		last := page.rows[len(page.rows)-1]
		afterSeries, afterName = string(last[0]), string(last[1])
	}
}

// pgRetainHeldPayloads answers which of the payload names given, one a
// line, a row of gateway.blobs of the row scope holds: one probe of the
// key for each, and no row held.
const pgRetainHeldPayloads = `SELECT name FROM gateway.blobs WHERE scope = $1 AND name = ANY (pg_catalog.string_to_array($2, E'\n'))`

// pgRetainSpelledPayloads answers which of the hex digests given, one a
// line, the bytes of a receipt of the row scope spell, by one read of the
// scope's receipts for all of them, and no row held. OFFSET 0 keeps the
// digests inside each receipt's row: a receipt is read once and each
// digest is looked for in its bytes, never the receipts read again for
// each digest.
const pgRetainSpelledPayloads = `WITH names AS MATERIALIZED (SELECT u.name, pg_catalog.convert_to(u.name, 'UTF8') AS spelled
		FROM pg_catalog.unnest(pg_catalog.string_to_array($2, E'\n')) AS u (name))
	SELECT DISTINCT n.name FROM gateway.entries AS e,
		LATERAL (SELECT names.name FROM names WHERE pg_catalog.position(e.data, names.spelled) > 0 OFFSET 0) AS n
	WHERE e.scope = $1`

// retainUnspelled is the first pass over the payloads of ADR-0072 §3.3:
// of names, (scope, name) pairs in that order, the ones a row of
// gateway.blobs of the scope holds and the bytes of no receipt left in the
// scope spell, in the same order. It reads each row scope under its row
// security, by two reads at most, and holds no row. A name with
// no payload's row is dropped before any receipt is read (#807): a store
// whose sources keep no payload reads no receipt here.
func retainUnspelled(tx pgTx, inScope func(row string) error, names [][2]string) ([][2]string, error) {
	var left [][2]string
	for from := 0; from < len(names); {
		row := names[from][0]
		to := from + 1
		for to < len(names) && names[to][0] == row {
			to++
		}
		scoped := names[from:to]
		from = to
		if err := inScope(row); err != nil {
			return nil, err
		}
		digests := make([]string, len(scoped))
		for i, p := range scoped {
			digests[i] = p[1]
		}
		there, err := tx.exec(pgRetainHeldPayloads, row, strings.Join(digests, "\n"))
		if err != nil {
			return nil, err
		}
		held := map[string]bool{}
		for _, r := range there.rows {
			if len(r) != 1 {
				return nil, errors.New("store: the payloads' rows did not answer")
			}
			held[string(r[0])] = true
		}
		var kept [][2]string
		var hexes []string
		for _, p := range scoped {
			if held[p[1]] {
				kept = append(kept, p)
				hexes = append(hexes, strings.TrimPrefix(p[1], "sha256:"))
			}
		}
		if len(kept) == 0 {
			continue
		}
		spelled, err := tx.exec(pgRetainSpelledPayloads, row, strings.Join(hexes, "\n"))
		if err != nil {
			return nil, err
		}
		found := map[string]bool{}
		for _, r := range spelled.rows {
			if len(r) != 1 {
				return nil, errors.New("store: the receipts' bytes did not answer")
			}
			found[string(r[0])] = true
		}
		for i, p := range kept {
			if !found[hexes[i]] {
				left = append(left, p)
			}
		}
	}
	return left, nil
}

// retainRuns is how many times gateway store retain runs its transaction in
// all, where a run lost a race with an instance's write and rolled back
// with nothing removed (ADR-0072 §3): a deadlock, the operator journal's
// ordinal taken, or the journal changed while the run read it.
const retainRuns = 3

// retainRaced is whether a run's failure is one of those races.
func retainRaced(err error) bool {
	switch {
	case pgCode(err) == pgDeadlock:
		return true
	case pgCode(err) == pgUniqueViolation && pgConstraint(err) == "journal_records_pkey":
		return true
	}
	return errors.Is(err, errJournalChanged)
}

// retainCapturePins are the descriptor captures the configuration names
// (operationDescriptors and descriptorStatements), each by its blob's
// name in the rows of its platform's scope: a capture from before schema
// version 13, which no gateway.capture_pins row names until a start pins
// it, is kept by them (ADR-0072 §3).
func retainCapturePins(platforms []platformConfig) map[[2]string]bool {
	pins := map[[2]string]bool{}
	for _, p := range platforms {
		// a platform with scopes keeps its captures in each scope's rows
		// (ADR-0077)
		scopes := platformScopeList(p)
		if len(scopes) == 0 && p.scopes == nil {
			scopes = []string{""}
		}
		for _, scope := range scopes {
			retainCapturePinsOf(pins, p, pgRowScope(scope))
		}
	}
	return pins
}

// retainCapturePinsOf adds the platform's pins in row's scope to pins.
func retainCapturePinsOf(pins map[[2]string]bool, p platformConfig, row string) {
	{
		for _, pin := range p.operationDescriptors {
			pins[[2]string{row, pin}] = true
		}
		for _, pin := range p.descriptorStatements {
			pins[[2]string{row, pin}] = true
		}
	}
}

// retainRows removes the sessions under acknowledgment beside the
// instances serving the database, holding none of them (ADR-0072 §3): what
// an instance's write names is held by the foreign keys of schema version
// 13, and the run takes the rows it removes in the order those writes take
// them. A run that lost a race with a write rolls back with nothing
// removed and is run again, retainRuns times in all, each run reading the
// registry, the removal records and the journal afresh.
func retainRows(dsn pgDSN, roles pgRoles, o retainOptions, cfg *retentionConfig, pins map[[2]string]bool, acks []retentionAck, priv *signingKey,
	timeout time.Duration, stamp func() string, now time.Time) (out removalOutcome, err error) {
	if !pgRoleName(roles.owner) || !pgRoleName(roles.runtime) {
		return out, errors.New("store: a role's name is 1 to 63 bytes with no NUL and no double quote")
	}
	if roles.owner == roles.runtime {
		return out, errors.New("store: the owner role and the run-time role are two roles")
	}
	deadline := time.Now().Add(timeout)
	c, err := pgConnect(dsn, deadline)
	if err != nil {
		return out, err
	}
	defer c.close()
	if err := c.conn.SetDeadline(deadline); err != nil {
		return out, pgTransport(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', false)`); err != nil {
		return out, err
	}
	if err := pgServerHolds(c); err != nil {
		return out, err
	}
	if err := pgMigrationRolesHold(c, roles); err != nil {
		return out, err
	}
	for run := 1; ; run++ {
		var cause error
		out, cause, err = retainRun(c, roles, o, cfg, pins, acks, priv, stamp, now)
		if run == retainRuns || cause == nil || c.broken || !retainRaced(cause) {
			return out, err
		}
		if retainRanAgain != nil {
			retainRanAgain(run + 1)
		}
	}
}

// sessionSpelled is what a receipt's bytes spell where they name the
// session: "sessionId": and the session id as canonical JSON writes it.
func sessionSpelled(session string) []byte {
	return append([]byte(`"sessionId":`), canon(vString(session))...)
}

// spellsNoOtherSession is whether data spells no session id but, at most,
// its own series': "sessionId": not at all, or once, followed by the
// series. A session id is of SPEC.md §3a's form, which canonical JSON
// writes unescaped between two quotes, so each place "sessionId": is
// spelled names one session at most, and bytes that spell two sessions
// spell it twice. It spares the bytes.Contains of every due session's name
// on a receipt that names none but its own, which is what it answers.
func spellsNoOtherSession(data []byte, series string) bool {
	switch bytes.Count(data, []byte(`"sessionId":`)) {
	case 0:
		return true
	case 1:
		return bytes.Contains(data, sessionSpelled(series))
	}
	return false
}

// retainRanAgain, where a test sets it, is told each run of retainRows
// after the first, by its number.
var retainRanAgain func(run int)

// Where a test sets them: retainSeriesHeld runs once the rows of the
// sessions a run removes are held, before it reads the receipts that may
// cite them; retainScanned once it has read them, before it removes
// anything; retainPayloadsSifted once the payloads' first pass, which
// holds none of them, is done, before the first is held;
// retainPayloadHeld once a payload's row is held, before it is judged;
// and retainPayloadJudged once a payload is judged named by nothing,
// before it is removed.
var (
	retainSeriesHeld     func() error
	retainScanned        func() error
	retainPayloadsSifted func() error
	retainPayloadHeld    func(row, digest string) error
	retainPayloadJudged  func(row, digest string) error
)

// retainRun is one run of retainRows' transaction on c. cause is what
// failed it, before the run's own words were put on it, so that retainRows
// can tell a race from a refusal.
func retainRun(c *pgConn, roles pgRoles, o retainOptions, cfg *retentionConfig, pins map[[2]string]bool, acks []retentionAck, priv *signingKey,
	stamp func() string, now time.Time) (out removalOutcome, cause error, err error) {
	failed := func(err error) (removalOutcome, error, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return removalOutcome{}, err, fmt.Errorf("%v; nothing was removed", err)
	}
	refuse := func(notes, refused []string) (removalOutcome, error, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return removalOutcome{notes: notes, refused: append(refused, "nothing was removed")}, nil, nil
	}
	inScope := func(row string) error {
		_, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row)
		return err
	}
	if _, err := c.exec("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE"); err != nil {
		return out, err, err
	}
	locked, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $2, true),
		pg_catalog.pg_try_advisory_xact_lock($3)`, roles.owner, pgNoScope, int64(pgMigrationLock))
	if err != nil {
		return failed(err)
	}
	// the migration's lock tried, never waited for (ADR-0048, amendment
	// §3): held by another command -- migrate, another retain,
	// remove-scope, rotate-key, or a rotation at session level -- the run
	// ends at once with nothing done, and a scheduler's next run tries
	// again. What the lock keeps out is what it kept out when waited for.
	if len(locked.rows) != 1 || len(locked.rows[0]) != 4 {
		return failed(errors.New("store: the migration's lock did not answer"))
	}
	if got, ok := pgBool(locked.rows[0][3]); !ok {
		return failed(errors.New("store: the migration's lock did not answer"))
	} else if !got {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return removalOutcome{}, errRetainLockHeld, fmt.Errorf("%w; nothing was removed", errRetainLockHeld)
	}
	set := pgShippedMigrations()
	recorded, err := pgAppliedMigrations(c, roles.owner)
	if err != nil {
		return failed(err)
	}
	if err := pgRecordedMatch(recorded, set); err != nil {
		return failed(err)
	}
	if len(recorded) != len(set.versions) {
		return failed(fmt.Errorf("store: the database's schema is at version %d and this gateway's is %d; gateway store migrate raises it first", len(recorded), len(set.versions)))
	}
	// No instance is held (ADR-0072 §3): the run takes neither the start
	// lease's lock nor its rows, and runs beside the instances serving the
	// database, in either instances mode. What their writes name is held
	// by the schema's foreign keys, and the run takes the rows it removes
	// in their order: the sessions' rows before the scan, the payloads'
	// last.
	//
	// a database rotated away from takes nothing more: a removal appended
	// to its registry would break the link the new store names (ADR-0048)
	if err := pgRefuseRotated(c); err != nil {
		return failed(err)
	}
	tx := pgTx{c}
	// the operator journal first, then the registry and the removal
	// records (ADR-0072 §4): an instance's entry committed meanwhile names
	// bytes past those the journal read names, and the insert of this
	// run's entry, finding the journal's end moved, refuses and the run
	// is run again
	journalRows, err := pgJournalFile(tx, operatorJournal)
	if err != nil {
		return failed(err)
	}
	// the kept lines before the registry, so each names a seal the
	// registry read holds: a line is kept only after its seal is appended
	// (sink_retention_ack.go). Each is checked again here, under the keys
	// pinned now; the run-time login that wrote it is not taken on its word.
	if o.kept {
		kept, err := pgKeptAcks(tx)
		if err != nil {
			return failed(err)
		}
		var sum string
		acks, sum = retainAcknowledgments(acks, o.ackData, kept, cfg, pgRetentionAckName)
		o.ackDigest = strings.TrimPrefix(sum, "sha256:")
		out.ackSum = sum
	}
	data, present, err := pgLog{name: "registry"}.readTx(tx, 0)
	if err != nil {
		return failed(err)
	}
	if !present {
		return failed(errors.New("the registry is not there; a gateway makes it when it starts, and its walk names the key the records are signed under"))
	}
	walk, err := engineWalk(data, priv.held())
	if err != nil {
		return failed(err)
	}
	// the sink's kept lines remove sessions unattended: none is taken while
	// an acknowledging key is one this gateway signs with, as a start counts
	// them (keysSignedWith): the key in force, the seed's, and the keys the
	// walk reached
	if o.kept {
		if err := acknowledgedByOwnKey(cfg, append(keysSignedWith(nil, priv.held(), walk.keys), o.signsWith...)); err != nil {
			return refuse(nil, []string{err.Error()})
		}
	}
	// the key in force signs here: a registry holding records under a key
	// the walk did not reach, the seed's or a key service's, is refused
	// (ADR-0050)
	if err := heldUnderAnotherKey(data, walk.keys, priv.public, nil, nil); err != nil {
		return failed(err)
	}
	file, next, err := pgRemovalFile(tx)
	if err != nil {
		return failed(err)
	}
	// the operator journal, read in the transaction that inserts its entry
	// with the records (ADR-0056 §5)
	journal := beginPgOperatorJournalFrom(journalRows, o.engineVersion, priv, walk.keys, data, file, stamp)
	loaded, _, _ := scanRecords(bytes.NewReader(file), walk.keys)
	ret := &retention{removals: loaded.artifacts, sessions: loaded.sessions,
		keyed: keyedReadingOf(walk, data, file, journalRows, true)}

	// Every row scope there is -- no scope, and each identifier recorded --
	// and the sessions of each, read under its row security. The receipts
	// are read later, a page at a time (retainEachEntry).
	ids, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers ORDER BY identifier`)
	if err != nil {
		return failed(err)
	}
	rowScopes := []string{pgNoScope}
	for _, r := range ids.rows {
		rowScopes = append(rowScopes, string(r[0]))
	}
	seriesRow := map[string]string{}
	for _, row := range rowScopes {
		if err := inScope(row); err != nil {
			return failed(err)
		}
		series, err := tx.exec(`SELECT name FROM gateway.series WHERE scope = $1`, row)
		if err != nil {
			return failed(err)
		}
		for _, s := range series.rows {
			seriesRow[string(s[0])] = row
		}
	}
	choice := chooseRetained(acks, walk, cfg, now, o.scope, removedUnder(ret), func(session string) retentionHold {
		row, held := seriesRow[session]
		if !held {
			return retentionHold{}
		}
		if row == pgNoScope {
			return retentionHold{held: true}
		}
		return retentionHold{held: true, scope: strings.TrimPrefix(row, pgScopePrefix)}
	})
	if len(choice.refused) > 0 {
		return refuse(choice.notes, choice.refused)
	}
	// a kept line whose session is recorded as removed and gone goes, as on
	// the filesystem kind (retainFrom): one the run-time login kept after
	// its session was removed, its seal delivered late, would otherwise be
	// noted at every run
	if err := pgDeleteKeptAcks(c, choice.stale); err != nil {
		return failed(err)
	}
	choice.limitTo(o.limit)
	due := choice.due()
	out.notes, out.counts = choice.notes, choice.kept
	if len(choice.take) == 0 && len(choice.finish) == 0 {
		switch {
		case len(choice.stale) > 0:
			// the stale lines' deletion alone is committed
			done, err := c.exec("COMMIT")
			if err == nil && done.tag != "COMMIT" {
				err = errors.New("the database rolled it back")
			}
			if err != nil {
				return removalOutcome{}, nil, fmt.Errorf("the kept lines of sessions removed already may not have been removed: %v; nothing else was to be removed, and a second run removes them", err)
			}
		case !c.broken:
			c.exec("ROLLBACK")
		}
		out.notes = append(out.notes, "no session is past retention under an acknowledgment; nothing was removed")
		return out, nil, nil
	}
	// gone is every session the call removes: those it records now, and
	// those recorded already whose rows a run cut off left (finish)
	gone := map[string]string{}
	for session, scope := range choice.take {
		gone[session] = scope
	}
	for session, scope := range choice.finish {
		gone[session] = scope
	}
	sessions := make([]string, 0, len(gone))
	for session := range gone {
		sessions = append(sessions, session)
	}
	sort.Strings(sessions)

	// The sessions first (ADR-0072 §3): the row of each session the call
	// removes, held to the commit, in name order -- the order a write
	// citing several takes them in. A write citing one of them, or a
	// take-up of one, waits from here and fails once the removal commits;
	// a write that held one first committed before this hold was granted,
	// so the scan below reads its receipt and refuses.
	for _, session := range sessions {
		row := seriesRow[session]
		if err := inScope(row); err != nil {
			return failed(err)
		}
		held, err := tx.exec(`SELECT name FROM gateway.series WHERE scope = $1 AND name = $2 FOR UPDATE`, row, session)
		if err != nil {
			return failed(err)
		}
		if len(held.rows) != 1 {
			return failed(errors.New("the session's rows changed while they were removed"))
		}
	}
	if retainSeriesHeld != nil {
		if err := retainSeriesHeld(); err != nil {
			return failed(err)
		}
	}

	// A receipt left in the store that names a session the call would
	// remove may cite it: its citation would no longer resolve. Its bytes
	// are judged by what they spell, which refuses where a citation would;
	// and the citations a write recorded (gateway.entry_citations, schema
	// version 13) are read as well. A receipt of a session past retention
	// in this call, which the limit's cut took or left, is not refused on
	// them here: what it names of those sessions closes the cut
	// (closeOverCitations), and the cut left is judged on them again below.
	var refused []string
	said := map[string]bool{}
	names := make([][]byte, len(sessions))
	for i, session := range sessions {
		names[i] = sessionSpelled(session)
	}
	dueNames := make([][]byte, len(choice.order))
	for i, session := range choice.order {
		dueNames[i] = sessionSpelled(session)
	}
	cites := map[string][]string{}
	cited := map[[2]string]bool{}
	cite := func(citer, session string) {
		if edge := [2]string{citer, session}; citer != session && !cited[edge] {
			cited[edge] = true
			cites[citer] = append(cites[citer], session)
		}
	}
	for _, row := range rowScopes {
		if err := inScope(row); err != nil {
			return failed(err)
		}
		if err := retainEachEntry(tx, row, "", func(series string, data []byte) {
			if due[series] {
				if spellsNoOtherSession(data, series) {
					return
				}
				for i, session := range choice.order {
					if bytes.Contains(data, dueNames[i]) {
						cite(series, session)
					}
				}
				return
			}
			for i, session := range sessions {
				if bytes.Contains(data, names[i]) {
					msg := fmt.Sprintf("a receipt of session %s names session %s, which the call would remove; its citation would no longer resolve", series, session)
					said[msg] = true
					refused = append(refused, msg)
					return
				}
			}
		}); err != nil {
			return failed(err)
		}
		recorded, err := tx.exec(`SELECT series, cited FROM gateway.entry_citations
			WHERE scope = $1 AND cited = ANY (pg_catalog.string_to_array($2, E'\n')) ORDER BY series, name, cited`, row, strings.Join(choice.order, "\n"))
		if err != nil {
			return failed(err)
		}
		for _, r := range recorded.rows {
			series, session := string(r[0]), string(r[1])
			if due[series] {
				cite(series, session)
				continue
			}
			// a session past retention the cut left, cited from one that
			// is not: judged by the run that takes it
			if _, taken := gone[session]; !taken {
				continue
			}
			msg := fmt.Sprintf("a receipt of session %s names session %s, which the call would remove; its citation would no longer resolve", series, session)
			if !said[msg] {
				said[msg] = true
				refused = append(refused, msg)
			}
		}
	}
	if len(refused) > 0 {
		return refuse(out.notes, refused)
	}
	// the cut closed under those citations: a session it took that one past
	// retention it left cites is deferred with it; every one deferred, the
	// run removes nothing and says the least --limit that takes one
	deferred := choice.closeOverCitations(cites)
	out.notes, out.counts = choice.notes, choice.kept
	if choice.kept.group > 0 {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return out, nil, nil
	}
	if len(deferred) > 0 {
		for session := range deferred {
			delete(gone, session)
		}
		kept := sessions[:0]
		for _, session := range sessions {
			if _, taken := gone[session]; taken {
				kept = append(kept, session)
			}
		}
		sessions = kept
	}
	// what is left of the cut, judged again on the citations of the
	// sessions past retention: none outside it cites one in it
	for _, citer := range choice.order {
		if _, taken := gone[citer]; taken {
			continue
		}
		for _, session := range cites[citer] {
			if _, taken := gone[session]; taken {
				refused = append(refused, fmt.Sprintf("a receipt of session %s names session %s, which the call would remove; its citation would no longer resolve", citer, session))
			}
		}
	}
	if len(refused) > 0 {
		return refuse(out.notes, refused)
	}
	if retainScanned != nil {
		if err := retainScanned(); err != nil {
			return failed(err)
		}
	}

	var lines [][]byte
	var receipts, payloads int64
	// the payloads the removed sessions' receipts name, each in its scope,
	// judged and removed last
	named := map[[2]string]bool{}
	// the receipts each session holds, as read before its rows are removed
	heldBy := map[string]int64{}
	for _, session := range sessions {
		s := walk.seals[session]
		row := seriesRow[session]
		if err := inScope(row); err != nil {
			return failed(err)
		}
		// a session recorded as removed already has its rows removed and no
		// record signed again
		if _, finish := choice.finish[session]; !finish {
			var salt string
			if s.salted {
				if salt, err = pgSeriesSalt(tx, row, session); err != nil {
					return failed(err)
				}
			}
			record, line, err := signedSessionRemoval(priv, walk.keys, session, s, choice.take[session], salt, o.by, stamp())
			if err != nil {
				return failed(err)
			}
			lines = append(lines, line)
			out.appended = append(out.appended, record)
		}

		var held int64
		if err := retainEachEntry(tx, row, session, func(_ string, data []byte) {
			held++
			if v, err := parseJSON(data); err == nil {
				if obj, ok := v.(*vObject); ok {
					if d, ok := memberString(obj, "resultDigest"); ok && strings.HasPrefix(d, "sha256:") {
						named[[2]string{row, d}] = true
					}
				}
			}
		}); err != nil {
			return failed(err)
		}
		// the session's label first, before its receipts, as on the
		// filesystem kind (ADR-0051, amended); the one transaction commits
		// it with the rest and the records, or none
		if _, err := c.exec(`DELETE FROM gateway.session_labels WHERE scope = $1 AND series = $2`, row, session); err != nil {
			return failed(err)
		}
		if removalCutOff != nil {
			if err := removalCutOff(); err != nil {
				return failed(err)
			}
		}
		// the citations its receipts recorded go with them (schema
		// version 13), every removed session's before any session's row:
		// a removed session's receipt may cite another removed session
		if _, err := c.exec(`DELETE FROM gateway.entry_citations WHERE scope = $1 AND series = $2`, row, session); err != nil {
			return failed(err)
		}
		heldBy[session] = held
	}
	for _, session := range sessions {
		row := seriesRow[session]
		if err := inScope(row); err != nil {
			return failed(err)
		}
		done, err := c.exec(`DELETE FROM gateway.entries WHERE scope = $1 AND series = $2`, row, session)
		if err != nil {
			return failed(err)
		}
		if done.tag != fmt.Sprintf("DELETE %d", heldBy[session]) {
			return failed(errors.New("the session's rows changed while they were removed"))
		}
		receipts += heldBy[session]
		if _, err := c.exec(`DELETE FROM gateway.series_holders WHERE scope = $1 AND series = $2`, row, session); err != nil {
			return failed(err)
		}
		if done, err = c.exec(`DELETE FROM gateway.series WHERE scope = $1 AND name = $2`, row, session); err != nil {
			return failed(err)
		}
		if done.tag != "DELETE 1" {
			return failed(errors.New("the session's rows changed while they were removed"))
		}
	}
	// the lines the sink signed and the gateway kept go with their sessions
	// (sink_retention_ack.go), in this transaction
	if err := pgDeleteKeptAcks(c, sessions); err != nil {
		return failed(err)
	}

	// The payloads last (ADR-0072 §3.3), after every session's rows, in
	// two passes. The first holds no payload's row. A name no row of
	// gateway.blobs of its scope holds goes first -- every name a source
	// that keeps no payload gave -- by one read of the blobs' key for each
	// scope (#807): a name it drops is never removed, so a payload put
	// after that read is kept, as one put after the second pass's hold is.
	// Of the names left, a payload whose name the bytes of a receipt left
	// in its scope spell is kept, by one read of the scope's receipts for
	// all of them. A row from before schema version 13 does not change,
	// and every write since that retains a payload names it in
	// entries.payload, so the byte scan, the long read, holds no row while
	// it reads. The second, in (scope, name) order, holds each payload's
	// row left, then keeps it where anything left names it still -- a
	// receipt of its scope by entries.payload, a capture's pin, a document
	// of its scope, or the configuration's pin of a capture from before
	// version 13 -- and only then removes it. A write naming it committed
	// before the hold was granted and is read here; one after it fails on
	// its foreign key, and retains the payload again.
	payloadNames := make([][2]string, 0, len(named))
	for p := range named {
		payloadNames = append(payloadNames, p)
	}
	sort.Slice(payloadNames, func(i, j int) bool {
		if payloadNames[i][0] != payloadNames[j][0] {
			return payloadNames[i][0] < payloadNames[j][0]
		}
		return payloadNames[i][1] < payloadNames[j][1]
	})
	left, err := retainUnspelled(tx, inScope, payloadNames)
	if err != nil {
		return failed(err)
	}
	if retainPayloadsSifted != nil {
		if err := retainPayloadsSifted(); err != nil {
			return failed(err)
		}
	}
	for _, p := range left {
		row, digest := p[0], p[1]
		if err := inScope(row); err != nil {
			return failed(err)
		}
		there, err := tx.exec(`SELECT name FROM gateway.blobs WHERE scope = $1 AND name = $2 FOR UPDATE`, row, digest)
		if err != nil {
			return failed(err)
		}
		if len(there.rows) != 1 {
			continue
		}
		if retainPayloadHeld != nil {
			if err := retainPayloadHeld(row, digest); err != nil {
				return failed(err)
			}
		}
		if pins[p] {
			continue
		}
		hexSum := strings.TrimPrefix(digest, "sha256:")
		kept, err := tx.exec(`SELECT EXISTS (SELECT 1 FROM gateway.entries WHERE scope = $1 AND payload = $2)
			OR EXISTS (SELECT 1 FROM gateway.capture_pins WHERE scope = $1 AND blob = $2)
			OR EXISTS (SELECT 1 FROM gateway.documents WHERE scope = $1 AND pg_catalog.position(data, pg_catalog.convert_to($3, 'UTF8')) > 0)`, row, digest, hexSum)
		if err != nil {
			return failed(err)
		}
		if shared, ok := pgBool(kept.rows[0][0]); !ok || shared {
			continue
		}
		if retainPayloadJudged != nil {
			if err := retainPayloadJudged(row, digest); err != nil {
				return failed(err)
			}
		}
		gone, err := c.exec(`DELETE FROM gateway.blobs WHERE scope = $1 AND name = $2`, row, digest)
		if err != nil {
			return failed(err)
		}
		if gone.tag == "DELETE 1" {
			payloads++
		}
	}

	if err := inScope(pgNoScope); err != nil {
		return failed(err)
	}
	for _, line := range lines {
		if _, err := c.exec(`INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ($1, $2, $3)`, pgNoScope, next, bytes.TrimSuffix(line, []byte{'\n'})); err != nil {
			return failed(err)
		}
		next++
	}
	if len(lines) > 0 {
		// the entry naming the records, the acknowledgments and their keys,
		// in the records' transaction (ADR-0056 §4, §5)
		body := removalBody("retain", o.by, o.scope)
		body.set("acknowledgments", vString(o.ackDigest))
		ids := vArray{}
		for _, id := range cfg.keyIDs {
			ids = append(ids, vString(id))
		}
		body.set("acknowledgedBy", ids)
		body.set("sessions", vInt(len(sessions)))
		if err := journal.removalEntry(tx, lines, body); err != nil {
			return failed(err)
		}
	}
	if journalCutOff != nil {
		if err := journalCutOff(); err != nil {
			return failed(err)
		}
	}
	done, err := c.exec("COMMIT")
	if err != nil {
		return removalOutcome{}, nil, fmt.Errorf("the commit's answer did not arrive, or came with a warning, so whether the removal was made is not known: %v; a second run removes what is left", err)
	}
	if done.tag != "COMMIT" {
		return removalOutcome{}, nil, errors.New("the database rolled the removal back; nothing was removed")
	}
	out.removed = len(sessions)
	out.counts.receipts, out.counts.payloads = receipts, payloads
	out.notes = append(out.notes, fmt.Sprintf("removed %d session(s), holding %d receipt(s), and %d payload(s)", out.removed, receipts, payloads))
	return out, nil, nil
}
