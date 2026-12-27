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
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
)

const storeRetainUsage = `  gateway store retain (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> --config <engine.json> (--acknowledgments <file> | --acknowledgments-kept | both) [--permits <file>] [--scope <identifier>] --by <label> [--limit <sessions>] [--timeout <seconds>] [--dry-run]
Removes, beside the instances serving the database, the rows of each sealed
session of a scope identifier whose seal an acknowledgment names exactly, once
the configuration's retention.window has passed since the later of the seal's
time and the acknowledgment's, as the migration login acting as the owner role,
under the migration's lock. A session-removal record for each is signed by
the key in force (signingKeyVersion, else the seed) before the transaction
that removes them, holding no lock, and kept in it where the run chooses the
same sessions there; where it does not, nothing is written and the run is run
again. It refuses as gateway retain does, and nothing is removed. --timeout
bounds the signing as well. It exits as gateway retain does; 3
where the migration's lock is held (store migrate, retain, remove-scope,
rotate-key or rotate running), tried without waiting, nothing done. --limit
bounds the sessions a run removes as gateway retain's does. It holds back a
session whose uncertain action key is not settled as gateway retain does,
reading the action journal of each scope identifier holding a session past
retention, in each transaction; a session of the transaction's cut found held back there
discards what was signed, and the run is run again.
--acknowledgments-kept reads the lines the receipt sink signed and the
gateway kept, in the run's transaction before the registry, and checks each
again as gateway retain does. --permits is gateway retain's: under
retention.removalKey the records are signed by the removal key, each permit
judged before the lock; under it the statement in force is read again, and
where it changed the run refuses, and what it signed is discarded. Where
the store records its references complete (gateway store record-references),
a run reads the citations of the sessions it removes by their rows and the
receipts of those sessions alone, and its summary says read=bounded; where
it does not, the run reads the receipts of every scope, says so, and its
summary says read=whole.
--dry-run is the run's first phase alone, read-only, in one snapshot, and
the sweep's count: the same choice, holds, refusals and notes, and what
the run would remove (receipts, payloads) and clear. It signs nothing,
calls no key service (the key in force is read from signingPublicKey or
the seed), writes no record, entry or row, and neither tries nor takes
the migration's lock, the registry's append lock or any row's lock. Its
summary is the run's with dryRun=true after cleared; it exits 0, 1 or 4
as the run would on the same store, and never 3. The store may change
before the run: the run reads it again.`

func cmdStoreRetain(args []string, stdout, stderr io.Writer) int {
	return cmdStoreRetainAt(args, stdout, stderr, nowStamp, time.Now)
}

func cmdStoreRetainAt(args []string, stdout, stderr io.Writer, stamp func() string, now func() time.Time) int {
	const command = "store retain"
	usage := "usage:\n" + storeRetainUsage
	args, kept, dry, why := withoutBareFlags(args)
	if why != "" {
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, why, usage)
		return 2
	}
	flags, code := storeFlags(args, []string{"--connection-file", "--connection-env", "--owner", "--runtime", "--config", "--acknowledgments", "--permits", "--scope", "--by", "--limit", "--timeout"}, command, usage, stderr)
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
	o := retainOptions{config: flags["--config"], acks: flags["--acknowledgments"], permits: flags["--permits"], scope: flags["--scope"], by: flags["--by"], limit: limit, kept: kept, dryRun: dry}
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
	if why := refusePermitsFlag(cfg.retention, o.permits); why != "" {
		return removalOutcome{refused: []string{why, "nothing was removed"}}, nil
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
	// the permits, whole, before the registry (ADR-0092, point 3a)
	if o.permits != "" {
		var refused []string
		if o.read, refused, err = readRetainPermits(o.permits); err != nil {
			return removalOutcome{}, fmt.Errorf("%v; nothing was removed", err)
		}
		if len(refused) > 0 {
			return removalOutcome{refused: append(refused, "nothing was removed")}, nil
		}
	}
	dsn, err := storageConnection(spec)
	if err != nil {
		return removalOutcome{}, err
	}
	// the key in force signs the records: the key service's key version the
	// configuration names, held to signingPublicKey, or else the seed's
	// (ADR-0050); under retention.removalKey the removal key, the registry
	// walked to the signing key the member pins (retainSigner; ADR-0092)
	key, own, seed, err := retainSigner(cfg, o.dryRun)
	if err != nil {
		return removalOutcome{}, err
	}
	if cfg.retention.removalKey != nil {
		o.pinned = &own
	}
	// the sink's kept lines remove sessions unattended: none is taken while
	// an acknowledging key is one this gateway signs with, the seed's key
	// among them; the keys the registry's walk reached are held to it in the
	// run (retainRun)
	if o.kept {
		o.signsWith = append(keysSignedWith(seed, key.held(), nil), own)
		if err := acknowledgedByOwnKey(cfg.retention, o.signsWith); err != nil {
			return removalOutcome{refused: []string{err.Error(), "nothing was removed"}}, nil
		}
	}
	// the operator journal's entry names the acknowledgments and the
	// configuration's version gates it (ADR-0056 §4, §7)
	o.engineVersion, o.ackDigest = cfg.version, strings.TrimPrefix(sum, "sha256:")
	// what the run's phases read (ADR-0094 §4, §5, §7): bounded only where
	// every phase that read the store found its references recorded
	// complete
	reads := &retainReadKind{}
	o.reads = reads
	out, err := retainRows(dsn, roles, o, cfg.retention, retainCapturePins(cfg.platforms), acks, key, timeout, stamp, now)
	out.counts.bounded, out.counts.dryRun = reads.bounded(), o.dryRun
	if reads.whole {
		out.notes = append(out.notes, retainWholeNote)
	}
	if out.ackSum != "" {
		// the kept lines read in the run's transaction, after the file
		sum = out.ackSum
	}
	if err == nil && len(out.refused) == 0 {
		out.notes = append(out.notes, retentionSummaryOf(o.dryRun, out.removed, sum, cfg.retention.keyIDs))
	}
	return out, err
}

// retainWholeNote is what gateway store retain says on stderr where it read
// the receipts of every scope, the store not recording its references
// complete (ADR-0094 §5).
const retainWholeNote = "the store does not record its references complete; this run read the receipts of every scope; gateway store record-references records them"

// retainReadKind is what the phases of a call of gateway store retain read
// (ADR-0094 §7): whether any read the store, and whether any read it whole,
// its mark of schema version 19 not complete.
type retainReadKind struct {
	read, whole bool
}

// saw notes a phase's read, bounded or whole.
func (r *retainReadKind) saw(bounded bool) {
	r.read = true
	r.whole = r.whole || !bounded
}

// bounded is whether the call read the store, and read it bounded in every
// phase of every run.
func (r *retainReadKind) bounded() bool { return r.read && !r.whole }

// pgRetainEntry is one receipt row the call read.
// retainPageRows bounds the receipt rows gateway store retain holds at
// once: it reads them in keyset pages of this many, by (series, name), so
// what it holds is bounded by the page and by the largest session it
// removes, not by the store. A test makes it small.
var retainPageRows = 256

// retainEachEntry calls fn on each receipt row of the row scope, by its
// series and name -- of the
// one series where series is not "", of every series otherwise -- in
// (series, name) order, retainPageRows rows at a time, in the transaction
// the caller holds under the row scope's row security.
//
// Each page is a scan of an index in its order that stops at the page's
// end: the walk turns bitmap scans and sorts off for its statements
// (pgInIndexOrder), so a page never reads every row after its start and
// sorts them, as the planner chose to on a table small or never analysed. A
// page of one series is read by an index that starts with the series'
// scope or the series. A page of every series is keyed by (scope, series,
// name), the columns of the index that starts with the scope (schema
// version 18), so that this index alone holds both of the page's bounds:
// keyed by (series, name), the primary key held one too, and the planner
// chose it where gateway.entries' statistics showed the scope as most of
// the table, reading every other scope's rows the page passed (#826). The
// rows and their order are the same: the scope is one in every row.
func retainEachEntry(tx pgTx, row, series string, fn func(series, name string, data []byte)) error {
	// fn sends no statement: the settings hold for the pages alone
	return pgPlannerOff(tx, pgInIndexOrder, func() error { return retainPages(tx, row, series, fn) })
}

// retainPages is retainEachEntry's pages.
func retainPages(tx pgTx, row, series string, fn func(series, name string, data []byte)) error {
	// the key's columns are COLLATE "C", so ('', '') is below every row
	afterSeries, afterName := "", ""
	for {
		var page pgRows
		var err error
		if series != "" {
			page, err = tx.exec(`SELECT series, name, data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name > $3 ORDER BY name LIMIT $4`,
				row, series, afterName, int64(retainPageRows))
		} else {
			page, err = tx.exec(pgRetainPage, row, afterSeries, afterName, int64(retainPageRows))
		}
		if err != nil {
			return err
		}
		for _, e := range page.rows {
			fn(string(e[0]), string(e[1]), e[2])
		}
		if len(page.rows) < retainPageRows {
			return nil
		}
		last := page.rows[len(page.rows)-1]
		afterSeries, afterName = string(last[0]), string(last[1])
	}
}

// pgRetainPage is a page of the receipt rows of every series of the row
// scope $1, after the row ($2, $3) of it, in (series, name) order: a scan of
// the index that starts with the scope, from that row on (retainEachEntry).
const pgRetainPage = `SELECT series, name, data FROM gateway.entries
	WHERE scope = $1 AND (scope, series, name) > ($1, $2, $3) ORDER BY scope, series, name LIMIT $4`

// pgRetainCitations reads the citations of the row scope $1 of the sessions
// named in $2, one a line, each with the receipt that cites: by the index
// on the cited session (entry_citations_cited_idx, schema version 13).
const pgRetainCitations = `SELECT series, name, cited FROM gateway.entry_citations
	WHERE scope = $1 AND cited = ANY (pg_catalog.string_to_array($2, E'\n')) ORDER BY series, name, cited`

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

// pgRetainSpelledPayloadsLeft is pgRetainSpelledPayloads of the receipts
// a dry run would leave: those of no series named in $3, one a line, the
// sessions the run would remove, whose receipts phase two has deleted by
// the time it reads.
const pgRetainSpelledPayloadsLeft = pgRetainSpelledPayloads + ` AND e.series <> ALL (pg_catalog.string_to_array($3, E'\n'))`

// pgRetainPayloadKept answers whether anything left names the payload $2 of
// the row scope $1, its hex digest $3: a receipt of its scope by
// entries.payload, a capture's pin, or a document of its scope (ADR-0072
// §3.3, the second pass).
const pgRetainPayloadKept = `SELECT EXISTS (SELECT 1 FROM gateway.entries WHERE scope = $1 AND payload = $2)
			OR EXISTS (SELECT 1 FROM gateway.capture_pins WHERE scope = $1 AND blob = $2)
			OR EXISTS (SELECT 1 FROM gateway.documents WHERE scope = $1 AND pg_catalog.position(data, pg_catalog.convert_to($3, 'UTF8')) > 0)`

// pgRetainPayloadKeptLeft is pgRetainPayloadKept in a dry run, a receipt
// of a series named in $4, one a line, read as gone, as it is when phase
// two reads.
const pgRetainPayloadKeptLeft = `SELECT EXISTS (SELECT 1 FROM gateway.entries WHERE scope = $1 AND payload = $2 AND series <> ALL (pg_catalog.string_to_array($4, E'\n')))
			OR EXISTS (SELECT 1 FROM gateway.capture_pins WHERE scope = $1 AND blob = $2)
			OR EXISTS (SELECT 1 FROM gateway.documents WHERE scope = $1 AND pg_catalog.position(data, pg_catalog.convert_to($3, 'UTF8')) > 0)`

// retainSessionPayloads reads the receipts of session, of the row scope
// row the transaction is set to, a page at a time: how many it holds, and
// into named the payloads they name -- where the store records its
// references complete (bounded), those they hold in entries.payload
// (ADR-0094 §4), a name a receipt's bytes spell otherwise being one it
// does not keep; otherwise each receipt's resultDigest.
func retainSessionPayloads(tx pgTx, row, session string, bounded bool, named map[[2]string]bool) (int64, error) {
	var held int64
	if err := retainEachEntry(tx, row, session, func(_, _ string, data []byte) {
		held++
		if bounded {
			return
		}
		if v, err := parseJSON(data); err == nil {
			if obj, ok := v.(*vObject); ok {
				if d, ok := memberString(obj, "resultDigest"); ok && strings.HasPrefix(d, "sha256:") {
					named[[2]string{row, d}] = true
				}
			}
		}
	}); err != nil {
		return 0, err
	}
	if bounded {
		retained, err := tx.exec(`SELECT DISTINCT payload FROM gateway.entries WHERE scope = $1 AND series = $2 AND payload IS NOT NULL ORDER BY payload`, row, session)
		if err != nil {
			return 0, err
		}
		for _, r := range retained.rows {
			named[[2]string{row, string(r[0])}] = true
		}
	}
	return held, nil
}

// retainPayloadOrder is named in (scope, name) order.
func retainPayloadOrder(named map[[2]string]bool) [][2]string {
	names := make([][2]string, 0, len(named))
	for p := range named {
		names = append(names, p)
	}
	sort.Slice(names, func(i, j int) bool {
		if names[i][0] != names[j][0] {
			return names[i][0] < names[j][0]
		}
		return names[i][1] < names[j][1]
	})
	return names
}

// retainWouldRemove is, in a dry run's snapshot, what phase two would
// remove with the sessions planned: the receipts they hold, and the
// payloads they name that nothing left would name once they are gone,
// judged by phase two's two passes, their own receipts read as gone. It
// reads as phase two reads, and holds no row: no FOR UPDATE, no delete.
func retainWouldRemove(tx pgTx, inScope func(row string) error, planned []retainPlanned, bounded bool, pins map[[2]string]bool) (receipts, payloads int64, err error) {
	named := map[[2]string]bool{}
	gone := make([]string, 0, len(planned))
	for _, p := range planned {
		gone = append(gone, p.session)
		if err := inScope(p.row); err != nil {
			return 0, 0, err
		}
		held, err := retainSessionPayloads(tx, p.row, p.session, bounded, named)
		if err != nil {
			return 0, 0, err
		}
		receipts += held
	}
	except := strings.Join(gone, "\n")
	left := retainPayloadOrder(named)
	if !bounded {
		if left, err = retainUnspelled(tx, inScope, left, except); err != nil {
			return 0, 0, err
		}
	}
	for _, p := range left {
		row, digest := p[0], p[1]
		if err := inScope(row); err != nil {
			return 0, 0, err
		}
		there, err := tx.exec(`SELECT name FROM gateway.blobs WHERE scope = $1 AND name = $2`, row, digest)
		if err != nil {
			return 0, 0, err
		}
		if len(there.rows) != 1 || pins[p] {
			continue
		}
		kept, err := tx.exec(pgRetainPayloadKeptLeft, row, digest, strings.TrimPrefix(digest, "sha256:"), except)
		if err != nil {
			return 0, 0, err
		}
		if shared, ok := pgBool(kept.rows[0][0]); !ok || shared {
			continue
		}
		payloads++
	}
	return receipts, payloads, nil
}

// retainUnspelled is the first pass over the payloads of ADR-0072 §3.3:
// of names, (scope, name) pairs in that order, the ones a row of
// gateway.blobs of the scope holds and the bytes of no receipt left in the
// scope spell, in the same order. It reads each row scope under its row
// security, by two reads at most, and holds no row. A name with
// no payload's row is dropped before any receipt is read (#807): a store
// whose sources keep no payload reads no receipt here. except is, in a
// dry run, the series whose receipts are read as gone, one a line, and ""
// in a run that writes, whose phase two has deleted them.
func retainUnspelled(tx pgTx, inScope func(row string) error, names [][2]string, except string) ([][2]string, error) {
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
		// every receipt of the scope is read, by the index that starts with
		// the scope and never a scan of the table (pgNoTableScan)
		var spelled pgRows
		err = pgPlannerOff(tx, pgNoTableScan, func() (err error) {
			if except != "" {
				spelled, err = tx.exec(pgRetainSpelledPayloadsLeft, row, strings.Join(hexes, "\n"), except)
			} else {
				spelled, err = tx.exec(pgRetainSpelledPayloads, row, strings.Join(hexes, "\n"))
			}
			return err
		})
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
// ordinal taken, or the journal changed while the run read it; or where
// what the run signed before its transaction no longer held in it
// (errRetainChanged, #809).
const retainRuns = 3

// retainRaced is whether a run's failure is one of those races.
func retainRaced(err error) bool {
	switch {
	case pgCode(err) == pgDeadlock:
		return true
	case pgCode(err) == pgUniqueViolation && pgConstraint(err) == "journal_records_pkey":
		return true
	}
	return errors.Is(err, errJournalChanged) || errors.Is(err, errRetainChanged)
}

// errRetainChanged is phase two of a run (retainRun) choosing other than
// phase one chose and signed: the store changed between the two, by
// another command or an instance's write. Nothing is written, and the run
// is run again.
var errRetainChanged = errors.New("the store changed between the run's choice and its transaction")

// errRetainOutOfTime is the call's --timeout passed while a run signed its
// records, before its transaction.
var errRetainOutOfTime = errors.New("the call's time (--timeout) ran out while its records were signed")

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
// registry, the removal records and the journal afresh, and signing its
// records afresh (retainRun).
//
// timeout bounds the whole call: every statement, by the connection's
// deadline, and the signing between a run's two phases, which no statement
// covers, by the same deadline given as the life of a key service's calls
// and checked before each signature (retainPlan.sign). A key service that
// does not answer ends the call when the deadline passes, nothing written.
func retainRows(dsn pgDSN, roles pgRoles, o retainOptions, cfg *retentionConfig, pins map[[2]string]bool, acks []retentionAck, priv *signingKey,
	timeout time.Duration, stamp func() string, now time.Time) (out removalOutcome, err error) {
	if !pgRoleName(roles.owner) || !pgRoleName(roles.runtime) {
		return out, errors.New("store: a role's name is 1 to 63 bytes with no NUL and no double quote")
	}
	if roles.owner == roles.runtime {
		return out, errors.New("store: the owner role and the run-time role are two roles")
	}
	deadline := time.Now().Add(timeout)
	life, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if signs, ok := priv.signer.(lifeBinder); ok {
		signs.bindLife(life)
	}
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
	if o.dryRun {
		// a dry run is phase one alone, which writes nothing, then the
		// sweep's count (ADR-0094, amendment of 2026-12-27)
		_, out, _, err = retainPhase(c, roles, o, cfg, pins, acks, priv, stamp, now, nil)
		return retainSweepOf(c, roles, o, cfg, acks, out, err, deadline), err
	}
	for run := 1; ; run++ {
		var cause error
		out, cause, err = retainRun(c, roles, o, cfg, pins, acks, priv, stamp, now, deadline)
		if run == retainRuns || cause == nil || c.broken || !retainRaced(cause) {
			// a run that committed, or found nothing due, clears the empty
			// series rows no one names (ADR-0099)
			return retainSweepOf(c, roles, o, cfg, acks, out, err, deadline), err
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

// Where a test sets them: retainChosen runs between a run's two phases,
// once phase one has chosen and signed, with no transaction open and the
// migration's lock not held, before phase two begins; retainSeriesHeld
// runs once the rows of the sessions a run removes are held, before it
// reads the action journals of their scopes and the receipts that may cite
// them; retainScanned once it has read
// them, before it removes anything; retainPayloadsSifted once the
// payloads' first pass, which holds none of them, is done, before the
// first is held; retainPayloadHeld once a payload's row is held, before it
// is judged; and retainPayloadJudged once a payload is judged named by
// nothing, before it is removed. Each but retainChosen runs in phase two
// alone.
var (
	retainChosen         func() error
	retainSeriesHeld     func() error
	retainScanned        func() error
	retainPayloadsSifted func() error
	retainPayloadHeld    func(row, digest string) error
	retainPayloadJudged  func(row, digest string) error
)

// retainRun is one run of retainRows on c, in two phases (#809), so that
// no signature is asked for while the run holds the migration's lock or a
// row: under a key service each is a call over the network, one for each
// record, and the lock and the sessions' rows would be held for all of
// them.
//
//  1. Phase one (retainPhase with no plan) reads, in one read-only
//     snapshot and with the migration's lock not held -- tried first and
//     let go at once, so that a run beside another command holding it ends
//     before it reads or signs anything, exit 3 -- everything the choice
//     needs: the operator journal, the kept lines, the registry and its
//     walk, the removal records, the sessions of each scope, the choice,
//     the action journals of the scopes it would take from and the
//     citations of every session past retention, the sessions held back
//     for action keys not settled, its --limit cut and the cut's closure,
//     and each chosen session's scope, seal and salt. It closes its
//     transaction.
//     Where nothing is to be written, its outcome is the run's.
//  2. With no transaction open, the plan's records are signed, one for each
//     session taken, then the operator journal's entry naming them
//     (retainPlan.sign), within the call's deadline.
//  3. Phase two (retainPhase with the plan) is the transaction that
//     writes, as before #809: it takes the lock, tried, reads and chooses
//     again as phase one did, the sessions phase one held back taken out,
//     holds the sessions' rows and reads the action journals of their
//     scopes and the citations under the hold. It writes the signed lines only where what
//     it chose is what phase one chose (retainPlan.differs); otherwise it
//     writes nothing and the run lost a race (errRetainChanged), run again
//     by retainRows. Where it refuses, finds nothing to remove, or fails,
//     it writes nothing, as before.
//
// A record signed and not written is no record: it is in no row and on no
// output, and a verifier never reads it; a key service's log may show its
// signature. cause is what failed the run, before the run's own words were
// put on it, so that retainRows can tell a race from a refusal.
func retainRun(c *pgConn, roles pgRoles, o retainOptions, cfg *retentionConfig, pins map[[2]string]bool, acks []retentionAck, priv *signingKey,
	stamp func() string, now, deadline time.Time) (out removalOutcome, cause error, err error) {
	plan, out, cause, err := retainPhase(c, roles, o, cfg, pins, acks, priv, stamp, now, nil)
	if plan == nil {
		return out, cause, err
	}
	if err := plan.sign(priv, o, cfg, stamp, deadline); err != nil {
		return plan.unwritten(removalOutcome{}), err, fmt.Errorf("%v; nothing was removed", err)
	}
	if retainChosen != nil {
		if err := retainChosen(); err != nil {
			return plan.unwritten(removalOutcome{}), err, fmt.Errorf("%v; nothing was removed", err)
		}
	}
	_, out, cause, err = retainPhase(c, roles, o, cfg, pins, acks, priv, stamp, now, plan)
	if out.removed == 0 && !plan.committing {
		out = plan.unwritten(out)
	}
	return out, cause, err
}

// unwritten is out with a note of the records the plan signed, where
// there are any, that its run did not write.
func (p *retainPlan) unwritten(out removalOutcome) removalOutcome {
	if n := len(p.lines); n > 0 {
		out.notes = append(out.notes, fmt.Sprintf("the %d session-removal record(s) signed before the transaction were not written; a record not written is no record", n))
	}
	return out
}

// retainPlan is what phase one of a run chose (retainRun): every value the
// records and the operator journal's entry it signs depend on, then what it
// signed. Phase two writes the signed lines only where it chooses the same
// (differs).
type retainPlan struct {
	// keys are the keys the registry's walk reached, each by its id and
	// algorithm, in order: the last is what each record names
	keys []string
	// removals is how many removal records there are, which the run's
	// records follow, and removalDigest the SHA-256 of their file
	removals      int64
	removalDigest string
	// journaled is whether the run writes an operator journal entry, and
	// ordinal and previous the journal's end it takes
	journaled bool
	ordinal   int64
	previous  string
	// acknowledgments is the digest of the acknowledgments read, which the
	// entry names
	acknowledgments string
	// sessions are those the run removes, in name order
	sessions []retainPlanned
	// bounded is whether the phase read the store's references by their
	// rows (ADR-0094 §4): its mark of schema version 19 complete
	bounded bool
	// holds is what phase one held back for action keys not settled
	// (ADR-0097 §3), which phase two takes out of its order as it is
	holds *retainHolds

	// phase one's alone: the walk's keys and the journal's call, which the
	// signing reads; what was signed, a record and its line for each
	// session taken, in order, and the entry; and whether phase two sent
	// its commit, after which whether the lines were written is not known
	reached []reachedKey
	journal *pgOperatorJournalCall
	// under a removal key (ADR-0092): the statement in force phase one read,
	// which phase two holds the store to, the permits judged, and what the
	// records are read back against before the transaction
	statement            *removalStatement
	under                *retainUnder
	walk                 *registryWalk
	registry, file, rows []byte
	admitted             []byte
	records              []*vObject
	lines                [][]byte
	entry                []byte
	committing           bool
}

// retainPlanned is one session a run removes, with what its record names.
type retainPlanned struct {
	session, row string
	// scope is the scope identifier the record names; finish is a session
	// recorded as removed already, whose rows alone are removed
	scope  string
	finish bool
	// its seal as the walk read it, and the salt of its first receipt for
	// a seal of version 3
	seal seal
	salt string
	// ack and permit are what the session's record carries under a
	// removal key
	ack, permit *vObject
}

// retainKeyNames are keys by their ids and algorithms, in order.
func retainKeyNames(keys []reachedKey) []string {
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = k.keyID + " " + k.alg
	}
	return names
}

// heldBack is what phase one held back, nil before phase one has chosen.
func (p *retainPlan) heldBack() *retainHolds {
	if p == nil {
		return nil
	}
	return p.holds
}

// differs is why the plan q phase two chose is not p, the plan phase one
// chose and signed, or "" where it is the same: the same keys, the same
// removal records, journal's end and acknowledgments, and the same
// sessions, each of the same scope, recorded or finished alike, with the
// same seal and salt. Any difference ends the run with nothing written: no
// session is dropped from the plan alone, as what is left of a cut closed
// under citation may no longer be. Every value a signed record or the
// entry depends on is among them, but the registry's length the entry
// names (registryFrom), which a seal of any session appended between the
// phases moves: the entry names phase one's, which is at most the
// registry's length when phase two commits, the registry being only
// appended to, and at least the length the journal's last entry names,
// that entry read in phase one's snapshot and the journal's end the same
// in phase two -- what a verifier holds it to (judgeOperatorJournal). A
// run before #809 read the registry, too, statements before its commit,
// beside the same appends.
func (p *retainPlan) differs(q *retainPlan) string {
	switch {
	case !slices.Equal(p.keys, q.keys):
		return "the registry's walk reached other keys"
	case p.removals != q.removals || p.removalDigest != q.removalDigest:
		return "the removal records changed"
	case p.journaled != q.journaled || p.ordinal != q.ordinal || p.previous != q.previous:
		return "the operator journal changed"
	case p.acknowledgments != q.acknowledgments:
		return "the acknowledgments read changed"
	case len(p.sessions) != len(q.sessions):
		return fmt.Sprintf("%d session(s) were chosen, now %d", len(p.sessions), len(q.sessions))
	}
	for i, s := range p.sessions {
		t := q.sessions[i]
		switch {
		case s.session != t.session:
			return fmt.Sprintf("session %s was chosen, now %s", s.session, t.session)
		case s.row != t.row || s.scope != t.scope || s.finish != t.finish:
			return fmt.Sprintf("session %s is of another scope or record now", s.session)
		case s.seal.signature != t.seal.signature || s.seal.finalCount != t.seal.finalCount || s.seal.salted != t.seal.salted ||
			s.seal.keyPos != t.seal.keyPos || s.salt != t.salt:
			return fmt.Sprintf("session %s's seal or salt changed", s.session)
		}
	}
	return ""
}

// sign signs, with no transaction open, the session-removal record of each
// session the plan takes, in name order, each stamped as it is signed, then
// the operator journal's entry naming their lines, stamped after them:
// what the run signed inside its transaction before #809, byte for byte,
// given the same stamps. A record's removedAt may so precede the commit by
// the time the signing and phase two take, within the call's --timeout;
// nothing compares it with a time the transaction reads. No signature is
// asked for once deadline has passed, and a key service's call ends with
// it (retainRows).
func (p *retainPlan) sign(priv *signingKey, o retainOptions, cfg *retentionConfig, stamp func() string, deadline time.Time) error {
	for _, s := range p.sessions {
		if s.finish {
			continue
		}
		if !time.Now().Before(deadline) {
			return errRetainOutOfTime
		}
		var record *vObject
		var line []byte
		var err error
		if p.statement != nil {
			record, line, err = signedKeyedRemoval(priv, *p.statement, s.session, s.seal, s.scope, s.salt, o.by, stamp(), s.ack, s.permit)
		} else {
			record, line, err = signedSessionRemoval(priv, p.reached, s.session, s.seal, s.scope, s.salt, o.by, stamp())
		}
		if err != nil {
			return err
		}
		p.records = append(p.records, record)
		p.lines = append(p.lines, line)
	}
	if p.statement != nil && len(p.lines) > 0 {
		return p.signKeyedEntry(o, deadline)
	}
	if len(p.lines) == 0 || p.journal == nil {
		return nil
	}
	if !time.Now().Before(deadline) {
		return errRetainOutOfTime
	}
	// the entry naming the records, the acknowledgments and their keys,
	// inserted in the records' transaction (ADR-0056 §4, §5)
	body := removalBody("retain", o.by, o.scope)
	body.set("acknowledgments", vString(p.acknowledgments))
	ids := vArray{}
	for _, id := range cfg.keyIDs {
		ids = append(ids, vString(id))
	}
	body.set("acknowledgedBy", ids)
	body.set("sessions", vInt(len(p.sessions)))
	entry, err := p.journal.removalLine(p.lines, body)
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	p.entry = entry
	return nil
}

// retainPhase is one phase of retainRun on c: phase one where signed is
// nil, answering the plan where something is to be written and nil where
// its outcome is the run's; phase two otherwise, writing signed's lines
// where it chooses the same. cause is what failed it, as retainRun's.
// signKeyedEntry is sign's entry under a removal key, read back with the
// records as a verifier reads them before the transaction (ADR-0092, point
// 8), against the store phase one read, which phase two holds to.
func (p *retainPlan) signKeyedEntry(o retainOptions, deadline time.Time) error {
	if p.journal == nil {
		return errors.New("a record under a removal key is named by its run's entry, and this store holds no operator journal")
	}
	if !time.Now().Before(deadline) {
		return errRetainOutOfTime
	}
	entry, err := p.journal.removalLine(p.lines, keyedEntryBody(o.by, o.scope, p.acknowledgments, *p.statement, len(p.sessions)))
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	var appended []byte
	var sessions []string
	for _, line := range p.lines {
		appended = append(appended, line...)
	}
	for _, s := range p.sessions {
		if !s.finish {
			sessions = append(sessions, s.session)
		}
	}
	if err := readKeyedRunBack(p.walk, onceAdmissions(func() []byte { return p.admitted }), p.registry, p.file, appended, p.rows, entry, sessions, true); err != nil {
		return err
	}
	p.entry = entry
	return nil
}

func retainPhase(c *pgConn, roles pgRoles, o retainOptions, cfg *retentionConfig, pins map[[2]string]bool, acks []retentionAck, priv *signingKey,
	stamp func() string, now time.Time, signed *retainPlan) (plan *retainPlan, out removalOutcome, cause error, err error) {
	one := signed == nil
	failed := func(err error) (*retainPlan, removalOutcome, error, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return nil, removalOutcome{}, err, fmt.Errorf("%v; nothing was removed", err)
	}
	refuse := func(notes, refused []string) (*retainPlan, removalOutcome, error, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return nil, removalOutcome{notes: notes, refused: append(refused, "nothing was removed")}, nil, nil
	}
	lockHeld := func() (*retainPlan, removalOutcome, error, error) {
		return nil, removalOutcome{}, errRetainLockHeld, fmt.Errorf("%w; nothing was removed", errRetainLockHeld)
	}
	inScope := func(row string) error {
		_, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row)
		return err
	}
	if one && !o.dryRun {
		// Phase one holds no lock. It tries the migration's lock first and
		// lets it go at once: held by another command, the run ends here,
		// exit 3, nothing read or signed. A command that takes it after
		// this is found by phase two's try, or by what it changed. A dry
		// run does not try it: it takes nothing another command waits for,
		// and answers what a run would do whether or not one could run now.
		tried, err := c.exec(`SELECT pg_catalog.pg_try_advisory_lock($1)`, int64(pgMigrationLock))
		if err != nil {
			return nil, removalOutcome{}, err, fmt.Errorf("%v; nothing was removed", err)
		}
		got, ok := false, len(tried.rows) == 1 && len(tried.rows[0]) == 1
		if ok {
			got, ok = pgBool(tried.rows[0][0])
		}
		if !ok {
			err := errors.New("store: the migration's lock did not answer")
			return nil, removalOutcome{}, err, fmt.Errorf("%v; nothing was removed", err)
		}
		if !got {
			return lockHeld()
		}
		if _, err := c.exec(`SELECT pg_catalog.pg_advisory_unlock($1)`, int64(pgMigrationLock)); err != nil {
			return nil, removalOutcome{}, err, fmt.Errorf("%v; nothing was removed", err)
		}
	}
	if one {
		// one snapshot for every read, read-only: the choice is made on
		// the store as one commit left it
		if _, err := c.exec("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"); err != nil {
			return nil, out, err, err
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $2, true)`, roles.owner, pgNoScope); err != nil {
			return failed(err)
		}
	} else {
		if _, err := c.exec("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE"); err != nil {
			return nil, out, err, err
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
		// remove-scope, rotate-key, or a rotation at session level -- the
		// run ends at once with nothing done, and a scheduler's next run
		// tries again. What the lock keeps out is what it kept out when
		// waited for.
		if len(locked.rows) != 1 || len(locked.rows[0]) != 4 {
			return failed(errors.New("store: the migration's lock did not answer"))
		}
		if got, ok := pgBool(locked.rows[0][3]); !ok {
			return failed(errors.New("store: the migration's lock did not answer"))
		} else if !got {
			if !c.broken {
				c.exec("ROLLBACK")
			}
			return lockHeld()
		}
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
	// the mark of schema version 19 (ADR-0094 §4): where the store records
	// its references complete, the phase reads the citations of the
	// sessions it removes by their rows and runs neither byte scan. It is
	// never cleared, so a phase two that finds it gone where phase one
	// found it is a store changed between them
	bounded, err := pgReferencesComplete(tx)
	if err != nil {
		return failed(err)
	}
	if !one && signed.bounded && !bounded {
		return failed(fmt.Errorf("%w: the mark that the store records its references complete is gone", errRetainChanged))
	}
	if o.reads != nil {
		o.reads.saw(bounded)
	}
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
	// the walk to the key in force, or under retention.removalKey to the
	// signing key the member pins (ADR-0092, point 5)
	own := priv.held()
	if o.pinned != nil {
		own = *o.pinned
	}
	walk, err := engineWalk(data, own)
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
	if err := heldUnderAnotherKey(data, walk.keys, own.key, nil, nil); err != nil {
		return failed(err)
	}
	file, next, err := pgRemovalFile(tx)
	if err != nil {
		return failed(err)
	}
	// the operator journal, read in phase one's snapshot, from whose end the
	// entry is signed (retainPlan.sign), and again in the transaction that
	// inserts it with the records (ADR-0056 §5)
	journal := beginPgOperatorJournalFrom(journalRows, o.engineVersion, priv, walk, data, file, stamp)
	plan = &retainPlan{keys: retainKeyNames(walk.keys), removals: next, removalDigest: journalDigest(file), journaled: journal != nil, bounded: bounded}
	if journal != nil {
		plan.ordinal, plan.previous = journal.ordinal, journal.previous
	}
	loaded, _, _ := scanRecords(bytes.NewReader(file), walk.keys)
	// the statements as verify loads them, the admission refusal applied
	// under the key admissions of no scope, read while gateway.scope is
	// 'none' (SPEC.md §3i)
	admitted, err := pgAdmissionLines(tx)
	if err != nil {
		return failed(err)
	}
	stated := walk.admitStatements(onceAdmissions(func() []byte { return admitted }))
	// a removal key in force, or a statement finding, refuses the run, in
	// each phase: phase two reads the statements again under the lock
	// (ADR-0092, point 4)
	var removal *heldKey
	if o.pinned != nil {
		held := priv.held()
		removal = &held
	}
	st, refusal := statementForRetain(walk, cfg, removal)
	if refusal != "" {
		return refuse(nil, []string{refusal})
	}
	var under *retainUnder
	switch {
	case !one && !sameStatement(st, signed.statement):
		return refuse(nil, []string{"the statement in force changed between the run's two phases, so the records it signed before the lock are not those the store now takes; the run refuses, and what it signed is discarded (ADR-0092, point 4)"})
	case st != nil && one:
		under = newRetainUnder(*st, o.read)
	case st != nil:
		under = signed.under
		under.begin(true)
	}
	ret := &retention{removals: loaded.artifacts, sessions: loaded.sessions, stated: stated,
		keyed: keyedReadingOf(walk, data, file, journalRows, true)}

	// Every row scope there is -- no scope, and each identifier recorded --
	// and the sessions of each, read under its row security. The receipts
	// are read later, a page at a time (retainEachEntry).
	ids, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE state = 'live' ORDER BY identifier`)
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
	}, under)
	if len(choice.refused) > 0 {
		return refuse(choice.notes, choice.refused)
	}
	if under != nil && under.missed {
		// a session phase one did not judge: the store changed between the
		// phases, and the run is run again, no permit judged under the lock
		return failed(fmt.Errorf("%w: a session's permit was not judged before the lock", errRetainChanged))
	}
	// a kept line whose session is recorded as removed and gone goes, as on
	// the filesystem kind (retainFrom): one the run-time login kept after
	// its session was removed, its seal delivered late, would otherwise be
	// noted at every run
	// (phase two's: phase one writes nothing)
	if !one {
		if err := pgDeleteKeptAcks(c, choice.stale); err != nil {
			return failed(err)
		}
	}
	// The sessions an action key not settled holds back leave what the
	// call would remove before the --limit cut (ADR-0097 §3). Phase one
	// reads the journal of each scope identifier holding a session it would
	// take, then the citations of every session past retention, judges the
	// read-backs, and takes the held sessions, and those they cite, out.
	// Phase two takes out what phase one held, and reads the journals and
	// the citations again once it holds the cut's rows.
	admissions := onceAdmissions(func() []byte { return admitted })
	var cited *retainCitationRead
	holds := signed.heldBack()
	if one {
		choice.sortOrder()
		scopes, _ := choice.takenByScope()
		journals, err := pgRetainJournals(tx, inScope, scopes)
		if err != nil {
			return failed(err)
		}
		uncertain := uncertainOf(journals, choice.take, nil)
		if cited, err = pgRetainReadCitations(tx, inScope, rowScopes, bounded, choice.order, choice.due(), uncertain); err != nil {
			return failed(err)
		}
		resolved, err := pgRetainResolved(tx, inScope, journals, uncertain, cited, bounded, walk.keys, admissions, ret)
		if err != nil {
			return failed(err)
		}
		holds = choice.holdsOf(journals, resolved, cited.cites, cfg.window, now)
		plan.holds = holds
	}
	choice.holdBack(holds)
	choice.limitTo(o.limit)
	out.notes, out.counts = choice.notes, choice.kept
	if len(choice.take) == 0 && len(choice.finish) == 0 {
		switch {
		case one && len(choice.stale) > 0 && !o.dryRun:
			// the stale lines' deletion is phase two's to commit; nothing
			// is signed for it; a dry run leaves them
			if _, err := c.exec("ROLLBACK"); err != nil {
				return nil, removalOutcome{}, err, fmt.Errorf("%v; nothing was removed", err)
			}
			return plan, out, nil, nil
		case !one && len(choice.stale) > 0:
			// the stale lines' deletion alone is committed
			done, err := c.exec("COMMIT")
			if err == nil && done.tag != "COMMIT" {
				err = errors.New("the database rolled it back")
			}
			if err != nil {
				return nil, removalOutcome{}, nil, fmt.Errorf("the kept lines of sessions removed already may not have been removed: %v; nothing else was to be removed, and a second run removes them", err)
			}
		case !c.broken:
			c.exec("ROLLBACK")
		}
		out.notes = append(out.notes, nothingToRetain(choice))
		return nil, out, nil, nil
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
	// so the scan below reads its receipt and refuses. Phase one holds no
	// row: its snapshot reads the same rows, and phase two holds them
	// before it reads the citations again.
	for _, session := range sessions {
		if one {
			break
		}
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
	if retainSeriesHeld != nil && !one {
		if err := retainSeriesHeld(); err != nil {
			return failed(err)
		}
	}

	// A receipt left in the store that names a session the call would
	// remove may cite it: its citation would no longer resolve. The
	// citations a write recorded (gateway.entry_citations, schema version
	// 13) are read; and where the store does not record its references
	// complete (ADR-0094 §5), every receipt's bytes are judged by what they
	// spell as well, which refuses where a citation would. Where it does
	// (§4), the rows are every reference, and no receipt's bytes are read
	// here. A receipt of a session past retention in this call, which the
	// limit's cut took or left or an action key held back, is not refused
	// on them here: what it names of those sessions closes the cut
	// (closeOverCitations), and the cut left is judged on them again below.
	// Phase one read them before its cut; phase two reads them under the
	// cut's holds, after the journals of the cut's scopes: a session of the
	// cut an action key holds now is a store changed between the phases,
	// and nothing is written. A session phase one held and phase two finds
	// settled stays for the next run.
	if !one {
		past := choice.due()
		for session := range choice.held {
			past[session] = true
		}
		var cutScopes []string
		inCut := map[string]bool{}
		for _, session := range sessions {
			if scope, taken := choice.take[session]; taken && scope != "" && !inCut[scope] {
				inCut[scope] = true
				cutScopes = append(cutScopes, scope)
			}
		}
		sort.Strings(cutScopes)
		journals, err := pgRetainJournals(tx, inScope, cutScopes)
		if err != nil {
			return failed(err)
		}
		uncertain := uncertainOf(journals, choice.take, gone)
		if cited, err = pgRetainReadCitations(tx, inScope, rowScopes, bounded, choice.order, past, uncertain); err != nil {
			return failed(err)
		}
		resolved, err := pgRetainResolved(tx, inScope, journals, uncertain, cited, bounded, walk.keys, admissions, ret)
		if err != nil {
			return failed(err)
		}
		found := choice.holdsOf(journals, resolved, cited.cites, cfg.window, now)
		for _, session := range sessions {
			if found.held[session] {
				return failed(fmt.Errorf("%w: session %s is held back now for an action key that is not settled", errRetainChanged, session))
			}
		}
	}
	if refused := cited.refusals(gone); len(refused) > 0 {
		return refuse(out.notes, refused)
	}
	cites := cited.cites
	// the cut closed under those citations: a session it took that one past
	// retention it left cites is deferred with it; every one deferred, the
	// run removes nothing and says the least --limit that takes one
	deferred := choice.closeOverCitations(cites)
	out.notes, out.counts = choice.notes, choice.kept
	if choice.kept.group > 0 {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return nil, out, nil, nil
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
	// sessions past retention: none outside it cites one in it, a session
	// held back among them
	var refused []string
	held := make([]string, 0, len(choice.held))
	for session := range choice.held {
		held = append(held, session)
	}
	sort.Strings(held)
	for _, citer := range append(append([]string{}, choice.order...), held...) {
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
	if retainScanned != nil && !one {
		if err := retainScanned(); err != nil {
			return failed(err)
		}
	}

	// What the run removes, and each value its records depend on: a
	// session recorded as removed already has its rows removed and no
	// record signed again; one sealed under version 3 names the salt of
	// its first receipt.
	plan.acknowledgments = o.ackDigest
	for _, session := range sessions {
		_, finish := choice.finish[session]
		planned := retainPlanned{session: session, row: seriesRow[session], scope: gone[session], finish: finish, seal: walk.seals[session]}
		if under != nil {
			planned.ack, planned.permit = under.taken[session].ack, under.taken[session].permit
		}
		if !finish && planned.seal.salted {
			if err := inScope(planned.row); err != nil {
				return failed(err)
			}
			if planned.salt, err = pgSeriesSalt(tx, planned.row, session); err != nil {
				return failed(err)
			}
		}
		plan.sessions = append(plan.sessions, planned)
	}
	if one && o.dryRun {
		// a dry run ends here, in phase one's snapshot: what phase two
		// would remove, judged as it judges it, and nothing signed
		receipts, payloads, err := retainWouldRemove(tx, inScope, plan.sessions, bounded, pins)
		if err != nil {
			return failed(err)
		}
		if _, err := c.exec("ROLLBACK"); err != nil {
			return nil, removalOutcome{}, err, fmt.Errorf("%v; nothing was removed", err)
		}
		out.removed = len(plan.sessions)
		out.counts.receipts, out.counts.payloads = receipts, payloads
		out.notes = append(out.notes, retainDryNote(out.removed, receipts, payloads))
		out.wouldRemove = map[string][]string{}
		for _, p := range plan.sessions {
			out.wouldRemove[p.row] = append(out.wouldRemove[p.row], p.session)
		}
		return nil, out, nil, nil
	}
	if one {
		// phase one ends here: its records are signed with no transaction
		// open (retainRun)
		plan.reached, plan.journal = walk.keys, journal
		plan.statement, plan.under, plan.walk, plan.registry, plan.file, plan.rows = st, under, walk, data, file, journalRows
		plan.admitted = admitted
		if _, err := c.exec("ROLLBACK"); err != nil {
			return nil, removalOutcome{}, err, fmt.Errorf("%v; nothing was removed", err)
		}
		return plan, out, nil, nil
	}
	// Phase two writes what phase one signed only where it chose the same,
	// under the lock and the sessions' holds, after the scan: otherwise
	// the store changed between them, and nothing is written (#809).
	if why := signed.differs(plan); why != "" {
		return failed(fmt.Errorf("%w: %s", errRetainChanged, why))
	}
	lines := signed.lines
	out.appended = append(out.appended, signed.records...)

	var receipts, payloads int64
	// the payloads the removed sessions' receipts name, each in its scope,
	// judged and removed last
	named := map[[2]string]bool{}
	// the receipts each session holds, as read before its rows are removed
	heldBy := map[string]int64{}
	for _, session := range sessions {
		row := seriesRow[session]
		if err := inScope(row); err != nil {
			return failed(err)
		}

		held, err := retainSessionPayloads(tx, row, session, bounded, named)
		if err != nil {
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
	// two passes, the first where the store does not record its references
	// complete alone. The first holds no payload's row. A name no row of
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
	payloadNames := retainPayloadOrder(named)
	// where the references are recorded complete, every receipt left that
	// keeps a payload names it in entries.payload, which the second pass
	// reads: the first, which reads receipts' bytes, is not run (ADR-0094
	// §4)
	left := payloadNames
	if !bounded {
		if left, err = retainUnspelled(tx, inScope, payloadNames, ""); err != nil {
			return failed(err)
		}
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
		kept, err := tx.exec(pgRetainPayloadKept, row, digest, hexSum)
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
		// signed with them before the transaction (retainPlan.sign) and
		// inserted in the records' transaction (ADR-0056 §4, §5), by the
		// call it was signed in: only at the journal's end it was signed for
		if err := signed.journal.insertLine(tx, signed.entry); err != nil {
			return failed(err)
		}
	}
	if journalCutOff != nil {
		if err := journalCutOff(); err != nil {
			return failed(err)
		}
	}
	signed.committing = true
	done, err := c.exec("COMMIT")
	if err != nil {
		return nil, removalOutcome{}, nil, fmt.Errorf("the commit's answer did not arrive, or came with a warning, so whether the removal was made is not known: %v; a second run removes what is left", err)
	}
	if done.tag != "COMMIT" {
		return nil, removalOutcome{}, nil, errors.New("the database rolled the removal back; nothing was removed")
	}
	out.removed = len(sessions)
	out.counts.receipts, out.counts.payloads = receipts, payloads
	out.notes = append(out.notes, fmt.Sprintf("removed %d session(s), holding %d receipt(s), and %d payload(s)", out.removed, receipts, payloads))
	return nil, out, nil, nil
}
