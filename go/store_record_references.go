package main

// `gateway store record-references` (ADR-0094 §3; docs/postgresql-store.md,
// "Recording the references"): the references the receipts of a store
// written before schema version 19 make, recorded in the rows that hold
// them, and the store then marked as recording its references complete
// (gateway.references_recorded), so that gateway store retain reads the
// citations of the sessions it removes by their rows and the receipts of
// those sessions alone (§4).
//
// The command runs beside the instances serving the database, as the
// migration login acting as the owner role, a page of receipts at a time:
// each page is one transaction under the migration's lock, tried and never
// waited for, and advances the mark's key to its last receipt. Every change
// is conditional, so a page run twice changes nothing the second time, and
// a run cut off anywhere leaves the mark incomplete and is started again
// from its key.

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

const storeRecordReferencesUsage = `  gateway store record-references (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> [--config <engine.json>] [--timeout <seconds>]
Records, beside the instances serving the database, the references the
receipts written before schema version 19 make in the rows that hold them,
as the migration login acting as the owner role: for each receipt, a row of
gateway.entry_citations for each session it names in a member sessionId,
at any depth, other than its own, that a series of the store holds; its
payload in gateway.entries.payload, where none is recorded, the receipt
does not say artifact not-retained, and its scope holds the payload its
resultDigest names; and a capture pin for each capture its
descriptorProvenance names that its scope holds. --config, where given,
holds the login to the configuration's storage member, as store migrate
holds it. It reads every row scope
in pages of 256 receipts in (scope, series, name) order, each page one
transaction under the migration's lock, tried without waiting, and then
marks the store as recording its references complete, from which gateway
store retain reads the citations of what it removes by their rows. A run
cut off is started again from the last page it committed, and a page run
twice changes nothing. It says on stderr, by scope, how many receipts spell
another payload of their scope, which a run of retain reading by the rows
does not keep by them. Exit status: 0 recorded, or recorded already, nothing
read; 1 refused or failed, the store not marked (a schema below version 19,
gateway store migrate raising it first; a database rotated away from; a
receipt that does not read as a receipt object, named, its page rolled
back), what pages committed kept; 2 usage; 3 the migration's lock is held
(store migrate, retain, remove-scope, rotate-key, rotate or another
record-references running), nothing more done.`

// recordReferencesPageRows is how many receipts a page of the command
// reads; a test makes it small.
var recordReferencesPageRows = 256

// recordReferencesPageTries is how many times a page that loses a deadlock
// is run.
const recordReferencesPageTries = 3

// recordReferencesPaged, where a test sets it, is told each page the
// command committed, by its number in the run; an error it returns ends the
// run there, as a cut-off would.
var recordReferencesPaged func(page int) error

// errRecordLockHeld is the migration's lock held by another command.
var errRecordLockHeld = errors.New("the migration's lock on the database is held: gateway store migrate, retain, remove-scope, rotate-key, rotate or another record-references is running there; a later run starts from the last page this one committed")

// recordOutcome is what a run of the command did.
type recordOutcome struct {
	// already is a store marked complete before the run, which read nothing
	already                                    bool
	complete                                   bool
	pages, receipts, citations, payloads, pins int64
	// unheld counts the sessions the receipts name that no series of the
	// store holds, which need no hold and are not recorded
	unheld int64
	// incidental counts, by row scope, the receipts whose bytes spell a
	// payload of their scope other than the one they retain and the
	// captures they pin: what today's byte scan keeps and the read bounded
	// by the rows does not (ADR-0094 §1, cases 6 to 8)
	incidental map[string]int64
	// refused is the receipt that does not read as a receipt object
	refused string
}

func cmdStoreRecordReferences(args []string, stdout, stderr io.Writer) int {
	return cmdStoreRecordReferencesAt(args, stdout, stderr, time.Now)
}

// cmdStoreRecordReferencesAt is the command, the mark's time of completion
// read from now, the command host's clock.
func cmdStoreRecordReferencesAt(args []string, _, stderr io.Writer, now func() time.Time) int {
	const command = "store record-references"
	usage := "usage:\n" + storeRecordReferencesUsage
	flags, code := storeFlags(args, []string{"--connection-file", "--connection-env", "--owner", "--runtime", "--config", "--timeout"}, command, usage, stderr)
	if code != 0 {
		return code
	}
	timeout, ok := storeTimeout(flags, command, usage, stderr)
	if !ok {
		return 2
	}
	spec, code := storeConnectionSpec(flags, command, stderr)
	if code != 0 {
		return code
	}
	dsn, err := storageConnection(spec)
	if err != nil {
		fmt.Fprintln(stderr, command+":", err)
		return 1
	}
	out, err := recordReferences(dsn, pgRoles{owner: flags["--owner"], runtime: flags["--runtime"]}, timeout, now)
	if out.already {
		fmt.Fprintln(stderr, command+": the store records its references complete already; nothing was read")
		return 0
	}
	if out.receipts > 0 || out.pages > 0 {
		fmt.Fprintf(stderr, "%s: read %d receipt(s) in %d page(s) committed; recorded %d citation(s), %d payload(s) and %d capture pin(s)\n",
			command, out.receipts, out.pages, out.citations, out.payloads, out.pins)
	}
	if out.unheld > 0 {
		fmt.Fprintf(stderr, "%s: %d session name(s) the receipts give no series of the store holds; none needs a hold, and none was recorded\n", command, out.unheld)
	}
	rows := make([]string, 0, len(out.incidental))
	for row := range out.incidental {
		rows = append(rows, row)
	}
	sort.Strings(rows)
	for _, row := range rows {
		of := "of no scope"
		if id, scoped := strings.CutPrefix(row, pgScopePrefix); scoped {
			of = "of the scope " + id
		}
		fmt.Fprintf(stderr, "%s: %d receipt(s) %s spell another payload of their scope; a run of gateway store retain that reads the recorded references does not keep it by them\n",
			command, out.incidental[row], of)
	}
	if out.refused != "" {
		fmt.Fprintf(stderr, "%s: %s; its page was rolled back, and the store does not record its references complete\n", command, out.refused)
		return 1
	}
	if err != nil {
		// a store rotated away from is refused before its mark is read: what
		// the mark says is not this run's to say
		var rotated storeRotatedError
		if errors.As(err, &rotated) {
			fmt.Fprintf(stderr, "%s: %v\n", command, err)
			return 1
		}
		fmt.Fprintf(stderr, "%s: %v; the store does not record its references complete\n", command, err)
		if errors.Is(err, errRecordLockHeld) {
			return 3
		}
		return 1
	}
	fmt.Fprintln(stderr, command+": the store records its references complete")
	return 0
}

// recordReferences runs the command's pages to the mark, or to the first
// refusal or failure.
func recordReferences(dsn pgDSN, roles pgRoles, timeout time.Duration, now func() time.Time) (out recordOutcome, err error) {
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
	// the run-time login is refused here: it is the run-time role
	if err := pgMigrationRolesHold(c, roles); err != nil {
		return out, err
	}
	out.incidental = map[string]int64{}
	for page := 1; ; {
		var step recordStep
		for try := 1; ; try++ {
			step, err = recordPage(c, roles, now)
			if err == nil || try == recordReferencesPageTries || c.broken || pgCode(err) != pgDeadlock {
				break
			}
		}
		if err != nil {
			return out, err
		}
		if step.already {
			out.already = out.pages == 0
			out.complete = true
			return out, nil
		}
		if step.refused != "" {
			out.refused = step.refused
			return out, nil
		}
		out.receipts += step.receipts
		out.citations += step.citations
		out.payloads += step.payloads
		out.pins += step.pins
		out.unheld += step.unheld
		for row, n := range step.incidental {
			out.incidental[row] += n
		}
		if step.complete {
			out.complete = true
			return out, nil
		}
		out.pages++
		if recordReferencesPaged != nil {
			if err := recordReferencesPaged(page); err != nil {
				return out, err
			}
		}
		page++
	}
}

// recordStep is what one transaction of the command did: a page committed,
// the mark set complete, the mark found complete, or a page refused.
type recordStep struct {
	already, complete                           bool
	receipts, citations, payloads, pins, unheld int64
	incidental                                  map[string]int64
	refused                                     string
}

// pgReferencesComplete is whether the store records its references
// complete: the mark of schema version 19 there, and complete.
func pgReferencesComplete(tx pgTx) (bool, error) {
	mark, err := tx.exec(`SELECT complete FROM gateway.references_recorded`)
	if err != nil {
		return false, err
	}
	if len(mark.rows) == 0 {
		return false, nil
	}
	complete, ok := pgBool(mark.rows[0][0])
	if !ok {
		return false, errors.New("store: the mark of the recorded references did not answer")
	}
	return complete, nil
}

// recordPage is one transaction of the command: under the migration's
// lock, tried, the schema at this binary's version and the database not
// rotated away from, the page of receipts after the mark's key recorded
// and the key advanced to its last; or, no receipt left after the key in
// any row scope, the mark set complete.
func recordPage(c *pgConn, roles pgRoles, now func() time.Time) (step recordStep, err error) {
	failed := func(err error) (recordStep, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return recordStep{}, err
	}
	if _, err := c.exec("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE"); err != nil {
		return recordStep{}, err
	}
	locked, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $2, true),
		pg_catalog.pg_try_advisory_xact_lock($3)`, roles.owner, pgNoScope, int64(pgMigrationLock))
	if err != nil {
		return failed(err)
	}
	if len(locked.rows) != 1 || len(locked.rows[0]) != 4 {
		return failed(errors.New("store: the migration's lock did not answer"))
	}
	if got, ok := pgBool(locked.rows[0][3]); !ok {
		return failed(errors.New("store: the migration's lock did not answer"))
	} else if !got {
		return failed(errRecordLockHeld)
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
	if err := pgRefuseRotated(c); err != nil {
		return failed(err)
	}
	tx := pgTx{c}
	mark, err := tx.exec(`SELECT complete, next_scope, next_series, next_name FROM gateway.references_recorded`)
	if err != nil {
		return failed(err)
	}
	afterScope, afterSeries, afterName := "", "", ""
	if len(mark.rows) == 1 {
		complete, ok := pgBool(mark.rows[0][0])
		if !ok {
			return failed(errors.New("store: the mark of the recorded references did not answer"))
		}
		if complete {
			if _, err := c.exec("ROLLBACK"); err != nil {
				return recordStep{}, err
			}
			return recordStep{already: true}, nil
		}
		afterScope, afterSeries, afterName = string(mark.rows[0][1]), string(mark.rows[0][2]), string(mark.rows[0][3])
	}
	// the row scope the key is in, or the first after it: no scope sorts
	// before every scope identifier's row, and '' before both
	row := afterScope
	if row < pgNoScope {
		row, afterSeries, afterName = pgNoScope, "", ""
	}
	var page pgRows
	for {
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
			return failed(err)
		}
		err := pgPlannerOff(tx, pgInIndexOrder, func() (err error) {
			page, err = tx.exec(pgRetainPage, row, afterSeries, afterName, int64(recordReferencesPageRows))
			return err
		})
		if err != nil {
			return failed(err)
		}
		if len(page.rows) > 0 {
			break
		}
		// the row scope read to its end: the next recorded, read with
		// gateway.scope 'none', under which the identifiers are recorded
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
			return failed(err)
		}
		next, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE identifier > $1 AND state = 'live' ORDER BY identifier LIMIT 1`, row)
		if err != nil {
			return failed(err)
		}
		if len(next.rows) == 0 {
			// every row scope read to its end: the mark set complete, its
			// time the command host's
			at := now().UTC().Format(time.RFC3339Nano)
			if _, err := tx.exec(`INSERT INTO gateway.references_recorded (complete, next_scope, next_series, next_name, completed_at)
				VALUES (true, $1, $2, $3, $4::timestamptz)
				ON CONFLICT (singleton) DO UPDATE SET complete = true, completed_at = EXCLUDED.completed_at
				WHERE NOT references_recorded.complete`, row, afterSeries, afterName, at); err != nil {
				return failed(err)
			}
			if _, err := c.exec(pgCommit); err != nil {
				return failed(err)
			}
			return recordStep{complete: true}, nil
		}
		row, afterSeries, afterName = string(next.rows[0][0]), "", ""
	}
	step, err = recordReceipts(tx, row, page)
	if err != nil {
		return failed(err)
	}
	if step.refused != "" {
		// the page rolled back, and the mark's key where it was
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return recordStep{refused: step.refused}, nil
	}
	last := page.rows[len(page.rows)-1]
	if _, err := tx.exec(`INSERT INTO gateway.references_recorded (complete, next_scope, next_series, next_name)
		VALUES (false, $1, $2, $3)
		ON CONFLICT (singleton) DO UPDATE SET next_scope = EXCLUDED.next_scope, next_series = EXCLUDED.next_series, next_name = EXCLUDED.next_name
		WHERE NOT references_recorded.complete`, row, string(last[0]), string(last[1])); err != nil {
		return failed(err)
	}
	if _, err := c.exec(pgCommit); err != nil {
		return failed(err)
	}
	return step, nil
}

// recordReceipts records what the page's receipts, of the row scope row,
// name (ADR-0094 §3), under gateway.scope set to row; a receipt that does
// not read as a receipt object refuses the page.
func recordReceipts(tx pgTx, row string, page pgRows) (step recordStep, err error) {
	type cite struct{ series, name, cited string }
	type read struct {
		series, name string
		// payload is the name its resultDigest gives where the receipt
		// does not say artifact not-retained; captures, those its
		// descriptorProvenance names; spelled, the other payload names
		// its bytes spell
		payload  string
		captures []string
		spelled  []string
	}
	var cites []cite
	reads := make([]read, 0, len(page.rows))
	probe := map[string]bool{}
	for _, e := range page.rows {
		series, name, data := string(e[0]), string(e[1]), e[2]
		v, err := parseJSON(data)
		obj, ok := v.(*vObject)
		if err != nil || !ok {
			step.refused = fmt.Sprintf("the receipt %s of session %s does not read as a receipt object; gateway verify names what it is", name, series)
			return step, nil
		}
		r := read{series: series, name: name}
		sessions := map[string]bool{}
		recordNamed(obj, sessions, &r.captures)
		for _, session := range sortedKeys(sessions) {
			if session == series {
				continue
			}
			if !validStoreName(session) {
				step.unheld++
				continue
			}
			cites = append(cites, cite{series, name, session})
		}
		if artifact, _ := memberString(obj, "artifact"); artifact != artifactNotRetained {
			if d, ok := memberString(obj, "resultDigest"); ok && isDigest(d) {
				r.payload = d
			}
		}
		own := map[string]bool{r.payload: true}
		for _, capture := range r.captures {
			own[capture] = true
		}
		for _, hexSum := range lowerHexRuns(data, 64) {
			if name := "sha256:" + hexSum; !own[name] {
				r.spelled = append(r.spelled, name)
				probe[name] = true
			}
		}
		for name := range own {
			if name != "" {
				probe[name] = true
			}
		}
		reads = append(reads, r)
		step.receipts++
	}
	// which of the names the page's receipts give the scope's blobs hold,
	// by one probe of their key
	held := map[string]bool{}
	if len(probe) > 0 {
		there, err := tx.exec(pgRetainHeldPayloads, row, strings.Join(sortedKeys(probe), "\n"))
		if err != nil {
			return step, err
		}
		for _, r := range there.rows {
			held[string(r[0])] = true
		}
	}
	// the citations, ON CONFLICT DO NOTHING: those the write recorded are
	// there already. A name no series holds breaks the citation's foreign
	// key, checked as the owner of gateway.series under no row security:
	// the page's citations are inserted together first, and where one
	// breaks it, each alone, the ones no series holds counted
	if len(cites) > 0 {
		insert := func(c []cite) (int64, error) {
			var s, n, d []string
			for _, x := range c {
				s, n, d = append(s, x.series), append(n, x.name), append(d, x.cited)
			}
			done, err := tx.exec(`INSERT INTO gateway.entry_citations (scope, series, name, cited)
				SELECT $1, u.series, u.name, u.cited FROM ROWS FROM (pg_catalog.unnest(pg_catalog.string_to_array($2, E'\n')), pg_catalog.unnest(pg_catalog.string_to_array($3, E'\n')), pg_catalog.unnest(pg_catalog.string_to_array($4, E'\n'))) AS u (series, name, cited)
				ON CONFLICT DO NOTHING`, row, strings.Join(s, "\n"), strings.Join(n, "\n"), strings.Join(d, "\n"))
			if err != nil {
				return 0, err
			}
			return insertedRows(done.tag)
		}
		unheld := func(err error) bool {
			return pgCode(err) == pgForeignKeyViolation && pgConstraint(err) == "entry_citations_cited_fkey"
		}
		// attempt inserts c under a savepoint, rolled back to where a
		// citation's session is one no series holds
		attempt := func(c []cite) (n int64, broke bool, err error) {
			if _, err := tx.exec("SAVEPOINT record_citations"); err != nil {
				return 0, false, err
			}
			n, err = insert(c)
			if err != nil {
				if !unheld(err) {
					return 0, false, err
				}
				broke = true
				if _, err := tx.exec("ROLLBACK TO SAVEPOINT record_citations"); err != nil {
					return 0, false, err
				}
			}
			if _, err := tx.exec("RELEASE SAVEPOINT record_citations"); err != nil {
				return 0, false, err
			}
			return n, broke, nil
		}
		n, broke, err := attempt(cites)
		if err != nil {
			return step, err
		}
		if !broke {
			step.citations += n
		} else {
			for _, x := range cites {
				n, broke, err := attempt([]cite{x})
				if err != nil {
					return step, err
				}
				if broke {
					step.unheld++
				} else {
					step.citations += n
				}
			}
		}
	}
	for _, r := range reads {
		// the payload, where none is recorded and the scope holds it: no
		// key column changes, and the payload's key is held as a write's
		if r.payload != "" && held[r.payload] {
			done, err := tx.exec(`UPDATE gateway.entries SET payload = $4 WHERE scope = $1 AND series = $2 AND name = $3 AND payload IS NULL`,
				row, r.series, r.name, r.payload)
			if err != nil {
				return step, err
			}
			if done.tag == "UPDATE 1" {
				step.payloads++
			}
		}
		for _, capture := range r.captures {
			if !held[capture] {
				continue
			}
			done, err := tx.exec(`INSERT INTO gateway.capture_pins (scope, blob) VALUES ($1, $2) ON CONFLICT (scope, blob) DO NOTHING`, row, capture)
			if err != nil {
				return step, err
			}
			n, err := insertedRows(done.tag)
			if err != nil {
				return step, err
			}
			step.pins += n
		}
		for _, name := range r.spelled {
			if held[name] {
				if step.incidental == nil {
					step.incidental = map[string]int64{}
				}
				step.incidental[row]++
				break
			}
		}
	}
	return step, nil
}

// recordNamed adds to sessions every string a member sessionId holds at
// any depth of v, and to captures the snapshot and statement of every
// member descriptorProvenance, at any depth, that names both as digests.
func recordNamed(v value, sessions map[string]bool, captures *[]string) {
	switch x := v.(type) {
	case *vObject:
		for _, name := range x.names {
			member := x.byName[name]
			switch name {
			case "sessionId":
				if s, ok := member.(vString); ok {
					sessions[string(s)] = true
				}
			case "descriptorProvenance":
				if p, ok := member.(*vObject); ok {
					snapshot, _ := memberString(p, "snapshot")
					statement, _ := memberString(p, "statement")
					if isDigest(snapshot) && isDigest(statement) {
						*captures = append(*captures, snapshot, statement)
					}
				}
			}
			recordNamed(member, sessions, captures)
		}
	case vArray:
		for _, member := range x {
			recordNamed(member, sessions, captures)
		}
	}
}

// lowerHexRuns is every run of exactly n lowercase hex digits in data, a
// digit or a letter a to f on neither side: the hex digests the bytes
// spell.
func lowerHexRuns(data []byte, n int) []string {
	var runs []string
	isHex := func(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' }
	for i := 0; i < len(data); {
		if !isHex(data[i]) {
			i++
			continue
		}
		j := i
		for j < len(data) && isHex(data[j]) {
			j++
		}
		if j-i == n {
			runs = append(runs, string(data[i:j]))
		}
		i = j
	}
	return runs
}

// insertedRows is the count an INSERT's command tag gives.
func insertedRows(tag string) (int64, error) {
	count, ok := strings.CutPrefix(tag, "INSERT 0 ")
	n, err := strconv.ParseInt(count, 10, 64)
	if !ok || err != nil {
		return 0, fmt.Errorf("store: an insert answered %q", tag)
	}
	return n, nil
}
