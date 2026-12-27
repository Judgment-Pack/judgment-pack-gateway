package main

// gateway store retain's sweep of the empty series rows a refused first
// call leaves on the PostgreSQL kind (ADR-0099): once a run's removal
// committed, or found nothing due, each series row that holds no receipt,
// was made longer ago than the retention window and that nothing names is
// removed, and counted in the summary line's cleared member alone.

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// retainSweepPage is the most rows a page of the sweep takes: each page is
// one transaction, holding the registry's append lock from its tail read of
// the signed lines to its commit (ADR-0099 §6). A test may lower it.
var retainSweepPage = 64

// retainSweepNotCleared begins what a run says where its sweep did not run
// to its end; retainSweepLockNote is said where the migration's lock was
// held by another command when the sweep tried it.
const (
	retainSweepNotCleared = "the empty series were not cleared: "
	retainSweepLockNote   = retainSweepNotCleared + "the migration's lock is held; a later run clears them"
)

// retainSweepHeld, where a test sets it, runs once a page's rows are held,
// before they are read again and removed, with the page's scope row and
// the names held. An error ends the sweep as a failed statement does.
var retainSweepHeld func(row string, names []string) error

// retainSweepPaged, where a test sets it, runs after each page commits,
// with the number cleared so far; an error ends the sweep there, as an
// interrupted run.
var retainSweepPaged func(cleared int) error

// pgSweepCandidates are the rows of the transaction's scope row ($1) past
// the name $2 that hold no receipt and no take-up turn, whose holder holds
// no live row of the start lease, and whose time made is known and no
// later than the database's clock less the window ($3): ADR-0099 §1.1 to
// §1.4. A NULL made is never old. $4 limits them; $5, where it is not
// ”, names the rows read (space-separated), as a page's held rows.
const pgSweepConditions = `s.scope = $1 AND s.made IS NOT NULL AND s.made <= pg_catalog.clock_timestamp() - $3::interval
	AND NOT EXISTS (SELECT 1 FROM gateway.entries e WHERE e.scope = s.scope AND e.series = s.name)
	AND NOT EXISTS (SELECT 1 FROM gateway.series_holders h WHERE h.scope = s.scope AND h.series = s.name)
	AND NOT EXISTS (SELECT 1 FROM gateway.start_lease l WHERE l.holder = s.holder AND l.expires > pg_catalog.clock_timestamp())`

const (
	pgSweepCandidates = `SELECT s.name FROM gateway.series s WHERE s.name > $2 AND ` + pgSweepConditions + `
	ORDER BY s.name LIMIT $4`
	pgSweepHold = `SELECT s.name FROM gateway.series s WHERE s.name = ANY (pg_catalog.string_to_array($2, ' ')) AND ` + pgSweepConditions + `
	ORDER BY s.name FOR UPDATE OF s SKIP LOCKED`
	pgSweepStill = `SELECT s.name FROM gateway.series s WHERE s.name = ANY (pg_catalog.string_to_array($2, ' ')) AND ` + pgSweepConditions + `
	ORDER BY s.name`
	// pgSweepNamedInScope: the names of $1 a citation or a label of the
	// transaction's scope row names (ADR-0099 §3), each read by its index
	pgSweepNamedInScope = `SELECT n FROM pg_catalog.unnest(pg_catalog.string_to_array($1, ' ')) n
	WHERE EXISTS (SELECT 1 FROM gateway.entry_citations c WHERE c.cited = n)
	OR EXISTS (SELECT 1 FROM gateway.session_labels l WHERE l.series = n)`
	// pgSweepNamedByActions: the names of $1 the bytes of an action row of
	// the transaction's scope row spell as a JSON string
	pgSweepNamedByActions = `SELECT n FROM pg_catalog.unnest(pg_catalog.string_to_array($1, ' ')) n,
	LATERAL (SELECT pg_catalog.convert_to('"' || n || '"', 'UTF8') AS p) q
	WHERE EXISTS (SELECT 1 FROM gateway.action_records r WHERE position(q.p IN r.data) > 0)
	OR EXISTS (SELECT 1 FROM gateway.action_key_index k WHERE position(q.p IN k.record) > 0)
	OR EXISTS (SELECT 1 FROM gateway.action_entries a WHERE position(q.p IN coalesce(a.intent, ''::bytea)) > 0
		OR position(q.p IN coalesce(a.delegated_scope, ''::bytea)) > 0)`
	// pgSweepNamedBySigned: the names of $1 a line of the registry (its
	// records from the offset $2), a removal record or a journal line (past
	// the ordinal $3's JSON object gives its journal) spells as a JSON
	// string; read of no scope
	pgSweepNamedBySigned = `SELECT n FROM pg_catalog.unnest(pg_catalog.string_to_array($1, ' ')) n,
	LATERAL (SELECT pg_catalog.convert_to('"' || n || '"', 'UTF8') AS p) q
	WHERE EXISTS (SELECT 1 FROM gateway.log_records r WHERE r.log = 'registry' AND r.stop > $2 AND position(q.p IN r.data) > 0)
	OR EXISTS (SELECT 1 FROM gateway.removal_records m WHERE m.ordinal > $4 AND position(q.p IN m.line) > 0)
	OR EXISTS (SELECT 1 FROM gateway.journal_records j
		LEFT JOIN pg_catalog.json_each_text($3::json) w ON w.key = j.journal
		WHERE j.ordinal > coalesce(w.value::int8, -1) AND position(q.p IN j.line) > 0)`
	// pgSweepSignedEnds: where the signed lines end, read before the
	// first scan of them: the registry's last offset, each journal's last
	// ordinal as a JSON object, and the last removal record's ordinal
	pgSweepSignedEnds = `SELECT (SELECT coalesce(pg_catalog.max(r.stop), 0)::int8 FROM gateway.log_records r WHERE r.log = 'registry'),
	(SELECT coalesce(pg_catalog.json_object_agg(j.journal, j.last)::text, '{}') FROM
		(SELECT journal, pg_catalog.max(ordinal) AS last FROM gateway.journal_records GROUP BY journal) j),
	(SELECT coalesce(pg_catalog.max(m.ordinal), -1)::int8 FROM gateway.removal_records m)`
)

// retainSweep clears the empty series rows of the run's scope rows on c,
// the run's connection: o.scope's alone where it names one, else every
// live scope identifier's and no scope's. It holds the migration's lock at
// session level, tried without waiting: held by another command, nothing
// is cleared and note says so. It answers how many rows its committed
// pages removed, and an error where a statement failed or a page found
// what it read changed; the page that failed removed nothing.
func retainSweep(c *pgConn, roles pgRoles, o retainOptions, cfg *retentionConfig, acks []retentionAck) (cleared int, note string, err error) {
	tried, err := c.exec(`SELECT pg_catalog.pg_try_advisory_lock($1)`, int64(pgMigrationLock))
	if err != nil {
		return 0, "", err
	}
	if len(tried.rows) != 1 || len(tried.rows[0]) != 1 {
		return 0, "", errors.New("store: the migration's lock did not answer")
	}
	if got, ok := pgBool(tried.rows[0][0]); !ok {
		return 0, "", errors.New("store: the migration's lock did not answer")
	} else if !got {
		return 0, retainSweepLockNote, nil
	}
	defer func() {
		if !c.broken {
			if _, uerr := c.exec(`SELECT pg_catalog.pg_advisory_unlock($1)`, int64(pgMigrationLock)); uerr != nil && err == nil {
				err = uerr
			}
		}
	}()
	rows, every, err := retainSweepRows(c, roles, o)
	if err != nil {
		return 0, "", err
	}
	window := fmt.Sprintf("%d microseconds", cfg.window.Microseconds())
	acked := map[string]bool{}
	for _, a := range acks {
		acked[a.sessionID] = true
	}
	for _, row := range rows {
		after := ""
		for {
			n, last, more, err := retainSweepPageOf(c, roles, row, after, window, every, acked)
			cleared += n
			if err != nil {
				return cleared, "", err
			}
			if retainSweepPaged != nil {
				if err := retainSweepPaged(cleared); err != nil {
					return cleared, "", err
				}
			}
			if !more {
				break
			}
			after = last
		}
	}
	return cleared, "", nil
}

// retainSweepBegin begins a transaction on c as the owner, of the scope
// row row.
func retainSweepBegin(c *pgConn, roles pgRoles, row string, mode string) error {
	if _, err := c.exec("BEGIN ISOLATION LEVEL READ COMMITTED " + mode); err != nil {
		return err
	}
	_, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $2, true)`, roles.owner, row)
	return err
}

// retainSweepEnd ends the transaction: committed where err is nil, rolled
// back otherwise.
func retainSweepEnd(c *pgConn, err error) error {
	if err != nil {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return err
	}
	_, err = c.exec(pgCommit)
	return err
}

// retainSweepRows reads, under the lock, the schema's version and the
// rotation mark, then the scope rows the sweep clears (rows) and every
// scope row a citation or a label may be read in (every): each scope
// identifier's, whatever its state, and no scope's.
func retainSweepRows(c *pgConn, roles pgRoles, o retainOptions) (rows, every []string, err error) {
	if err := retainSweepBegin(c, roles, pgNoScope, "READ ONLY"); err != nil {
		return nil, nil, retainSweepEnd(c, err)
	}
	err = func() error {
		set := pgShippedMigrations()
		recorded, err := pgAppliedMigrations(c, roles.owner)
		if err != nil {
			return err
		}
		if err := pgRecordedMatch(recorded, set); err != nil {
			return err
		}
		if len(recorded) != len(set.versions) {
			return fmt.Errorf("store: the database's schema is at version %d and this gateway's is %d", len(recorded), len(set.versions))
		}
		if err := pgRefuseRotated(c); err != nil {
			return err
		}
		ids, err := c.exec(`SELECT identifier, state = 'live' FROM gateway.scope_identifiers ORDER BY identifier`)
		if err != nil {
			return err
		}
		for _, r := range ids.rows {
			if len(r) != 2 {
				return errors.New("store: the scope identifiers did not read")
			}
			// the column holds the scope row's form, 'scope:' and the
			// identifier
			row := string(r[0])
			every = append(every, row)
			if live, _ := pgBool(r[1]); live && (o.scope == "" || pgRowScope(o.scope) == row) {
				rows = append(rows, row)
			}
		}
		every = append(every, pgNoScope)
		if o.scope == "" {
			rows = append(rows, pgNoScope)
		}
		return nil
	}()
	return rows, every, retainSweepEnd(c, err)
}

// retainSweepPageOf is one page of the sweep of row, past the name after:
// how many it removed, the last name it read, and whether more may follow.
func retainSweepPageOf(c *pgConn, roles pgRoles, row, after, window string, every []string, acked map[string]bool) (cleared int, last string, more bool, err error) {
	if err := retainSweepBegin(c, roles, row, "READ WRITE"); err != nil {
		return 0, "", false, retainSweepEnd(c, err)
	}
	cleared, last, more, err = func() (int, string, bool, error) {
		inScope := func(r string) error {
			_, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, r)
			return err
		}
		names := func(q pgRows, err error) ([]string, error) {
			if err != nil {
				return nil, err
			}
			var out []string
			for _, r := range q.rows {
				if len(r) != 1 {
					return nil, errors.New("store: a sweep's read did not answer one column")
				}
				out = append(out, string(r[0]))
			}
			return out, nil
		}
		// the rows the cheap conditions take, held by nothing yet
		cands, err := names(c.exec(pgSweepCandidates, row, after, window, retainSweepPage))
		if err != nil || len(cands) == 0 {
			return 0, "", false, err
		}
		last, more := cands[len(cands)-1], len(cands) == retainSweepPage
		named := map[string]bool{}
		for _, n := range cands {
			if acked[n] {
				named[n] = true
			}
		}
		// the signed lines, read whole with no lock held, then their tail
		// under the registry's append lock (ADR-0099 §3)
		if err := inScope(pgNoScope); err != nil {
			return 0, last, more, err
		}
		ends, err := c.exec(pgSweepSignedEnds)
		if err != nil {
			return 0, last, more, err
		}
		if len(ends.rows) != 1 || len(ends.rows[0]) != 3 {
			return 0, last, more, errors.New("store: where the signed lines end did not read")
		}
		stop, ok1 := pgInt8(ends.rows[0][0])
		removal, ok2 := pgInt8(ends.rows[0][2])
		if !ok1 || !ok2 {
			return 0, last, more, errors.New("store: where the signed lines end did not read")
		}
		journals := string(ends.rows[0][1])
		list := strings.Join(cands, " ")
		signed, err := names(c.exec(pgSweepNamedBySigned, list, int64(-1), "{}", int64(-1)))
		if err != nil {
			return 0, last, more, err
		}
		for _, n := range signed {
			named[n] = true
		}
		if _, err := c.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgLogAppendLock)); err != nil {
			return 0, last, more, err
		}
		tail, err := names(c.exec(pgSweepNamedBySigned, list, stop, journals, removal))
		if err != nil {
			return 0, last, more, err
		}
		for _, n := range tail {
			named[n] = true
		}
		// the kept acknowledgments, documents of no scope
		var docs []string
		byDoc := map[string]string{}
		for _, n := range cands {
			d := pgRetentionAckName(n)
			docs, byDoc[d] = append(docs, d), n
		}
		kept, err := names(c.exec(`SELECT name FROM gateway.documents WHERE name = ANY (pg_catalog.string_to_array($1, ' '))`, strings.Join(docs, " ")))
		if err != nil {
			return 0, last, more, err
		}
		for _, d := range kept {
			named[byDoc[d]] = true
		}
		// the rows held, skipping any a writer holds, and read again
		if err := inScope(row); err != nil {
			return 0, last, more, err
		}
		held, err := names(c.exec(pgSweepHold, row, list, window))
		if err != nil {
			return 0, last, more, err
		}
		if len(held) == 0 {
			return 0, last, more, nil
		}
		if retainSweepHeld != nil {
			if err := retainSweepHeld(row, held); err != nil {
				return 0, last, more, err
			}
		}
		still, err := names(c.exec(pgSweepStill, row, strings.Join(held, " "), window))
		if err != nil {
			return 0, last, more, err
		}
		if len(still) == 0 {
			return 0, last, more, nil
		}
		list = strings.Join(still, " ")
		// a citation or a label in every scope row, by index, of the
		// page's own names alone
		for _, r := range every {
			if err := inScope(r); err != nil {
				return 0, last, more, err
			}
			found, err := names(c.exec(pgSweepNamedInScope, list))
			if err != nil {
				return 0, last, more, err
			}
			for _, n := range found {
				named[n] = true
			}
		}
		// an action row of the series' scope or of no scope
		for _, r := range []string{row, pgNoScope} {
			if err := inScope(r); err != nil {
				return 0, last, more, err
			}
			found, err := names(c.exec(pgSweepNamedByActions, list))
			if err != nil {
				return 0, last, more, err
			}
			for _, n := range found {
				named[n] = true
			}
			if row == pgNoScope {
				break
			}
		}
		var gone []string
		for _, n := range still {
			if !named[n] {
				gone = append(gone, n)
			}
		}
		if len(gone) == 0 {
			return 0, last, more, nil
		}
		if err := inScope(row); err != nil {
			return 0, last, more, err
		}
		removed, err := names(c.exec(`DELETE FROM gateway.series s WHERE s.scope = $1 AND s.name = ANY (pg_catalog.string_to_array($2, ' ')) RETURNING s.name`, row, strings.Join(gone, " ")))
		if err != nil {
			return 0, last, more, err
		}
		if len(removed) != len(gone) {
			return 0, last, more, fmt.Errorf("store: the sweep removed %d of the %d empty series rows it held", len(removed), len(gone))
		}
		return len(removed), last, more, nil
	}()
	if err := retainSweepEnd(c, err); err != nil {
		return 0, last, false, err
	}
	return cleared, last, more, nil
}

// retainSweepOf runs the sweep after a run of retainRows on c and puts what
// it did on out: the count, and a note and the error where it did not run
// to its end. A run that refused, failed or found the lock held runs none.
func retainSweepOf(c *pgConn, roles pgRoles, o retainOptions, cfg *retentionConfig, acks []retentionAck, out removalOutcome, err error, deadline time.Time) removalOutcome {
	if err != nil || len(out.refused) > 0 || c.broken {
		return out
	}
	if time.Now().After(deadline) {
		out.sweepErr = errors.New("the call's time ran out before the sweep")
		out.notes = append(out.notes, retainSweepNotCleared+out.sweepErr.Error())
		return out
	}
	cleared, note, serr := retainSweep(c, roles, o, cfg, acks)
	out.counts.cleared = cleared
	if note != "" {
		out.notes = append(out.notes, note)
	}
	if serr != nil {
		out.sweepErr = serr
		out.notes = append(out.notes, retainSweepNotCleared+serr.Error())
	}
	return out
}
