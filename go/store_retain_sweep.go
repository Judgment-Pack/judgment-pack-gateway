package main

// gateway store retain's sweep of the empty series rows a refused first
// call leaves on the PostgreSQL kind (ADR-0099): once a run's removal
// committed, or found nothing due, each series row that holds no receipt,
// was made longer ago than the retention window and that nothing names is
// removed, and counted in the summary line's cleared member alone.

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// retainSweepPage is the most rows a page of the sweep takes: each page is
// one transaction, which reads what names its rows holding no lock and
// then holds the registry's append lock from its tail read of the signed
// lines to its commit (ADR-0099 §6). A test may lower it.
var retainSweepPage = 64

// retainSweepLockWait is the longest a statement of a page waits on a lock
// while the page holds the registry's append lock: a wait past it fails the
// statement (55P03), and the page is rolled back and its rows kept, as a
// page whose removal a citation's key refuses (23503) is. It is well under
// the server's deadlock_timeout as shipped (1 s), so a writer the page meets
// is never the one a deadlock ends.
const retainSweepLockWait = 100 * time.Millisecond

// retainSweepNotCleared begins what a run says where its sweep did not run
// to its end; retainSweepLockNote is said where the migration's lock was
// held by another command when the sweep tried it; retainSweepKeptNote is
// said, with the count, where pages were kept for a writer they met.
const (
	retainSweepNotCleared = "the empty series were not cleared: "
	retainSweepLockNote   = retainSweepNotCleared + "the migration's lock is held; a later run clears them"
	retainSweepKeptNote   = "the empty series of %d page(s) were kept: a writer held a row or a key the sweep met; a later run clears them"
)

// retainSweepRead, where a test sets it, runs once a page has read what
// names its rows, holding no lock, before its read of the action rows
// written since and before it takes the registry's append lock, with the
// page's scope row and its names. An error ends the sweep as
// a failed statement does.
var retainSweepRead func(row string, names []string) error

// retainSweepHeld, where a test sets it, runs once a page's rows are held,
// under the registry's append lock, before they are read again and
// removed, with the page's scope row and the names held. In a dry run it
// runs at the same point, no lock taken and no row held, with the names
// read again. An error ends the sweep as a failed statement does.
var retainSweepHeld func(row string, names []string) error

// retainSweepPaged, where a test sets it, runs after each page commits,
// with the number cleared so far; an error ends the sweep there, as an
// interrupted run.
var retainSweepPaged func(cleared int) error

// pgSweepConditions are the rows of the transaction's scope row ($1) that
// hold no receipt and no take-up turn, whose holder holds no live row of
// the start lease, and whose time made is known and no later than the
// database's clock less the window ($3): ADR-0099 §1.1 to §1.4. A NULL made
// is never old. Each is read by an index: the time made by series_made_idx,
// the bound read once (a subquery) so that the index's scan ends there, the
// receipts and the turns by their keys.
const pgSweepConditions = `s.scope = $1 AND s.made IS NOT NULL AND s.made <= (SELECT pg_catalog.clock_timestamp() - $3::interval)
	AND NOT EXISTS (SELECT 1 FROM gateway.entries e WHERE e.scope = s.scope AND e.series = s.name)
	AND NOT EXISTS (SELECT 1 FROM gateway.series_holders h WHERE h.scope = s.scope AND h.series = s.name)
	AND NOT EXISTS (SELECT 1 FROM gateway.start_lease l WHERE l.holder = s.holder AND l.expires > pg_catalog.clock_timestamp())`

const (
	// pgSweepCandidates: the rows past ($2 the time made, $5 the name) in
	// the order of series_made_idx, $4 at most, with their time made as
	// this connection writes it
	pgSweepCandidates = `SELECT s.name, s.made::text FROM gateway.series s WHERE (s.made, s.name) > ($2::timestamptz, $5) AND ` + pgSweepConditions + `
	ORDER BY s.made, s.name LIMIT $4`
	pgSweepHold = `SELECT s.name FROM gateway.series s WHERE s.name = ANY (pg_catalog.string_to_array($2, ' ')) AND ` + pgSweepConditions + `
	ORDER BY s.name FOR UPDATE OF s SKIP LOCKED`
	pgSweepStill = `SELECT s.name FROM gateway.series s WHERE s.name = ANY (pg_catalog.string_to_array($2, ' ')) AND ` + pgSweepConditions + `
	ORDER BY s.name`
	// pgSweepNamedInScope: the names of $1 a citation or a label of the
	// transaction's scope row names (ADR-0099 §3), each read by its index
	pgSweepNamedInScope = `SELECT n FROM pg_catalog.unnest(pg_catalog.string_to_array($1, ' ')) n
	WHERE EXISTS (SELECT 1 FROM gateway.entry_citations c WHERE c.cited = n)
	OR EXISTS (SELECT 1 FROM gateway.session_labels l WHERE l.series = n)`
	// pgSweepNamedInScopeLeft: pgSweepNamedInScope in a dry run, a citation
	// recorded by a receipt of a session the run would remove of the
	// transaction's scope row ($2, space-separated) read as gone, as it is
	// once a run's removal committed
	pgSweepNamedInScopeLeft = `SELECT n FROM pg_catalog.unnest(pg_catalog.string_to_array($1, ' ')) n
	WHERE EXISTS (SELECT 1 FROM gateway.entry_citations c WHERE c.cited = n AND c.series <> ALL (pg_catalog.string_to_array($2, ' ')))
	OR EXISTS (SELECT 1 FROM gateway.session_labels l WHERE l.series = n)`
	// pgSweepNamedByActions: the names the pattern $1 (retainSweepPattern)
	// finds as a JSON string in an action row of the transaction's scope
	// row, each row read once whatever the number of names; where $2 is not
	// '', in the rows a transaction wrote at or after the transaction id $2
	// alone (pgSweepSince), the bytes of no other row read
	pgSweepNamedByActions = `SELECT DISTINCT m.found[1] FROM (
		SELECT r.data AS b FROM gateway.action_records r WHERE ($2 = '' OR ((r.xmin::text::int8 - nullif($2, '')::int8 + 4294967296) % 4294967296) < 2147483648)
		UNION ALL SELECT k.record FROM gateway.action_key_index k WHERE ($2 = '' OR ((k.xmin::text::int8 - nullif($2, '')::int8 + 4294967296) % 4294967296) < 2147483648)
		UNION ALL SELECT a.intent FROM gateway.action_entries a WHERE a.intent IS NOT NULL AND ($2 = '' OR ((a.xmin::text::int8 - nullif($2, '')::int8 + 4294967296) % 4294967296) < 2147483648)
		UNION ALL SELECT a.delegated_scope FROM gateway.action_entries a WHERE a.delegated_scope IS NOT NULL AND ($2 = '' OR ((a.xmin::text::int8 - nullif($2, '')::int8 + 4294967296) % 4294967296) < 2147483648)) t,
	LATERAL pg_catalog.regexp_matches(pg_catalog.convert_from(t.b, 'UTF8'), $1, 'g') m(found)`
	// pgSweepSince: the oldest transaction id the database still runs, as
	// a transaction id of 32 bits: a row written by a transaction not ended
	// when this is read holds an id at or after it, modulo 2^32
	pgSweepSince = `SELECT (pg_catalog.pg_snapshot_xmin(pg_catalog.pg_current_snapshot())::text::int8 % 4294967296)::text`
	// pgSweepNamedBySigned: the names the pattern $1 finds as a JSON string
	// in a line of the registry, a removal record or a journal line, each
	// read whole and once; read of no scope
	pgSweepNamedBySigned = `SELECT DISTINCT m.found[1] FROM (
		SELECT r.data AS b FROM gateway.log_records r WHERE r.log = 'registry'
		UNION ALL SELECT rr.line FROM gateway.removal_records rr
		UNION ALL SELECT j.line FROM gateway.journal_records j) t,
	LATERAL pg_catalog.regexp_matches(pg_catalog.convert_from(t.b, 'UTF8'), $1, 'g') m(found)`
	// pgSweepNamedBySignedTail: the same, of what was appended past the
	// ends pgSweepSignedEnds read, each by its index: the registry's
	// records from the offset $2 by its key (a record begins where the
	// last ended), the removal records past the ordinal $4 by theirs, and
	// each journal, listed by its key one name at a time, past the ordinal
	// its member of the JSON object $3 gives
	pgSweepNamedBySignedTail = `WITH RECURSIVE js(journal) AS (
		SELECT (SELECT pg_catalog.min(journal) FROM gateway.journal_records)
		UNION ALL SELECT (SELECT pg_catalog.min(j.journal) FROM gateway.journal_records j WHERE j.journal > js.journal) FROM js WHERE js.journal IS NOT NULL)
	SELECT DISTINCT m.found[1] FROM (
		SELECT r.data AS b FROM gateway.log_records r WHERE r.log = 'registry' AND r.start >= $2
		UNION ALL SELECT rr.line FROM gateway.removal_records rr WHERE rr.ordinal > $4
		UNION ALL SELECT l.line FROM js, LATERAL (SELECT j.line FROM gateway.journal_records j WHERE j.journal = js.journal
			AND j.ordinal > coalesce(($3::jsonb ->> js.journal)::int8, -1)) l) t,
	LATERAL pg_catalog.regexp_matches(pg_catalog.convert_from(t.b, 'UTF8'), $1, 'g') m(found)`
	// pgSweepSignedEnds: where the signed lines end, read before the
	// whole read of them: the registry's last offset, each journal's last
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
	return retainSweepPages(c, roles, o, cfg, acks, nil)
}

// retainSweepPages is retainSweep's pages, under its lock; or a dry run's
// count (o.dryRun), which neither tries nor takes the migration's lock:
// each page a READ ONLY transaction that reads what names its rows as a
// page does, takes no lock of the registry and holds no row, and counts
// the candidates it read that pass §1 again and that nothing names, the
// citations of gone's sessions (the dry run's own, by scope row) read as
// removed with them.
func retainSweepPages(c *pgConn, roles pgRoles, o retainOptions, cfg *retentionConfig, acks []retentionAck, gone map[string][]string) (cleared int, note string, err error) {
	rows, err := retainSweepRows(c, roles, o)
	if err != nil {
		return 0, "", err
	}
	window := fmt.Sprintf("%d microseconds", cfg.window.Microseconds())
	acked := map[string]bool{}
	for _, a := range acks {
		acked[a.sessionID] = true
	}
	kept := 0
	for _, row := range rows {
		after := retainSweepAfter{made: "-infinity"}
		for {
			n, last, more, held, err := retainSweepPageOf(c, roles, row, after, window, acked, o.dryRun, gone)
			cleared += n
			if err != nil {
				return cleared, "", err
			}
			if held {
				kept++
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
	if kept > 0 {
		note = fmt.Sprintf(retainSweepKeptNote, kept)
	}
	return cleared, note, nil
}

// retainSweepSpelled is a name pgSweepNamedByActions's pattern reads: a
// session id's form (ADR-0099 §3).
var retainSweepSpelled = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// retainSweepPattern is the pattern of a JSON string that is one of names,
// each spelled as retainSweepSpelled reads it: "(a|b)", a dot escaped.
func retainSweepPattern(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = regexp.QuoteMeta(n)
	}
	return `"(` + strings.Join(quoted, "|") + `)"`
}

// retainSweepAfter is where a page of the sweep ends, in the order of
// series_made_idx: the last row's time made, as the connection writes it,
// and its name.
type retainSweepAfter struct{ made, name string }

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
// rotation mark, then the scope rows the sweep clears: o.scope's where it
// names one, else each live identifier's and no scope's.
func retainSweepRows(c *pgConn, roles pgRoles, o retainOptions) (rows []string, err error) {
	if err := retainSweepBegin(c, roles, pgNoScope, "READ ONLY"); err != nil {
		return nil, retainSweepEnd(c, err)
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
		every, err := retainSweepScopeRows(c)
		if err != nil {
			return err
		}
		for _, r := range every {
			// the column holds the scope row's form, 'scope:' and the
			// identifier
			if r.live && (o.scope == "" || pgRowScope(o.scope) == r.row) {
				rows = append(rows, r.row)
			}
		}
		if o.scope == "" {
			rows = append(rows, pgNoScope)
		}
		return nil
	}()
	return rows, retainSweepEnd(c, err)
}

// retainSweepScopeRow is a row of gateway.scope_identifiers: its scope
// row, and whether it is live.
type retainSweepScopeRow struct {
	row  string
	live bool
}

// retainSweepScopeRows reads every scope identifier, whatever its state, in
// a transaction of no scope.
func retainSweepScopeRows(c *pgConn) ([]retainSweepScopeRow, error) {
	ids, err := c.exec(`SELECT identifier, state = 'live' FROM gateway.scope_identifiers ORDER BY identifier`)
	if err != nil {
		return nil, err
	}
	var out []retainSweepScopeRow
	for _, r := range ids.rows {
		if len(r) != 2 {
			return nil, errors.New("store: the scope identifiers did not read")
		}
		live, _ := pgBool(r[1])
		out = append(out, retainSweepScopeRow{string(r[0]), live})
	}
	return out, nil
}

// retainSweepPageOf is one page of the sweep of row, past after: how many
// it removed, where it ended, whether more may follow, and whether the
// page was kept for a writer it met (retainSweepLockWait).
//
// It reads, holding no lock, the candidates, what names them that is read
// whole (the signed lines, the citations and labels of every scope row,
// the action rows of the row and of no scope, the kept acknowledgments)
// and notes where the signed lines ended and the oldest transaction then
// running. It then takes the registry's append lock and, each statement
// bounded by retainSweepLockWait, reads by index what was appended to the
// signed lines past their ends and holds the rows a writer does not; from
// the hold to the removal it reads only §1 of the rows held again, by key,
// so that span does not grow with any table. Before the lock it reads too
// the action rows written since its first read (a pass over the action
// rows that reads a row's bytes only where its transaction id is that
// recent).
//
// What a read before the lock misses is kept by: a seal, a hand-over or a
// journal line, the tail read; a citation, its key, which refuses the
// removal (23503) or waits for the page; a label, its order, since a label
// is recorded for an id no session holds (labelledSession) before its row
// is made, so a label of a row older than the window was there before the
// read; an action row, the read of the rows written since, just before the
// lock; an action written after that read and before the commit, the
// receipt it writes, which finds the row gone and makes it again
// (stampInto), its answer written after its receipt; a
// kept acknowledgment, written by gateway store retain alone, which this
// run's lock holds off.
//
// Where dry is set it is a dry run's page (retainSweep): READ ONLY, the
// same reads up to the lock, the citations of gone's sessions read as
// gone, then no lock and no hold -- the rows read again by pgSweepStill as
// the hold reads them -- and the count of those nothing names, nothing
// removed.
func retainSweepPageOf(c *pgConn, roles pgRoles, row string, after retainSweepAfter, window string, acked map[string]bool, dry bool, gone map[string][]string) (cleared int, last retainSweepAfter, more, kept bool, err error) {
	mode := "READ WRITE"
	if dry {
		mode = "READ ONLY"
	}
	if err := retainSweepBegin(c, roles, row, mode); err != nil {
		return 0, after, false, false, retainSweepEnd(c, err)
	}
	last = after
	cleared, more, err = func() (int, bool, error) {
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
		named := map[string]bool{}
		add := func(found []string, err error) error {
			for _, n := range found {
				named[n] = true
			}
			return err
		}
		// the oldest transaction running before any read of what names the
		// rows: a row written after the reads holds an id at or after it
		since, err := names(c.exec(pgSweepSince))
		if err != nil {
			return 0, false, err
		}
		if len(since) != 1 {
			return 0, false, errors.New("store: the oldest transaction running did not read")
		}
		// the rows the cheap conditions take, by series_made_idx
		read, err := c.exec(pgSweepCandidates, row, after.made, window, retainSweepPage, after.name)
		if err != nil || len(read.rows) == 0 {
			return 0, false, err
		}
		var cands []string
		for _, r := range read.rows {
			if len(r) != 2 {
				return 0, false, errors.New("store: a sweep's read did not answer two columns")
			}
			cands = append(cands, string(r[0]))
			last = retainSweepAfter{made: string(r[1]), name: string(r[0])}
		}
		more := len(cands) == retainSweepPage
		list := strings.Join(cands, " ")
		pattern := retainSweepPattern(cands)
		for _, n := range cands {
			// a name the action rows' pattern cannot spell is kept, as
			// one they name
			if acked[n] || !retainSweepSpelled.MatchString(n) {
				named[n] = true
			}
		}
		// the signed lines read whole, where they ended noted first; the
		// scope rows; the kept acknowledgments, documents of no scope
		if err := inScope(pgNoScope); err != nil {
			return 0, more, err
		}
		ends, err := c.exec(pgSweepSignedEnds)
		if err != nil {
			return 0, more, err
		}
		if len(ends.rows) != 1 || len(ends.rows[0]) != 3 {
			return 0, more, errors.New("store: where the signed lines end did not read")
		}
		stop, ok1 := pgInt8(ends.rows[0][0])
		removal, ok2 := pgInt8(ends.rows[0][2])
		if !ok1 || !ok2 {
			return 0, more, errors.New("store: where the signed lines end did not read")
		}
		journals := string(ends.rows[0][1])
		if err := add(names(c.exec(pgSweepNamedBySigned, pattern))); err != nil {
			return 0, more, err
		}
		every, err := retainSweepScopeRows(c)
		if err != nil {
			return 0, more, err
		}
		var docs []string
		byDoc := map[string]string{}
		for _, n := range cands {
			d := pgRetentionAckName(n)
			docs, byDoc[d] = append(docs, d), n
		}
		keptAcks, err := names(c.exec(`SELECT name FROM gateway.documents WHERE name = ANY (pg_catalog.string_to_array($1, ' '))`, strings.Join(docs, " ")))
		if err != nil {
			return 0, more, err
		}
		for _, d := range keptAcks {
			named[byDoc[d]] = true
		}
		// a citation or a label in every scope row, by index, of the
		// page's own names alone: row security reads one scope row a
		// statement
		for _, r := range append(every, retainSweepScopeRow{row: pgNoScope}) {
			if err := inScope(r.row); err != nil {
				return 0, more, err
			}
			if dry {
				if err := add(names(c.exec(pgSweepNamedInScopeLeft, list, strings.Join(gone[r.row], " ")))); err != nil {
					return 0, more, err
				}
			} else if err := add(names(c.exec(pgSweepNamedInScope, list))); err != nil {
				return 0, more, err
			}
		}
		// an action row of the series' scope or of no scope
		actionRows := []string{row}
		if row != pgNoScope {
			actionRows = append(actionRows, pgNoScope)
		}
		for _, r := range actionRows {
			if err := inScope(r); err != nil {
				return 0, more, err
			}
			if err := add(names(c.exec(pgSweepNamedByActions, pattern, ""))); err != nil {
				return 0, more, err
			}
		}
		if retainSweepRead != nil {
			if err := retainSweepRead(row, cands); err != nil {
				return 0, more, err
			}
		}
		// the action rows a transaction wrote since the first read: a pass
		// over them that reads the bytes of those alone. It needs no lock,
		// since no writer of an action row takes one the sweep could hold,
		// and it comes before the rows are held, so that nothing between
		// the hold and the removal grows with a table: an action row
		// written after it names a session whose receipt makes its row
		// again (stampInto)
		for _, r := range actionRows {
			if err := inScope(r); err != nil {
				return 0, more, err
			}
			if err := add(names(c.exec(pgSweepNamedByActions, pattern, since[0]))); err != nil {
				return 0, more, err
			}
		}
		if dry {
			// a dry run's page takes no lock and holds no row: its rows read
			// again as the hold reads them, by their conditions alone, and
			// counted where nothing names them
			if err := inScope(pgNoScope); err != nil {
				return 0, more, err
			}
			if err := add(names(c.exec(pgSweepNamedBySignedTail, pattern, stop, journals, removal))); err != nil {
				return 0, more, err
			}
			if err := inScope(row); err != nil {
				return 0, more, err
			}
			still, err := names(c.exec(pgSweepStill, row, list, window))
			if err != nil {
				return 0, more, err
			}
			if retainSweepHeld != nil {
				if err := retainSweepHeld(row, still); err != nil {
					return 0, more, err
				}
			}
			would := 0
			for _, n := range still {
				if !named[n] {
					would++
				}
			}
			return would, more, nil
		}
		// under the registry's append lock from here to the commit, each
		// wait bounded
		if _, err := c.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgLogAppendLock)); err != nil {
			return 0, more, err
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('lock_timeout', $1, true)`, fmt.Sprintf("%d", retainSweepLockWait.Milliseconds())); err != nil {
			return 0, more, err
		}
		if err := inScope(pgNoScope); err != nil {
			return 0, more, err
		}
		if err := add(names(c.exec(pgSweepNamedBySignedTail, pattern, stop, journals, removal))); err != nil {
			return 0, more, err
		}
		// the rows held, skipping any a writer holds, and read again
		if err := inScope(row); err != nil {
			return 0, more, err
		}
		held, err := names(c.exec(pgSweepHold, row, list, window))
		if err != nil || len(held) == 0 {
			return 0, more, err
		}
		if retainSweepHeld != nil {
			if err := retainSweepHeld(row, held); err != nil {
				return 0, more, err
			}
		}
		still, err := names(c.exec(pgSweepStill, row, strings.Join(held, " "), window))
		if err != nil || len(still) == 0 {
			return 0, more, err
		}
		var gone []string
		for _, n := range still {
			if !named[n] {
				gone = append(gone, n)
			}
		}
		if len(gone) == 0 {
			return 0, more, nil
		}
		if err := inScope(row); err != nil {
			return 0, more, err
		}
		removed, err := names(c.exec(`DELETE FROM gateway.series s WHERE s.scope = $1 AND s.name = ANY (pg_catalog.string_to_array($2, ' ')) RETURNING s.name`, row, strings.Join(gone, " ")))
		if err != nil {
			return 0, more, err
		}
		if len(removed) != len(gone) {
			return 0, more, fmt.Errorf("store: the sweep removed %d of the %d empty series rows it held", len(removed), len(gone))
		}
		return len(removed), more, nil
	}()
	if code := pgCode(err); code == pgLockNotAvailable || code == "23503" {
		// a writer held what the page waited for, or a citation's key
		// refused the removal: the page is rolled back and its rows kept
		retainSweepEnd(c, err)
		if c.broken {
			return 0, last, false, false, err
		}
		return 0, last, more, true, nil
	}
	if err := retainSweepEnd(c, err); err != nil {
		return 0, last, false, false, err
	}
	return cleared, last, more, false, nil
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
	var cleared int
	var note string
	var serr error
	if o.dryRun {
		cleared, note, serr = retainSweepPages(c, roles, o, cfg, acks, out.wouldRemove)
	} else {
		cleared, note, serr = retainSweep(c, roles, o, cfg, acks)
	}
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
