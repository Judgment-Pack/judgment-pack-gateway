package main

// gateway store retain's reads for the sessions an action key not settled
// holds back (ADR-0097 §2), and its read of the citations of the sessions
// past retention, made before the --limit cut in phase one and under the
// sessions' holds in phase two (§3). Each read is the migration login's,
// acting as the owner, under forced row security with gateway.scope set to
// the row scope read, in the phase's transaction.

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// pgRetainJournalProbe is whether the row scope $1's action journal holds
// an entry: most scopes hold none, and their check ends here.
const pgRetainJournalProbe = `SELECT EXISTS (SELECT 1 FROM gateway.action_entries WHERE scope = $1)`

// pgRetainJournals reads the action journal of each scope identifier of
// scopes, in the order given, as gateway store remove-scope reads it
// (pgJournalRead), after a probe of whether it holds an entry: the
// dispatch claims by the index on their scope (schema version 20), and
// each answer alone, of which only its key, whether it is uncertain and its
// action receipt's place are kept, so that one answer, at most 16 MiB, is
// held at a time. A journal that holds no entry is not answered. A key a
// row of gateway.action_abandonments of the scope names at the state it is
// in (ADR-0097 §9), read in tx as the owner, is marked abandoned. A read
// that fails is the run's error, never a journal of no keys.
func pgRetainJournals(tx pgTx, inScope func(row string) error, scopes []string) ([]retainScopeKeys, error) {
	var journals []retainScopeKeys
	for _, scope := range scopes {
		row := pgRowScope(scope)
		if err := inScope(row); err != nil {
			return nil, err
		}
		probe, err := tx.exec(pgRetainJournalProbe, row)
		if err != nil {
			return nil, err
		}
		held, ok := false, len(probe.rows) == 1 && len(probe.rows[0]) == 1
		if ok {
			held, ok = pgBool(probe.rows[0][0])
		}
		if !ok {
			return nil, errPgActionColumn
		}
		if !held {
			continue
		}
		r := &pgJournalRead{}
		answered := map[string]actionKeyRead{}
		if err := r.read(tx, row, true, func(entry string, data []byte) {
			answered[entry] = r.keyRead(pgJournalEntry{name: entry, answered: true}, data)
		}); err != nil {
			return nil, err
		}
		j := retainScopeKeys{scope: scope}
		for _, e := range r.entries {
			k, read := answered[e.name]
			if !read {
				k = r.keyRead(e, nil)
			}
			j.keys = append(j.keys, k)
		}
		abandoned, err := pgActionAbandonments(tx, row)
		if err != nil {
			return nil, err
		}
		abandoned.mark(j.keys)
		journals = append(journals, j)
	}
	return journals, nil
}

// retainCitationRead is what a phase read of the citations of the sessions
// past retention, before it knows its cut: each session past retention's
// citations of others of them (cites), each receipt of a session not past
// retention that names one of them (outside), refused once the cut takes
// what it names (refusals), and the receipts that could resolve an
// uncertain key of a session past retention (readBacks, places).
type retainCitationRead struct {
	cites   map[string][]string
	outside []retainOutside
	// under read=whole, each receipt the walk found naming a session whose
	// key is uncertain, by row scope; under read=bounded, the receipts of
	// other sessions whose citation rows cite such a session
	readBacks map[string][]retainReadBack
}

// retainOutside is a receipt of a session not past retention that names
// sessions past retention: by its bytes (names, by name), or by a citation
// row (one, rows).
type retainOutside struct {
	series string
	names  []string
	rows   bool
}

// retainReadBack is a receipt that may resolve an uncertain key: its place,
// and under read=whole its bytes as the walk read them.
type retainReadBack struct {
	series, name string
	data         []byte
}

// pgRetainReadCitations reads the citations of the sessions of order, each
// past retention under an acknowledgment, in every row scope: where the
// store records its references complete (bounded), by their rows alone, by
// the index on the cited session; otherwise each receipt's bytes too, every
// receipt of every scope, as before the rows were complete (ADR-0094). A
// receipt of a session of past, past retention whether it is in order or
// held back, is no refusal: what it names of order closes the cut. uncertain
// is, by row scope, the sessions of an uncertain key whose read-backs are
// looked for.
func pgRetainReadCitations(tx pgTx, inScope func(row string) error, rowScopes []string, bounded bool, order []string, past map[string]bool, uncertain map[string][]string) (*retainCitationRead, error) {
	read := &retainCitationRead{cites: map[string][]string{}, readBacks: map[string][]retainReadBack{}}
	dueNames := make([][]byte, len(order))
	for i, session := range order {
		dueNames[i] = sessionSpelled(session)
	}
	byName := append([]string{}, order...)
	sort.Strings(byName)
	nameSpelled := make([][]byte, len(byName))
	for i, session := range byName {
		nameSpelled[i] = sessionSpelled(session)
	}
	cited := map[[2]string]bool{}
	cite := func(citer, session string) {
		if edge := [2]string{citer, session}; citer != session && !cited[edge] {
			cited[edge] = true
			read.cites[citer] = append(read.cites[citer], session)
		}
	}
	for _, row := range rowScopes {
		if err := inScope(row); err != nil {
			return nil, err
		}
		looked := uncertain[row]
		lookedSpelled := make([][]byte, len(looked))
		lookedFor := map[string]bool{}
		for i, session := range looked {
			lookedSpelled[i] = sessionSpelled(session)
			lookedFor[session] = true
		}
		if !bounded {
			if err := retainEachEntry(tx, row, "", func(series, name string, data []byte) {
				none := spellsNoOtherSession(data, series)
				// a read-back of an uncertain key: one of another session
				// naming the action's, or one in the action's own session
				for i, session := range looked {
					if (series == session && bytes.Contains(data, []byte(`"reconciliation"`))) || (series != session && !none && bytes.Contains(data, lookedSpelled[i])) {
						read.readBacks[row] = append(read.readBacks[row], retainReadBack{series: series, name: name, data: bytes.Clone(data)})
						break
					}
				}
				if none {
					return
				}
				if past[series] {
					for i, session := range order {
						if bytes.Contains(data, dueNames[i]) {
							cite(series, session)
						}
					}
					return
				}
				var names []string
				for i, session := range byName {
					if bytes.Contains(data, nameSpelled[i]) {
						names = append(names, session)
					}
				}
				if len(names) > 0 {
					read.outside = append(read.outside, retainOutside{series: series, names: names})
				}
			}); err != nil {
				return nil, err
			}
		}
		// the citations of the sessions past retention, by the index on
		// the cited session: where the rows are every reference, the read
		// is of those sessions' citations alone, never a scan of the
		// table's
		var recorded pgRows
		citations := func() (err error) {
			recorded, err = tx.exec(pgRetainCitations, row, strings.Join(order, "\n"))
			return err
		}
		var err error
		if bounded {
			err = pgPlannerOff(tx, pgNoTableScan, citations)
		} else {
			err = citations()
		}
		if err != nil {
			return nil, err
		}
		for _, r := range recorded.rows {
			series, name, session := string(r[0]), string(r[1]), string(r[2])
			if bounded && lookedFor[session] && series != session {
				read.readBacks[row] = append(read.readBacks[row], retainReadBack{series: series, name: name})
			}
			if past[series] {
				cite(series, session)
				continue
			}
			read.outside = append(read.outside, retainOutside{series: series, names: []string{session}, rows: true})
		}
	}
	return read, nil
}

// refusals are the receipts of sessions not past retention that name a
// session the cut takes (gone): each receipt whose bytes name one, at the
// first it names by name, and each session a citation row so names, once.
func (r *retainCitationRead) refusals(gone map[string]string) []string {
	var refused []string
	said := map[string]bool{}
	for _, o := range r.outside {
		for _, session := range o.names {
			if _, taken := gone[session]; !taken {
				continue
			}
			msg := fmt.Sprintf("a receipt of session %s names session %s, which the call would remove; its citation would no longer resolve", o.series, session)
			if !o.rows || !said[msg] {
				said[msg] = true
				refused = append(refused, msg)
			}
			break
		}
	}
	return refused
}

// uncertainOf is, by row scope, the sessions of the journals' uncertain
// keys that are among those the call takes, and in only where in is not
// nil: the sessions whose read-backs a phase reads.
func uncertainOf(journals []retainScopeKeys, take map[string]string, in map[string]string) map[string][]string {
	out := map[string][]string{}
	for _, j := range journals {
		for _, session := range j.candidates(take) {
			if _, cut := in[session]; in == nil || cut {
				out[pgRowScope(j.scope)] = append(out[pgRowScope(j.scope)], session)
			}
		}
	}
	return out
}

// pgRetainResolved is whether a read-back in the store resolves each
// uncertain key whose session is among uncertain (by row scope), judged as
// remove-scope judges it (ADR-0097 §1, §2): the action's receipt, read by
// its place, and each receipt that could resolve it, each judged by the
// verifier's ladder in tx, and reconciliationMatches held. The candidates
// are those the citation read found (read.readBacks) and, where the store
// records its references complete, the receipts of the action's own
// session that carry a reconciliation. The scan of every receipt of the
// scope that remove-scope makes is not made. A key whose session is not
// among uncertain is answered as resolved: the phase holds nothing for it.
func pgRetainResolved(tx pgTx, inScope func(row string) error, journals []retainScopeKeys, uncertain map[string][]string, read *retainCitationRead,
	bounded bool, keys []reachedKey, admissions admissionLoader, ret *retention) (func(actionKeyRead) bool, error) {
	var judged []*storedReceipt
	looked := map[string]bool{}
	for _, j := range journals {
		row := pgRowScope(j.scope)
		sessions := uncertain[row]
		if len(sessions) == 0 {
			continue
		}
		if err := inScope(row); err != nil {
			return nil, err
		}
		inRow := map[string]bool{}
		for _, session := range sessions {
			inRow[session] = true
			looked[session] = true
		}
		judge := newPgReceiptJudge(tx, row, keys, admissions, ret)
		// each action's receipt, by its place
		for _, k := range j.keys {
			hold, session := retainHoldOf(k)
			if hold != retainHoldsSession || !inRow[session] {
				continue
			}
			index, _ := k.at.get("callIndex")
			name := string(canon(index))
			rows, err := tx.exec(`SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`, row, session, name)
			if err != nil {
				return nil, err
			}
			if len(rows.rows) == 1 {
				judge.judge(session, name, rows.rows[0][0])
			}
		}
		if bounded {
			// a read-back in the action's own session, after a dispatch in
			// the same request: of the session's receipts, those the
			// gateway wrote a reconciliation member in
			for _, session := range sessions {
				var own pgRows
				err := pgPlannerOff(tx, pgNoTableScan, func() (err error) {
					own, err = tx.exec(`SELECT name, data FROM gateway.entries WHERE scope = $1 AND series = $2 AND position('"reconciliation"'::bytea IN data) > 0 ORDER BY name`, row, session)
					return err
				})
				if err != nil {
					return nil, err
				}
				for _, r := range own.rows {
					judge.judge(session, string(r[0]), r[1])
				}
			}
			// the receipts of other sessions whose citation rows cite the
			// action's, by series, one probe of a key each
			bySeries := map[string][]string{}
			var series []string
			for _, b := range read.readBacks[row] {
				if bySeries[b.series] == nil {
					series = append(series, b.series)
				}
				bySeries[b.series] = append(bySeries[b.series], b.name)
			}
			for _, s := range series {
				if err := pgRetainEntriesNamed(tx, row, s, bySeries[s], judge.judge); err != nil {
					return nil, err
				}
			}
		} else {
			for _, b := range read.readBacks[row] {
				judge.judge(b.series, b.name, b.data)
			}
		}
		all, err := judge.judged()
		if err != nil {
			return nil, err
		}
		for _, s := range all {
			s.data = nil
		}
		judged = append(judged, all...)
	}
	return func(k actionKeyRead) bool {
		if _, session := retainHoldOf(k); !looked[session] {
			return true
		}
		return readBackHeld(k.at, judged)
	}, nil
}

// pgRetainEntriesNamed reads the entries of series named in names, a page
// of pgCutPageBytes at a time (pgEntriesNamed), and gives each to fn in
// name order: a page ends at its last name, and the next asks for the names
// after it; a page that answers nothing ends the read, for none of the
// names left is there. A name pgEntriesNamed's list cannot carry is read
// alone.
func pgRetainEntriesNamed(tx pgTx, row, series string, names []string, fn func(series, name string, data []byte)) error {
	var listed []string
	for _, name := range names {
		if pgPageCarries(series, name) {
			listed = append(listed, name)
			continue
		}
		rows, err := tx.exec(`SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`, row, series, name)
		if err != nil {
			return err
		}
		if len(rows.rows) == 1 {
			fn(series, name, rows.rows[0][0])
		}
	}
	slices.Sort(listed)
	listed = slices.Compact(listed)
	for len(listed) > 0 {
		rows, err := tx.exec(pgEntriesNamed, row, series, strings.Join(listed, "\n"), pgCutPageBytes)
		if err != nil {
			return err
		}
		if len(rows.rows) == 0 {
			return nil
		}
		last := ""
		for _, r := range rows.rows {
			if len(r) != 2 || r[0] == nil || r[1] == nil {
				return errors.New("store: the entries' rows did not answer")
			}
			last = string(r[0])
			fn(series, last, r[1])
		}
		at, _ := slices.BinarySearch(listed, last)
		listed = listed[min(at+1, len(listed)):]
	}
	return nil
}
