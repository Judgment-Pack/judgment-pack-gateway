package main

// The kind's part of a take-up (takeup.go; ADR-0084, decision 4): step 1's
// settle, step 5's read, step 7's turn, and the sealer's turn of a seal after
// an interruption of a handed-over session (decision 3), held to the session's
// latest take-up line. gateway.series_holders is read and written here only to
// refuse: a holder the record does not name, or a turn another instance or a
// sealer took first, refuses the take-up, and nothing in the table permits one
// (the run-time login inserts into it).

import (
	"errors"
	"fmt"
	"strconv"
	"time"
)

// takesUp is whether this kind takes handed-over sessions up: with
// storage.handOver on, in the several-instances mode, once it holds the lease.
func (k *pgKind) takesUp() bool { return k.handOver && k.claimsSeries() }

// takesUpLeftOpen is whether this kind also takes up a session left open by
// an ended instance that no hand-over record names (ADR-0088): takesUp, at
// engine version 69 or later.
func (k *pgKind) takesUpLeftOpen() bool { return k.takeUpLeftOpen && k.takesUp() }

func (k *pgKind) takeupGuard() *takeupGuard { return k.takeups }

func (k *pgKind) operationBound() time.Duration { return k.operation }

// takeUpView is the view of the call's scope ("" for none), as claimSeries
// takes it.
func (k *pgKind) takeUpView(scope string) (*pgKind, error) {
	if scope == "" {
		return k.ofNoScope(), nil
	}
	own, err := k.inScope(scope)
	if err != nil {
		return nil, pgRefused("take-up", "not a scope identifier")
	}
	return own, nil
}

// endingBy is the view whose transactions end by by, where it comes before
// the operation's deadline: the connection's deadline is set there, so a
// statement still running then is cut off and the transaction fails (a
// take-up's read of a chain, ADR-0088 §6). Zero sets none. It is the view
// in every other way, and so is every view made of it.
func (k *pgKind) endingBy(by time.Time) *pgKind {
	view := *k
	view.endsBy = by
	return &view
}

// settleTakeUp is step 1 (takeup.go): in one write transaction of the
// scope's view, fenced on this instance's row, the series' holding is read;
// where it holds a receipt, its holder is another instance whose row is not
// live, and no other instance named at a turn of it is live, the row of
// each instance named at a turn of it is held FOR UPDATE (settleNamed) --
// every write of each has ended, or fails at its fence from here -- and the
// holding is read again: the same holder at the same turn, no other row
// live, a receipt held. It answers that holding, or nil and what the series
// is: held by another live instance (with its holder), or left open.
func (k *pgKind) settleTakeUp(name, scope string) (*takeUpHolding, seriesClaim, string, error) {
	if !validStoreName(name) {
		return nil, 0, "", pgRefused("take-up", "not a series' name")
	}
	own, err := k.takeUpView(scope)
	if err != nil {
		return nil, 0, "", err
	}
	me := k.fence
	var out *takeUpHolding
	claim, holder := seriesLeftOpen, ""
	err = own.transact(pgWriteCommitted, func(tx pgTx) error {
		out, claim, holder = nil, seriesLeftOpen, ""
		h, err := pgReadSeriesHolding(tx, own.row, name, me)
		switch {
		case err != nil:
			return err
		case h == nil:
			// not of the call's scope
			claim = seriesOfOtherScope
			return nil
		case h.elsewhere != "":
			claim, holder = k.heldElsewhere(h), h.elsewhere
			return nil
		case h.live || h.holder == "" || h.holder == me || !h.receipts:
			return nil
		}
		if err := k.settleNamed(tx, own.row, name); err != nil {
			return err
		}
		again, err := pgReadSeriesHolding(tx, own.row, name, me)
		switch {
		case err != nil:
			return err
		case again == nil:
			return nil
		case again.elsewhere != "":
			claim, holder = k.heldElsewhere(again), again.elsewhere
			return nil
		case again.holder != h.holder || again.turn != h.turn || again.live || !again.receipts:
			return nil
		}
		out = &takeUpHolding{holder: h.holder, turn: h.turn}
		return nil
	})
	if err != nil {
		return nil, 0, "", pgFailure("take-up", true, err)
	}
	return out, claim, holder, nil
}

// readTakeUp is step 5's read (takeup.go): the session as seal-open reads
// it (pgSealOpenStore.reading), in one transaction of its scope -- its
// receipts, and what the scope holds of each payload they name -- and the
// store's removal records of payloads under keys, as verify loads them. A
// session another live instance holds is a refusal.
//
// Where by is not zero, the read ends by it (#792): every transaction of
// the read, and of what the reading answered reads later as the chain is
// verified (key admissions, descriptor captures), ends there at the latest
// (endingBy), and the bound is checked before each statement of the read
// (takeupWithin), which fails with errTakeupBound once it has passed.
func (k *pgKind) readTakeUp(name, scope string, keys []reachedKey, by time.Time) (sessionReading, *retention, string, error) {
	k = k.endingBy(by)
	own, err := k.takeUpView(scope)
	if err != nil {
		return sessionReading{}, nil, "", err
	}
	st := &pgSealOpenStore{kind: k, scopeOf: map[string]string{name: own.row}, elsewhere: map[string]bool{}, admissions: pgAdmissions(k),
		ending: func(where string) error { return takeupWithin(by, where) }}
	if err := st.within(takeupAtRemovals); err != nil {
		return sessionReading{}, nil, "", pgFailure("take-up", false, err)
	}
	err = k.ofNoScope().transact(pgReadSnapshot, func(tx pgTx) error {
		var err error
		st.removalF, _, err = pgRemovalFile(tx)
		return err
	})
	if err != nil {
		return sessionReading{}, nil, "", pgFailure("take-up", false, err)
	}
	reading, refusal, err := st.reading(name)
	if err != nil || refusal != "" {
		return sessionReading{}, nil, refusal, err
	}
	if err := st.within(takeupAtRemovals); err != nil {
		return sessionReading{}, nil, "", pgFailure("take-up", false, err)
	}
	removals, err := st.removals(keys)
	if err != nil {
		return sessionReading{}, nil, "", err
	}
	return reading, &retention{removals: removals}, "", nil
}

// claimTakeUp is step 7 (takeup.go), once the take-up line has committed:
// in one write transaction of the scope's view, fenced on this instance's
// row, the holding is read again -- the holder and the turn step 1 settled,
// its row not live -- and so are the session's count and the signature of
// its receipt at count - 1, which must be the record's; then this instance
// is inserted at the series' next turn. A second instance or a sealer at
// that turn meets the key, and this one is answered seriesHeldElsewhere.
// A holding, count or head that changed is seriesLeftOpen.
func (k *pgKind) claimTakeUp(name, scope string, h *takeUpHolding, count int64, head string) (seriesClaim, string, error) {
	if !validStoreName(name) || h == nil || count < 1 {
		return 0, "", pgRefused("take-up", "not a series' name, a holding and a count")
	}
	own, err := k.takeUpView(scope)
	if err != nil {
		return 0, "", err
	}
	me := k.fence
	claim, holder := seriesLeftOpen, ""
	err = own.transact(pgWriteCommitted, func(tx pgTx) error {
		claim, holder = seriesLeftOpen, ""
		if k.takeUpLeftOpen {
			// from engine version 69 (ADR-0088) the row of each instance
			// named at a turn of the series -- the ended holder's, and any
			// earlier turn's -- is held FOR UPDATE again first, each in a
			// statement of its own: a chained write of such an instance
			// holds its row before it reads the series' turn
			// (pgSeriesTurnHeld), so it has committed, and is counted below,
			// or reads this turn once it commits
			if err := k.settleNamed(tx, own.row, name); err != nil {
				return err
			}
		}
		again, err := pgReadSeriesHolding(tx, own.row, name, me)
		switch {
		case err != nil:
			return err
		case again == nil:
			return nil
		case again.elsewhere != "":
			claim, holder = k.heldElsewhere(again), again.elsewhere
			return nil
		case again.holder != h.holder || again.turn != h.turn || again.live:
			return nil
		}
		n, err := tx.exec(`SELECT pg_catalog.count(*)::int8 FROM gateway.entries WHERE scope = $1 AND series = $2`, own.row, name)
		if err != nil {
			return err
		}
		if len(n.rows) != 1 {
			return errors.New("store: the session's count did not read")
		}
		if held, ok := pgInt8(n.rows[0][0]); !ok || held != count {
			return nil
		}
		last, err := tx.exec(`SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`, own.row, name, strconv.FormatInt(count-1, 10))
		if err != nil {
			return err
		}
		if len(last.rows) != 1 {
			return nil
		}
		if signature, ok := topLevelSignature(last.rows[0][0]); !ok || signature != head {
			return nil
		}
		if _, err := tx.exec(`INSERT INTO gateway.series_holders (scope, series, turn, holder) VALUES ($1, $2, $3, $4)`,
			own.row, name, h.turn+1, me); err != nil {
			return err
		}
		claim = seriesHeldHere
		return nil
	})
	if pgCode(err) == pgUniqueViolation {
		// another instance, or a sealer, took the series' next turn first:
		// this instance signs nothing in the session
		return seriesHeldElsewhere, k.takenUpBy(own, name), nil
	}
	if err != nil {
		return 0, "", pgFailure("take-up", true, err)
	}
	return claim, holder, nil
}

// sealerTurn records this process, which seals sessions after an
// interruption under its row of the start lease, at the next turn of the
// series name of the scope's row, before it reads the session (ADR-0084,
// decision 3): a take-up and a seal meet at that turn's key, and the
// second gives way. It answers whether this process holds the turn; a
// series another live instance holds, or whose turn another took first, is
// not held. Where takeable is set -- a session no hand-over record named in
// the registry the sealer read first -- the turn is recorded only where a
// taker could take the series up (settleTakeUp): another instance its
// holder, that instance's row not live, and a receipt held. A series not in
// the scope, of no holder, or of no receipt is answered held with nothing
// written, and read as it is without the turn. Before the turn is recorded,
// the row of every instance named at a turn of the series is held FOR
// UPDATE in the same transaction (settleNamed) and the series read again,
// so no write of any of them commits into the series once the turn has.
func (k *pgKind) sealerTurn(row, name string, takeable bool) (bool, error) {
	view := k.ofRow(row)
	me := k.fence
	if me == "" {
		return false, pgRefused("seal-turn", "a sealer records its turn under its row of the start lease")
	}
	held := false
	err := view.transact(pgWriteCommitted, func(tx pgTx) error {
		held = false
		h, err := pgReadSeriesHolding(tx, view.row, name, me)
		switch {
		case err != nil:
			return err
		case h == nil && takeable:
			held = true
			return nil
		case h == nil || h.elsewhere != "":
			return nil
		case h.holder == me || takeable && (h.holder == "" || !h.receipts):
			held = true
			return nil
		}
		// every write of each instance named at a turn of the series has
		// ended, or fails at its fence, before the turn is recorded, and so
		// before the session is read (#761); one read as live by then, or a
		// turn taken meanwhile, is not held
		if err := k.settleNamed(tx, view.row, name); err != nil {
			return err
		}
		again, err := pgReadSeriesHolding(tx, view.row, name, me)
		switch {
		case err != nil:
			return err
		case again == nil || again.elsewhere != "" || again.turn != h.turn || again.holder != h.holder:
			return nil
		}
		if _, err := tx.exec(`INSERT INTO gateway.series_holders (scope, series, turn, holder) VALUES ($1, $2, $3, $4)`,
			view.row, name, h.turn+1, me); err != nil {
			return err
		}
		held = true
		return nil
	})
	if pgCode(err) == pgUniqueViolation {
		return false, nil
	}
	if err != nil {
		return false, pgFailure("seal-turn", true, err)
	}
	return held, nil
}

// sealerHeldToTakeup holds a sealer whose turn is held (sealerTurn) to the
// session's latest signed line, where that is a take-up line naming the
// instance of holderDigest (ADR-0084, decisions 3 and 4): in one write
// transaction of the series' scope, fenced on this process's row, that
// instance is looked for among those holding a turn of the series. One
// holding a turn whose row of the start lease is live may still sign into
// the session: it is not sealed, whatever later row of the holder table let
// the sealer take its turn, and the refusal says so. One whose row has ended
// is held FOR UPDATE (pgStartLeaseSettle) and read again, so every write of
// it has ended, or fails at its fence, before the session is read; one whose
// row a renewal made live meanwhile is refused as a live one. One holding no turn
// lost it and signs nothing: a taker signs only once its turn commits
// (claimTakeUp), and none takes one once the sealer's is held, so the
// sealer's read of the line, after its turn, finds every taker's line that
// a turn followed. It answers the refusal, "" to go on.
func (k *pgKind) sealerHeldToTakeup(row, name, holderDigest string) (string, error) {
	view := k.ofRow(row)
	me := k.fence
	refusal := ""
	err := view.transact(pgWriteCommitted, func(tx pgTx) error {
		refusal = ""
		turns, err := tx.exec(`SELECT holder FROM gateway.series_holders WHERE scope = $1 AND series = $2`, view.row, name)
		if err != nil {
			return err
		}
		lives := func() (map[string]bool, error) {
			leases, err := tx.exec(pgStartLeaseRows)
			if err != nil {
				return nil, err
			}
			live := map[string]bool{}
			for _, r := range leases.rows {
				on, ok := pgBool(r[5])
				if !ok {
					return nil, errors.New("store: a row of the start lease did not read")
				}
				live[string(r[0])] = on
			}
			return live, nil
		}
		live, err := lives()
		if err != nil {
			return err
		}
		holder, on := takeupLineHolder(pgNames(turns), live, name, holderDigest)
		switch {
		case holder == "" || holder == me:
			return nil
		case on:
			refusal = fmt.Sprintf(refusalSealTakenUpElsewhere, name)
			return nil
		}
		if sealerBeforeSettle != nil {
			sealerBeforeSettle()
		}
		if _, err = tx.exec(pgStartLeaseSettle, holder); err != nil {
			return err
		}
		// the row is read again once it is held: a renewal that committed
		// between the read and the settle made it live again, and a session
		// is never sealed over a live holder (as settleTakeUp reads again)
		if live, err = lives(); err != nil {
			return err
		}
		if live[holder] {
			refusal = fmt.Sprintf(refusalSealTakenUpElsewhere, name)
		}
		return nil
	})
	if err != nil {
		return "", pgFailure("seal-turn", true, err)
	}
	return refusal, nil
}

// sealerBeforeSettle, where a test sets it, runs between the sealer's read
// of the start lease's rows and its hold of the named instance's row.
var sealerBeforeSettle func()

// takeupLineHolder is the instance, of those holding a turn of the series
// sessionID (turns), that a take-up line's holderDigest names, and whether
// its row of the start lease is live (live, by holder); "" where none of
// them is that instance.
func takeupLineHolder(turns []string, live map[string]bool, sessionID, holderDigest string) (string, bool) {
	for _, holder := range turns {
		if handoverHolderDigest(holder, sessionID) == holderDigest {
			return holder, live[holder]
		}
	}
	return "", false
}
