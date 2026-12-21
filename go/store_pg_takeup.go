package main

// The kind's part of a take-up (takeup.go; ADR-0084, decision 4): step 1's
// settle, step 5's read, step 7's turn, and the sealer's turn of a seal after
// an interruption of a handed-over session (decision 3). gateway.series_holders
// is read and written here only to refuse: a holder the record does not name,
// or a turn another instance or a sealer took first, refuses the take-up, and
// nothing in the table permits one (the run-time login inserts into it).

import (
	"errors"
	"strconv"
)

// takesUp is whether this kind takes handed-over sessions up: with
// storage.handOver on, in the several-instances mode, once it holds the lease.
func (k *pgKind) takesUp() bool { return k.handOver && k.claimsSeries() }

func (k *pgKind) takeupGuard() *takeupGuard { return k.takeups }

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

// settleTakeUp is step 1 (takeup.go): in one write transaction of the
// scope's view, fenced on this instance's row, the series' holding is read;
// where it holds a receipt and its holder is another instance whose row is
// not live, that row is held FOR UPDATE (pgStartLeaseSettle) -- every write
// of the old holder has ended, or fails at its fence from here -- and the
// holding is read again: the same holder at the same turn, its row not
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
		h, err := pgReadSeriesHolding(tx, own.row, name)
		switch {
		case err != nil:
			return err
		case h == nil:
			// not of the call's scope
			claim = seriesOfOtherScope
			return nil
		case h.live && h.holder != me:
			claim, holder = k.heldElsewhere(h), h.holder
			return nil
		case h.live || h.holder == "" || h.holder == me || !h.receipts:
			return nil
		}
		if _, err := tx.exec(pgStartLeaseSettle, h.holder); err != nil {
			return err
		}
		again, err := pgReadSeriesHolding(tx, own.row, name)
		switch {
		case err != nil:
			return err
		case again == nil:
			return nil
		case again.live && again.holder != me:
			claim, holder = k.heldElsewhere(again), again.holder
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
func (k *pgKind) readTakeUp(name, scope string, keys []reachedKey) (sessionReading, *retention, string, error) {
	own, err := k.takeUpView(scope)
	if err != nil {
		return sessionReading{}, nil, "", err
	}
	st := &pgSealOpenStore{kind: k, scopeOf: map[string]string{name: own.row}, elsewhere: map[string]bool{}, admissions: pgAdmissions(k)}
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
		again, err := pgReadSeriesHolding(tx, own.row, name)
		switch {
		case err != nil:
			return err
		case again == nil:
			return nil
		case again.live && again.holder != me:
			claim, holder = k.heldElsewhere(again), again.holder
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
// not held.
func (k *pgKind) sealerTurn(row, name string) (bool, error) {
	view := k.ofRow(row)
	me := k.fence
	if me == "" {
		return false, pgRefused("seal-turn", "a sealer records its turn under its row of the start lease")
	}
	held := false
	err := view.transact(pgWriteCommitted, func(tx pgTx) error {
		held = false
		h, err := pgReadSeriesHolding(tx, view.row, name)
		switch {
		case err != nil:
			return err
		case h == nil || h.live && h.holder != me:
			return nil
		case h.holder == me:
			held = true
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
