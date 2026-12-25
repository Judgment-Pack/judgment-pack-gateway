package main

// /act on the PostgreSQL storage kind (ADR-0086, slices 4 and 6): the
// session an action is minted into, the receipts it cites and the removal
// records they are read under, each through the kind's rows rather than a
// directory; and the retry-later answer of a key whose dispatch another
// live instance holds (ADR-0086, decision 2). Served from engine version
// 69 (actOnPostgreSQLVersion, decision 6).

import (
	"bytes"
	"errors"
	"strconv"
	"time"
)

// actionKind is the PostgreSQL kind /act runs on: the service's kind where
// its configuration's version serves /act there (actOnKind, set from
// actOnPostgreSQLVersion alone), nil on the filesystem kind, on any other
// kind, and below that version. Where it is nil on a kind that is not the
// filesystem's, the load refuses write: true (storageRefusals), g.actions()
// answers the refusing action space, and /act answers 501 before the body
// is read.
func (g *gatewayService) actionKind() *pgKind {
	if !g.actOnKind {
		return nil
	}
	k, _ := g.kind.(*pgKind)
	return k
}

// The session an action is minted into. On the filesystem kind the session
// is this process's own once its Mkdir made the directory (admitActionTarget);
// on this kind once its series was inserted by this instance -- by the
// action's admission, or by an acquisition's claim (claimSeries), which in
// the several-instances mode makes the series before the stamp -- in this
// run, which the series' own holder (turn 0) being this instance's row of
// the start lease says: a restart takes a row of another name. A series
// holding no receipt whose holder's row has ended is taken up by the next
// admission into it, by claimSeries' rule (takeUpUnheld): the old holder's
// writes fail at its fence, a second taker meets the turn's key, and nothing
// is in it, so every receipt it comes to hold is this run's, as in a
// directory its Mkdir made. Such a series is this instance's own once taken
// (a later turn held by its row, holding no receipt). One holding no receipt
// that another live instance holds is answered as an acquisition into it is:
// 409 session_held_elsewhere naming that instance (503 session_handing_over
// where it hands its sessions over), so the request is sent to the holder,
// or again once its row has ended (ADR-0086, "Slice 4, as built"). One of
// another scope, and one holding receipts this process does not hold in
// memory, are none of its own, as a directory found there is not on the
// filesystem kind.

// actionSeriesState is what an action finds of its session's series.
type actionSeriesState int

const (
	// actionSeriesNone: no scope holds a series of the name.
	actionSeriesNone actionSeriesState = iota
	// actionSeriesOwn: made here, by this instance in this run, or taken
	// up by it holding no receipt.
	actionSeriesOwn
	// actionSeriesOther: any other series of the name.
	actionSeriesOther
	// actionSeriesHeld: a series of the action's scope holding no receipt
	// that another live instance holds.
	actionSeriesHeld
	// actionSeriesUnheld: a series of the action's scope holding no receipt
	// whose holder's row has ended, which admission takes up (the look
	// alone: admission answers what its take-up found).
	actionSeriesUnheld
)

// actionSeriesOwnView is the view of the scope ("" for none) whose rows an
// action's series is of.
func (k *pgKind) actionSeriesOwnView(scope string) (*pgKind, error) {
	if scope == "" {
		return k.ofNoScope(), nil
	}
	return k.inScope(scope)
}

// actionSeries reads the session's series, in its scope first and then in
// every other (ownScopeFirst: a session's name is one across scopes); with
// making, in the same write transaction, fenced on this instance's row, it
// inserts the series where no scope holds it, or takes up one of its scope
// that holds no receipt and whose holder's row has ended. known is whether
// this process holds the session in memory: a series of its own that holds
// receipts is its own only then. Where another live instance holds the
// series, the claim and the holder are what an acquisition's claim answers.
func (k *pgKind) actionSeries(name, scope string, known, making bool) (actionSeriesState, seriesClaim, string, error) {
	if !validStoreName(name) {
		return 0, 0, "", pgRefused("make-series", "not a series' name")
	}
	own, err := k.actionSeriesOwnView(scope)
	if err != nil {
		return 0, 0, "", pgRefused("make-series", "not a scope identifier")
	}
	mode := pgReadSnapshot
	if making {
		mode = pgWriteCommitted
	}
	found, claim, holder := actionSeriesNone, seriesClaim(0), ""
	me := k.fence
	err = k.ownScopeFirst(mode, own, func(tx pgTx, row string) (bool, error) {
		if pgActStepFault != nil {
			step := "series-read"
			if making {
				step = "series-admission"
			}
			if err := pgActStepFault(step); err != nil {
				return false, err
			}
		}
		if row != own.row {
			rows, err := tx.exec(`SELECT 1 FROM gateway.series WHERE scope = $1 AND name = $2`, row, name)
			if err != nil || len(rows.rows) == 0 {
				return false, err
			}
			found = actionSeriesOther
			return true, nil
		}
		if making {
			made, err := tx.exec(`INSERT INTO gateway.series (scope, name, holder) VALUES ($1, $2, NULLIF($3, ''))
				ON CONFLICT DO NOTHING RETURNING name`, row, name, me)
			if err != nil {
				return false, err
			}
			if len(made.rows) == 1 {
				found = actionSeriesOwn
				return true, nil
			}
		}
		h, err := pgReadSeriesHolding(tx, row, name, me)
		if err != nil || h == nil {
			return false, err
		}
		switch {
		case h.elsewhere != "" && !h.receipts:
			// another live instance holds it: the latest turn's, or an
			// earlier turn's past a later row the gateway did not write
			found, claim, holder = actionSeriesHeld, k.heldElsewhere(h), h.elsewhere
		case me != "" && h.holder == me && h.turn == 0 && (known || !h.receipts):
			// made by this instance in this run
			found = actionSeriesOwn
		case me != "" && h.holder == me && !h.receipts && !making:
			// taken up by this instance in this run, holding nothing: the
			// look alone
			found = actionSeriesOwn
		case me != "" && h.holder == me && !h.receipts:
			// the same, held once every other instance named at a turn of
			// it is settled, as a take-up settles them
			switch took, by, err := k.settleTurns(tx, row, name, h); {
			case err != nil:
				return false, err
			case took == seriesHeldHere:
				found = actionSeriesOwn
			case took == seriesLeftOpen:
				found = actionSeriesOther
			default:
				found, claim, holder = actionSeriesHeld, took, by
			}
		case h.receipts || h.holder == me:
			found = actionSeriesOther
		case !making:
			found = actionSeriesUnheld
		default:
			took, by, err := k.takeUpUnheld(tx, row, name, h)
			if err != nil {
				return false, err
			}
			switch took {
			case seriesHeldHere:
				found = actionSeriesOwn
			case seriesLeftOpen:
				found = actionSeriesOther
			default:
				found, claim, holder = actionSeriesHeld, took, by
			}
		}
		return true, nil
	})
	if making && pgCode(err) == pgUniqueViolation {
		// another instance took the series up at the same turn, and holds
		// it: answered as an acquisition that met it there is
		return actionSeriesHeld, seriesHeldElsewhere, k.takenUpBy(own, name), nil
	}
	if err != nil {
		return 0, 0, "", pgFailure("make-series", making, err)
	}
	if making && found == actionSeriesNone {
		// the name is taken, and no scope recorded holds its series: nothing
		// was written, and the action is refused as one whose session could
		// not be made
		return 0, 0, "", storeFailure(faultUnreadable, "make-series", errors.New("store: the session's name is taken and no scope recorded holds its series"))
	}
	return found, claim, holder, nil
}

// actStoreRefusal is the refusal, in the step's own refusal's sentence, of an action whose
// read or write of this kind's rows failed with err: the session's series
// read (sessionInStore), its admission (admitActionSeries), or the read of
// who holds a dispatch marker (actionHeldRefusal). From
// actStoreUnavailableVersion (gateway #822) a failure that is the
// database's own (storeFaulted) is answered as an acquisition's is, 503
// store_unavailable with the same sentence, so the call sent again is the
// remedy. Below it, and for any failure that is not the database's, it is
// the step's 400 refusal, as before. Either way the request goes out by the
// same way, so nothing is written that a 400 would not have left, and a
// failed read is still never taken for a holder that ended.
func (g *gatewayService) actStoreRefusal(refusal actRefusal, err error) error {
	if g.actStoreUnavailable && storeFaulted(err) {
		return storeUnavailable{errors.New(refusal.reason)}
	}
	return refusal
}

// pgActStepFault, where a test sets it, fails the transaction of the step
// it names with the error it answers: "series-read" and "series-admission"
// (actionSeries, as the look and the take), and "dispatch-holder"
// (heldElsewhere).
var pgActStepFault func(step string) error

// pgActBeforeClaim, where a test sets it, runs once an action is admitted
// and its dispatch is about to be claimed, just before the went-back check
// that precedes the claim (actionWentBackRefusal).
var pgActBeforeClaim func()

// sessionInStore is sessionMintedHere's look at this kind's rows, for a
// session this process did not make in this run: nil where no series of
// the name is there, the series is this instance's own, or it is one its
// admission takes up; the 409 of an acquisition into it where another live
// instance holds it holding no receipt; and the refusal the filesystem kind
// gives a directory found there otherwise. Under the gateway's lock, as the
// filesystem kind's look is.
func (g *gatewayService) sessionInStore(k *pgKind, sessionID, scope string, known bool) error {
	switch found, claim, holder, err := k.actionSeries(sessionID, scope, known, false); {
	case err != nil:
		return g.actStoreRefusal(actRefusal{"session", "session " + sessionID + " could not be looked up in the store"}, err)
	case found == actionSeriesNone, found == actionSeriesOwn, found == actionSeriesUnheld:
		return nil
	case found == actionSeriesHeld:
		return g.claimRefusal(sessionID, claim, holder, nil)
	}
	return actRefusal{"session", refusalActionNotMinted(sessionID)}
}

// refusalActionNotMinted is the refusal of an action into a session the
// store holds that this process did not make in this run.
func refusalActionNotMinted(sessionID string) string {
	return "session " + sessionID + " exists in the store as something this engine did not mint; it predates this start, and an action opens a session of its own"
}

// The receipts an action cites, and the removal records they are read
// under: the store's receipts and payloads on this kind are its rows, of the
// cited session's own scope, and the records are the rows of no scope that
// the filesystem kind keeps as its removal file.

// actionRemovals is the store's removal records of payloads, read once for
// every citation of a request.
func (g *gatewayService) actionRemovals(keys []reachedKey) (map[string][]removalRecord, error) {
	k := g.actionKind()
	if k == nil {
		return loadRemovals(g.storeRoot, keys)
	}
	var file []byte
	err := k.ofNoScope().transact(pgRead, func(tx pgTx) error {
		var err error
		file, _, err = pgRemovalFile(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	set, _, err := scanRecords(bytes.NewReader(file), keys)
	if err != nil {
		return nil, err
	}
	return set.artifacts, nil
}

// citedReceipt is, on this kind, the receipt a citation names and the probe
// its ladder reads the store through, or why it does not resolve: the
// sentences resolveCitationWith answers on the filesystem kind, each at the
// step that would give it there. failed is set when the probe met a failure
// of the database rather than an absence, which the caller answers as a
// receipt that cannot be read, never as its verdict.
func (g *gatewayService) citedReceipt(k *pgKind, c citation, failed *bool) ([]byte, storeProbe, string) {
	held, scope, err := k.seriesScope(c.sessionID)
	if err != nil {
		return nil, storeProbe{}, "the store's receipts cannot be listed"
	}
	if !held {
		return nil, storeProbe{}, "no such session"
	}
	view := k.ofNoScope()
	if scope != "" {
		view = k.ofRow(pgRowScope(scope))
	}
	entries, err := view.receipts().listEntries(c.sessionID)
	switch {
	case faultOf(err) == faultAbsent:
		return nil, storeProbe{}, "no such session"
	case err != nil:
		return nil, storeProbe{}, "the session's receipts cannot be listed"
	}
	name := strconv.FormatInt(c.callIndex, 10)
	listed := false
	for _, entry := range entries {
		if entry == name {
			listed = true
			break
		}
	}
	if !listed {
		return nil, storeProbe{}, "no such receipt"
	}
	data, err := view.receipts().getEntry(c.sessionID, name)
	if err != nil {
		return nil, storeProbe{}, "the receipt cannot be read"
	}
	blobs := view.artifacts()
	probe := storeProbe{
		artifact: func(digestHex string) (string, bool, bool) {
			payload, err := blobs.getBlob("sha256:" + digestHex)
			switch {
			case err == nil:
				return digestOfBytes(payload), true, false
			case faultOf(err) == faultAbsent:
				return "", false, true
			}
			// not known to be absent: missing, never passed over, and the
			// citation is answered as a receipt that cannot be read
			*failed = true
			return "", false, false
		},
		provenance: func(p descriptorProvenance, authority, source, endpoint string, remote bool, keys []reachedKey) string {
			return checkDescriptorProvenanceIn(blobDescriptorReader(blobs), p, authority, source, endpoint, remote, keys)
		},
		admissions: kindAdmissions(k),
	}
	return data, probe, ""
}

// resolveCitationOnKind is resolveCitationWith's reading of the receipt on
// this kind, past the scope checks it makes first: the same steps in the
// same order, each answered in the same sentence, and the ladder run
// through the cited session's rows.
func (g *gatewayService) resolveCitationOnKind(k *pgKind, c citation, keys []reachedKey, removals map[string][]removalRecord, reach scopeReach, within requestedScope) string {
	failed := false
	data, probe, reason := g.citedReceipt(k, c, &failed)
	if reason != "" {
		return reason
	}
	if !reach.every {
		if scope, known := receiptScope(data); !known || !reach.holds(scope) {
			return "no such session"
		}
	}
	if within.named {
		if scope, known := receiptScope(data); !known || scope != within.value {
			return "no such session"
		}
	}
	r, status, err := checkReceiptProbed(data, probe, c.sessionID, strconv.FormatInt(c.callIndex, 10)+".json", g.authority, keys, &retention{removals: removals})
	if err != nil || failed {
		return "the receipt cannot be read"
	}
	if status != "ok" {
		return "the receipt does not verify under this engine's keys (" + status + ")"
	}
	if r.signature != c.signature {
		return "the signature is not the receipt's"
	}
	return ""
}

// citedReceiptHolds is readActionResponse's check of the receipt a key's
// answer carries, against the store: the receipt the store holds at its
// place passes the ladder under keys, read through the store's probe and
// with no removal record, as checkReceiptUnder reads it on the filesystem
// kind.
func (g *gatewayService) citedReceiptHolds(data []byte, sessionID string, callIndex int64, keys []reachedKey) bool {
	k := g.actionKind()
	if k == nil {
		_, status := checkReceiptUnder(data, g.storeRoot, sessionID, strconv.FormatInt(callIndex, 10)+".json", g.authority, keys)
		return status == "ok"
	}
	failed := false
	_, probe, reason := g.citedReceipt(k, citation{sessionID: sessionID, callIndex: callIndex}, &failed)
	if reason != "" {
		return false
	}
	_, status, err := checkReceiptProbed(data, probe, sessionID, strconv.FormatInt(callIndex, 10)+".json", g.authority, keys, nil)
	return err == nil && !failed && status == "ok"
}

// admitActionSeries is admission's take of the session for this process
// on this kind, as the filesystem kind's Mkdir is: the series inserted by
// this instance now, taken up by it now, or found its own (actionSeries);
// one another live instance holds is answered as an acquisition into it is,
// any other series of the name is refused, and a failure is refused as a
// session that could not be made. Under the gateway's lock. A refusal
// forgets a session the request opened that holds nothing, as the
// filesystem kind's does.
func (g *gatewayService) admitActionSeries(k *pgKind, sessionID, scope string, known bool, state *sessionState) error {
	found, claim, holder, err := k.actionSeries(sessionID, scope, known, true)
	if err == nil && found == actionSeriesOwn {
		state.created = true
		return nil
	}
	if state.index == 0 && state.inFlight == 0 {
		delete(g.sessions, sessionID)
	}
	switch {
	case err != nil:
		return g.actStoreRefusal(actRefusal{"session", "session " + sessionID + " could not be made in the store"}, err)
	case found == actionSeriesHeld:
		return g.claimRefusal(sessionID, claim, holder, nil)
	}
	return actRefusal{"session", refusalActionNotMinted(sessionID)}
}

// actionWentBackRefusal is, on this kind, admission's went-back refusal
// (kindWentBackRefusal) read again just before a dispatch is claimed: a
// finding between the two claims nothing, and sends nothing. nil on any
// other kind.
func (g *gatewayService) actionWentBackRefusal() error {
	if g.actionKind() == nil {
		return nil
	}
	if pgActBeforeClaim != nil {
		pgActBeforeClaim()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.kindWentBackRefusal()
}

// The retry-later answer (ADR-0086, decision 2).

// refusalActionHeldElsewhere is the answer to a request whose key's dispatch
// another live instance holds within its bound: nothing of the request was
// sent and no receipt minted, and the instance is not named. Answered where
// the claim was lost, after admission, the request's session stays held by
// this instance, holding no receipt (with the label's record, where the
// request minted one): the same request in that session is acted on here,
// and at another instance is answered session_held_elsewhere naming this one
// until this instance's row ends, then taken up there (sessionInStore).
const refusalActionHeldElsewhere = "this action key is being acted on by another instance of this gateway; nothing was sent under this request, and the same request may be sent again later"

// actionHeldElsewhere is that answer: 409 action_held_elsewhere, with
// Retry-After.
type actionHeldElsewhere struct{ retryAfter int }

func (actionHeldElsewhere) Error() string { return refusalActionHeldElsewhere }

// actionHeldMargin is what the retry-later bound adds to the limits of the
// holder's dispatch: the time between the marker's clock reading and its
// commit beyond the operation bound, and the difference between the
// holder's clock, which wrote the marker's time, and this instance's, which
// reads it (ADR-0086, decision 2, "The bound"). A clock behind the holder's
// lengthens the retry-later answer; one ahead shortens it by its lead,
// which the margin takes.
const actionHeldMargin = 5 * time.Minute

// actionHeldBound is how long after its marker's time a dispatch of spec may
// still run at the instance that holds it, as this instance's configuration
// states its limits, which instances serving one database share: the
// claim's transaction, which commits within the kind's operation bound or
// is not made; the source's timeout, from the moment after the commit at
// which its context is made; the wait for its process after it; and the
// margin.
func (g *gatewayService) actionHeldBound(k *pgKind, spec sourceSpec) time.Duration {
	timeout := spec.timeout
	if timeout <= 0 {
		timeout = g.defaultTimeout
	}
	return k.operation + timeout + g.waitDelay + actionHeldMargin
}

// actionHeldRefusal is the retry-later answer where claim is an entry of
// this kind whose attempt n's dispatch marker another live instance holds
// within the bound; nil where it is not, on the filesystem kind, and for a
// marker this instance holds, which is read back as before. A read that
// fails is refused, never taken for a holder that ended.
func (g *gatewayService) actionHeldRefusal(claim actionEntry, n int, spec sourceSpec) error {
	k := g.actionKind()
	holding, onKind := claim.(actionHolding)
	if k == nil || !onKind {
		return nil
	}
	held, err := holding.heldElsewhere(n, g.actionHeldBound(k, spec))
	if err != nil {
		return g.actStoreRefusal(actRefusal{"action-key", err.Error()}, err)
	}
	if held {
		return actionHeldElsewhere{retryAfterOf(pgStartLeaseRenewal)}
	}
	return nil
}
