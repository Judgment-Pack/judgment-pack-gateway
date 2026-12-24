package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The head of a session (ADR-0090; engine version 69, headReadVersion).
//
// A caller whose /acquire wrote its receipt and whose answer never came
// back cannot tell from the call alone whether it was made. POST /head
// answers, for a session the caller may acquire into, what the store holds:
// the count of its receipts, the signature of the last one (the value the
// next receipt names as its prevSignature, and a seal or a hand-over record
// as its headSignature, SPEC.md §3 and §3h), and whether the session is
// open, sealed, or held by another instance serving the same database. The
// caller compares the count with the one it last saw, and the signature
// with the receipt it holds, and knows whether to send the call again.
//
// The read writes nothing, claims no series and takes nothing up. A caller
// that could not acquire into the session -- of another scope identifier,
// of none it reaches, a namespace no source in force serves -- is answered
// as a label no session has is: 400 "no such session: <label>", with
// nothing of the store or the registry read for the first two.

// headRoute is the route of the read.
const headRoute = "/head"

// headRequestMembers are what /head's body may carry, beside scope where
// the configuration fixes some source to a scope identifier (as /seal's).
var headRequestMembers = map[string]bool{"session": true}

// The states a head names.
const (
	headOpen          = "open"
	headSealed        = "sealed"
	headHeldElsewhere = "held-elsewhere"
)

// refusalHeadUnread is the refusal of a head the store could not show.
const refusalHeadUnread = "session %s: its receipts could not be read in the store, so its head is not known; it is refused rather than answered"

// headSearchBound is the largest count the search finds: past it the read
// refuses rather than probe on. It is far above any session a store holds,
// and keeps every index the search asks for an int64.
const headSearchBound = int64(1) << 62

// seriesHead is what a store holds of a series at the moment of its read:
// the count of its entries, the bytes of the last (nil for none), and
// whether another live instance holds it (the PostgreSQL kind's several
// instances alone).
type seriesHead struct {
	count     int64
	last      []byte
	elsewhere bool
}

// headReader is a receipt space that reads a series' head by its own read:
// on the PostgreSQL kind one read-only transaction at REPEATABLE READ, on
// the filesystem kind the entries' files.
type headReader interface {
	seriesHead(series string) (seriesHead, error)
}

// signerRefusalRouteOf is the signer's refusal-line routes (ADR-0074), and
// /head where it is served: below headReadVersion the path is a route the
// gateway does not serve, which writes no line.
func (g *gatewayService) signerRefusalRouteOf(r *http.Request) (string, bool) {
	if g.headRead && r.URL.Path == headRoute {
		return headRoute, true
	}
	return signerRefusalRoute(r)
}

// headNamespaceServed is whether some source in force that /acquire reads
// from is fixed to scope ("" for none): a namespace none serves is one no
// caller can acquire into, and its sessions are answered no such session.
func headNamespaceServed(sources map[string]sourceSpec, scope string) bool {
	for name, spec := range sources {
		if spec.scope == scope && !strings.HasSuffix(name, "/write") {
			return true
		}
	}
	return false
}

// sessionHead is /head's answer for label in the namespace of the scope the
// request names, or of none where it names none, and nowhere else. A
// namespace the caller does not reach, one no source in force serves, and a
// label not there are answered no such session; the first two with nothing
// read. A label there is held to the Gateway-Session header's session
// (named), where the header names one. Then the registry is read, and the
// series' head from the store, in that order: a seal is appended after the
// session's last receipt, so a session found sealed is never answered short
// of its final count.
func (g *gatewayService) sessionHead(label, named string, asked requestedScope, reach scopeReach, sources map[string]sourceSpec) (map[string]any, error) {
	noSuch := badRequest{fmt.Errorf("no such session: %s", label)}
	scope := ""
	if asked.named {
		scope = asked.value
	}
	if (asked.named && scope == "") || !reach.holds(scope) || !headNamespaceServed(sources, scope) || g.labels == nil {
		return nil, noSuch
	}
	// once the database was found gone back no head is answered, as no call
	// is admitted and no seal made (#740): the store may hold fewer receipts
	// than one its caller holds. It comes after the namespace, which reads
	// nothing, so a caller outside it is answered no such session whatever
	// the instance's state, and before the label, so it says the same of
	// every label in the namespace
	g.mu.Lock()
	refused := g.kindWentBackRefusal()
	g.mu.Unlock()
	if refused != nil {
		return nil, refused
	}
	id, err := g.labels.labelSession(scope, label)
	if err != nil {
		return nil, storeRefusal(err, fmt.Sprintf(refusalLabelUnread, label))
	}
	if id == "" {
		return nil, noSuch
	}
	if err := sessionHeaderHeld(named, id); err != nil {
		return nil, ofSession(badRequest{err})
	}
	st, err := g.storeFor(scope)
	if err != nil {
		return nil, noSuch
	}
	sealed, err := g.headSealed(id)
	if err != nil {
		return nil, err
	}
	receipts := st.receipts
	if x, onKind := receipts.(pgIndexed); onKind && g.admissionWait > 0 {
		// the read waits for a pooled connection as an admission's reads
		// do (admission_wait.go), and no longer
		receipts = pgIndexed{x.k.waitingAtMost(g.admissionWait)}
	}
	head, err := readSeriesHead(receipts, id)
	if waited := connectionWaitRefusal(err); waited != nil {
		return nil, waited
	}
	if err != nil {
		return nil, storeRefusal(err, fmt.Sprintf(refusalHeadUnread, label))
	}
	out := map[string]any{"count": head.count, "headSignature": nil, "state": headOpen}
	if head.count > 0 {
		signature, ofScope, err := headOfSession(head.last, id, scope, head.count-1)
		if err != nil {
			return nil, fmt.Errorf(refusalHeadUnread, label)
		}
		if !ofScope {
			// a receipt of another scope is never answered for this one
			return nil, noSuch
		}
		out["headSignature"] = signature
	}
	switch {
	case sealed:
		out["state"] = headSealed
	case head.elsewhere:
		out["state"] = headHeldElsewhere
	}
	return out, nil
}

// headSealed is whether the session is sealed: by this process's map where
// it holds the session and has sealed it, and otherwise by the registry, read
// as /acquire reads it for a session it does not hold, its wait for a pooled
// connection bounded as an admission's is.
func (g *gatewayService) headSealed(id string) (bool, error) {
	g.mu.Lock()
	state, held := g.sessions[id]
	sealedHere := held && state.sealed
	g.mu.Unlock()
	if sealedHere {
		return true, nil
	}
	sealed, err := g.registrySealsIn(g.admissionLog(), id)
	if waited := connectionWaitRefusal(err); waited != nil {
		return false, waited
	}
	if err != nil {
		return false, storeRefusal(err, registryRefusal(err))
	}
	return sealed, nil
}

// headOfSession reads the last receipt of the session id: its signature,
// and whether its scope is scope. It is held to be the session's receipt at
// index: one that is not -- another session's, another index's, one that
// does not read -- is an error, never a head.
func headOfSession(data []byte, id, scope string, index int64) (string, bool, error) {
	v, err := parseJSON(data)
	if err != nil {
		return "", false, err
	}
	obj, isObject := v.(*vObject)
	if !isObject {
		return "", false, errors.New("store: a receipt is not an object")
	}
	session, ok := memberString(obj, "sessionId")
	if !ok || session != id {
		return "", false, errors.New("store: the last receipt is not the session's")
	}
	if at, _ := obj.get("callIndex"); at != vInt(index) {
		return "", false, errors.New("store: the last receipt is not at the session's count")
	}
	signature, ok := memberString(obj, "signature")
	if !ok || signature == "" {
		return "", false, errors.New("store: the last receipt carries no signature")
	}
	of, ok := receiptScope(data)
	if !ok {
		return "", false, errors.New("store: the last receipt's scope does not read")
	}
	return signature, of == scope, nil
}

// readSeriesHead is the head of series in space: by the space's own read
// where it has one (headReader), and otherwise by its getEntry alone.
func readSeriesHead(space indexedSpace, series string) (seriesHead, error) {
	if r, ok := space.(headReader); ok {
		return r.seriesHead(series)
	}
	var last []byte
	count, err := searchCount(func(index int64) (bool, error) {
		_, err := space.getEntry(series, strconv.FormatInt(index, 10))
		switch {
		case err == nil:
			return true, nil
		case faultOf(err) == faultAbsent:
			return false, nil
		}
		return false, err
	})
	if err != nil || count == 0 {
		return seriesHead{count: count}, err
	}
	if last, err = space.getEntry(series, strconv.FormatInt(count-1, 10)); err != nil {
		return seriesHead{}, err
	}
	return seriesHead{count: count, last: last}, nil
}

// searchCount is the count of a series whose entries are named 0 to
// count - 1 with none missing, as a chained write keeps them (entryFollows):
// held(i) is whether the entry at i is there. It asks for at most about
// twice the logarithm of the count, doubling to the first index not there
// and halving between it and the last that is, and never for the series
// whole.
func searchCount(held func(int64) (bool, error)) (int64, error) {
	there, err := held(0)
	if err != nil || !there {
		return 0, err
	}
	// held(lo) and !held(hi), once hi is found
	lo, hi := int64(0), int64(1)
	for {
		there, err := held(hi)
		if err != nil {
			return 0, err
		}
		if !there {
			break
		}
		if hi >= headSearchBound {
			return 0, errors.New("store: a series holds more entries than a head is read of")
		}
		lo, hi = hi, hi*2
	}
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		there, err := held(mid)
		if err != nil {
			return 0, err
		}
		if there {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo + 1, nil
}

// seriesHead reads the series' entries' files: each probe a name's own
// Lstat, then the last entry's file as getEntry reads it (readOwnFile). The
// filesystem kind is served by one process at a time, which holds the
// store's lock, so no other instance holds a series here.
func (x fsIndexed) seriesHead(series string) (seriesHead, error) {
	if !validListedSeries(series) {
		return seriesHead{}, storeFailure(faultRefused, "series-head", fmt.Errorf("store: %q is not a series' name", series))
	}
	dir, err := x.seriesDir(series)
	if err != nil {
		return seriesHead{}, err
	}
	count, err := searchCount(func(index int64) (bool, error) {
		_, err := os.Lstat(filepath.Join(dir, strconv.FormatInt(index, 10)+".json"))
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, fs.ErrNotExist):
			return false, nil
		}
		return false, storeFailure(faultUnreadable, "series-head", err)
	})
	if err != nil || count == 0 {
		return seriesHead{count: count}, err
	}
	last, err := x.getEntry(series, strconv.FormatInt(count-1, 10))
	if err != nil {
		return seriesHead{}, err
	}
	return seriesHead{count: count, last: last}, nil
}

// pgEntryThere probes one entry by the entries' primary key (series, name),
// in the view's scope.
const pgEntryThere = `SELECT 1 FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`

// seriesHead reads the series' head in one read-only transaction at
// REPEATABLE READ, so the count, the last entry and the holding are one
// state the database was in: each probe a lookup of the entries' primary
// key (pgProbeByKey), then the last entry's bytes, and, where instances
// serve the database beside one another, the series' holder as
// pgSeriesHolder reads it. Nothing is written, no series is claimed and no
// turn taken: the transaction cannot write. It ends within
// storage.operationSeconds, as every transaction of the kind does.
func (x pgIndexed) seriesHead(series string) (seriesHead, error) {
	if !validListedSeries(series) {
		return seriesHead{}, pgRefused("series-head", "not a series' name")
	}
	var head seriesHead
	err := x.k.transact(pgReadSnapshot, func(tx pgTx) error {
		head = seriesHead{}
		if err := pgProbeByKey(tx); err != nil {
			return err
		}
		count, err := searchCount(func(index int64) (bool, error) {
			rows, err := tx.exec(pgEntryThere, x.k.row, series, strconv.FormatInt(index, 10))
			if err != nil {
				return false, err
			}
			return len(rows.rows) == 1, nil
		})
		if err != nil {
			return err
		}
		if count > 0 {
			rows, err := tx.exec(`SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`,
				x.k.row, series, strconv.FormatInt(count-1, 10))
			if err != nil {
				return err
			}
			if len(rows.rows) != 1 {
				return errors.New("store: a series' last entry did not read")
			}
			head.count, head.last = count, rows.rows[0][0]
		}
		if x.k.claimsSeries() {
			h, err := pgReadSeriesHolding(tx, x.k.row, series)
			if err != nil {
				return err
			}
			head.elsewhere = h != nil && h.live && h.holder != x.k.fence
		}
		return nil
	})
	if err != nil {
		return seriesHead{}, pgFailure("series-head", false, err)
	}
	return head, nil
}
