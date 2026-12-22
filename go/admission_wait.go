package main

// A bounded wait for a pooled connection before a request has run anything
// (storage.connectionWaitSeconds, engine version 68; gateway #772). On the
// PostgreSQL kind a request's transaction waits for a free connection of the
// pool until the operation's deadline (storage.operationSeconds). With the
// member, the store steps of a request that come before its source runs and
// before anything of its own is written wait at most the member's seconds,
// and a wait that passes it is answered 503 store_unavailable with
// Retry-After, a sentence of its own, and nothing run or written:
//
//   - /acquire: its registry read for a session this instance does not hold
//     (sealedElsewhereWaiting), and its admission's read of the session's
//     series, or, with instances "several", the claim of it, a write
//     transaction whose wait comes before anything is written
//     (admitTargetWaiting, leftInStoreWaiting); not the take-up of a
//     handed-over session, which writes, and not the same steps again after
//     a label's record found another request's id;
//   - /seal: its registry read for a session this instance does not hold.
//
// Every other wait keeps the operation's deadline: the receipt step's
// transactions above all, so a receipt is never left between its payload
// and its entry, and the seal's own writes, a label's record, a delegation's
// count and every step after the source. A label's lookup before the
// admission is not bounded either.
//
// The registry read is the engine's reading kept from one question to the
// next (registryReading), which questions asked together share. A read
// refused at this bound is never shared: every other question waiting with
// it -- one that keeps the operation's deadline, such as /verify's and
// /act's reached keys or the read after a minted label's record, above all
// -- reads again with its own wait, so no request is refused at the bound
// that did not ask with it. The other way is bounded too: a bounded request
// that finds another's read of the registry in progress, or other questions
// waiting for the reading, waits for the reading at most to its bound, and
// is refused as above where it has not taken the reading by then. The bound
// is one deadline for the question, that many seconds from its asking: its
// wait for the reading and its own read's waits for a connection all end
// there (registryReading.ask), and a refusal at the reading counts among
// connectionWaitRefusals.

import (
	"errors"
	"fmt"
	"time"
)

// errConnectionWaitPassed is a transaction of a view waitingAtMost made
// whose wait for a pooled connection passed its bound: a transport failure
// (storeFaulted), so a route that does not name it still answers
// store_unavailable, under its own sentence.
var errConnectionWaitPassed = &pgTransportError{"no connection to the database came free within storage.connectionWaitSeconds"}

// connectionWaitSentence is the sentence of the 503 store_unavailable of a
// request refused at storage.connectionWaitSeconds.
const connectionWaitSentence = "store: no connection to the database came free within storage.connectionWaitSeconds; nothing was run or written for this request; send it again after Retry-After"

// connectionWaitRefusal is the answer of a store step that failed with
// errConnectionWaitPassed, and nil for any other outcome.
func connectionWaitRefusal(err error) error {
	if errors.Is(err, errConnectionWaitPassed) {
		return storeUnavailable{errors.New(connectionWaitSentence)}
	}
	return nil
}

// waitingAtMost is the view whose transactions wait at most d for a pooled
// connection, failing with errConnectionWaitPassed past it. It is the view
// in every other way, and so is every view made of it.
func (k *pgKind) waitingAtMost(d time.Duration) *pgKind {
	view := *k
	view.connectionWait = d
	return &view
}

// waitingUntil is the view whose transactions wait for a pooled connection
// until by and no later, failing with errConnectionWaitPassed past it: a
// bounded registry question's, whose wait for the registry's reading
// counts against the same bound (kindRegistryReadIn). It is the view in
// every other way, and so is every view made of it.
func (k *pgKind) waitingUntil(by time.Time) *pgKind {
	view := *k
	view.connectionBy = by
	return &view
}

// admissionLog is the registry's log, read through a view waitingAtMost
// storage.connectionWaitSeconds where it is set on the PostgreSQL kind.
func (g *gatewayService) admissionLog() appendLog {
	if l, onKind := g.registry.log.(pgLog); onKind && g.admissionWait > 0 {
		l.k = l.k.waitingAtMost(g.admissionWait)
		return l
	}
	return g.registry.log
}

// admissionClaimer and admissionKeeper are the claimer and the keeper, as
// views waitingAtMost storage.connectionWaitSeconds where it is set.
func (g *gatewayService) admissionClaimer() seriesClaimer {
	if k, onKind := g.claimer.(*pgKind); onKind && g.admissionWait > 0 {
		return k.waitingAtMost(g.admissionWait)
	}
	return g.claimer
}

func (g *gatewayService) admissionKeeper() scopeKeeper {
	if k, onKind := g.keeper.(*pgKind); onKind && g.admissionWait > 0 {
		return k.waitingAtMost(g.admissionWait)
	}
	return g.keeper
}

// timedLog, timedClaimer, timedKeeper and timedLabels are the handle whose
// transactions on the PostgreSQL kind add to t's reads before the source
// (admissionTimedBy, #774): the handle itself on another kind or where t is
// nil. Each is the handle in every other way, its bounded wait included.
func timedLog(log appendLog, t *acquisitionTimes) appendLog {
	if l, onKind := log.(pgLog); onKind && t != nil {
		l.k = l.k.admissionTimedBy(t)
		return l
	}
	return log
}

func timedClaimer(c seriesClaimer, t *acquisitionTimes) seriesClaimer {
	if k, onKind := c.(*pgKind); onKind && t != nil {
		return k.admissionTimedBy(t)
	}
	return c
}

func timedKeeper(keeper scopeKeeper, t *acquisitionTimes) scopeKeeper {
	if k, onKind := keeper.(*pgKind); onKind && t != nil {
		return k.admissionTimedBy(t)
	}
	return keeper
}

func timedLabels(labels labelKeeper, t *acquisitionTimes) labelKeeper {
	if l, onKind := labels.(pgLabels); onKind && t != nil {
		return pgLabels{l.k.admissionTimedBy(t)}
	}
	return labels
}

// poolCeilingLineVersion is the version from which the start writes the
// pool's line (poolCeilingStartLine): a start of an earlier version writes
// to stderr exactly what it wrote before (gateway #772).
const poolCeilingLineVersion = shortWindowVersion

// requestCeiling is how many requests the limits let be in flight at once
// on this instance, and whether any number does: the total cap where one
// is set and it is the lower, else the gateway-wide cap of those not yet
// tied to a scope plus each served scope's inFlight, its whole value under
// limits.shared too, since one live instance holds it all. A served scope
// with no inFlight, or no limits, bounds nothing but the total.
func requestCeiling(c *limitsConfig, sources map[string]sourceSpec) (ceiling int, bounded, byTotal bool) {
	if c == nil {
		return 0, false, false
	}
	keys := limitScopeKeys(sources)
	entries := c.entries(keys)
	ceiling, bounded = c.beforeScope, true
	for key := range keys {
		e, limited := entries[key]
		if !limited || e.scope.inFlight == 0 {
			bounded = false
			break
		}
		ceiling += e.scope.inFlight
	}
	if c.total > 0 && (!bounded || c.total <= ceiling) {
		return c.total, true, true
	}
	return ceiling, bounded, false
}

// poolCeilingStartLine is the start's line, on the PostgreSQL kind and from
// engine version 68, where the requests the limits let be in flight at
// once, or no limit, are more than the pool's connections (gateway #772):
// each such request may hold one connection at a time, beside the
// gateway's own work, and one that finds none free waits. It refuses
// nothing. "" where the ceiling is at or under the pool, on the filesystem
// kind, and below version 68.
func poolCeilingStartLine(version string, storage *storageSpec, c *limitsConfig, sources map[string]sourceSpec) string {
	if storage == nil || !versionAtLeast(version, poolCeilingLineVersion) {
		return ""
	}
	wait := "storage.operationSeconds"
	if storage.connectionWait > 0 {
		wait = "storage.connectionWaitSeconds before it has run anything, and storage.operationSeconds after"
	}
	ceiling, bounded, byTotal := requestCeiling(c, sources)
	switch {
	case bounded && ceiling <= storage.connections:
		return ""
	case !bounded && c == nil:
		return fmt.Sprintf("store: no request limit bounds the requests in flight (limits), and the pool has %d connections (storage.connections): a request that finds none free waits for one up to %s", storage.connections, wait)
	case !bounded:
		return fmt.Sprintf("store: a served scope with no inFlight leaves the requests in flight unbounded (limits), and the pool has %d connections (storage.connections): a request that finds none free waits for one up to %s", storage.connections, wait)
	case byTotal:
		return fmt.Sprintf("store: the request limits let up to %d requests be in flight at once (limits.total), more than the pool's %d connections (storage.connections): a request that finds none free waits for one up to %s", ceiling, storage.connections, wait)
	}
	return fmt.Sprintf("store: the request limits let up to %d requests be in flight at once (limits.beforeScope %d and the served scopes' inFlight %d), more than the pool's %d connections (storage.connections): a request that finds none free waits for one up to %s", ceiling, c.beforeScope, ceiling-c.beforeScope, storage.connections, wait)
}
