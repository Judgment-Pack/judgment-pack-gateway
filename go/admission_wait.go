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

import (
	"errors"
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
