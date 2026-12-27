package main

// The routes' side of the request limits (ADR-0057, decisions 2 and 3, as
// the maintainer ruled them; gateway #507): one middleware takes a
// gateway-wide slot when a request arrives and releases what the request
// holds when its handler returns, however it ends. A route gives the slot
// back once the request's token is read (leaveBefore), so no request holds
// it across its body or its run, and charges the request to the scopes it
// reaches at the first step that knows them.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// listenerReadHeaderTimeout and listenerReadTimeout bound how long a
// request's headers, and the whole request with its body, may take to
// arrive on every listener (listenerServer). A request takes a gateway-wide
// slot only once its headers are read, and gives it back once its token is
// read, so a client that sends slowly holds no slot: its headers are cut at
// the first bound, its body at the second.
const (
	listenerReadHeaderTimeout = 10 * time.Second
	listenerReadTimeout       = 30 * time.Second
)

// limitExempt are the routes the gateway-wide cap does not hold: the public
// key and its history, which a verifier fetches with no token, so verifiers
// still answer while the cap is full. /registry is held: it serves the whole
// registry log to anyone.
var limitExempt = map[string]bool{"/publickey": true, keyHistoryRoute: true}

type limitPassKey struct{}

// limitedHandler is next under the gateway-wide cap; next itself where no
// limits are configured, so a gateway without them serves as it did.
func (g *gatewayService) limitedHandler(next http.Handler) http.Handler {
	return g.capHandler(next, true)
}

// capHandler is next under the gateway-wide cap, with the routes the cap
// passes by their path (limitExempt, the admission route) passed where
// byPath is true: the main listener's. mcp.signer.listen serves none of
// them, and holds every request to the cap (ADR-0075 §2).
func (g *gatewayService) capHandler(next http.Handler, byPath bool) http.Handler {
	if g.limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the admission route is exempt as /publickey is, and only where a
		// ring serves it: without one it is a 404 like any unknown path
		if byPath && (limitExempt[r.URL.Path] || (strings.HasPrefix(r.URL.Path, admissionRoute) && g.store != nil && g.store.receiptKeys != nil)) {
			next.ServeHTTP(w, r)
			return
		}
		pass, refused := g.limiter.enter()
		defer pass.release()
		if refused != nil {
			writeLimitRefusal(w, refused, "")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), limitPassKey{}, pass))
		if g.refusals == nil {
			next.ServeHTTP(w, r)
			return
		}
		// the answer is flushed before its refusal is handed off, and the
		// hand-off is made before the pass releases the scope's slots
		answer := &refusalAnswer{ResponseWriter: w, j: g.refusals, pass: pass, route: r.URL.Path}
		defer answer.finish()
		next.ServeHTTP(answer, r)
	})
}

// limitPassOf is the request's pass, or the zero pass, which holds nothing,
// where no limits are configured.
func limitPassOf(r *http.Request) *limitPass {
	if p, ok := r.Context().Value(limitPassKey{}).(*limitPass); ok {
		return p
	}
	return &limitPass{}
}

// noteUnauthenticated counts a 401 on the request's limiter, if any.
func (p *limitPass) noteUnauthenticated() { p.l.noteUnauthenticated() }

// writeLimitRefusal is the 429 of a limiter refusal: Retry-After from the
// refusing state alone, and the fixed body, with refusedAt on /act. Nothing
// else is written on its path: no receipt, no journal entry; from
// refusalLogVersion its line is written after it (ADR-0074). The answer
// has its own write deadline (#620): a refusal never reaches a handler that
// sets one, and boundOpenWrites clears the deadline of every route that is
// not open, so a client that never read it would otherwise hold the
// connection. The next request on the connection sets its own deadline.
func writeLimitRefusal(w http.ResponseWriter, refused *limitRefusal, refusedAt string) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(limitRefusalWriteTimeout))
	noteRefusalCode(w, codeLimitReached)
	body := refused.body()
	if refusedAt != "" {
		body["refusedAt"] = refusedAt
	}
	payload, _ := json.Marshal(body)
	refused.setRetryAfter(w.Header())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write(payload)
}

// errLimitUncounted is the answer to a request the limiter could not
// count: refused, never served uncounted.
const errLimitUncounted = "limit: the request could not be counted"

// limitRefusalWriteTimeout bounds the write of a limiter's 429, a small
// fixed answer.
const limitRefusalWriteTimeout = 5 * time.Second

// writeLimitFailure answers a charge's error: the 429 of a refusal, or 500
// for a request that could not be counted, its code limit_uncounted where
// coded (refusalLogVersion, ADR-0074 §7).
func writeLimitFailure(w http.ResponseWriter, err error, refusedAt string, coded bool) {
	var refused *limitRefusal
	if errors.As(err, &refused) {
		writeLimitRefusal(w, refused, refusedAt)
		return
	}
	noteRefusalCode(w, codeLimitUncounted)
	body := map[string]any{"error": errLimitUncounted}
	if refusedAt != "" {
		body["refusedAt"] = refusedAt
	}
	if coded {
		body["code"] = codeLimitUncounted
	}
	payload, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write(payload)
}

// The namespaces of a caller key (ADR-0057's amendment of 2026-12-27,
// gateway #619): the first part says whose names the issuer and subject
// are, never the kind of request.
const (
	// limitCallerToken is a principal of the configured issuer, by its
	// token's iss and sub, sent as itself or as a reservation sender
	limitCallerToken = "token"
	// limitCallerActor is a delegated request's actor, by its issuing
	// host's flat token and its leaf's agent, which the host names
	limitCallerActor = "actor"
)

// limitCallerOfRequest is the key of the identity the request is
// authenticated as, one for each identity whichever step charges it; nil
// with no identity. A request made with a token is keyed by that token's
// issuer and subject, whether it is sent as itself or as a reservation
// sender (SPEC.md §11.8), whose caller carries the reservation's sub
// beside the sender's own token: one share, not two. A delegated request's
// actor is keyed by itself, in a namespace of its own, so it neither spends
// its subject's share nor shares one with a token principal of the same two
// strings.
func limitCallerOfRequest(who *caller) *limitCallerKey {
	if who == nil {
		return nil
	}
	kind, issuer, subject := limitCallerToken, who.issuer, who.subject
	if d := who.delegated; d != nil {
		// a reservation sender's issuer and subject are its own token's
		// (senderOf); an actor's are its host's and its agent's
		issuer, subject = d.issuer, d.subject
		if d.kind == "actor" {
			kind = limitCallerActor
		}
	}
	k := limitCallerKeyOf(kind, issuer, subject)
	return &k
}

// oneScopeOf is the scope key of a caller whose reach takes one scope
// alone -- exactly one scope identifier, or the sources of none and nothing
// else -- and false for one that takes several, or every source.
func (g *gatewayService) oneScopeOf(who *caller) (string, bool) {
	reach := g.reachOf(who)
	switch {
	case reach.every:
		return "", false
	case reach.none && len(reach.ids) == 0:
		return unscopedMarker, true
	case !reach.none && len(reach.ids) == 1:
		for id := range reach.ids {
			return id, true
		}
	}
	return "", false
}

// reachedScopeKeys are the scope keys of every source a reach takes.
func (g *gatewayService) reachedScopeKeys(reach scopeReach) []string {
	var keys []string
	for key := range limitScopeKeys(reachedSources(g.sourcesNow(), reach)) {
		keys = append(keys, key)
	}
	return keys
}

// chargeRequest charges the request to the scope keys given, all or
// nothing, as the caller it is authenticated as.
func chargeRequest(r *http.Request, who *caller, keys ...string) error {
	p := limitPassOf(r)
	err := p.charge(limitCallerOfRequest(who), keys...)
	if err == nil {
		p.who = who
	}
	return err
}

// actScopeCharge is /act's step 8a for a caller of several scopes: the
// request is charged to the scope its write touches, the one step 8 held,
// or "unscoped" for a request that names none. It refuses nothing but by
// the limit itself, so turning the limits on never changes who may write:
// the caller's reach is held by the ladder's own steps -- step 2
// (writeReachRefusal) before the body, step 8 (actScope) for the scope
// named, and step 10 (actPlatformScope) for the platform -- whether limits
// are configured or not.
func (g *gatewayService) actScopeCharge(r *http.Request) func(requestedScope, *caller) error {
	return func(asked requestedScope, who *caller) error {
		return chargeRequest(r, who, limitScopeKey(asked.value))
	}
}

// heldSessionScope is the scope of a session this process holds, read
// under the gateway's lock and nothing else.
func (g *gatewayService) heldSessionScope(id string) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.sessions[id]
	if state == nil {
		return "", false
	}
	return state.scope, true
}
