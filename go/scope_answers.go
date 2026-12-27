package main

// A caller granted a scope identifier is told a scope its source does not
// serve from one removed from it, and a held session of a removed scope is
// sealed only within a grace after the removal (engine version 60,
// ADR-0078). Every other caller is answered as before.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// scopeAnswersVersion is the engine configuration version from which a
// granted caller's scope answers are told apart and
// removedScopeSealGraceSeconds is read (ADR-0078).
const scopeAnswersVersion = "60"

// maxRemovedScopeSealGrace bounds removedScopeSealGraceSeconds: an hour.
const maxRemovedScopeSealGrace = 3600

// removedScopeSealKind is the operator journal's body of a seal made
// within the grace after its scope's removal (ADR-0078 §4).
const removedScopeSealKind = "removed-scope-seal"

// The answers a granted caller is given in place of scopeRefusal, and the
// /seal answer to it outside the grace. None quotes a scope identifier.
const (
	scopeUnknownAnswer     = "scope: the source does not serve the request's scope"
	scopeRevokedAnswer     = "scope: the request's scope was removed from the source"
	sealScopeRevokedAnswer = "scope: the session's scope was removed from the configuration, and no seal grace after the removal holds for this session"
	// scopeStoreRevokedAnswer is ADR-0078's scope_revoked with its own
	// sentence, once a write found the request's scope removed from the
	// store (ADR-0095 §6, decided point 5): to an /acquire, and to a /seal of
	// a session of the scope.
	scopeStoreRevokedAnswer = "scope: the request's scope was removed from the store"
)

// scopeStoreRemovedSaid is said once on stderr for each scope a write found
// removed from the store (ADR-0095 §6). It quotes no identifier.
const scopeStoreRemovedSaid = "store: the scope identifier was removed from the store while this instance served it; it is no longer served here until a restart, and a restart refuses it while it is marked removed"

// parseRemovedScopeSealGrace is removedScopeSealGraceSeconds: an integer
// from 0 to 3600, 0 where absent, read from scopeAnswersVersion and refused
// by name below it.
func parseRemovedScopeSealGrace(obj *vObject, version string) (int, error) {
	v, present := obj.get("removedScopeSealGraceSeconds")
	if !versionAtLeast(version, scopeAnswersVersion) {
		if present {
			return 0, fmt.Errorf("engine configuration: removedScopeSealGraceSeconds is a version-%s member; engineVersion %s has no removedScopeSealGraceSeconds", scopeAnswersVersion, version)
		}
		return 0, nil
	}
	if !present {
		return 0, nil
	}
	n, ok := v.(vInt)
	if !ok || n < 0 || n > maxRemovedScopeSealGrace {
		return 0, fmt.Errorf("engine configuration: removedScopeSealGraceSeconds is an integer number of seconds from 0 to %d", maxRemovedScopeSealGrace)
	}
	return int(n), nil
}

// sourceScope is a source as a request names it, and a scope identifier.
type sourceScope struct{ source, scope string }

// scopeRemovals is what this instance's own re-reads have removed since it
// started, in memory alone: each source a request names with the scope it
// served, and each scope identifier no source serves any longer, at the
// time of the swap that removed it. A source or scope served again is
// dropped from it. Nothing of it survives a restart, and no other instance
// reads it (ADR-0078 §3).
//
// store is each scope identifier a write of this instance found removed
// from the store (faultScopeRemoved), at the time it found it, and dropped
// each session of such a scope this instance held, with its scope. A re-read
// changes neither: the scope is served here no more until a restart
// (ADR-0095 §6).
type scopeRemovals struct {
	mu      sync.Mutex
	sources map[sourceScope]time.Time
	scopes  map[string]time.Time
	store   map[string]time.Time
	dropped map[string]string
}

// recordStore records scope as removed from the store at at, and is whether
// it was not recorded so before.
func (r *scopeRemovals) recordStore(scope string, at time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, there := r.store[scope]; there {
		return false
	}
	if r.store == nil {
		r.store = map[string]time.Time{}
	}
	r.store[scope] = at
	return true
}

// removedFromStore is whether a write found scope removed from the store.
func (r *scopeRemovals) removedFromStore(scope string) bool {
	if scope == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, removed := r.store[scope]
	return removed
}

// dropSession records the session id, of scope, as dropped.
func (r *scopeRemovals) dropSession(id, scope string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dropped == nil {
		r.dropped = map[string]string{}
	}
	r.dropped[id] = scope
}

// droppedSession is the scope of the session id where it was dropped.
func (r *scopeRemovals) droppedSession(id string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	scope, dropped := r.dropped[id]
	return scope, dropped
}

// scopeRemovedFromStore is what the instance does at the first write of a
// scope that found it removed from the store (ADR-0095 §6; the kind calls
// it, pgKind.onScopeRemoved, which has taken the scope out of the
// identifiers it writes): it records the removal, says so once, and drops
// every session of the scope it holds. It may be called with g.mu held, by
// a write made under it, so the sessions are dropped once the lock is free.
func (g *gatewayService) scopeRemovedFromStore(scope string) {
	if !g.removals.recordStore(scope, time.Now()) {
		return
	}
	if g.reports != nil {
		g.reports.controlf("%s", scopeStoreRemovedSaid)
	}
	go g.dropStoreRemovedSessions(scope)
}

// dropStoreRemovedSessions drops, under g.mu, every session of scope this
// instance holds with no call in flight, remembering each, so a /seal of
// one is answered as the scope's removal (storeRemovedRefusal). A session
// with a call in flight is dropped by that call's release, once its last
// call ends (dropIfStoreRemoved): the call's release finishes its admission
// at the gate, which a session not held would skip, so a closure waiting
// for it would wait out its bound.
func (g *gatewayService) dropStoreRemovedSessions(scope string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, state := range g.sessions {
		if state.scope == scope {
			g.dropIfStoreRemoved(id, state)
		}
	}
	g.tearDownOnceDroppedLocked(scope)
	if g.afterStoreRemovedDropped != nil {
		g.afterStoreRemovedDropped(scope)
	}
}

// tearDownOnceDroppedLocked starts, under g.mu, the teardown of scope, a
// scope a write found removed from the store, once no session of it is
// held here: every call admitted into one before the removal was found has
// then ended (ADR-0095 §6), as a re-read's removal waits for the calls
// admitted before its swap (ADR-0064 §6). Each later drop of a session of
// it runs the teardown again, so a call that passed the scope's check just
// before the removal was found, and fetched a token, leaves none.
func (g *gatewayService) tearDownOnceDroppedLocked(scope string) {
	for _, state := range g.sessions {
		if state.scope == scope {
			return
		}
	}
	go g.tearDownStoreRemoved(scope)
}

// tearDownStoreRemoved is the teardown of scope, a scope a write found
// removed from the store (ADR-0095 §6): its limiter scope, its shared
// refill, its refusal journal and every cached token of its sources, as a
// re-read's teardown removes them (ADR-0064 §6). The refusal journal leaves
// the writer's walk with nothing more written, not its queue and not its
// tally: the removal took its key, so nothing of it can be written. The
// scope's sources stay in the set served, answered as the scope's removal
// (acquireNamed); each step is the same run again.
func (g *gatewayService) tearDownStoreRemoved(scope string) {
	key := limitScopeKey(scope)
	if g.limiter != nil {
		if s := g.limiter.scopeOf(key); s != nil {
			g.limiter.swapScopes(nil, []string{key})
			if s.shared != nil && g.limiter.shared != nil {
				g.limiter.shared.swapScopes(nil, []*sharedScope{s.shared})
			}
			if s.journal != nil && g.refusals != nil {
				g.refusals.discard(s.journal)
			}
		}
	}
	sources := g.sources
	if set := g.served.Load(); set != nil {
		sources = set.sources
	}
	ofScope := map[string]bool{}
	for name, spec := range sources {
		if spec.scope == scope {
			ofScope[name] = true
		}
	}
	if len(ofScope) > 0 {
		g.tokens.dropSources(ofScope)
	}
	if g.afterStoreRemovedTornDown != nil {
		g.afterStoreRemovedTornDown(scope)
	}
}

// dropIfStoreRemoved drops, under g.mu, the session id (state) where its
// scope was found removed from the store and no call is in flight in it,
// and says whether it did.
func (g *gatewayService) dropIfStoreRemoved(id string, state *sessionState) bool {
	if state.inFlight > 0 || !g.removals.removedFromStore(state.scope) {
		return false
	}
	g.removals.dropSession(id, state.scope)
	delete(g.sessions, id)
	return true
}

// storeRemovedRefusal is, under g.mu, the refusal of a /seal of a session of
// a scope a write found removed from the store, one dropped or one not yet
// dropped (state, where seen): to a caller granted the scope, from
// scopeAnswersVersion, scope_revoked with its own sentence; to any other, as
// for a session not held. No seal grace applies: the rows are gone. nil for
// every other session.
func (g *gatewayService) storeRemovedRefusal(sessionID string, state *sessionState, reach scopeReach) error {
	scope, dropped := g.removals.droppedSession(sessionID)
	if !dropped && state != nil && g.removals.removedFromStore(state.scope) {
		scope, dropped = state.scope, true
	}
	if !dropped {
		return nil
	}
	if g.scopeAnswers && reach.granted(scope) {
		return badRequest{errors.New(scopeStoreRevokedAnswer)}
	}
	return badRequest{fmt.Errorf("no such session: %s", sessionID)}
}

// requestName is the name a request gives for a source: a scope of a
// platform with scopes by its platform's source name. Only the part after
// the platform's "/" is cut at the scope separator: a platform name holds no
// "/" but may hold "#" (validPlatformName), so "ops#1/live" is a source of
// its own and "ops#1/live#<scope>" is one scope's of the platform "ops#1"
// (gateway #722).
func requestName(name string) string {
	platform, operation, found := strings.Cut(name, "/")
	if !found {
		return name
	}
	operation, _, _ = strings.Cut(operation, scopedSourceSep)
	return platform + "/" + operation
}

// scopeServed is whether some source of sources is fixed to scope.
func scopeServed(sources map[string]sourceSpec, scope string) bool {
	for _, spec := range sources {
		if spec.scope == scope {
			return true
		}
	}
	return false
}

// record is a swap from before to after that removed the sources named
// removed, at at.
func (r *scopeRemovals) record(before, after map[string]sourceSpec, removed map[string]bool, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sources == nil {
		r.sources, r.scopes = map[sourceScope]time.Time{}, map[string]time.Time{}
	}
	for name := range removed {
		scope := before[name].scope
		if scope == "" {
			continue
		}
		r.sources[sourceScope{requestName(name), scope}] = at
		if !scopeServed(after, scope) {
			r.scopes[scope] = at
		}
	}
	for name, spec := range after {
		if spec.scope != "" {
			delete(r.sources, sourceScope{requestName(name), spec.scope})
			delete(r.scopes, spec.scope)
		}
	}
}

// removedFrom is whether this instance removed scope from the source a
// request names.
func (r *scopeRemovals) removedFrom(source, scope string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, removed := r.sources[sourceScope{source, scope}]
	return removed
}

// scopeRemovedAt is when this instance's swap left scope served by no
// source, and whether it did.
func (r *scopeRemovals) scopeRemovedAt(scope string) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at, removed := r.scopes[scope]
	return at, removed
}

// grantedAsked is whether the request names a scope identifier its caller
// is granted, from scopeAnswersVersion: only such a caller is told a scope
// its source does not serve from one removed from it.
func (g *gatewayService) grantedAsked(asked requestedScope, who *caller) bool {
	return g.scopeAnswers && asked.named && g.reachOf(who).granted(asked.value)
}

// scopeAnswerFor is the refusal of an acquisition of source whose scope
// is not the source's: to a caller granted the scope it names, whether
// this instance removed that scope from the source (scope_revoked) or not
// (unknown_scope, never served, or not yet added); to every other caller
// the one scope refusal, byte for byte as before.
func (g *gatewayService) scopeAnswerFor(source string, asked requestedScope, who *caller) error {
	if !g.grantedAsked(asked, who) {
		return badRequest{errors.New(scopeRefusal)}
	}
	if g.removals.removedFromStore(asked.value) {
		return badRequest{errors.New(scopeStoreRevokedAnswer)}
	}
	if g.removals.removedFrom(source, asked.value) {
		return badRequest{errors.New(scopeRevokedAnswer)}
	}
	return badRequest{errors.New(scopeUnknownAnswer)}
}

// sealAfterRemoval holds a /seal of a session this process holds, under
// g.mu, from scopeAnswersVersion: a session of a scope some source in force
// serves, or of none, is sealed as before (nil, nil). One of a scope no
// source serves is sealed only where this instance removed the scope less
// than the grace ago and the session was opened before that removal; the
// answer is then the operator journal's entry the seal is recorded by.
// Otherwise a caller granted the scope is answered sealScopeRevokedAnswer,
// and any other as for a session the gateway does not hold.
func (g *gatewayService) sealAfterRemoval(sessionID string, state *sessionState, reach scopeReach) (*vObject, error) {
	if !g.scopeAnswers || state.scope == "" || scopeServed(g.sourcesNow(), state.scope) {
		return nil, nil
	}
	removedAt, removed := g.removals.scopeRemovedAt(state.scope)
	if !removed || g.sealGrace <= 0 || !state.opened.Before(removedAt) || !time.Now().Before(removedAt.Add(g.sealGrace)) {
		if reach.granted(state.scope) {
			return nil, badRequest{errors.New(sealScopeRevokedAnswer)}
		}
		return nil, badRequest{fmt.Errorf("no such session: %s", sessionID)}
	}
	body := newObject()
	body.set("kind", vString(removedScopeSealKind))
	body.set("session", vString(sessionID))
	body.set("scope", vString(state.scope))
	body.set("removedAt", vString(removedAt.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")))
	body.set("graceSeconds", vInt(int64(g.sealGrace/time.Second)))
	return body, nil
}
