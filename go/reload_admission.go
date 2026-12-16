package main

import (
	"maps"
	"net/http"
)

// A nonzero-sized identity shared by all sources of one scope until a
// removal or a change of destination. Keeping the pointer in a live session
// also fences A -> B -> A without retaining a history of removed tenants.
type scopeTarget struct{ marker byte }

// Called at startup or on a private map before publication under g.mu.
// Old requests retain the old proof even when their receipts finish later.
func (g *gatewayService) assignReloadAdmission(next, current map[string]sourceSpec, digest string) {
	r := g.reread
	if r == nil || !versionAtLeast(r.version, httpReloadVersion) {
		return
	}
	changed := reloadChangedScopes(current, next)
	targets := map[string]*scopeTarget{}
	for _, old := range current {
		if !changed[old.scope] {
			targets[old.scope] = old.target
		}
	}
	r.admission = newConfigAdmission(digest)
	for name, s := range next {
		if s.scope != "" && targets[s.scope] == nil {
			targets[s.scope] = new(scopeTarget)
		}
		s.target = targets[s.scope]
		s.admission = r.admission
		next[name] = s
	}
}

// Signing-only changes use the existing rotation path. Publish a fresh
// request snapshot without mutating the maps of calls already in progress.
func (g *gatewayService) refreshSigningAdmission(digest string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.reread
	set := servedSet{sources: g.sources, scoped: g.scoped, limits: g.limits}
	if old := g.served.Load(); old != nil {
		set = *old
	}
	next := maps.Clone(set.sources)
	g.assignReloadAdmission(next, set.sources, digest)
	set.sources = next
	g.served.Store(&set)
	old := r.flights.Swap(g.flightsWithGrants(&set, r.flights.Load()))
	old.retire()
}

// Scope grants and sources must come from the same publication. The source
// set can outlive a swap while a request is still authenticating or reading
// its body. Snapshot immutable maps only, never the mutable credential store.
type admissionGrants struct {
	callers callerScopes
	hosts   map[string]*delegationHost
}

func (g *gatewayService) flightsWithGrants(set *servedSet, prev *rereadFlights) *rereadFlights {
	f := newRereadFlights(set, prev)
	if g.reread.admission == nil {
		return f
	}
	a := &admissionGrants{}
	if g.identity != nil {
		a.callers = g.identity.callerSet()
	}
	if g.delegation != nil {
		a.hosts = map[string]*delegationHost{}
		for name, h := range g.delegation.hosts {
			host := &delegationHost{}
			host.scopeIDs = h.scopeIDSet()
			a.hosts[name] = host
		}
	}
	f.grants = a
	return f
}

func admittedGrants(r *http.Request) *admissionGrants {
	a, _ := r.Context().Value(admittedSetKey{}).(admittedSet)
	return a.grants
}

func (who *caller) admittedCallers(id *identityConfig) callerScopes {
	if who != nil && who.grants != nil {
		return who.grants.callers
	}
	return id.callerSet()
}

// Only the host scope lists are used by the request's binding check.
func (who *caller) admittedDelegation(d *delegationService) *delegationService {
	if who != nil && who.grants != nil {
		return &delegationService{hosts: who.grants.hosts}
	}
	return d
}
