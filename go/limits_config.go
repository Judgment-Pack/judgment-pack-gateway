package main

// The limits member, its start line and its posture (ADR-0057, decisions 1
// and 5; gateway #507). The limiter is limits.go; the routes that charge a
// request are limits_serve.go.

import (
	"errors"
	"fmt"
	"sort"
)

// requestLimitsVersion is the engine configuration version from which a
// configuration may carry the top-level limits member (ADR-0057).
const requestLimitsVersion = "44"

// defaultBeforeScope is the gateway-wide cap of a limits member that gives
// no beforeScope (the maintainer's ruling: 1024).
const defaultBeforeScope = 1024

// limitsConfig is the limits member: the gateway-wide cap, the default
// entry, and the entry of each scope key it names (a scope identifier, or
// unscopedMarker). Each instance counts alone, unless shared is set
// (limits.shared, engineVersion 51, ADR-0061): the instances of one
// PostgreSQL database then count the scopes' limits together.
type limitsConfig struct {
	beforeScope int
	// total is limits.total's inFlight (engine version 68), 0 where it is
	// not given: every request in flight on this instance, of every scope
	// and of none
	total     int
	byDefault *limitEntry
	scopes    map[string]limitEntry
	// shared is limits.shared; sharedGiven is whether the member is there,
	// true or false, which an engineVersion before 51 refuses by name
	shared, sharedGiven bool
}

var (
	errLimitsForm      = errors.New("engine configuration: limits is an object of beforeScope, default and scopes, with at least one of them")
	errLimitsEntryForm = errors.New("engine configuration: limits: an entry is an object of requestsPerMinute, burst, inFlight and perCaller, with at least one of them; perCaller holds the first three alone")
	errLimitsBefore    = errors.New("engine configuration: limits.beforeScope is {\"inFlight\": n}, an integer from 1 to 65536")
	errLimitsScopes    = errors.New("engine configuration: limits.scopes is an object whose keys are scope identifiers")
	errLimitsUnknown   = errors.New("engine configuration: limits.scopes: a key is a scope identifier some platform is fixed to, or \"unscoped\" where some platform is of none")
	errLimitsPerCaller = errors.New("engine configuration: limits: perCaller counts each caller, and this configuration has no identity to name one")
	errLimitsShared    = errors.New("engine configuration: limits.shared is true or false")
	errLimitsTotal     = errors.New("engine configuration: limits.total is {\"inFlight\": n}, an integer from 1 to 65536")
)

// parseLimitsConfig holds the limits member to its form. platformScopes are
// the scope keys the configuration's platforms are fixed to, and identity is
// whether it has one.
func parseLimitsConfig(v value, platformScopes map[string]bool, identity bool) (*limitsConfig, error) {
	obj, ok := v.(*vObject)
	if !ok || len(obj.names) == 0 {
		return nil, errLimitsForm
	}
	if exactlyMembers(obj, map[string]bool{"beforeScope": false, "default": false, "scopes": false, "shared": false, "total": false}, "engine configuration: limits") != nil {
		return nil, errLimitsForm
	}
	cfg := &limitsConfig{beforeScope: defaultBeforeScope, scopes: map[string]limitEntry{}}
	if shared, present := obj.get("shared"); present {
		b, isBool := shared.(vBool)
		if !isBool {
			return nil, errLimitsShared
		}
		cfg.shared, cfg.sharedGiven = bool(b), true
	}
	if before, present := obj.get("beforeScope"); present {
		b, isObject := before.(*vObject)
		if !isObject || len(b.names) != 1 || exactlyMembers(b, map[string]bool{"inFlight": true}, "") != nil {
			return nil, errLimitsBefore
		}
		n, _ := b.get("inFlight")
		in, isInt := n.(vInt)
		if !isInt || in < 1 || in > maxBeforeScope {
			return nil, errLimitsBefore
		}
		cfg.beforeScope = int(in)
	}
	if total, present := obj.get("total"); present {
		b, isObject := total.(*vObject)
		if !isObject || len(b.names) != 1 || exactlyMembers(b, map[string]bool{"inFlight": true}, "") != nil {
			return nil, errLimitsTotal
		}
		n, _ := b.get("inFlight")
		in, isInt := n.(vInt)
		if !isInt || in < 1 || in > maxTotalInFlight {
			return nil, errLimitsTotal
		}
		cfg.total = int(in)
	}
	if def, present := obj.get("default"); present {
		e, err := parseLimitEntry(def)
		if err != nil {
			return nil, err
		}
		cfg.byDefault = &e
	}
	if scopes, present := obj.get("scopes"); present {
		s, isObject := scopes.(*vObject)
		if !isObject {
			return nil, errLimitsScopes
		}
		for _, key := range s.names {
			if !platformScopes[key] {
				return nil, errLimitsUnknown
			}
			raw, _ := s.get(key)
			e, err := parseLimitEntry(raw)
			if err != nil {
				return nil, err
			}
			cfg.scopes[key] = e
		}
	}
	if !identity {
		for _, e := range cfg.entries(platformScopes) {
			if e.perCaller != nil {
				return nil, errLimitsPerCaller
			}
		}
	}
	// the limiter's own checks: a pair given together, a caller's value
	// at or under its scope's
	if _, err := newRequestLimiter(monotonicLimitClock(), cfg.beforeScope, cfg.entries(platformScopes)); err != nil {
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	return cfg, nil
}

// parseLimitEntry is one entry: at least one member, each an integer in
// its range, and perCaller the same three at least one of them.
func parseLimitEntry(v value) (limitEntry, error) {
	scope, rest, err := parseLimitValues(v, true)
	if err != nil {
		return limitEntry{}, err
	}
	e := limitEntry{scope: scope}
	if rest != nil {
		caller, _, err := parseLimitValues(rest, false)
		if err != nil {
			return limitEntry{}, err
		}
		e.perCaller = &caller
	}
	return e, nil
}

// parseLimitValues reads requestsPerMinute, burst and inFlight, and returns
// perCaller unread where it may be given.
func parseLimitValues(v value, perCaller bool) (limitValues, value, error) {
	obj, ok := v.(*vObject)
	members := map[string]bool{"requestsPerMinute": false, "burst": false, "inFlight": false}
	if perCaller {
		members["perCaller"] = false
	}
	if !ok || len(obj.names) == 0 || exactlyMembers(obj, members, "") != nil {
		return limitValues{}, nil, errLimitsEntryForm
	}
	var out limitValues
	for _, m := range []struct {
		name string
		most int64
		into *int
		err  error
	}{
		{"requestsPerMinute", maxRequestsPerMinute, &out.requestsPerMinute, errLimitRate},
		{"burst", maxLimitBurst, &out.burst, errLimitBurst},
		{"inFlight", maxLimitInFlight, &out.inFlight, errLimitInFlight},
	} {
		raw, present := obj.get(m.name)
		if !present {
			continue
		}
		n, isInt := raw.(vInt)
		if !isInt || n < 1 || int64(n) > m.most {
			return limitValues{}, nil, fmt.Errorf("engine configuration: %v", m.err)
		}
		*m.into = int(n)
	}
	if (out.requestsPerMinute == 0) != (out.burst == 0) {
		return limitValues{}, nil, fmt.Errorf("engine configuration: %v", errLimitPair)
	}
	rest, _ := obj.get("perCaller")
	return out, rest, nil
}

// entries are the effective entries of the scope keys given: a scope's own
// entry, replacing default whole, or default.
func (c *limitsConfig) entries(keys map[string]bool) map[string]limitEntry {
	out := map[string]limitEntry{}
	for key := range keys {
		if e, named := c.scopes[key]; named {
			out[key] = e
		} else if c.byDefault != nil {
			out[key] = *c.byDefault
		}
	}
	return out
}

// limitScopeKey is the limits key of a source's scope: its identifier, or
// unscopedMarker for none.
func limitScopeKey(scope string) string {
	if scope == "" {
		return unscopedMarker
	}
	return scope
}

// limitScopeKeys are the scope keys of the sources given.
func limitScopeKeys(sources map[string]sourceSpec) map[string]bool {
	keys := map[string]bool{}
	for _, spec := range sources {
		keys[limitScopeKey(spec.scope)] = true
	}
	return keys
}

// limiterFor is the limiter of a configuration's limits over the sources it
// serves; nil, limiting nothing, where it has none.
func limiterFor(c *limitsConfig, sources map[string]sourceSpec) (*requestLimiter, error) {
	if c == nil {
		return nil, nil
	}
	entries := c.entries(limitScopeKeys(sources))
	l, err := newRequestLimiter(monotonicLimitClock(), c.beforeScope, entries)
	if err == nil {
		l.totalMost.Store(int64(c.total))
	}
	if err == nil && c.shared {
		// counted by this instance alone until the start shares it
		// (shareOn), once the start lease is held
		l.shared = newSharedCount(l, entries)
	}
	return l, err
}

// requestLimitsStartLine is the start's line where limits is configured,
// and "" otherwise.
func requestLimitsStartLine(c *limitsConfig, sources map[string]sourceSpec) string {
	if c == nil {
		return ""
	}
	keys := limitScopeKeys(sources)
	if c.shared {
		return fmt.Sprintf("request limits: %d of %d scopes are limited, counted together by the instances of this database (limits.shared)", len(c.entries(keys)), len(keys))
	}
	return fmt.Sprintf("request limits: %d of %d scopes are limited, counted by this instance alone", len(c.entries(keys)), len(keys))
}

// protectionRequestLimits is the posture line of the limits (ADR-0057,
// decision 5).
const protectionRequestLimits = "request-limits"

const limitsPerInstance = "counted by this instance alone; under several instances each one counts its own"

// limitsPerCallerShare is what one per-caller share is (ADR-0057's
// amendment of 2026-12-27, gateway #619), said where some scope of the
// report has perCaller.
const limitsPerCallerShare = "each caller has one perCaller share in each scope: a token's issuer and subject, whether it sends as itself or as a reservation sender, and a delegated request's actor apart from its subject"

// limitsShared is how the limits are counted under limits.shared
// (ADR-0061): the bounds of the shared count, and, where the serving
// instance reports it, the live instances and whether the database answers.
func limitsShared(state *sharedState) string {
	const bounds = "counted together by the instances of this database (limits.shared): " +
		"each scope's rate is leased from the database in batches of b, the requests of 100 ms of its rate, from 1 to 64 and at most its burst, " +
		"so over any span the instances admit no more than the bucket leased plus the batches they held at its start, at most N times b, " +
		"and a scope's rate may go unadmitted by the up to (N-1) times b the other instances hold; " +
		"each instance holds a scope's in-flight cap and each caller's limits at ceil(limit/N), so at most cap+N-1 requests of a scope are in flight in all; " +
		"while k of the N instances count alone, each marks its row of the start lease and the others lease the rest of each scope's rate and burst, never less than the floor below, so a window W admits the shared bound plus at most k once each instance has counted the marks (within 27s of a move); " +
		"a spell alone shorter than that, or an instance that cannot reach the database, is not accounted and admits up to its own share more, ceil(B/n) + ceil(W/T_n) for each such instance, n the count it counts alone by (its mark) and T_n the interval of ceil(rate/n), for as long as that lasts, so a lasting fallback is an alert condition; " +
		"where the alone shares leave less than one share of a scope's burst or rate, ceil(limit/N), the instances still sharing lease that share, held so that it and the alone shares, S, come to at most N shares, and never less than 1, so the instances together admit up to max(N times ceil(limit/N), S+1) of that burst or rate: within N shares, what N instances counting alone admit, except where the alone shares by themselves already reach N shares, which takes a stale mark (an alone instance whose own count last succeeded when fewer instances were live, so its n is below N and its share above one of N), and the instances still sharing then add 1; a stale mark lasts until that instance's count succeeds or its row expires, and until then an instance still sharing may lease as little as 1 request of a scope's burst and 1 a minute of its rate (as where three instances alone marked 3 and a fourth counts 4); " +
		"the gateway-wide cap is each instance's own"
	facts := ""
	if state != nil && state.countFailed {
		facts += "; the last count of the instances failed, so the last N and the last marks of the instances counting alone are kept"
	}
	switch {
	case state == nil:
		return bounds
	case !state.available && state.slow:
		return fmt.Sprintf("the shared count is unavailable: a scope's refill waited longer than %s with its batch spent, so this instance counts alone at ceil(limit/N) of N=%d, and returns to the shared count once a probe, tried every %s, leases every limited scope's batch, one scope after another, all within %s%s; %s", 2*sharedRefillBound, state.live, sharedProbeInterval, 2*sharedRefillBound, facts, bounds)
	case !state.available:
		return fmt.Sprintf("the shared count is unavailable: the database failed or did not answer a refill within %s, so this instance counts alone at ceil(limit/N) of N=%d, and returns to the shared count once a probe, tried every %s, leases every scope's batch%s; %s", sharedRefillBound, state.live, sharedProbeInterval, facts, bounds)
	}
	return fmt.Sprintf("%s; N=%d live instances%s", bounds, state.live, facts)
}

// limitsCounting is how the report's limits are counted: limitsPerInstance
// unless limits.shared is set.
func limitsCounting(in postureInput) string {
	if !in.limits.shared {
		return limitsPerInstance
	}
	return limitsShared(in.sharedLimits)
}

// requestLimitsLines is the line, given only where limits is configured,
// judged over the sources the report is of (already cut to the caller's
// reach) and nothing else.
func requestLimitsLines(in postureInput) []postureLine {
	if in.limits == nil {
		return nil
	}
	line := func(state, reason string) []postureLine {
		return []postureLine{{protectionRequestLimits, state, reason}}
	}
	keys := limitScopeKeys(in.sources)
	counting := limitsCounting(in)
	whose := "this gateway serves"
	if in.reach != nil {
		whose = "this caller's token reaches"
	}
	before := fmt.Sprintf("the gateway-wide cap holds %d requests before their scope", in.limits.beforeScope)
	if in.limits.total > 0 {
		before += fmt.Sprintf("; the total cap holds %d requests in flight in all, of every scope and of none, on this instance alone", in.limits.total)
	}
	if len(keys) == 0 {
		return line(postureNotApplicable, fmt.Sprintf("%s no source, so there is no scope to judge; %s; %s", whose, before, counting))
	}
	entries := in.limits.entries(keys)
	full := 0
	for _, e := range entries {
		if e.scope.requestsPerMinute > 0 && e.scope.inFlight > 0 {
			full++
		}
	}
	counts := fmt.Sprintf("%d of the %d scopes %s have a request rate and an in-flight cap", full, len(keys), whose)
	// what one per-caller share is, where a scope of the report counts
	// callers; nothing where none does, so such a line reads as before
	rest := before
	for _, e := range entries {
		if e.perCaller != nil {
			rest = limitsPerCallerShare + "; " + before
			break
		}
	}
	switch {
	case len(entries) == 0:
		return line(postureNotEnforced, fmt.Sprintf("none of the %d scopes %s is limited; %s; %s", len(keys), whose, rest, counting))
	case in.callerScopes != "checked":
		// any caller can spend any scope's share
		return line(posturePartial, fmt.Sprintf("%s, and callers are not held to their scopes, so any caller can spend any scope's share; %s; %s", counts, rest, counting))
	case full == len(keys):
		return line(postureEnforced, fmt.Sprintf("%s, and callers are held to their scopes; %s; %s", counts, rest, counting))
	}
	return line(posturePartial, fmt.Sprintf("%s; %s; %s", counts, rest, counting))
}

// limitsPosture is the posture member: one entry for each scope of the
// report that has an effective entry, sorted by the scope's bytes.
func limitsPosture(in postureInput) vArray {
	entries := in.limits.entries(limitScopeKeys(in.sources))
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := vArray{}
	for _, key := range keys {
		e := entries[key]
		o := limitValuesObject(e.scope)
		o.set("scope", vString(key))
		if e.perCaller != nil {
			o.set("perCaller", limitValuesObject(*e.perCaller))
		}
		out = append(out, o)
	}
	return out
}

func limitValuesObject(v limitValues) *vObject {
	o := newObject()
	for _, m := range []struct {
		name string
		n    int
	}{{"requestsPerMinute", v.requestsPerMinute}, {"burst", v.burst}, {"inFlight", v.inFlight}} {
		if m.n > 0 {
			o.set(m.name, vInt(m.n))
		}
	}
	return o
}

// holdTotalLimit holds limits.total to its version (gateway #772).
func holdTotalLimit(c *limitsConfig, version string) error {
	if c != nil && c.total > 0 && !versionAtLeast(version, totalInFlightVersion) {
		return fmt.Errorf("engine configuration: limits.total is a version-%s member; engineVersion %s has no limits.total", totalInFlightVersion, version)
	}
	return nil
}

// holdSharedLimits holds limits.shared to its version and its storage: a
// member of engineVersion 51 on, and, set true, only where the store is
// PostgreSQL served by several instances (storage.instances "several"),
// the one place a count is shared. Each refusal names the member.
func holdSharedLimits(c *limitsConfig, version string, storage *storageSpec) error {
	switch {
	case c == nil || !c.sharedGiven:
		return nil
	case !versionAtLeast(version, sharedLimitsVersion):
		return fmt.Errorf("engine configuration: limits.shared is a version-%s member; engineVersion %s has no limits.shared", sharedLimitsVersion, version)
	case !c.shared:
		return nil
	case storage == nil:
		return errors.New("engine configuration: limits.shared counts the limits together in a PostgreSQL store's database, and this configuration keeps its store on the filesystem; give storage.kind \"postgresql\" with storage.instances \"several\", or leave limits.shared out")
	case !storage.several:
		return errors.New("engine configuration: limits.shared counts the limits together across several instances, and this configuration serves its database by one instance; give storage.instances \"several\", or leave limits.shared out")
	}
	return nil
}
