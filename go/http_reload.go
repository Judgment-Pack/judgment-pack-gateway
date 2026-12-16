package main

// HTTP reloads deliberately have a closed compatibility surface. In particular,
// changing a binding's version, credential, request or batching declarations is
// never inferred to be compatible from its derived command line.
import (
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
)

var reloadTokenGeneration atomic.Uint64

func retainedScopeChanged(a, b *vObject) bool {
	if a == nil || b == nil {
		return false
	}
	for _, scope := range a.names {
		before, _ := a.get(scope)
		if after, ok := b.get(scope); ok && string(canon(before)) != string(canon(after)) {
			return true
		}
	}
	return false
}

// The trusted platform, credential source and token template remain fixed.
// scopes has already been taken out for the separate add/remove comparison.
func httpReloadDifference(a, b value, old, now platformConfig) string {
	ao, bo := asObject(a), asObject(b)
	if ao == nil || bo == nil {
		return "(the entry)"
	}
	if (len(old.scopes) == 0) != (len(now.scopes) == 0) {
		return "scopes"
	}
	if old.scope != now.scope {
		return "scope"
	}
	if memberDiffers(ao, bo, "binding") {
		an, _, _ := strings.Cut(old.binding, "@")
		bn, _, _ := strings.Cut(now.binding, "@")
		if an != bn {
			return "binding"
		}
	}
	if memberDiffers(ao, bo, "scopeParameters") && (len(old.scopes) == 0 || len(now.scopes) == 0) {
		return "scopeParameters"
	}
	return firstDifferingMember(without(without(ao, "binding"), "scopeParameters"), without(without(bo, "binding"), "scopeParameters"))
}

func compatibleHTTPBindings(a, b binding) bool {
	if a.live == nil || b.live == nil || a.live.http == nil || b.live.http == nil {
		return false
	}
	strip := func(x binding) binding {
		op := *x.live
		h := *op.http
		h.maxOutputBytes, h.timeoutSeconds, h.responseHeaders = 0, 0, nil
		op.http = &h
		x.live = &op
		return x
	}
	return reflect.DeepEqual(strip(a), strip(b))
}

func validateHTTPReloads(d rereadDiff, before, after map[string]binding) *rereadRefusal {
	for _, pair := range d.reloaded {
		a, had := before[pair.from.name]
		b, has := after[pair.to.name]
		if !had || !has || !compatibleHTTPBindings(a, b) {
			return &rereadRefusal{reason: reasonChanged, detail: fmt.Sprintf("platform %s: a retained HTTP binding may change only maxOutputBytes, timeoutSeconds and responseHeaders", pair.to.name)}
		}
	}
	return nil
}

// reloadChangedScopes reports resource changes, rather than output-policy
// changes. Session target identities survive unchanged scopes. A removed scope
// loses its identity even if the same identifier is added again.
func reloadChangedScopes(current, next map[string]sourceSpec) map[string]bool {
	changed := map[string]bool{}
	for name, was := range current {
		now, remains := next[name]
		if was.scope != "" && (!remains || was.tokenRequest != now.tokenRequest) {
			changed[was.scope] = true
		}
	}
	return changed
}

func (c *tokenCache) dropKeys(keys map[tokenKey]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range keys {
		if e := c.entries[key]; e != nil {
			e.retireLease()
			delete(c.entries, key)
		}
	}
}

// A refused candidate must never discard tokens of the generation in force.
func (c *tokenCache) dropAddedSources(names map[string]bool, current map[string]sourceSpec) {
	added := map[string]bool{}
	for name := range names {
		if _, exists := current[name]; !exists {
			added[name] = true
		}
	}
	c.dropSources(added)
}

// Called only after all requests of these source activations have drained.
// A late-starting old call can have returned a worker after the swap's broad
// retirement, so retire it here without disturbing the new generation.
func (p *httpWorkerPool) retireKeys(keys map[tokenKey]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for w, timer := range p.idle {
		if keys[w.cacheKey] {
			timer.Stop()
			delete(p.idle, w)
			w.finishFrame()
		}
	}
}
