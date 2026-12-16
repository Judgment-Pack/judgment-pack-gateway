package main

// A repin (docs/adr/0073-a-re-read-repins-a-staying-platforms-descriptors-with-a-bounded-overlap.md):
// from engine version 55, a re-read whose staying entries differ in nothing
// but their live descriptors' pins and their binding's digest repins them.
// The new pair goes in force at one swap, held first to the start's checks:
// the binding loaded at the new pin equal to the one in force but for its
// live tools, the capture read and verified as an acquisition reads it, and
// the journal's entry appended durably. The pair in force before it retires
// for descriptorOverlapSeconds, by the process's monotonic clock, served to
// the calls that name its snapshot, less every tool the binding in force
// does not allow. Nothing of it is written anywhere: a restart serves the
// pair its file pins and no other.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
)

// descriptorRepinVersion is the engine configuration version from which a
// re-read repins a staying platform's live descriptors, the configuration
// reads descriptorOverlapSeconds, and /acquire reads descriptorSnapshot
// (ADR-0073). engine.go lists it in engineVersions.
const descriptorRepinVersion = "55"

// descriptorRepinKind is the operator journal's body of a repin (ADR-0073 §8).
const descriptorRepinKind = "descriptor-repin"

// The overlap's default and bound, in seconds (ADR-0073 §4).
const (
	defaultDescriptorOverlap = 300
	maxDescriptorOverlap     = 86400
)

// descriptorClock is the clock a retiring pair's end is counted by: the
// process's own, whose readings carry the monotonic clock. A test stands
// one in.
var descriptorClock = time.Now

// The fixed sentences a refused repin gives as its reason, beside the
// re-read's own one change, outside and journal sentences (ADR-0073 §8).
const (
	reasonRepinChecks      = "the repinned platforms did not pass the start's checks"
	reasonRepinBinding     = "a repinned platform's binding differs past its live tools"
	reasonRepinCapture     = "a repinned platform's descriptor capture is missing or does not verify"
	reasonRepinNoStatement = "a repinned platform's live descriptors carry no statement"
	reasonRepinBound       = "the entry would pass 4096 bytes: repin fewer platforms per re-read"
)

// repinReasons are the reasons a descriptor-repin body may give.
var repinReasons = map[string]bool{reasonOneChange: true, reasonOutside: true, reasonRepinChecks: true,
	reasonRepinBinding: true, reasonRepinCapture: true, reasonRepinNoStatement: true, reasonJournal: true, reasonRepinBound: true}

// The refusal of a call naming a snapshot the source is not served under
// (ADR-0073 §5): one code and one sentence, whatever was named, so the
// answer says nothing of the digests served.
const (
	descriptorSnapshotNotServedCode = "descriptor-snapshot-not-served"
	descriptorSnapshotNotServedText = "the source is not served under the descriptor snapshot the request names: list the tools again"
)

// snapshotNotServed is that refusal: 409, nothing run, no receipt.
type snapshotNotServed struct{}

func (snapshotNotServed) Error() string { return descriptorSnapshotNotServedText }

// parseDescriptorOverlap is descriptorOverlapSeconds: an integer from 0 to
// 86400, 300 where absent, read from descriptorRepinVersion; 0 below it,
// where nothing is repinned.
func parseDescriptorOverlap(obj *vObject, version string) (int, error) {
	v, present := obj.get("descriptorOverlapSeconds")
	if !versionAtLeast(version, descriptorRepinVersion) {
		if present {
			return 0, fmt.Errorf("engine configuration: descriptorOverlapSeconds is a version-%s member; engineVersion %s has no descriptorOverlapSeconds", descriptorRepinVersion, version)
		}
		return 0, nil
	}
	if !present {
		return defaultDescriptorOverlap, nil
	}
	n, ok := v.(vInt)
	if !ok || n < 0 || n > maxDescriptorOverlap {
		return 0, fmt.Errorf("engine configuration: descriptorOverlapSeconds is an integer number of seconds from 0 to %d", maxDescriptorOverlap)
	}
	return int(n), nil
}

// repinPair is a staying platform repinned: its entry in force and its
// entry in the file read again.
type repinPair struct{ from, to platformConfig }

// repinDifference classifies a staying entry that differs (ADR-0073 §2): ""
// where it differs in nothing but operationDescriptors.live (or descriptors,
// where the binding in force pins its live operation by it),
// descriptorStatements.live and the digest of binding, its name the same;
// otherwise the first member it differs in past those, which refuses the
// re-read as a changed entry. bound is the binding in force, held where the
// gateway loaded it.
func repinDifference(ov, nv value, inForce binding, bound bool) string {
	ao, bo := asObject(ov), asObject(nv)
	if ao == nil || bo == nil {
		return "(the entry)"
	}
	names := map[string]bool{}
	for _, n := range ao.names {
		names[n] = true
	}
	for _, n := range bo.names {
		names[n] = true
	}
	for _, n := range slices.Sorted(maps.Keys(names)) {
		if !memberDiffers(ao, bo, n) {
			continue
		}
		switch n {
		case "binding":
			a, _ := memberString(ao, n)
			b, _ := memberString(bo, n)
			an, _, _ := strings.Cut(a, "@")
			bn, _, _ := strings.Cut(b, "@")
			if an != bn {
				return n
			}
		case "operationDescriptors", "descriptorStatements":
			if key := keyPastLive(asObject(memberValue(ao, n)), asObject(memberValue(bo, n))); key != "" {
				return n + "." + key
			}
		case "descriptors":
			// the one pin of a binding of no owner declarations is its live
			// operation's where it has one, and its write operation's
			// otherwise (descriptorProvenance)
			if !bound || inForce.hasOwnerDeclarations() || inForce.live == nil {
				return n
			}
		default:
			return n
		}
	}
	return ""
}

func memberValue(obj *vObject, name string) value {
	v, _ := obj.get(name)
	return v
}

// keyPastLive is the first key, in name order, other than live, whose
// value differs between two pins objects; "(the member)" where either is
// not an object, and "" where only live differs.
func keyPastLive(a, b *vObject) string {
	if a == nil || b == nil {
		return "(the member)"
	}
	keys := map[string]bool{}
	for _, n := range a.names {
		keys[n] = true
	}
	for _, n := range b.names {
		keys[n] = true
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if k != "live" && memberDiffers(a, b, k) {
			return k
		}
	}
	return ""
}

// bindingAlikeButLiveTools is whether a binding loaded at a new pin equals
// the one in force but for its live operation's tools and the members per
// tool of that list (ADR-0073 §3): the owner's taxonomies, their summary
// and profile, and the version labels. The endpoint, the shape, the image
// and arguments, the headers and passthrough headers, the credentials'
// members, the probe and every other operation are held equal.
func bindingAlikeButLiveTools(a, b binding) bool {
	if a.live == nil || b.live == nil {
		return false
	}
	strip := func(x binding) binding {
		live := *x.live
		live.tools, live.taxonomies, live.toolVersions = nil, nil, nil
		live.taxonomy, live.profile = ToolTaxonomy{}, CapabilityProfile{}
		x.live = &live
		return x
	}
	return reflect.DeepEqual(strip(a), strip(b))
}

// sourcesAlikeButBinding is whether a platform's other source, as a start
// derives it from the file read again, is the one in force but for its
// binding reference: what it runs, its tools and what it was approved to
// run are the same. A write operation's pins are not repinned, and its
// approval names the binding where the owner declares its tools, so a
// binding change past it is refused.
func sourcesAlikeButBinding(a, b sourceSpec) bool {
	return slices.Equal(a.argv, b.argv) && slices.Equal(a.tools, b.tools) && a.endpoint == b.endpoint &&
		a.transport == b.transport && a.shape == b.shape && reflect.DeepEqual(a.approval, b.approval) &&
		reflect.DeepEqual(a.effects, b.effects) && reflect.DeepEqual(a.descriptorProvenance, b.descriptorProvenance)
}

// retiringSpec is a repinned source's earlier pair, served until end to the
// calls that name its snapshot (ADR-0073 §4, §7): the spec in force before
// the repin, its tools those of its binding that the binding in force also
// allows.
type retiringSpec struct {
	spec sourceSpec
	end  time.Time
}

// retiringOf is spec held to the tools the pair in force also allows, each
// under the effect it had: its list and its adapter's allowlist the
// intersection, in its own order. A tool whose declared effect the repin
// changed is not kept, so a delegation is never held to an effect the
// binding in force no longer declares (ADR-0073 §4): the tool is refused
// under the earlier snapshot at once, as a removed one is.
func retiringOf(spec, inForce sourceSpec) sourceSpec {
	var kept []string
	for _, t := range spec.tools {
		if contains(inForce.tools, t) && spec.effects[t] == inForce.effects[t] {
			kept = append(kept, t)
		}
	}
	argv := make([]string, 0, len(spec.argv))
	own := true
	for _, arg := range spec.argv {
		if arg == "--" {
			own = false
		}
		if own && strings.HasPrefix(arg, "--tools=") {
			arg = "--tools=" + strings.Join(kept, ",")
		}
		argv = append(argv, arg)
	}
	out := spec
	out.argv, out.tools = argv, kept
	return out
}

// namedSnapshot is the descriptorSnapshot an /acquire request names, with
// the retiring pairs of the set it was admitted under.
type namedSnapshot struct {
	digest   string
	retiring map[string]retiringSpec
}

// heldTo is the spec a call to source naming n's snapshot is admitted under
// (ADR-0073 §5), read after every check of the caller and its reach: the
// pair in force where it names that one, the retiring pair before its end
// where it names that one, held to one tool its list keeps, and a refusal
// for anything else, a source with no descriptor provenance among them.
func (n *namedSnapshot) heldTo(source string, spec sourceSpec, arguments value) (sourceSpec, error) {
	p := spec.descriptorProvenance
	if p == nil {
		return spec, snapshotNotServed{}
	}
	if n.digest == p.snapshot {
		return spec, nil
	}
	r, held := n.retiring[source]
	if !held || r.spec.descriptorProvenance == nil || r.spec.descriptorProvenance.snapshot != n.digest || !descriptorClock().Before(r.end) {
		return spec, snapshotNotServed{}
	}
	// the tool is held here, before anything runs: a tool the binding in
	// force no longer allows is refused under either pair, and the
	// adapter is handed that one tool alone
	obj, _ := arguments.(*vObject)
	if obj == nil {
		return spec, snapshotNotServed{}
	}
	tool, _ := memberString(obj, "tool")
	if tool == "" || !contains(r.spec.tools, tool) {
		return spec, snapshotNotServed{}
	}
	return narrowTools(r.spec, tool), nil
}

// requestSnapshot reads /acquire's descriptorSnapshot member: "" where it
// is absent, its digest where it is one.
func requestSnapshot(body map[string]json.RawMessage) (string, error) {
	raw, given := body["descriptorSnapshot"]
	if !given {
		return "", nil
	}
	v, err := parseJSON(raw)
	s, isString := v.(vString)
	if err != nil || !isString || !isDigest(string(s)) {
		return "", errors.New("descriptorSnapshot must be a digest, sha256: and 64 lowercase hexadecimal characters")
	}
	return string(s), nil
}

// repinEntry is one platform of a repin's journal body.
type repinEntry struct {
	platform, scope string
	from, to        descriptorProvenance
}

// descriptorRepinBody is the operator journal's body of a repin (ADR-0073
// §8), before its lengths: entries in platform-name byte order.
func descriptorRepinBody(outcome string, entries []repinEntry, overlap int, digest, reason string) *vObject {
	list := vArray{}
	for _, e := range entries {
		item := newObject()
		item.set("platform", vString(e.platform))
		item.set("scope", vString(e.scope))
		item.set("from", e.from.value())
		item.set("to", e.to.value())
		list = append(list, item)
	}
	body := newObject()
	body.set("kind", vString(descriptorRepinKind))
	body.set("outcome", vString(outcome))
	body.set("repinned", list)
	body.set("overlapSeconds", vInt(int64(overlap)))
	body.set("config", vString(digest))
	if reason != "" {
		body.set("reason", vString(reason))
	}
	return body
}

// repinnedEntries is whether v is a descriptor-repin body's repinned: an
// array of exactly {platform, scope, from, to} objects, each platform of
// the form a re-read body names, each scope a scope identifier, from and
// to each of descriptorProvenance's form, in platform byte order with no
// name twice.
func repinnedEntries(v value) bool {
	items, isArray := v.(vArray)
	if !isArray {
		return false
	}
	previous := ""
	for i, item := range items {
		obj, isObject := item.(*vObject)
		if !isObject || !exactMembers(obj, map[string]bool{"platform": true, "scope": true, "from": true, "to": true}) || !scopeMember(obj, "scope") {
			return false
		}
		name, ok := memberString(obj, "platform")
		if !ok || !rereadPlatformForm(name) || i > 0 && name <= previous {
			return false
		}
		for _, side := range []string{"from", "to"} {
			if _, err := descriptorProvenanceFrom(memberValue(obj, side)); err != nil {
				return false
			}
		}
		previous = name
	}
	return true
}

// overlapMember is whether a body's overlapSeconds is an integer from 0 to
// the overlap's bound.
func overlapMember(obj *vObject, name string) bool {
	n, ok := memberValue(obj, name).(vInt)
	return ok && n >= 0 && n <= maxDescriptorOverlap
}

// repin is a re-read that passed the diff with platforms repinned alone
// (ADR-0073 §3, §4, §7): the start's checks of the file read again, each
// repinned entry's binding and capture held, the journal's entry, then one
// swap under the service's lock. Anything that fails before the swap leaves
// the set, the pins and the overlaps running as they were.
func (r *platformReread) repin(g *gatewayService, cfg engineConfig, bindings map[string]binding, doc *vObject, digest string, d rereadDiff, said io.Writer) *rereadRefusal {
	refusal := func(reason string, err error) *rereadRefusal {
		return &rereadRefusal{reason: reason, detail: err.Error(), repin: true}
	}
	derived, err := r.start(&cfg, bindings)
	if err != nil {
		return refusal(reasonRepinChecks, err)
	}
	set := g.served.Load()
	current, scoped, limits := g.sources, g.scoped, g.limits
	var retiring map[string]retiringSpec
	var repinned map[string]bool
	if set != nil {
		current, scoped, limits = set.sources, set.scoped, set.limits
		retiring, repinned = maps.Clone(set.retiring), maps.Clone(set.repinned)
	}
	if retiring == nil {
		retiring = map[string]retiringSpec{}
	}
	if repinned == nil {
		repinned = map[string]bool{}
	}
	next := maps.Clone(current)
	inForceSources := map[string]sourceSpec{}
	var entries []repinEntry
	var retire []string
	for _, pair := range d.repinned {
		if refused := repinHeld(pair, r.inForce.bindings, bindings, current, derived); refused != nil {
			return refused
		}
		name := pair.to.name
		live := name + "/live"
		was, now := current[live], derived[live]
		// the platform's other sources run as before: only their binding
		// reference moves
		for _, src := range slices.Sorted(maps.Keys(derived)) {
			if strings.HasPrefix(src, name+"/") && src != live {
				other := current[src]
				other.binding = derived[src].binding
				next[src] = other
			}
		}
		// the new pair, binding reference and tools; the user, scope,
		// grant, sandbox, credentials and every count keyed by the source
		// or its scope are the ones before
		in := was
		in.binding, in.tools, in.argv = now.binding, now.tools, now.argv
		in.descriptorProvenance, in.approval, in.effects, in.versions = now.descriptorProvenance, now.approval, now.effects, now.versions
		next[live] = in
		inForceSources[live] = in
		entries = append(entries, repinEntry{platform: name, scope: limitScopeKey(was.scope), from: *was.descriptorProvenance, to: *now.descriptorProvenance})
		retire = append(retire, live)
	}
	// each repinned source's capture, read and verified as the start and
	// every acquisition read it, from the view of its scope
	if err := g.holdRepinnedCaptures(inForceSources, scoped); err != nil {
		return refusal(reasonRepinCapture, err)
	}
	// the journal's entry, durably, before anything is swapped
	if err := g.appendRereadEntry(descriptorRepinBody(rereadApplied, entries, cfg.descriptorOverlap, digest, "")); err != nil {
		reason := reasonJournal
		if errors.Is(err, errJournalPastBound) {
			reason = reasonRepinBound
		}
		out := refusal(reason, err)
		out.journalAttempted = true
		return out
	}
	// the swap, under the service's lock: each repinned source's earlier
	// pair retires from now, a pair already retiring for it is dropped, and
	// a repin back puts the earlier pair in force with the one before it
	// retiring
	g.mu.Lock()
	at := descriptorClock()
	for _, live := range retire {
		was := current[live]
		delete(retiring, live)
		repinned[live] = true
		if cfg.descriptorOverlap > 0 && was.descriptorProvenance.snapshot != next[live].descriptorProvenance.snapshot {
			retiring[live] = retiringSpec{spec: retiringOf(was, next[live]), end: at.Add(time.Duration(cfg.descriptorOverlap) * time.Second)}
		}
	}
	swapped := &servedSet{scopedPlatforms: scopedPlatformNames(cfg.version, cfg.platforms), sources: next, scoped: scoped, limits: limits, retiring: retiring, repinned: repinned}
	g.assignReloadAdmission(next, current, digest)
	g.served.Store(swapped)
	replaced := r.flights.Load()
	r.flights.Store(g.flightsWithGrants(swapped, replaced))
	g.mu.Unlock()
	r.inForce = configInForce{doc: doc, digest: digest, platforms: platformsByName(cfg.platforms), bindings: bindings}
	r.setView(rereadView{outcome: rereadApplied, at: r.stamp()})
	replaced.retire()
	return nil
}

// repinHeld holds one repinned platform to what a repin is held to, past its
// capture (ADR-0073 §3), as serve and the front alike read it: its live
// source carries descriptor provenance in force and in the file read again;
// where its binding's digest changed, the binding loaded at the new pin
// equals the one in force but for the live operation's tools; and its other
// sources are the ones in force but for their binding reference. inForce and
// loaded are the bindings of the configuration in force and of the file read
// again, current and derived the sources a start derives from each.
func repinHeld(pair repinPair, inForce, loaded map[string]binding, current, derived map[string]sourceSpec) *rereadRefusal {
	refusal := func(reason, detail string, args ...any) *rereadRefusal {
		return &rereadRefusal{reason: reason, detail: fmt.Sprintf(detail, args...), repin: true}
	}
	name := pair.to.name
	live := name + "/live"
	was, inForceLive := current[live]
	now, derivedLive := derived[live]
	if !inForceLive || !derivedLive || was.descriptorProvenance == nil || now.descriptorProvenance == nil {
		return refusal(reasonRepinNoStatement, "platform %s: a repin moves a live source's descriptor provenance, and its entry in force or in the file read again carries none", name)
	}
	if pair.from.binding != pair.to.binding {
		before, held := inForce[name]
		after, isLoaded := loaded[name]
		if !held || !isLoaded || !bindingAlikeButLiveTools(before, after) {
			return refusal(reasonRepinBinding, "platform %s changed in member binding past its live operation's tools", name)
		}
	}
	for _, src := range slices.Sorted(maps.Keys(derived)) {
		if !strings.HasPrefix(src, name+"/") || src == live {
			continue
		}
		if other, held := current[src]; !held || !sourcesAlikeButBinding(other, derived[src]) {
			return refusal(reasonRepinBinding, "platform %s: its source %s would change with the binding, and only the live operation's descriptors are repinned", name, src)
		}
	}
	for _, src := range slices.Sorted(maps.Keys(current)) {
		if _, kept := derived[src]; strings.HasPrefix(src, name+"/") && !kept {
			return refusal(reasonRepinBinding, "platform %s: its source %s would change with the binding, and only the live operation's descriptors are repinned", name, src)
		}
	}
	return nil
}

// liveSnapshotPins is the snapshot a platform's live operation pins and the
// statement beside it, as platformProvenance reads them: its
// operationDescriptors.live where the binding declares its owners, and its
// descriptors otherwise; "" for none.
func liveSnapshotPins(p platformConfig, b binding) (snapshot, statement string) {
	snapshot = p.operationDescriptors["live"]
	if !b.hasOwnerDeclarations() {
		snapshot = p.descriptors
	}
	return snapshot, p.descriptorStatements["live"]
}

// holdRepinnedCaptures holds each repinned source's new pair as the start
// holds it (ADR-0073 §3): on a kind other than the filesystem one at its
// paths, holdRetainedCaptures, which also pins it, from the view of its
// scope; on the filesystem kind, checkDescriptorProvenanceIn over the store
// directory, as every acquisition reads it. The refusals are the start's.
func (g *gatewayService) holdRepinnedCaptures(sources map[string]sourceSpec, scoped map[string]*store) error {
	if g.kind != nil {
		return g.holdRetainedCaptures(sources, func(scope string) (*store, error) {
			if st := scoped[scope]; scope != "" && st != nil {
				return st, nil
			}
			return g.storeFor(scope)
		})
	}
	keys, err := g.provenanceKeys()
	if err != nil {
		return fmt.Errorf("descriptor provenance: the registry's keys could not be read: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		spec := sources[name]
		p := spec.descriptorProvenance
		platform, _, _ := strings.Cut(name, "/")
		read, fault := faultRecorder(fsDescriptorReader(g.store.root))
		verdict := checkDescriptorProvenanceIn(read, *p, g.authority, name, spec.endpoint, spec.endpoint != "", keys)
		if err := fault(); err != nil && verdict == "descriptor-provenance-missing" {
			return fmt.Errorf("source %s: descriptor provenance: the descriptor capture its descriptorStatements pin (snapshot %s, statement %s) could not be read from the store directory: %w", name, p.snapshot, p.statement, err)
		}
		switch verdict {
		case "ok":
		case "descriptor-provenance-missing":
			return fmt.Errorf("source %s: descriptor-provenance-missing: the descriptor capture its descriptorStatements pin (snapshot %s, statement %s) is not in the store directory, where gateway connect retains it; capture it again: gateway connect --replace of platform %s", name, p.snapshot, p.statement, platform)
		default:
			return fmt.Errorf("source %s: descriptor-provenance-mismatch: the descriptor capture its descriptorStatements pin (snapshot %s, statement %s), in the store directory, does not verify: its bytes are not its digest's, or the statement is not one this gateway signed for the source, its binding and its endpoint; capture it again: gateway connect --replace of platform %s", name, p.snapshot, p.statement, platform)
		}
	}
	return nil
}

// retiringWithout is the retiring pairs and the repinned sources carried
// into a set an add or a removal swaps in: a removed platform's dropped,
// every other one's overlap running on.
func retiringWithout(set *servedSet, removed map[string]bool) (map[string]retiringSpec, map[string]bool) {
	if set == nil {
		return nil, nil
	}
	retiring, repinned := maps.Clone(set.retiring), maps.Clone(set.repinned)
	for name := range removed {
		delete(retiring, name)
		delete(repinned, name)
	}
	return retiring, repinned
}

// protectionDescriptors is the posture line of the repinned sources'
// descriptors (ADR-0073 §9).
const protectionDescriptors = "descriptors"

// repinPostureLines is /posture's line of the sources a repin moved, to a
// caller that reaches every source: for each, the snapshot in force and,
// while one retires, the retiring snapshot and the seconds left. Nothing
// before a repin, nor to another caller.
func (g *gatewayService) repinPostureLines(everySource bool) []postureLine {
	set := g.served.Load()
	if !everySource || set == nil || len(set.repinned) == 0 {
		return nil
	}
	now := descriptorClock()
	var parts []string
	for _, name := range slices.Sorted(maps.Keys(set.repinned)) {
		spec, served := set.sources[name]
		if !served || spec.descriptorProvenance == nil {
			continue
		}
		part := fmt.Sprintf("source %s is served under snapshot %s", name, spec.descriptorProvenance.snapshot)
		if r, held := set.retiring[name]; held && now.Before(r.end) {
			left := int64((r.end.Sub(now) + time.Second - 1) / time.Second)
			part += fmt.Sprintf(", and under the retiring snapshot %s for %d more seconds to the calls that name it", r.spec.descriptorProvenance.snapshot, left)
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return nil
	}
	return []postureLine{{protectionDescriptors, postureNotApplicable,
		strings.Join(parts, "; ") + " (ADR-0073)"}}
}
