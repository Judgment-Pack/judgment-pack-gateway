package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A repin (ADR-0073) on the filesystem kind. The rig is the platform
// re-read's (platform_reread_test.go) at engine version 55, with one more
// binding in its catalog, tickets, of one live MCP operation, and one more
// platform of it fixed to scope A; its sources run the test helper as an
// MCP adapter, with their descriptor provenance, tools and command lines as
// a start derives them. Every name, scope identifier and digest is
// synthetic.

// repinBindingOf is the tickets binding of one live MCP operation offering
// tools, with image the server's image name; where owners, the owner
// declares each tool a read of an external system (bindingVersion 2), which
// a front serving a platform fixed to a scope identifier needs, and the
// entry pins by operationDescriptors.
func repinBindingOf(image string, owners bool, tools ...string) string {
	quoted := make([]string, len(tools))
	declared := make([]string, len(tools))
	for i, tool := range tools {
		quoted[i] = `"` + tool + `"`
		declared[i] = `"` + tool + `":{"operation":"read","effect":"read-external"}`
	}
	if owners {
		return `{"bindingVersion":"2","platform":"tickets","operations":{"live":{"shape":"mcp","server":{"image":"ghcr.io/example/` + image + `:1.0@` + testImageDigest + `"},"tools":[` + strings.Join(quoted, ",") + `],"toolTaxonomies":{` + strings.Join(declared, ",") + `},"licence":"MIT"}}}`
	}
	return `{"bindingVersion":"1","platform":"tickets","operations":{"live":{"shape":"mcp","server":{"image":"ghcr.io/example/` + image + `:1.0@` + testImageDigest + `"},"tools":[` + strings.Join(quoted, ",") + `],"licence":"MIT"}}}`
}

// repinSnapshotOf is a snapshot of the tickets platform under the binding
// ref, captured at, describing tools; where owners, of the live operation,
// each tool with its owner's declaration.
func repinSnapshotOf(ref, at string, owners bool, tools ...string) string {
	sorted := slices.Sorted(slices.Values(tools))
	entries := make([]string, len(sorted))
	for i, tool := range sorted {
		entries[i] = `"` + tool + `":{"description":"` + tool + ` at ` + at + `","inputSchemaText":"{\"type\":\"object\"}"`
		if owners {
			entries[i] += `,"taxonomy":{"effect":"read-external","operation":"read"}`
		}
		entries[i] += `}`
	}
	if owners {
		return `{"binding":"` + ref + `","capturedAt":"` + at + `","operation":"live","platform":"tickets","policy":1,"server":{"name":"tickets-mcp","version":"2.4.1"},"snapshotVersion":"2","tools":{` + strings.Join(entries, ",") + `}}`
	}
	return `{"binding":"` + ref + `","capturedAt":"` + at + `","platform":"tickets","policy":1,"server":{"name":"tickets-mcp","version":"2.4.1"},"tools":{` + strings.Join(entries, ",") + `}}`
}

// snapshotOf is repinSnapshotOf in the rig's form.
func (h *repinRig) snapshotOf(ref, at string, tools ...string) string {
	return repinSnapshotOf(ref, at, h.owners, tools...)
}

// repinEnvelope is what the helper writes as an MCP adapter's envelope.
const repinEnvelope = `{"result":{"n":1},"acquisition":{"adapter":{"name":"fixture","version":"1","digest":"sha256:` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `"},"endpoint":null,"statement":null,"snapshot":null,"peerIdentity":null,"schema":null,"upstreamToken":null,"observedAt":"2026-12-01T00:00:00Z"}}`

type repinRig struct {
	*rereadRig
	f       *rereadFixture
	catalog string
	entry   string
	clock   *time.Time
	argv    string
	owners  bool
}

// repinCapture is a capture of snapshot as the rig's gateway signs it: its
// pins, computed in a store of the same seed and authority, and retained
// in the gateway's store where h is not nil.
func repinCapture(t *testing.T, h *repinRig, snapshot string) descriptorProvenance {
	t.Helper()
	s, err := newStore(t.TempDir(), testSeed, "gateway:test")
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.retainDescriptorCapture([]byte(snapshot), "live")
	if err != nil {
		t.Fatal(err)
	}
	if h != nil {
		kept, err := h.g.store.retainDescriptorCapture([]byte(snapshot), "live")
		if err != nil || kept != p {
			t.Fatalf("the capture kept as %+v, computed %+v: %v", kept, p, err)
		}
		// and beside the configuration, where a front reads it
		dir := h.path + ".descriptors"
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, strings.TrimPrefix(p.snapshot, "sha256:")+".json")
		if err := os.WriteFile(file, []byte(snapshot), 0o644); err != nil || os.Chmod(file, 0o644) != nil {
			t.Fatal(err)
		}
	}
	return p
}

// ticketsEntryOf is the tickets platform's entry, made once per rig so its
// credentials' path stays the one the entry in force names, with its pins
// and extra left to fill.
func ticketsEntryOf(t *testing.T, owners bool) string {
	pin := `,"descriptors":"@SNAPSHOT@"`
	if owners {
		pin = `,"operationDescriptors":{"live":"@SNAPSHOT@"}`
	}
	return platformJSONFor(t, "tickets", "@REF@", "engine-tickets", `,"scope":"`+callerScopeA+`"`+pin+`,"descriptorStatements":{"live":"@STATEMENT@"}@EXTRA@`, "live")
}

// ticketsEntry is template pinning p under ref, with extra.
func ticketsEntry(template, ref string, p descriptorProvenance, extra string) string {
	return strings.NewReplacer("@REF@", ref, "@SNAPSHOT@", p.snapshot, "@STATEMENT@", p.statement, "@EXTRA@", extra).Replace(template)
}

// repinSources is the sources a start derives, each run as the test helper
// in place of its adapter, keeping its arguments, provenance and tools.
func repinSources(sources map[string]sourceSpec) map[string]sourceSpec {
	out := map[string]sourceSpec{}
	for name, spec := range sources {
		spec.argv = append([]string{os.Args[0]}, spec.argv[1:]...)
		spec.env, spec.sandbox, spec.user = helperEnv, nil, ""
		out[name] = spec
	}
	return out
}

// newRepinRig starts a gateway at version 55 serving tickets under binding
// image/tools and the capture first, beside alpha, with extra outside the
// platforms.
func newRepinRig(t *testing.T, extra string, tools ...string) (*repinRig, string, descriptorProvenance) {
	t.Helper()
	return newRepinRigOf(t, false, extra, tools...)
}

// newRepinRigOf is newRepinRig, of the binding's form where owners.
func newRepinRigOf(t *testing.T, owners bool, extra string, tools ...string) (*repinRig, string, descriptorProvenance) {
	t.Helper()
	text := repinBindingOf("mcp-tickets", owners, tools...)
	catalog := catalogWith(t, map[string]string{"postgres": rereadBinding, "tickets": text})
	f := newRereadFixtureOf(t, strings.Replace(engineJSON(t, catalog, "@EXTRA@", "@PLATFORMS@"), `"engineVersion":"1"`, `"engineVersion":"@VERSION@"`, 1))
	f.users["engine-tickets"] = 2101
	ref := "tickets@" + digestOf(text)
	first := repinCapture(t, nil, repinSnapshotOf(ref, "2026-12-01T00:00:00Z", owners, tools...))
	h := &repinRig{f: f, catalog: catalog, entry: ticketsEntryOf(t, owners), owners: owners}
	f.entries["tickets"] = ticketsEntry(h.entry, ref, first, "")
	h.rereadRig = f.rig(t, descriptorRepinVersion, f.text(t, descriptorRepinVersion, rereadCallers(), extra, "alpha", "tickets"))
	if got := repinCapture(t, h, h.snapshotOf(ref, "2026-12-01T00:00:00Z", tools...)); got != first {
		t.Fatal("the first capture moved")
	}
	cfg, bindings, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	h.g.sources = repinSources(deriveSources(cfg, bindings))
	h.r.start = func(c *engineConfig, b map[string]binding) (map[string]sourceSpec, error) {
		return repinSources(deriveSources(*c, b)), nil
	}
	h.g.descriptorSnapshots = true
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	h.clock = &now
	saved := descriptorClock
	descriptorClock = func() time.Time { return *h.clock }
	t.Cleanup(func() { descriptorClock = saved })
	t.Setenv(envSourceEnvelope, repinEnvelope)
	h.argv = filepath.Join(t.TempDir(), "argv")
	t.Setenv(envSourceArgv, h.argv)
	return h, ref, first
}

// rebind writes the tickets binding offering tools into the catalog and
// answers its ref.
func (h *repinRig) rebind(image string, tools ...string) string {
	h.t.Helper()
	binding := repinBindingOf(image, h.owners, tools...)
	if err := os.WriteFile(filepath.Join(h.catalog, "tickets.json"), []byte(binding), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return "tickets@" + digestOf(binding)
}

// repinTo writes the file pinning tickets to p under ref, with extra in the
// entry and extraOutside outside the platforms, beside the platforms named.
func (h *repinRig) repinTo(ref string, p descriptorProvenance, entryExtra, extraOutside string, platforms ...string) {
	h.t.Helper()
	h.f.entries["tickets"] = ticketsEntry(h.entry, ref, p, entryExtra)
	if len(platforms) == 0 {
		platforms = []string{"alpha", "tickets"}
	}
	h.write(h.f.text(h.t, descriptorRepinVersion, rereadCallers(), extraOutside, platforms...))
}

// call is an acquisition of tool on tickets/live, naming snapshot where it
// is not "", as who: its status and answer.
func (h *repinRig) call(session, tool, snapshot, who string) (int, string) {
	h.t.Helper()
	named := ""
	if snapshot != "" {
		named = `,"descriptorSnapshot":"` + snapshot + `"`
	}
	return h.raw(http.MethodPost, "/acquire", `{"session":"`+session+`","source":"tickets/live","scope":"`+callerScopeA+`","arguments":{"tool":"`+tool+`","arguments":{}}`+named+`}`, who)
}

// served is the provenance an answer's receipt names, and the tools the
// helper was started with.
func (h *repinRig) served(code int, out string) (descriptorProvenance, string) {
	h.t.Helper()
	if code != http.StatusOK {
		h.t.Fatalf("the call was answered %d %s", code, out)
	}
	var answer map[string]any
	if err := json.Unmarshal([]byte(out), &answer); err != nil {
		h.t.Fatal(err)
	}
	p := answer["receipt"].(map[string]any)["acquisition"].(map[string]any)["descriptorProvenance"].(map[string]any)
	argv, err := os.ReadFile(h.argv)
	if err != nil {
		h.t.Fatal(err)
	}
	tools := ""
	for _, word := range strings.Split(string(argv), "\n") {
		if strings.HasPrefix(word, "--tools=") {
			tools = strings.TrimPrefix(word, "--tools=")
		}
	}
	return descriptorProvenance{snapshot: p["snapshot"].(string), statement: p["statement"].(string), binding: p["binding"].(string)}, tools
}

const notServedAnswer = `{"code":"descriptor-snapshot-not-served","error":"the source is not served under the descriptor snapshot the request names: list the tools again"}`

// refused holds an answer to the snapshot refusal, byte for byte.
func (h *repinRig) refused(code int, out, what string) {
	h.t.Helper()
	if code != http.StatusConflict || strings.TrimSpace(out) != notServedAnswer {
		h.t.Fatalf("%s: answered %d %s, want 409 %s", what, code, out, notServedAnswer)
	}
}

// A repin with calls under the earlier listing: answered under the earlier
// pair, their receipts naming it, each held to its binding's tools less the
// ones the binding in force does not allow; calls under the new listing,
// and calls naming none, under the new one; a session holding both
// verifies; the journal's entry, /posture and stderr say it; and a caller
// that does not reach the source is answered as before, whatever it names.
func TestARepinServesTheEarlierPairToTheCallsThatNameIt(t *testing.T) {
	h, firstRef, first := newRepinRig(t, "", "close", "search")
	if p, tools := h.served(h.call("s-before", "search", "", "a")); p != first || tools != "close,search" {
		t.Fatalf("before the repin: %+v under %s", p, tools)
	}
	ref := h.rebind("mcp-tickets", "search", "open")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "search", "open"))
	h.repinTo(ref, second, "", "")
	said := h.reread()
	if want := "reread: applied: 1 platforms repinned (tickets); the earlier descriptors are served to calls that name them for 300 seconds\n"; said != want {
		t.Fatalf("stderr: %q", said)
	}
	if p, tools := h.served(h.call("s-both", "search", first.snapshot, "a")); p != first || tools != "search" {
		t.Fatalf("a call naming the earlier snapshot: %+v under %s", p, tools)
	}
	if p, tools := h.served(h.call("s-both", "open", second.snapshot, "a")); p != second || tools != "open" && tools != "search,open" {
		t.Fatalf("a call naming the new snapshot: %+v under %s", p, tools)
	}
	if p, _ := h.served(h.call("s-none", "search", "", "a")); p != second {
		t.Fatalf("a call naming none: %+v", p)
	}
	if first.binding != firstRef || second.binding != ref {
		t.Fatal("the pairs name other bindings")
	}
	// a tool the repin removed is refused under either pair before
	// anything runs, and a tool it added is served under the new one alone
	os.Remove(h.argv)
	code, out := h.call("s-removed", "close", first.snapshot, "a")
	h.refused(code, out, "the removed tool under the earlier pair")
	code, out = h.call("s-added", "open", first.snapshot, "a")
	h.refused(code, out, "the added tool under the earlier pair")
	if _, err := os.Stat(h.argv); !os.IsNotExist(err) {
		t.Fatal("a refused call ran its source")
	}
	// the session holding receipts under both pairs verifies
	verified, err := verifySession(h.g.storeRoot, "s-both", "gateway:test", h.g.publicKey)
	if err != nil || verified.count != 2 {
		t.Fatalf("the session of both pairs: %v %+v", err, verified)
	}
	for _, finding := range verified.findings {
		if finding["status"] != "ok" {
			t.Fatalf("the session of both pairs: %v", finding)
		}
	}
	// the journal's entry, of its own kind
	bodies := h.operatorBodies()
	last := bodies[len(bodies)-1]
	want := `[{"from":{"binding":"` + firstRef + `","snapshot":"` + first.snapshot + `","statement":"` + first.statement + `"},"platform":"tickets","scope":"` + callerScopeA + `","to":{"binding":"` + ref + `","snapshot":"` + second.snapshot + `","statement":"` + second.statement + `"}}]`
	if rereadMember(last, "kind") != `"descriptor-repin"` || rereadMember(last, "outcome") != `"applied"` || rereadMember(last, "repinned") != want ||
		rereadMember(last, "overlapSeconds") != "300" || rereadMember(last, "reason") != "" {
		t.Fatalf("the journal's entry: %s", canon(last))
	}
	// /posture to a caller of every source
	*h.clock = h.clock.Add(100 * time.Second)
	if code, out := h.raw(http.MethodGet, "/posture", "", "all"); code != http.StatusOK ||
		!strings.Contains(out, "source tickets/live is served under snapshot "+second.snapshot+", and under the retiring snapshot "+first.snapshot+" for 200 more seconds to the calls that name it") {
		t.Fatalf("/posture: %d %s", code, out)
	}
	if code, out := h.raw(http.MethodGet, "/posture", "", "a"); code != http.StatusOK || strings.Contains(out, first.snapshot) {
		t.Fatalf("/posture to a caller of one scope: %d %s", code, out)
	}
	// a caller that does not reach the source is answered as before,
	// whatever it names
	plainCode, plain := h.call("s-b", "search", "", "b")
	for _, named := range []string{first.snapshot, second.snapshot, "sha256:" + strings.Repeat("e", 64)} {
		if code, out := h.call("s-b", "search", named, "b"); code != plainCode || out != plain {
			t.Fatalf("a caller of another scope naming %s: %d %s, want %d %s", named, code, out, plainCode, plain)
		}
	}
	// the refusal is the same bytes for a digest never served and for the
	// earlier snapshot once its overlap ended
	code, out = h.call("s-never", "search", "sha256:"+strings.Repeat("e", 64), "a")
	h.refused(code, out, "a digest never served")
	*h.clock = h.clock.Add(200 * time.Second)
	code, out = h.call("s-ended", "search", first.snapshot, "a")
	h.refused(code, out, "the earlier snapshot after its overlap")
	if p, _ := h.served(h.call("s-after", "search", second.snapshot, "a")); p != second {
		t.Fatal("the pair in force after the overlap")
	}
	if code, out := h.raw(http.MethodGet, "/posture", "", "all"); code != http.StatusOK || strings.Contains(out, "retiring snapshot") {
		t.Fatalf("/posture after the overlap: %d %s", code, out)
	}
}

// After a second repin a call naming the dropped snapshot is refused at
// once, the overlap's end or not; a repin back puts the earlier pair in
// force, with the one in force before it retiring.
func TestASecondRepinDropsTheRetiringPairAndARepinBackRestoresIt(t *testing.T) {
	h, ref, first := newRepinRig(t, "", "close", "search")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "close", "search"))
	third := repinCapture(t, h, h.snapshotOf(ref, "2026-12-03T00:00:00Z", "close", "search"))
	h.repinTo(ref, second, "", "")
	h.reread()
	if p, _ := h.served(h.call("s1", "close", first.snapshot, "a")); p != first {
		t.Fatal("the first pair while it retires")
	}
	h.repinTo(ref, third, "", "")
	if said := h.reread(); !strings.Contains(said, "1 platforms repinned (tickets)") {
		t.Fatalf("the second repin: %q", said)
	}
	code, out := h.call("s2", "close", first.snapshot, "a")
	h.refused(code, out, "the dropped pair")
	if p, _ := h.served(h.call("s3", "close", second.snapshot, "a")); p != second {
		t.Fatal("the second pair while it retires")
	}
	h.repinTo(ref, second, "", "")
	h.reread()
	if p, _ := h.served(h.call("s4", "close", "", "a")); p != second {
		t.Fatal("the repin back did not put the second pair in force")
	}
	if p, _ := h.served(h.call("s5", "close", third.snapshot, "a")); p != third {
		t.Fatal("the pair in force before the repin back does not retire")
	}
	code, out = h.call("s6", "close", first.snapshot, "a")
	h.refused(code, out, "the first pair after the repin back")
}

// An overlap of 0 is a hard swap: the earlier snapshot is refused at once.
func TestAnOverlapOfZeroIsAHardSwap(t *testing.T) {
	h, ref, first := newRepinRig(t, `,"descriptorOverlapSeconds":0`, "close", "search")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "close", "search"))
	h.repinTo(ref, second, "", `,"descriptorOverlapSeconds":0`)
	if said := h.reread(); !strings.HasSuffix(said, "for 0 seconds\n") {
		t.Fatalf("stderr: %q", said)
	}
	code, out := h.call("s1", "close", first.snapshot, "a")
	h.refused(code, out, "the earlier snapshot under a hard swap")
	if p, _ := h.served(h.call("s2", "close", "", "a")); p != second {
		t.Fatal("the pair in force")
	}
}

// A refused repin changes nothing: the set, the pins served and an overlap
// already running are the ones before it, and the journal's entry names
// the reason with nothing repinned. A staying entry changed past its pins
// is refused as a changed entry, as before.
func TestARefusedRepinChangesNothing(t *testing.T) {
	h, ref, first := newRepinRig(t, "", "close", "search")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "close", "search"))
	h.repinTo(ref, second, "", "")
	h.reread()
	inForce := h.g.served.Load()
	// a snapshot the store does not hold
	missing := repinCapture(t, nil, h.snapshotOf(ref, "2026-12-04T00:00:00Z", "close", "search"))
	// a statement that does not verify: the right bytes under the pins, of
	// a statement for another source
	forged := repinCapture(t, h, strings.Replace(h.snapshotOf(ref, "2026-12-05T00:00:00Z", "close", "search"), `"platform":"tickets"`, `"platform":"other"`, 1))
	cases := []struct {
		name, kind, reason, said string
		write                    func()
	}{
		{"snapshot missing", descriptorRepinKind, reasonRepinCapture, "descriptor-provenance-missing", func() { h.repinTo(ref, missing, "", "") }},
		{"statement does not verify", descriptorRepinKind, reasonRepinCapture, "descriptor-provenance-mismatch", func() { h.repinTo(ref, forged, "", "") }},
		{"another member changed", platformRereadKind, reasonChanged, "platform tickets changed in member environment", func() {
			h.repinTo(ref, repinCapture(t, h, h.snapshotOf(ref, "2026-12-07T00:00:00Z", "close", "search")), `,"environment":{"TZ":"UTC"}`, "")
		}},
		{"a repin beside an add", descriptorRepinKind, reasonOneChange, "platforms were repinned beside platforms added or removed", func() {
			h.repinTo(ref, repinCapture(t, h, h.snapshotOf(ref, "2026-12-08T00:00:00Z", "close", "search")), "", "", "alpha", "beta", "tickets")
		}},
		{"a member outside platforms", descriptorRepinKind, reasonOutside, "member descriptorOverlapSeconds changed; a re-read that repins changes nothing outside platforms", func() {
			h.repinTo(ref, repinCapture(t, h, h.snapshotOf(ref, "2026-12-09T00:00:00Z", "close", "search")), "", `,"descriptorOverlapSeconds":60`)
		}},
		// last: the catalog then holds a binding the pins before it do not name
		{"binding past its tools", descriptorRepinKind, reasonRepinBinding, "platform tickets changed in member binding past its live operation's tools", func() {
			other := h.rebind("mcp-tickets-other", "close", "search")
			p := repinCapture(t, h, h.snapshotOf(other, "2026-12-06T00:00:00Z", "close", "search"))
			h.repinTo(other, p, "", "")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h.t = t
			c.write()
			said := h.reread()
			if !strings.Contains(said, "reread: refused: "+c.reason) || !strings.Contains(said, c.said) {
				t.Fatalf("stderr: %q", said)
			}
			if h.g.served.Load() != inForce {
				t.Fatal("a refused repin swapped the set")
			}
			bodies := h.operatorBodies()
			last := bodies[len(bodies)-1]
			if rereadMember(last, "kind") != `"`+c.kind+`"` || rereadMember(last, "outcome") != `"refused"` || rereadMember(last, "reason") != `"`+c.reason+`"` {
				t.Fatalf("the journal's entry: %s", canon(last))
			}
			if c.kind == descriptorRepinKind && rereadMember(last, "repinned") != "[]" {
				t.Fatalf("the journal's entry: %s", canon(last))
			}
			session := "s-" + strings.ReplaceAll(c.name, " ", "-")
			if p, _ := h.served(h.call(session, "close", first.snapshot, "a")); p != first {
				t.Fatal("the overlap running before the refusal")
			}
			if p, _ := h.served(h.call(session, "close", "", "a")); p != second {
				t.Fatal("the pair in force before the refusal")
			}
		})
	}
}

// A repin's entry past the operator journal's bound is refused, and changes
// nothing (ADR-0073 §8).
func TestARepinPastTheEntryBoundIsRefused(t *testing.T) {
	h, ref, _ := newRepinRig(t, "", "close", "search")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "close", "search"))
	inForce := h.g.served.Load()
	saved := rereadAppendCut
	rereadAppendCut = func() error { return fmt.Errorf("operator journal: the entry is %w", errJournalPastBound) }
	t.Cleanup(func() { rereadAppendCut = saved })
	h.repinTo(ref, second, "", "")
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonRepinBound) {
		t.Fatalf("stderr: %q", said)
	}
	if h.g.served.Load() != inForce {
		t.Fatal("a refused repin swapped the set")
	}
}

// A removal of a repinned platform drops its retiring pair at the swap: a
// call naming it is answered as for a source never configured.
func TestARemovalDropsTheRetiringPair(t *testing.T) {
	h, ref, first := newRepinRig(t, "", "close", "search")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "close", "search"))
	h.repinTo(ref, second, "", "")
	h.reread()
	h.write(h.f.text(t, descriptorRepinVersion, rereadCallers(), "", "alpha"))
	if said := h.reread(); !strings.Contains(said, "1 removed (tickets)") {
		t.Fatalf("stderr: %q", said)
	}
	if code, out := h.call("s1", "close", first.snapshot, "all"); code != http.StatusBadRequest || !strings.Contains(out, "unknown source") {
		t.Fatalf("a call naming the removed platform's retiring snapshot: %d %s", code, out)
	}
	if set := h.g.served.Load(); len(set.retiring) != 0 || len(set.repinned) != 0 {
		t.Fatalf("the removed platform's retiring pair is held: %+v", set.retiring)
	}
}

// An add beside a running overlap keeps it: only a repin or a removal of
// the platform ends it before its time.
func TestAnAddKeepsARunningOverlap(t *testing.T) {
	h, ref, first := newRepinRig(t, "", "close", "search")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "close", "search"))
	h.repinTo(ref, second, "", "")
	h.reread()
	h.write(h.f.text(t, descriptorRepinVersion, rereadCallers(), "", "alpha", "plain", "tickets"))
	if said := h.reread(); !strings.Contains(said, "1 platforms added (plain)") {
		t.Fatalf("stderr: %q", said)
	}
	if p, _ := h.served(h.call("s1", "close", first.snapshot, "a")); p != first {
		t.Fatal("the overlap did not run on past an add")
	}
}

// Below version 55 the overlap member is refused by name, a staying entry
// whose pins changed is a changed entry, and /acquire reads no snapshot.
func TestBelowVersion55NothingIsRepinned(t *testing.T) {
	text := func(version, extra string) string {
		return strings.Replace(engineJSON(t, catalogWith(t, nil), extra, ""), `"engineVersion":"1"`, `"engineVersion":"`+version+`"`, 1)
	}
	if _, err := parseEngineConfig([]byte(text("54", `,"descriptorOverlapSeconds":300`))); err == nil || err.Error() != "engine configuration: descriptorOverlapSeconds is a version-55 member; engineVersion 54 has no descriptorOverlapSeconds" {
		t.Fatalf("below the version: %v", err)
	}
	for _, bad := range []string{`-1`, `86401`, `"300"`, `true`} {
		if _, err := parseEngineConfig([]byte(text("55", `,"descriptorOverlapSeconds":`+bad))); err == nil || err.Error() != "engine configuration: descriptorOverlapSeconds is an integer number of seconds from 0 to 86400" {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	for want, extra := range map[int]string{300: ``, 0: `,"descriptorOverlapSeconds":0`, 86400: `,"descriptorOverlapSeconds":86400`} {
		if cfg, err := parseEngineConfig([]byte(text("55", extra))); err != nil || cfg.descriptorOverlap != want {
			t.Fatalf("%q: %d %v", extra, cfg.descriptorOverlap, err)
		}
	}
	// at version 54 the same repin is a changed entry, and the member is
	// one /acquire does not know
	h, ref, first := newRepinRig(t, "", "close", "search")
	second := repinCapture(t, h, h.snapshotOf(ref, "2026-12-02T00:00:00Z", "close", "search"))
	h.f.entries["tickets"] = ticketsEntry(h.entry, ref, second, "")
	h.write(h.f.text(t, "54", rereadCallers(), "", "alpha", "tickets"))
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonChanged+": platform tickets changed in member descriptorStatements") {
		t.Fatalf("stderr at 54: %q", said)
	}
	h.g.descriptorSnapshots = false
	if code, out := h.call("s1", "close", first.snapshot, "a"); code != http.StatusBadRequest || !strings.Contains(out, "descriptorSnapshot") {
		t.Fatalf("a snapshot named at 54: %d %s", code, out)
	}
}

// The descriptor-repin body loads by its members, each of its form, and its
// order; a reason given exactly where the repin was refused, and repinned
// empty exactly there (#702).
func TestTheDescriptorRepinBodyIsReadByItsForm(t *testing.T) {
	from := descriptorProvenance{snapshot: "sha256:" + strings.Repeat("1", 64), statement: "sha256:" + strings.Repeat("2", 64), binding: "tickets@sha256:" + strings.Repeat("3", 64)}
	to := descriptorProvenance{snapshot: "sha256:" + strings.Repeat("4", 64), statement: "sha256:" + strings.Repeat("5", 64), binding: from.binding}
	digest := strings.Repeat("6", 64)
	entry := func(names ...string) []repinEntry {
		var out []repinEntry
		for _, n := range names {
			out = append(out, repinEntry{platform: n, scope: callerScopeA, from: from, to: to})
		}
		return out
	}
	cases := []struct {
		name  string
		body  func() *vObject
		loads bool
	}{
		{"applied", func() *vObject { return descriptorRepinBody(rereadApplied, entry("a", "b"), 300, digest, "") }, true},
		{"refused", func() *vObject {
			return descriptorRepinBody(rereadRefused, nil, 0, digest, reasonRepinCapture)
		}, true},
		{"a reason on an applied repin", func() *vObject {
			return descriptorRepinBody(rereadApplied, entry("a"), 300, digest, reasonRepinCapture)
		}, false},
		{"no reason on a refused repin", func() *vObject { return descriptorRepinBody(rereadRefused, nil, 300, digest, "") }, false},
		{"a refused repin naming a platform", func() *vObject {
			return descriptorRepinBody(rereadRefused, entry("a"), 300, digest, reasonRepinCapture)
		}, false},
		{"an applied repin naming none", func() *vObject { return descriptorRepinBody(rereadApplied, nil, 300, digest, "") }, false},
		{"a reason not of the set", func() *vObject { return descriptorRepinBody(rereadRefused, nil, 300, digest, reasonChanged) }, false},
		{"out of order", func() *vObject { return descriptorRepinBody(rereadApplied, entry("b", "a"), 300, digest, "") }, false},
		{"a name twice", func() *vObject { return descriptorRepinBody(rereadApplied, entry("a", "a"), 300, digest, "") }, false},
		{"an overlap past its bound", func() *vObject { return descriptorRepinBody(rereadApplied, entry("a"), 86401, digest, "") }, false},
		{"a pair off its form", func() *vObject {
			b := descriptorRepinBody(rereadApplied, entry("a"), 300, digest, "")
			list, _ := b.get("repinned")
			item := list.(vArray)[0].(*vObject)
			item.set("to", vString(to.snapshot))
			return b
		}, false},
		{"a member past the kind's", func() *vObject {
			b := descriptorRepinBody(rereadApplied, entry("a"), 300, digest, "")
			b.set("added", vArray{})
			return b
		}, false},
		{"no overlap", func() *vObject {
			b := descriptorRepinBody(rereadApplied, entry("a"), 300, digest, "")
			return without(b, "overlapSeconds")
		}, false},
	}
	key := newSigningKey(newSeedSigner(testSeed))
	keys := []reachedKey{{key: key.public, keyID: key.keyID, alg: key.alg}}
	for _, c := range cases {
		body := c.body()
		body.set("registryFrom", vInt(1))
		body.set("removalFrom", vInt(0))
		line, err := signedJournalEntry(key, operatorJournal, 0, "", "2026-12-06T00:00:00Z", body)
		if err != nil {
			t.Fatal(err)
		}
		if _, loads := loadJournalEntry(line[:len(line)-1], operatorJournal, keys); loads != c.loads {
			t.Fatalf("%s: loads %v, want %v", c.name, loads, c.loads)
		}
	}
}

// A retiring pair keeps a tool only under the effect it had: a tool whose
// declared effect the repin changed is dropped from it, as a removed one is,
// so a delegation is never held to the effect the earlier binding declared.
func TestARetiringPairDropsAToolWhoseEffectChanged(t *testing.T) {
	was := sourceSpec{
		argv:    []string{"adapter", "--tools=search,read,open", "--", "--tools=kept"},
		tools:   []string{"search", "read", "open"},
		effects: map[string]string{"search": "read", "read": "read", "open": "write"},
	}
	inForce := sourceSpec{
		tools:   []string{"search", "read", "new"},
		effects: map[string]string{"search": "write", "read": "read", "new": "read"},
	}
	got := retiringOf(was, inForce)
	if len(got.tools) != 1 || got.tools[0] != "read" {
		t.Fatalf("retiring tools %v, want [read]: search changed its effect, open was removed", got.tools)
	}
	if got.argv[1] != "--tools=read" || got.argv[3] != "--tools=kept" {
		t.Fatalf("retiring argv %v", got.argv)
	}
	if len(was.tools) != 3 || was.argv[1] != "--tools=search,read,open" {
		t.Fatalf("the spec in force before was changed: %v %v", was.tools, was.argv)
	}
}

// The two refusals a session meets when its instance is replaced carry a
// code beside the sentence; the left-open one is told by its fixed words.
func TestLeftOpenIsToldByItsFixedWords(t *testing.T) {
	if !leftOpen(fmt.Sprintf(refusalLeftOpen, "run-1.a_b")) {
		t.Fatal("the left-open refusal is not told")
	}
	for _, other := range []string{fmt.Sprintf(refusalHeldElsewhere, "s"), fmt.Sprintf(refusalOtherScope, "s"), fmt.Sprintf(refusalUnread, "s"), ""} {
		if leftOpen(other) {
			t.Fatalf("told as left open: %q", other)
		}
	}
	if sessionHeldElsewhereCode != "session_held_elsewhere" || sessionLeftOpenCode != "session_left_open" || descriptorSnapshotNotServedCode != "descriptor-snapshot-not-served" {
		t.Fatal("a refusal code a caller matches changed")
	}
}
