package main

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// A platform with scopes (engineVersion 59, ADR-0077). Every scope
// identifier, directory id and host is synthetic.

const (
	dirA = "00000000-0000-0000-0000-000000000001"
	dirB = "00000000-0000-0000-0000-000000000002"
	dirC = "00000000-0000-0000-0000-000000000003"
)

// scopedStep is a token step whose endpoint and requestScope name the
// directory parameter.
const scopedStep = `,"tokenStep":{"endpoint":"https://login.example.test/{directory}/oauth2/token","clientId":"client-7","privateKey":"SIGNING_KEY","requestScope":"api://{directory}/.default"}`

// scopedFixture is the text of a configuration whose platform records gives
// scopes: one credentials path for every text, so that two texts differ in
// what a test changes alone.
type scopedFixture struct {
	template, ref, creds string
}

func newScopedFixture(t *testing.T) scopedFixture {
	t.Helper()
	catalog := catalogWith(t, map[string]string{"records": tokenBinding})
	return scopedFixture{
		template: strings.Replace(engineJSON(t, catalog, "", "@PLATFORMS@"), `"engineVersion":"1"`, `"engineVersion":"@VERSION@"`, 1),
		ref:      "records@" + digestOf(tokenBinding),
		creds:    abs(t, t.TempDir(), "records-live.json"),
	}
}

// text is the configuration at version, the token step step, and the
// members extra after user.
func (f scopedFixture) text(t *testing.T, version, step, extra string) string {
	t.Helper()
	entry := `"records":{"binding":"` + f.ref + `","credentials":{"live":{"file":"` + f.creds + `"` + step + `}},"user":"engine-docs"` + extra + `}`
	return strings.Replace(strings.Replace(f.template, "@VERSION@", version, 1), "@PLATFORMS@", entry, 1)
}

// scopes is the members scopeParameters, directory a uuid, and scopes, each
// scope=directory pair given.
func scopes(pairs ...string) string {
	var items []string
	for _, pair := range pairs {
		scope, dir, _ := strings.Cut(pair, "=")
		items = append(items, `"`+scope+`":{"directory":"`+dir+`"}`)
	}
	return `,"scopeParameters":{"directory":"uuid"},"scopes":{` + strings.Join(items, ",") + `}`
}

// Each scope is a source of its own, fixed to its scope identifier alone:
// its token endpoint and request scope are filled from its parameters, its
// sealed token's key is derived for it, and its token is kept under its own
// key. A request names the platform's source and a scope; a scope the
// platform does not serve, none, or the key itself as a name is no source.
func TestAPlatformWithScopesServesEachScopeApart(t *testing.T) {
	f := newScopedFixture(t)
	_, sources, err := load(t, f.text(t, "59", scopedStep, scopes("tenant-a="+dirA, "tenant-b="+dirB)))
	if err != nil {
		t.Fatal(err)
	}
	if _, plain := sources["records/live"]; plain || len(sources) != 2 {
		t.Fatalf("sources: %v", slices.Sorted(func(yield func(string) bool) {
			for name := range sources {
				yield(name)
			}
		}))
	}
	for scope, dir := range map[string]string{"tenant-a": dirA, "tenant-b": dirB} {
		spec, known, unmatched := resolveSource(sources, "records/live", requestedScope{value: scope, named: true})
		if !known || unmatched || spec.scope != scope {
			t.Fatalf("%s: known %v, unmatched %v, scope %q", scope, known, unmatched, spec.scope)
		}
		want := []string{"--token-endpoint=https://login.example.test/" + dir + "/oauth2/token", "--token-scope=api://" + dir + "/.default", sealScopeFlag + scope}
		for _, arg := range want {
			if !slices.Contains(spec.argv, arg) {
				t.Fatalf("%s: %q lacks %s", scope, spec.argv, arg)
			}
		}
		for _, arg := range spec.argv {
			if strings.ContainsAny(arg, "{}") {
				t.Fatalf("%s: a placeholder left in %s", scope, arg)
			}
		}
		other := map[string]string{"tenant-a": "tenant-b", "tenant-b": "tenant-a"}[scope]
		if acquisitionHeld(spec, requestedScope{value: other, named: true}, scopeReach{every: true}) {
			t.Fatalf("%s's source holds a request naming %s", scope, other)
		}
	}
	a, _, _ := resolveSource(sources, "records/live", requestedScope{value: "tenant-a", named: true})
	b, _, _ := resolveSource(sources, "records/live", requestedScope{value: "tenant-b", named: true})
	if acquisitionTokenKey("records/live", a) == acquisitionTokenKey("records/live", b) {
		t.Fatal("two scopes keep one token")
	}
	for _, asked := range []requestedScope{{value: "tenant-c", named: true}, {}} {
		if _, known, unmatched := resolveSource(sources, "records/live", asked); known || !unmatched {
			t.Fatalf("%+v: known %v, unmatched %v", asked, known, unmatched)
		}
	}
	if _, known, unmatched := resolveSource(sources, scopedSourceKey("records/live", "tenant-a"), requestedScope{value: "tenant-a", named: true}); known || unmatched {
		t.Fatal("a source's key is a name a request may give")
	}
	if !sourceNamed(sources, "records/live") || sourceNamed(sources, "other/live") {
		t.Fatal("sourceNamed")
	}
}

// Every scope's parameters are held when the configuration is read: a value
// out of its form, an attempt to leave the path, a placeholder no parameter
// is declared for, a scope that gives too few or too many, a placeholder in
// the host, two scopes filling one token request, and the members below
// version 59 each refuse the configuration, and no refusal repeats a value.
func TestScopeParametersAreHeldWhenTheConfigurationIsRead(t *testing.T) {
	f := newScopedFixture(t)
	label := func(value string) string {
		return `,"scopeParameters":{"directory":"label"},"scopes":{"tenant-a":{"directory":"` + value + `"}}`
	}
	for _, c := range []struct{ name, version, step, extra, value string }{
		{"not a uuid", "59", scopedStep, scopes("tenant-a=not-a-uuid"), "not-a-uuid"},
		{"a slash", "59", scopedStep, scopes("tenant-a=" + dirA + "/x"), dirA + "/x"},
		{"a query", "59", scopedStep, label("a?b"), "a?b"},
		{"a fragment", "59", scopedStep, label("a#b"), "a#b"},
		{"user information", "59", scopedStep, label("user@evil"), "user@evil"},
		{"an escape", "59", scopedStep, label("%2F"), "%2F"},
		{"a dot segment", "59", scopedStep, label(".."), ".."},
		{"a host", "59", scopedStep, label("evil.example.test"), "evil.example.test"},
		{"an alnumId with an escape", "59", scopedStep, `,"scopeParameters":{"directory":"alnumId"},"scopes":{"tenant-a":{"directory":"a%2Fb"}}`, "a%2Fb"},
		{"a free pattern", "59", scopedStep, `,"scopeParameters":{"directory":"^.*$"},"scopes":{"tenant-a":{"directory":"` + dirA + `"}}`, "^.*$"},
		{"an undeclared placeholder", "59", strings.Replace(scopedStep, "{directory}/oauth2", "{tenant}/oauth2", 1), scopes("tenant-a=" + dirA), ""},
		{"a parameter too few", "59", scopedStep, `,"scopeParameters":{"directory":"uuid"},"scopes":{"tenant-a":{}}`, ""},
		{"a parameter too many", "59", scopedStep, `,"scopeParameters":{"directory":"uuid"},"scopes":{"tenant-a":{"directory":"` + dirA + `","region":"a"}}`, ""},
		{"a declared parameter nothing uses", "59", scopedStep, `,"scopeParameters":{"directory":"uuid","region":"label"},"scopes":{"tenant-a":{"directory":"` + dirA + `","region":"a"}}`, ""},
		{"a placeholder in the host", "59", strings.Replace(scopedStep, "login.example.test/{directory}", "{directory}.example.test", 1), scopes("tenant-a=" + dirA), ""},
		{"plain http", "59", strings.Replace(scopedStep, "https://login.example.test", "http://127.0.0.1", 1), scopes("tenant-a=" + dirA), ""},
		{"an unpaired brace", "59", strings.Replace(scopedStep, "/oauth2", "/{oauth2", 1), scopes("tenant-a=" + dirA), ""},
		{"two scopes, one token request", "59", scopedStep, scopes("tenant-a="+dirA, "tenant-b="+dirA), ""},
		{"scope beside scopes", "59", scopedStep, `,"scope":"tenant-z"` + scopes("tenant-a="+dirA), ""},
		{"scopes alone", "59", scopedStep, `,"scopes":{"tenant-a":{"directory":"` + dirA + `"}}`, ""},
		{"no token step", "59", ``, scopes("tenant-a=" + dirA), ""},
		{"a placeholder with no scopes", "59", scopedStep, ``, ""},
		{"below version 59", "58", scopedStep, scopes("tenant-a=" + dirA), ""},
	} {
		_, _, err := load(t, f.text(t, c.version, c.step, c.extra))
		if err == nil {
			t.Fatalf("%s: the configuration was read", c.name)
		}
		if c.value != "" && strings.Contains(err.Error(), c.value) {
			t.Fatalf("%s: the refusal repeats the value: %v", c.name, err)
		}
	}
}

// A configuration that gives no scopes derives at version 59 the source it
// derived at 58, byte for byte, and its token is kept as before.
func TestAConfigurationWithoutScopesDerivesAsBefore(t *testing.T) {
	f := newScopedFixture(t)
	step := `,"tokenStep":{"endpoint":"https://login.example.test/` + dirA + `/oauth2/token","clientId":"client-7","privateKey":"SIGNING_KEY"}`
	for _, extra := range []string{``, `,"scope":"tenant-a"`} {
		_, before, err := load(t, f.text(t, "58", step, extra))
		if err != nil {
			t.Fatal(err)
		}
		_, after, err := load(t, f.text(t, "59", step, extra))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before, after) || slices.ContainsFunc(after["records/live"].argv, func(arg string) bool { return strings.HasPrefix(arg, sealScopeFlag) }) {
			t.Fatalf("%q: the source changed:\n%+v\n%+v", extra, before["records/live"], after["records/live"])
		}
		if key := acquisitionTokenKey("records/live", after["records/live"]); key != (tokenKey{source: "records/live", scope: after["records/live"].scope}) {
			t.Fatalf("%q: token key %+v", extra, key)
		}
	}
}

// rereadOf is the re-read of next against was in force.
func rereadOf(t *testing.T, was, next string) (rereadDiff, *rereadRefusal) {
	t.Helper()
	inCfg, _, err := load(t, was)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := load(t, next)
	if err != nil {
		t.Fatal(err)
	}
	inDoc, err := parseJSON([]byte(was))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseJSON([]byte(next))
	if err != nil {
		t.Fatal(err)
	}
	in := configInForce{doc: inDoc.(*vObject), platforms: platformsByName(inCfg.platforms), bindings: inCfg.bindings}
	return diffConfigurations(in, doc.(*vObject), cfg)
}

// A re-read that adds a scope to an entry that stays, or removes one, is not
// a change of the entry: the scope is added or removed alone, journaled by
// platform and scope, its source alone is the slice's, and the removal drops
// that scope's token alone. A scope that stays with other parameters, or
// any other difference in the entry beside an added scope, refuses the
// whole re-read.
func TestARereadAddsAndRemovesAScopeOfAnEntryThatStays(t *testing.T) {
	f := newScopedFixture(t)
	ab := f.text(t, "59", scopedStep, scopes("tenant-a="+dirA, "tenant-b="+dirB))
	abc := f.text(t, "59", scopedStep, scopes("tenant-a="+dirA, "tenant-b="+dirB, "tenant-c="+dirC))
	ac := f.text(t, "59", scopedStep, scopes("tenant-a="+dirA, "tenant-c="+dirC))

	d, refused := rereadOf(t, ab, abc)
	if refused != nil || len(d.added) != 1 || len(d.removed) != 0 || !d.added[0].scopeSlice || !d.changing[limitScopeKey("tenant-c")] || len(d.changing) != 1 {
		t.Fatalf("add: %+v, %v", d, refused)
	}
	if got := rereadMember(rereadBody(rereadApplied, d.added, d.removed, "sha256:x", ""), "added"); got != `[{"platform":"records","scope":"`+limitScopeKey("tenant-c")+`"}]` {
		t.Fatalf("journaled: %s", got)
	}
	if !ownsSource(d.added[0], scopedSourceKey("records/live", "tenant-c")) || ownsSource(d.added[0], scopedSourceKey("records/live", "tenant-a")) {
		t.Fatal("the added scope's slice owns another scope's source")
	}

	d, refused = rereadOf(t, abc, ac)
	if refused != nil || len(d.removed) != 1 || len(d.added) != 0 || !d.removing[limitScopeKey("tenant-b")] || len(d.removing) != 1 {
		t.Fatalf("remove: %+v, %v", d, refused)
	}
	var c tokenCache
	for _, scope := range []string{"tenant-a", "tenant-b", "tenant-c"} {
		c.entryLocked(tokenKey{source: "records/live", scope: scope}).sealed = "sealed-" + scope
	}
	gone := map[string]bool{}
	for _, name := range []string{scopedSourceKey("records/live", "tenant-a"), scopedSourceKey("records/live", "tenant-b"), scopedSourceKey("records/live", "tenant-c")} {
		if ownsSource(d.removed[0], name) {
			gone[name] = true
		}
	}
	c.dropSources(gone)
	if len(c.entries) != 2 || c.entries[tokenKey{source: "records/live", scope: "tenant-b"}] != nil {
		t.Fatalf("tokens after the removal: %v", c.entries)
	}

	changed := f.text(t, "59", scopedStep, scopes("tenant-a="+dirC, "tenant-b="+dirB))
	if _, refused := rereadOf(t, ab, changed); refused == nil || refused.reason != reasonChanged {
		t.Fatalf("a staying scope's parameters changed: %v", refused)
	}
	other := f.text(t, "59", strings.Replace(scopedStep, "client-7", "client-8", 1), scopes("tenant-a="+dirA, "tenant-b="+dirB, "tenant-c="+dirC))
	if _, refused := rereadOf(t, ab, other); refused == nil || refused.reason != reasonChanged {
		t.Fatalf("an added scope beside a changed member: %v", refused)
	}
}
