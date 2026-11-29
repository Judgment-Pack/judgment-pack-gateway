package main

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// identityMCPBinding is a remote mcp live operation, whose bearer an
// identity token step takes the place of.
const identityMCPBinding = `{"bindingVersion":"1","platform":"tickets","operations":{"live":{"shape":"mcp","server":{"url":"https://tickets.example/mcp","bearer":"TOKEN"},"tools":["query"],"licence":"Apache-2.0"}}}`

const identityStep = `,"tokenStep":{"identityToken":{"kind":"metadata","audience":"https://upstream.example"}}`

// An identity token step (ADR-0067) is the bearer of an http live source
// and of a remote mcp one: the adapter's flag in place of --bearer, no
// token endpoint, and the source run as a token step's, so the signer
// holds the sealed token.
func TestIdentityTokenStepIsTheBearerOfAnHTTPOrARemoteMCPSource(t *testing.T) {
	catalog := catalogWith(t, map[string]string{"records": tokenBinding, "tickets": identityMCPBinding})
	adapters := `,"adapters":"` + abs(t, t.TempDir(), "bin") + `"`
	for _, c := range []struct{ platform, binding, source string }{
		{"records", "records@" + digestOf(tokenBinding), "records/live"},
		{"tickets", "tickets@" + digestOf(identityMCPBinding), "tickets/live"},
	} {
		_, plain, err := load(t, atVersion(t, identityTokenVersion, catalog, adapters, tokenPlatformJSON(t, c.platform, c.binding, "engine-docs", ``, ``)))
		if err != nil {
			t.Fatal(err)
		}
		before := plain[c.source]
		_, sources, err := load(t, atVersion(t, identityTokenVersion, catalog, adapters, tokenPlatformJSON(t, c.platform, c.binding, "engine-docs", identityStep, ``)))
		if err != nil {
			t.Fatalf("%s: %v", c.platform, err)
		}
		live := sources[c.source]
		if !live.tokenStep || before.tokenStep || !slices.Contains(live.argv, "--identity-token-audience=https://upstream.example") || slices.ContainsFunc(live.argv, func(arg string) bool {
			return strings.HasPrefix(arg, "--bearer") || strings.HasPrefix(arg, "--token-endpoint") || strings.HasPrefix(arg, "--client-id") || strings.HasPrefix(arg, "--federated-")
		}) {
			t.Fatalf("%s: %q", c.platform, live.argv)
		}
		if len(live.argv) != len(before.argv) || !slices.ContainsFunc(before.argv, func(arg string) bool { return strings.HasPrefix(arg, "--bearer=") }) {
			t.Fatalf("%s: the step's flag is not in place of the bearer:\n%q\n%q", c.platform, before.argv, live.argv)
		}
	}
}

// identityToken is a version-53 member, the whole step, of kind metadata
// and an audience in its form; another kind of token step is still not
// taken by an mcp source. No refusal repeats a value it was given.
func TestIdentityTokenStepRefusals(t *testing.T) {
	catalog := catalogWith(t, map[string]string{"records": tokenBinding, "tickets": identityMCPBinding})
	records, tickets := "records@"+digestOf(tokenBinding), "tickets@"+digestOf(identityMCPBinding)
	previous := func() string { n, _ := strconv.Atoi(identityTokenVersion); return strconv.Itoa(n - 1) }()
	identity := func(inner string) string {
		return tokenPlatformJSON(t, "records", records, "engine-docs", `,"tokenStep":{"identityToken":{`+inner+`}}`, ``)
	}
	audienceForm := "identityToken: audience is 1 to 256 ASCII letters, digits and the characters . _ ~ : / @ -"
	for _, c := range []struct{ name, version, platform, want string }{
		{"under the version before", previous, tokenPlatformJSON(t, "records", records, "engine-docs", identityStep, ``), "credentials.live.tokenStep.identityToken is a version-" + identityTokenVersion + " member; engineVersion " + previous + " has no identityToken"},
		{"beside a token endpoint", identityTokenVersion, tokenPlatformJSON(t, "records", records, "engine-docs", `,"tokenStep":{"endpoint":"https://login.example/token","identityToken":{"kind":"metadata","audience":"https://upstream.example"}}`, ``), `unknown member "endpoint"`},
		{"another kind", identityTokenVersion, identity(`"kind":"file","audience":"https://upstream.example"`), `identityToken: kind is "metadata"`},
		{"an address", identityTokenVersion, identity(`"kind":"metadata","audience":"https://upstream.example","address":"http://10.0.0.1"`), `identityToken: unknown member "address"`},
		{"no audience", identityTokenVersion, identity(`"kind":"metadata"`), `identityToken: missing member "audience"`},
		{"an audience adding a query member", identityTokenVersion, identity(`"kind":"metadata","audience":"https://upstream.example?audience=other"`), audienceForm},
		{"an audience of 257 bytes", identityTokenVersion, identity(`"kind":"metadata","audience":"` + strings.Repeat("u", 257) + `"`), audienceForm},
		{"a client assertion step on an mcp source", identityTokenVersion, tokenPlatformJSON(t, "tickets", tickets, "engine-docs", `,"tokenStep":{"endpoint":"https://login.example/token","clientId":"client-7","privateKey":"SIGNING_KEY"}`, ``), "which alone takes one"},
	} {
		_, _, err := load(t, atVersion(t, c.version, catalog, ``, c.platform))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: want %q, got %v", c.name, c.want, err)
		}
		for _, value := range []string{"upstream.example", "10.0.0.1", `"file"`, "uuuu", "login.example"} {
			if strings.Contains(err.Error(), value) {
				t.Fatalf("%s: the refusal repeats a value it was given: %v", c.name, err)
			}
		}
	}
}

// The token step's run takes --token-only among the adapter's own flags,
// never among a server's words after "--"; the identity flag replaces the
// bearer before "--" alone.
func TestTokenStepFlagsStayAmongTheAdaptersOwn(t *testing.T) {
	if got := withAdapterFlag([]string{"a", "--x", "--", "--y"}, "--token-only"); !slices.Equal(got, []string{"a", "--x", "--token-only", "--", "--y"}) {
		t.Fatalf("%q", got)
	}
	if got := withAdapterFlag([]string{"a", "--x"}, "--token-only"); !slices.Equal(got, []string{"a", "--x", "--token-only"}) {
		t.Fatalf("%q", got)
	}
	op := operation{url: "https://tickets.example/mcp", bearer: "TOKEN"}
	step := &tokenStepConfig{identityAudience: "https://upstream.example"}
	got := identityBearerArgv([]string{"a", "--bearer=TOKEN", "--", "--bearer=TOKEN"}, op, step)
	if !slices.Equal(got, []string{"a", "--identity-token-audience=https://upstream.example", "--", "--bearer=TOKEN"}) {
		t.Fatalf("%q", got)
	}
}
