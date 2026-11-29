package main

// A signedBy token step's scopes under the read-only rule (ADR-0045,
// Amendment A1; gateway #640), against the table adapter-http is tested
// against too (testdata/delegated-scopes/cases.json).

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type delegatedScopeCase struct {
	Name         string `json:"name"`
	RequestScope string `json:"requestScope"`
	Rule         string `json:"rule"`
	List         string `json:"list"`
}

func readDelegatedScopeCases(t *testing.T) []delegatedScopeCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "delegated-scopes", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		About []string             `json:"about"`
		Cases []delegatedScopeCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&table); err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]int{}
	for _, c := range table.Cases {
		if !slices.Contains([]string{"admitted", "form", "refused"}, c.Rule) || !slices.Contains([]string{"admitted", "refused"}, c.List) {
			t.Fatalf("%s: rule %q, list %q", c.Name, c.Rule, c.List)
		}
		outcomes["rule "+c.Rule]++
		outcomes["list "+c.List]++
	}
	if len(outcomes) != 5 {
		t.Fatalf("the table holds a case of each outcome: %v", outcomes)
	}
	return table.Cases
}

// delegatedScopeConfig is a configuration of one platform, records, whose
// signedBy step asks for scope, at version.
func delegatedScopeConfig(t *testing.T, version, scope string) string {
	t.Helper()
	catalog := catalogWith(t, map[string]string{"records": tokenBinding})
	ref := "records@" + digestOf(tokenBinding)
	adapters := `,"adapters":"` + abs(t, t.TempDir(), "bin") + `"`
	quoted, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	members := `"endpoint":"https://oauth.example/token","signedBy":{"kind":"credentials-api","serviceAccount":"` + testDelegatedAccount + `"},"subject":"admin@example.com","requestScope":` + string(quoted)
	return atVersion(t, version, catalog, adapters, tokenPlatformJSON(t, "records", ref, "engine-docs", `,"tokenStep":{`+members+`}`, ``))
}

// scopesOfBytes is ten distinct scopes of the rule's form, n bytes in all.
func scopesOfBytes(n int) string {
	var scopes []string
	for i := 0; i < 9; i++ {
		scopes = append(scopes, delegatedScopePrefix+"s"+strconv.Itoa(i)+strings.Repeat("x", 50)+".readonly")
	}
	joined := strings.Join(scopes, " ")
	rest := n - len(joined) - 1 - len(delegatedScopePrefix) - len(".readonly")
	return joined + " " + delegatedScopePrefix + "t" + strings.Repeat("x", rest-1) + ".readonly"
}

// From version 53 a signedBy step's requestScope is held to the rule: each
// scope under https://www.googleapis.com/auth/ with a name of lowercase
// labels whose last is readonly, each once, none the refusal list names,
// at most 1024 bytes. adapter-http is told so, and /posture shows the
// scopes. A refusal repeats no value.
func TestDelegatedScopesAreHeldToTheReadOnlyRuleFromVersion53(t *testing.T) {
	for _, c := range readDelegatedScopeCases(t) {
		_, sources, err := load(t, delegatedScopeConfig(t, delegatedScopeRuleVersion, c.RequestScope))
		switch c.Rule {
		case "admitted":
			live := sources["records/live"]
			if err != nil || !slices.Contains(live.argv, "--token-scope="+c.RequestScope) || !slices.Contains(live.argv, "--token-scope-rule=readonly") || live.tokenScopes != c.RequestScope {
				t.Errorf("%s: admitted under the rule: %v %q", c.Name, err, live.argv)
			}
		case "form":
			if err == nil || !strings.HasSuffix(err.Error(), "credentials.live.tokenStep: "+errDelegatedScopeRule) {
				t.Errorf("%s: refused by the rule's form: %v", c.Name, err)
			}
		case "refused":
			if err == nil || !strings.HasSuffix(err.Error(), "credentials.live.tokenStep: "+errDelegatedScopeRefused) {
				t.Errorf("%s: refused by name: %v", c.Name, err)
			}
		}
		if err != nil && len(c.RequestScope) > len(delegatedScopePrefix) && strings.Contains(err.Error(), c.RequestScope) {
			t.Errorf("%s: the refusal repeats the scope: %v", c.Name, err)
		}
	}
	for _, c := range []struct {
		bytes int
		ok    bool
	}{{1024, true}, {1025, false}} {
		scope := scopesOfBytes(c.bytes)
		if len(scope) != c.bytes {
			t.Fatalf("%d bytes: %d", c.bytes, len(scope))
		}
		_, _, err := load(t, delegatedScopeConfig(t, delegatedScopeRuleVersion, scope))
		if (err == nil) != c.ok || (!c.ok && !strings.HasSuffix(err.Error(), errDelegatedScopeRule)) {
			t.Errorf("a requestScope of %d bytes: %v", c.bytes, err)
		}
	}
}

// Below version 53 the five scopes are the step's, as before: the same
// refusal, word for word, the same command line without the rule's flag,
// and no posture line.
func TestDelegatedScopesBelowVersion53AreTheFive(t *testing.T) {
	refusal := "engine configuration: platform records: credentials.live.tokenStep: requestScope is one or more of the Admin SDK's read-only scopes ADR-0045 lists, each once, separated by single spaces"
	for _, c := range readDelegatedScopeCases(t) {
		for _, version := range []string{delegatedTokenVersion, approvalRecordsVersion} {
			_, sources, err := load(t, delegatedScopeConfig(t, version, c.RequestScope))
			if c.List == "refused" {
				if err == nil || err.Error() != refusal {
					t.Errorf("%s at %s: %v", c.Name, version, err)
				}
				continue
			}
			live := sources["records/live"]
			want := []string{"--token-endpoint=https://oauth.example/token", "--signed-by-service-account=" + testDelegatedAccount, "--token-subject=admin@example.com", "--token-scope=" + c.RequestScope}
			at := slices.Index(live.argv, want[0])
			if err != nil || at < 0 || !reflect.DeepEqual(live.argv[at:at+4], want) || slices.Contains(live.argv, "--token-scope-rule=readonly") || live.tokenScopes != "" || delegatedScopesLines(sources) != nil {
				t.Errorf("%s at %s: %v %q", c.Name, version, err, live.argv)
			}
		}
	}
	// Under the rule the same step differs by the rule's flag, the scopes
	// posture shows and {alnumId}'s case (mixedCaseIDVersion, the same 53),
	// and by nothing else.
	five := "https://www.googleapis.com/auth/admin.reports.audit.readonly"
	text := delegatedScopeConfig(t, approvalRecordsVersion, five)
	_, before, err := load(t, text)
	if err != nil {
		t.Fatal(err)
	}
	_, after, err := load(t, strings.Replace(text, `"engineVersion":"`+approvalRecordsVersion+`"`, `"engineVersion":"`+delegatedScopeRuleVersion+`"`, 1))
	if err != nil {
		t.Fatal(err)
	}
	ruled := after["records/live"]
	ruled.argv = slices.DeleteFunc(slices.Clone(ruled.argv), func(arg string) bool { return arg == "--token-scope-rule=readonly" })
	ruled.tokenScopes = ""
	ruled.requestMixedCaseIDs = false
	if len(ruled.argv) != len(after["records/live"].argv)-1 || !reflect.DeepEqual(before["records/live"], ruled) {
		t.Fatalf("a version-53 step differs from a version-52 one by more than the rule: %q %q", before["records/live"].argv, after["records/live"].argv)
	}
}

// /posture shows the scopes each rule-held step asks for, as configured,
// and a configuration whose steps are held to the five shows no such line.
func TestPostureShowsTheDelegatedScopesAskedFor(t *testing.T) {
	scope := "https://www.googleapis.com/auth/drive.readonly https://www.googleapis.com/auth/admin.directory.user.readonly"
	_, sources, err := load(t, delegatedScopeConfig(t, delegatedScopeRuleVersion, scope))
	if err != nil {
		t.Fatal(err)
	}
	var found *postureLine
	for _, l := range hostPosture(postureInput{configured: true, sources: sources, public: true}).lines {
		if l.name == protectionDelegatedScopes {
			found = &l
		}
	}
	if found == nil || found.state != postureEnforced || !strings.HasSuffix(found.reason, `: "records/live" asks for `+scope) || strings.Contains(found.reason, "admin@example.com") || strings.Contains(found.reason, testDelegatedAccount) {
		t.Fatalf("the posture line: %+v", found)
	}
	_, five, err := load(t, delegatedScopeConfig(t, approvalRecordsVersion, testDelegatedScopes))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range hostPosture(postureInput{configured: true, sources: five, public: true}).lines {
		if l.name == protectionDelegatedScopes {
			t.Fatalf("a version-52 configuration's posture: %+v", l)
		}
	}
}
