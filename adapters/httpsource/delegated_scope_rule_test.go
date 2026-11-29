package httpsource

// --token-scope under --token-scope-rule=readonly (ADR-0045, Amendment A1;
// gateway #640), against the table the engine is tested against too
// (testdata/delegated-scopes/cases.json): the adapter refuses what the
// engine refuses, under the rule and under the five scopes.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "delegated-scopes", "cases.json"))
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
	if len(table.Cases) == 0 {
		t.Fatal("the table holds no case")
	}
	return table.Cases
}

func TestDelegatedScopesAreHeldAsTheEngineHoldsThem(t *testing.T) {
	good := newDelegatedStubs(t).config(t)
	sentences := map[string]string{
		"rule form":    "--token-scope is 1 to 1024 bytes of scopes separated by single spaces, each once,",
		"rule refused": "--token-scope names a scope ADR-0045 refuses by name",
		"list refused": "--token-scope is one or more of the Admin SDK's read-only scopes ADR-0045 lists",
	}
	for _, c := range readDelegatedScopeCases(t) {
		for _, rule := range []string{scopeRuleReadOnly, ""} {
			step := *good.Token
			step.Scope, step.ScopeRule = c.RequestScope, rule
			_, err := holdTokenStep(&step)
			reading, want := "list", c.List
			if rule != "" {
				reading, want = "rule", c.Rule
			}
			if want == "admitted" {
				if err != nil {
					t.Errorf("%s under the %s: %v", c.Name, reading, err)
				}
				continue
			}
			if err == nil || !strings.HasPrefix(err.Error(), sentences[reading+" "+want]) {
				t.Errorf("%s under the %s: %v", c.Name, reading, err)
			}
			if err != nil && len(c.RequestScope) > len(ruleScopePrefix) && strings.Contains(err.Error(), c.RequestScope) {
				t.Errorf("%s: the refusal repeats the scope: %v", c.Name, err)
			}
		}
	}
	var scopes []string
	for i := 0; i < 9; i++ {
		scopes = append(scopes, ruleScopePrefix+"s"+strconv.Itoa(i)+strings.Repeat("x", 50)+".readonly")
	}
	joined := strings.Join(scopes, " ")
	rest := 1024 - len(joined) - 1 - len(ruleScopePrefix) - len(".readonly")
	for _, c := range []struct {
		scope string
		ok    bool
	}{
		{joined + " " + ruleScopePrefix + "t" + strings.Repeat("x", rest-1) + ".readonly", true},
		{joined + " " + ruleScopePrefix + "t" + strings.Repeat("x", rest) + ".readonly", false},
	} {
		step := *good.Token
		step.Scope, step.ScopeRule = c.scope, scopeRuleReadOnly
		if _, err := holdTokenStep(&step); (err == nil) != c.ok || (!c.ok && !strings.HasPrefix(err.Error(), sentences["rule form"])) {
			t.Errorf("a --token-scope of %d bytes: %v", len(c.scope), err)
		}
	}
	other := *good.Token
	other.ScopeRule = "any"
	if _, err := holdTokenStep(&other); err == nil || err.Error() != "--token-scope-rule is readonly" {
		t.Errorf("another rule: %v", err)
	}
	keyed := TokenStep{Endpoint: "https://login.example/token", ClientID: "client-7", KeyMember: "KEY", Scope: "https://www.googleapis.com/auth/drive.readonly", ScopeRule: scopeRuleReadOnly}
	if _, err := holdTokenStep(&keyed); err == nil || !strings.HasPrefix(err.Error(), "--token-scope-rule is for a step signed by the credentials API") {
		t.Errorf("the rule beside a key: %v", err)
	}
}
