package main

// {alnumId} with upper-case letters from engine version 53 (ADR-0045,
// Amendment A2; gateway #641): the request table holds the forms
// (testdata/http-requests/cases.json, alnum-id-mixed-case); this holds
// that the version is what turns them on, for the engine's own check and
// for adapter-http's.

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestAlnumIDAdmitsUpperCaseFromVersion53(t *testing.T) {
	binding := strings.Replace(tokenBinding, `"paths":["/records"]`, `"paths":["/records/{alnumId}"]`, 1)
	catalog := catalogWith(t, map[string]string{"records": binding})
	ref := "records@" + digestOf(binding)
	adapters := `,"adapters":"` + abs(t, t.TempDir(), "bin") + `"`
	members := `"endpoint":"https://oauth.example/token","signedBy":{"kind":"credentials-api","serviceAccount":"` + testDelegatedAccount + `"},"subject":"admin@example.com","requestScope":"` + testDelegatedScopes + `"`
	text := atVersion(t, approvalRecordsVersion, catalog, adapters, tokenPlatformJSON(t, "records", ref, "engine-docs", `,"tokenStep":{`+members+`}`, ``))
	refused := fmt.Sprintf(errTokenRequestNotAdmitted, "records/live")
	for _, c := range []struct {
		version string
		mixed   bool
	}{{approvalRecordsVersion, false}, {mixedCaseIDVersion, true}} {
		_, sources, err := load(t, strings.Replace(text, `"engineVersion":"`+approvalRecordsVersion+`"`, `"engineVersion":"`+c.version+`"`, 1))
		if err != nil {
			t.Fatal(err)
		}
		live := sources["records/live"]
		if live.requestMixedCaseIDs != c.mixed || slices.Contains(live.argv, "--alnum-id-case=mixed") != c.mixed || (c.mixed && live.argv[len(live.argv)-1] != "--alnum-id-case=mixed") {
			t.Fatalf("version %s: %v %q", c.version, live.requestMixedCaseIDs, live.argv)
		}
		for _, id := range []string{"c03x8tuzt3kzz0ym", "C03x8TUZT3kzz0ym", strings.Repeat("Z9", 32), strings.Repeat("Z", 65), "C0-AB", "C0%41B"} {
			err := tokenStepAdmits("records/live", live, []byte(`{"path":"/records/`+id+`","method":"GET"}`))
			lower := strings.ToLower(id) == id
			want := len(id) <= 64 && !strings.ContainsAny(id, "-%") && (lower || c.mixed)
			if (err == nil) != want || (err != nil && err.Error() != refused) {
				t.Errorf("version %s, %s: %v", c.version, id, err)
			}
		}
	}
	plain := catalogWith(t, map[string]string{"records": tokenBinding})
	_, sources, err := load(t, atVersion(t, mixedCaseIDVersion, plain, adapters, tokenPlatformJSON(t, "records", "records@"+digestOf(tokenBinding), "engine-docs", `,"tokenStep":{`+members+`}`, ``)))
	if err != nil || slices.Contains(sources["records/live"].argv, "--alnum-id-case=mixed") || sources["records/live"].requestMixedCaseIDs {
		t.Fatalf("a binding without {alnumId} is handed no case flag: %v", err)
	}
}
