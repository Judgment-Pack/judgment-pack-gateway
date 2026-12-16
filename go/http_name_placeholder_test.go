package main

import (
	"strings"
	"testing"
)

// The binding, rather than a caller, pins the admitted segment form. Earlier
// configuration readings must reject both new forms before serving a source.
func TestHTTPNameAndOpaqueIDTemplatesRequireVersion64(t *testing.T) {
	for _, placeholder := range []string{"{name}", "{opaqueId}"} {
		t.Run(placeholder, func(t *testing.T) {
			raw := strings.Replace(templatedBinding, "{id}", placeholder, 1)
			ref := "postgres@" + digestOf(raw)
			catalog := catalogWith(t, map[string]string{"postgres": raw})
			platform := platformJSONFor(t, "records", ref, "engine-docs", "", "live")
			for _, version := range []string{"31", "33", "53", "63"} {
				if _, _, err := load(t, atVersion(t, version, catalog, "", platform)); err == nil ||
					!strings.Contains(err.Error(), "a path template of "+placeholder) ||
					!strings.Contains(err.Error(), "a version-64 member") {
					t.Fatalf("version %s accepted %s or gave the wrong refusal: %v", version, placeholder, err)
				}
			}
			_, sources, err := load(t, atVersion(t, "64", catalog, "", platform))
			if err != nil {
				t.Fatal(err)
			}
			if got := argumentValue(sources["records/live"].argv, "--paths="); got != "/groups,/groups/"+placeholder+"/members" {
				t.Fatalf("the pinned template was changed: %q", got)
			}
		})
	}
}
