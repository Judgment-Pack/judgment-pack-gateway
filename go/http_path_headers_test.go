package main

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestHTTPPathHeadersDerivePinnedGETAndPOSTSources(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		t.Run(method, func(t *testing.T) {
			bodyLimit := ""
			if method == "POST" {
				bodyLimit = `,"maxBodyBytes":256`
			}
			bindingText := httpLive(`,"endpoint":"https://records.example/api","paths":["/read","/other"],"methods":["` + method + `"],"bearer":"KEY","headers":["Accept=application/json"],"pathHeaders":{"/read":["X-Mode=detail,summary=a"],"/other":["X-Mode=plain"]}` + bodyLimit)
			catalog := catalogWith(t, map[string]string{"p": bindingText})
			platform := platformJSONFor(t, "records", "p@"+digestOf(bindingText), "engine-docs", "", "live")
			_, sources, err := load(t, atVersion(t, emptyScopesVersion, catalog, "", platform))
			if err != nil {
				t.Fatal(err)
			}
			argv := sources["records/live"].argv
			if argumentValue(argv, "--methods=") != method || !slices.Contains(argv, `--path-header=["/other",["X-Mode=plain"]]`) || !slices.Contains(argv, `--path-header=["/read",["X-Mode=detail,summary=a"]]`) {
				t.Fatalf("derived pinned headers or method: %v", argv)
			}
			if method == "POST" && argumentValue(argv, "--max-body=") != "256" {
				t.Fatalf("POST body bound was not carried to the adapter: %v", argv)
			}
		})
	}
	b, err := parseBinding([]byte(httpLive(`,"endpoint":"https://records.example","paths":["/read"],"bearer":"KEY","pathHeaders":{"/read":["X-Mode=detail"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	if required, err := httpTemplatesMatch(b, "p", "63"); err == nil || required != emptyScopesVersion || !strings.Contains(err.Error(), "pathHeaders") {
		t.Fatalf("version 63 accepted pathHeaders: required %s, error %v", required, err)
	}
}

func TestHTTPPathHeadersRefusals(t *testing.T) {
	const base = `,"endpoint":"https://records.example","paths":["/v1.0/read","/v1.0/other","/v1.0/items/{id}"],"methods":["GET"],"bearer":"KEY"`
	for _, tc := range []struct{ name, extra string }{
		{"null", `,"pathHeaders":null`},
		{"array", `,"pathHeaders":[]`},
		{"empty object", `,"pathHeaders":{}`},
		{"unknown path", `,"pathHeaders":{"/other":["X-Mode=a"]}`},
		{"template key", `,"pathHeaders":{"/v1.0/items/{id}":["X-Mode=a"]}`},
		{"expanded template key", `,"pathHeaders":{"/v1.0/items/00000000-0000-0000-0000-000000000001":["X-Mode=a"]}`},
		{"non-array", `,"pathHeaders":{"/v1.0/read":"X-Mode=a"}`},
		{"null value", `,"pathHeaders":{"/v1.0/read":null}`},
		{"empty array", `,"pathHeaders":{"/v1.0/read":[]}`},
		{"non-string", `,"pathHeaders":{"/v1.0/read":[false]}`},
		{"invalid name", `,"pathHeaders":{"/v1.0/read":["X Mode=a"]}`},
		{"empty value", `,"pathHeaders":{"/v1.0/read":["X-Mode="]}`},
		{"whitespace", `,"pathHeaders":{"/v1.0/read":["X-Mode= a"]}`},
		{"control", `,"pathHeaders":{"/v1.0/read":["X-Mode=a\r\nInjected: yes"]}`},
		{"non-ascii", `,"pathHeaders":{"/v1.0/read":["X-Mode=café"]}`},
		{"credential", `,"pathHeaders":{"/v1.0/read":["Authorization=Bearer a"]}`},
		{"proxy credential", `,"pathHeaders":{"/v1.0/read":["Proxy-Authorization=a"]}`},
		{"cookie", `,"pathHeaders":{"/v1.0/read":["Cookie=a"]}`},
		{"adapter header", `,"pathHeaders":{"/v1.0/read":["Content-Type=application/json"]}`},
		{"duplicate name", `,"pathHeaders":{"/v1.0/read":["X-Mode=a","x-mode=b"]}`},
		{"global collision", `,"headers":["X-Mode=a"],"pathHeaders":{"/v1.0/read":["x-mode=b"]}`},
		{"batch", `,"batchProfile":"graph-v1","pathHeaders":{"/v1.0/read":["X-Mode=a"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseBinding([]byte(httpLive(base + tc.extra))); err == nil || !strings.Contains(err.Error(), "pathHeaders") {
				t.Fatalf("accepted invalid pathHeaders: %v", err)
			}
		})
	}
	keyed := strings.Replace(base, `"bearer":"KEY"`, `"credentialHeader":"X-Api-Key=KEY"`, 1)
	if _, err := parseBinding([]byte(httpLive(keyed + `,"pathHeaders":{"/v1.0/read":["x-api-key=not-a-credential"]}`))); err == nil {
		t.Fatal("path header collided with credentialHeader")
	}
}

func TestHTTPPathHeadersBoundsAndDeterministicOrder(t *testing.T) {
	const base = `,"endpoint":"https://records.example","paths":["/a","/b"],"bearer":"KEY"`
	b, err := parseBinding([]byte(httpLive(base + `,"pathHeaders":{"/b":["X-B=b"],"/a":["X-A=a"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := httpPathHeadersArgv(b.live.http.pathHeaders); !reflect.DeepEqual(got, []string{`--path-header=["/a",["X-A=a"]]`, `--path-header=["/b",["X-B=b"]]`}) {
		t.Fatalf("header flags not deterministic: %v", got)
	}
	for _, count := range []int{32, 33} {
		var pairs []string
		for i := range count {
			pairs = append(pairs, fmt.Sprintf(`"X-%d=a"`, i))
		}
		_, err := parseBinding([]byte(httpLive(base + `,"pathHeaders":{"/a":[` + strings.Join(pairs, ",") + `]}`)))
		if (err == nil) != (count == 32) {
			t.Fatalf("%d path headers: %v", count, err)
		}
	}
	for _, tc := range []struct{ paths, perPath, valueBytes int }{{5, 26, 1}, {3, 24, 1000}} {
		var paths, entries []string
		for i := range tc.paths {
			path := fmt.Sprintf(`"/p%d"`, i)
			paths = append(paths, path)
			var pairs []string
			for j := range tc.perPath {
				pairs = append(pairs, fmt.Sprintf(`"X-%d=%s"`, j, strings.Repeat("a", tc.valueBytes)))
			}
			entries = append(entries, path+`:[`+strings.Join(pairs, ",")+`]`)
		}
		members := `,"endpoint":"https://records.example","bearer":"KEY","paths":[` + strings.Join(paths, ",") + `],"pathHeaders":{` + strings.Join(entries, ",") + `}`
		if _, err := parseBinding([]byte(httpLive(members))); err == nil || !strings.Contains(err.Error(), "pathHeaders") {
			t.Fatalf("aggregate header bound accepted: %+v: %v", tc, err)
		}
	}
}
