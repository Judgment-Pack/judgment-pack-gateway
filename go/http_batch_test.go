package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestHTTPBatchVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/http-batch/requests.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name    string
		OK      bool
		Request json.RawMessage
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	spec := sourceSpec{shape: "http", requestBatchProfile: "graph-v1", requestMethods: []string{"GET"}, requestPaths: []string{"/v1.0/users", "/v1.0/groups"}}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			v, err := parseJSON(c.Request)
			if err != nil {
				t.Fatal(err)
			}
			err = httpBatchAdmits(v.(*vObject), spec)
			if (err == nil) != c.OK {
				t.Fatalf("accepted=%v want=%v", err == nil, c.OK)
			}
		})
	}
}
func TestHTTPBatchBindingAndVersion(t *testing.T) {
	text := httpLive(`,"endpoint":"https://graph.example","paths":["/v1.0/users"],"methods":["GET"],"bearer":"TOKEN","batchProfile":"graph-v1"`)
	b, err := parseBinding([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := httpTemplatesMatch(b, "graph", "61"); err == nil {
		t.Fatal("version 61 accepted batch")
	}
	if _, err := httpTemplatesMatch(b, "graph", "62"); err != nil {
		t.Fatal(err)
	}
	argv := httpSourceArgv("adapter-http", *b.live.http, "credentials", nil, false)
	if !strings.Contains(strings.Join(argv, " "), "--batch-profile=graph-v1") || !strings.Contains(strings.Join(argv, " "), "--max-output=4194304") {
		t.Fatal(argv)
	}
	for _, bad := range []string{strings.Replace(text, "graph-v1", "raw", 1), strings.Replace(text, "[\"GET\"]", "[\"POST\"]", 1), strings.Replace(text, "graph.example", "graph.example/base", 1), strings.Replace(text, "/v1.0/users", "/v1.0/$batch", 1)} {
		if _, err := parseBinding([]byte(bad)); err == nil {
			t.Fatal("bad binding admitted")
		}
	}
}

func TestHTTPBatchPreservesOtherSourceArguments(t *testing.T) {
	v, err := parseJSON([]byte(`{"requests":[{"custom":"ordinary MCP arguments"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if work, err := httpBatchWork(v, sourceSpec{shape: "mcp"}); err != nil || work != 1 {
		t.Fatal(work, err)
	}
}

func TestHTTPBatchLimitsHoldEveryRead(t *testing.T) {
	clock := &fakeLimitClock{}
	l := mustLimiter(t, clock.clock(), 20, map[string]limitEntry{"s": {scope: limitValues{inFlight: 3, requestsPerMinute: 60, burst: 3}}})
	p, refused := limitAdmit(l, "s", nil)
	if refused != nil {
		t.Fatal(refused)
	}
	if err := p.holdWork(nil, 2); err != nil {
		t.Fatal(err)
	}
	if l.scopeOf("s").held.Load() != 3 || len(p.holds) != 1 {
		t.Fatal("inner work or journal scope lost")
	}
	if err := p.holdWork(nil, 1); err == nil {
		t.Fatal("inner work bypassed cap")
	}
	p.release()
	p.release()
	if l.scopeOf("s").held.Load() != 0 {
		t.Fatal("slots leaked")
	}
	q, refused := limitAdmit(l, "s", nil)
	defer q.release()
	if refused == nil || refused.limit != limitScopeRate {
		t.Fatal("inner reads did not spend rate budget", refused)
	}
}

func TestHTTPBatchCountBoundary(t *testing.T) {
	spec := sourceSpec{shape: "http", requestBatchProfile: "graph-v1", requestMethods: []string{"GET"}, requestPaths: []string{"/v1.0/users"}}
	for _, count := range []int{1, 20, 21} {
		rows := make([]map[string]string, count)
		for i := range rows {
			rows[i] = map[string]string{"id": fmt.Sprint(i), "method": "GET", "path": "/v1.0/users"}
		}
		raw, _ := json.Marshal(map[string]any{"requests": rows})
		v, err := parseJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := httpBatchAdmits(v.(*vObject), spec); (err == nil) != (count <= 20) {
			t.Fatal("count", count, err)
		}
	}
}
