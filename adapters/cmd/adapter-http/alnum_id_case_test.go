package main

import (
	"bytes"
	"strings"
	"testing"
)

// --alnum-id-case takes mixed alone (ADR-0045, Amendment A2), and the
// request it admits is held to it: an upper-case {alnumId} is refused
// without it and reaches the endpoint's admission with it.
func TestRunTakesTheAlnumIDCase(t *testing.T) {
	base := []string{"--endpoint=https://records.example", "--paths=/groups/{alnumId}", "--methods=GET", "--timeout=1s"}
	var stdout, stderr bytes.Buffer
	if code := run(append(base, "--alnum-id-case=upper"), strings.NewReader(`{"path":"/groups/C0AB","method":"GET"}`), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "--alnum-id-case is mixed") {
		t.Fatalf("another case: %d %s", code, stderr.String())
	}
	for _, c := range []struct {
		args    []string
		refused bool
	}{{base, true}, {append(base, "--alnum-id-case=mixed"), false}} {
		stdout.Reset()
		stderr.Reset()
		run(c.args, strings.NewReader(`{"path":"/groups/C0AB","method":"GET"}`), &stdout, &stderr)
		if strings.Contains(stderr.String(), "is not one this source may request") != c.refused {
			t.Fatalf("%q: %s", c.args, stderr.String())
		}
	}
}
