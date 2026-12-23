package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// /act on the PostgreSQL kind is off unless a test turns it on (ADR-0086,
// slice 4): off, the load refuses write: true on that kind, as before; on,
// the same configuration loads. No build turns it on.
func TestActOnPostgreSQLIsOffUnlessATestTurnsItOn(t *testing.T) {
	if actOnPostgreSQLForTests {
		t.Fatal("/act is on for the PostgreSQL kind by default")
	}
	platforms := platformJSON(t, "crm", "postgres@sha256:"+strings.Repeat("b", 64), "gw-crm", `,"write":true`)
	text := []byte(storageConfig(t, storageByFile(t), ``, platforms))
	want := `engine configuration: storage-kind-unsupported: platform crm's write: true, whose actions keep their journal and evidence on disk, is not available with the PostgreSQL storage kind yet (docs/postgresql-store.md, "Not available with this kind yet")`
	if _, err := parseEngineConfig(text); !errors.Is(err, errStorageKindUnsupported) || err.Error() != want {
		t.Fatalf("off: %v", err)
	}
	actOnPostgreSQLForTests = true
	defer func() { actOnPostgreSQLForTests = false }()
	if _, err := parseEngineConfig(text); err != nil {
		t.Fatalf("on: %v", err)
	}
}

// With the switch on, a kind other than PostgreSQL still answers /act 501:
// the switch turns on that kind's action tables and nothing else.
func TestActOnPostgreSQLLeavesAnotherKindRefusingAct(t *testing.T) {
	actOnPostgreSQLForTests = true
	defer func() { actOnPostgreSQLForTests = false }()
	g, err := newGatewayServiceOn(newMemoryKind(nil), testSeed, "gateway:test", map[string]sourceSpec{"screening": {argv: []string{os.Args[0]}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	if _, refusing := g.actions().(actionsUnsupported); !refusing || g.actionKind() != nil {
		t.Fatalf("the action space: %T", g.actions())
	}
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	g.identity = &id
	server := httptest.NewServer(g.handler())
	t.Cleanup(server.Close)
	code, body := authed(t, server, "/act", `{"session":"kind-1"}`, issuer.mint(t, "ec-1", nil, goodClaims(time.Now())))
	if code != http.StatusNotImplemented || body["error"] != storageUnsupported("/act, whose session, journal and evidence are on disk,").Error() {
		t.Fatalf("/act: %d %v", code, body)
	}
}

// The retry-later bound is the claim's operation bound, the write's timeout
// (the default where it states none), the wait for its process and the
// margin; the answer's sentence names no instance.
func TestTheRetryLaterBoundAndAnswer(t *testing.T) {
	g := &gatewayService{defaultTimeout: 30 * time.Second, waitDelay: 5 * time.Second}
	k := &pgKind{operation: 30 * time.Second}
	if got := g.actionHeldBound(k, sourceSpec{}); got != 65*time.Second+actionHeldMargin {
		t.Fatalf("the default bound: %v", got)
	}
	if got := g.actionHeldBound(k, sourceSpec{timeout: 2 * time.Minute}); got != 155*time.Second+actionHeldMargin {
		t.Fatalf("a write's own timeout: %v", got)
	}
	if actionHeldMargin < 5*time.Minute {
		t.Fatalf("the margin for the instances' clocks is %v", actionHeldMargin)
	}
	err := error(actionHeldElsewhere{retryAfterOf(pgStartLeaseRenewal)})
	if err.Error() != "this action key is being acted on by another instance of this gateway; nothing was sent under this request, and the same request may be sent again later" ||
		!strings.Contains(fmt.Sprint(err.(actionHeldElsewhere).retryAfter), "10") {
		t.Fatalf("the answer: %v", err)
	}
	// off, or on another kind, no entry is held elsewhere
	if g.actionHeldRefusal(nil, 1, sourceSpec{}) != nil {
		t.Fatal("a refusal with /act off")
	}
}

// A dispatch claim's attempt and close read from their binary columns, and a
// column that does not read is the journal's refusal, never zero or false.
func TestTheActionJournalsColumnsReadOrRefuse(t *testing.T) {
	two := binary.BigEndian.AppendUint64(nil, 2)
	if n, closed, err := pgMarkerColumns(two, []byte{1}); n != 2 || !closed || err != nil {
		t.Fatalf("a close of attempt 2: %d %v %v", n, closed, err)
	}
	for _, tc := range []struct {
		name            string
		attempt, closed []byte
	}{
		{"a short attempt", two[:4], []byte{0}},
		{"a null attempt", nil, []byte{0}},
		{"a long close", two, []byte{0, 0}},
		{"a null close", two, nil},
	} {
		if _, _, err := pgMarkerColumns(tc.attempt, tc.closed); !errors.Is(err, errPgActionColumn) {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}
