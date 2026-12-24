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

// The load's refusal of a write platform on the PostgreSQL kind, byte for
// byte as a version-68 file met it before version 69 lifted it.
const writeOnKindRefusal = `engine configuration: storage-kind-unsupported: platform crm's write: true, whose actions keep their journal and evidence on disk, is not available with the PostgreSQL storage kind yet (docs/postgresql-store.md, "Not available with this kind yet")`

// /act's 501 on the PostgreSQL kind below version 69, its body byte for
// byte as before.
const actOnKind501Body = `{"code":"route_unsupported","error":"storage-kind-unsupported: /act, whose session, journal and evidence are on disk, is not available with the PostgreSQL storage kind yet (docs/postgresql-store.md, \"Not available with this kind yet\")","refusedAt":"storage"}`

// A write platform on the PostgreSQL kind loads from engine version 69
// (actOnPostgreSQLVersion; ADR-0086, decision 6), and a file of an earlier
// version is refused at the load in the sentence it was refused in before.
// The filesystem kind loads the platform at either version. The service
// serves /act on the kind from version 69 alone, whatever the platforms.
func TestAWritePlatformLoadsOnThePostgresKindFromVersion69(t *testing.T) {
	if actOnPostgreSQLVersion != "69" || !versionAtLeast(engineVersion, actOnPostgreSQLVersion) {
		t.Fatalf("actOnPostgreSQLVersion %q, engineVersion %q", actOnPostgreSQLVersion, engineVersion)
	}
	platforms := platformJSON(t, "crm", "postgres@sha256:"+strings.Repeat("b", 64), "gw-crm", `,"write":true`)
	at := func(version, storage string) []byte {
		return []byte(strings.Replace(storageConfig(t, storage, ``, platforms), `{"engineVersion":"24"`, `{"engineVersion":"`+version+`"`, 1))
	}
	for _, version := range []string{"24", "67", "68"} {
		if _, err := parseEngineConfig(at(version, storageByFile(t))); !errors.Is(err, errStorageKindUnsupported) || err.Error() != writeOnKindRefusal {
			t.Fatalf("version %s on the PostgreSQL kind: %v", version, err)
		}
		if _, err := parseEngineConfig(at(version, "")); err != nil {
			t.Fatalf("version %s on the filesystem kind: %v", version, err)
		}
	}
	cfg, err := parseEngineConfig(at("69", storageByFile(t)))
	if err != nil || len(cfg.platforms) != 1 || !cfg.platforms[0].write {
		t.Fatalf("version 69 on the PostgreSQL kind: %v", err)
	}
	if !engineServeOptions(cfg, nil, nil).actOnKind {
		t.Fatal("a version-69 file does not serve /act on the kind")
	}
	if _, err := parseEngineConfig(at("69", "")); err != nil {
		t.Fatalf("version 69 on the filesystem kind: %v", err)
	}
	for _, version := range []string{"24", "68"} {
		cfg, err := parseEngineConfig(at(version, ""))
		if err != nil || engineServeOptions(cfg, nil, nil).actOnKind {
			t.Fatalf("a version-%s file serves /act on the kind: %v", version, err)
		}
	}
	if (serveOptions{}).actOnKind {
		t.Fatal("serve from flags serves /act on the kind")
	}
}

// A service serving /act on the PostgreSQL kind (actOnKind) on another kind
// that is not the filesystem's still answers /act 501: what version 69
// serves is that kind's action tables, and nothing else.
func TestActOnPostgreSQLLeavesAnotherKindRefusingAct(t *testing.T) {
	g, err := newGatewayServiceOn(newMemoryKind(nil), testSeed, "gateway:test", map[string]sourceSpec{"screening": {argv: []string{os.Args[0]}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	actingOnKind(g)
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
