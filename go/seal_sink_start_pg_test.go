package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"slices"
	"testing"
	"time"
)

// A start on the PostgreSQL kind delivers, with seals forwarded, each seal
// pending forwarding from the engine's own reading of the registry, read on
// from the start's walk (#785): one the registry held when the start read
// it, and one another instance appended after that read, which the reading
// reads past its cursor and whose line is the registry's. Each delivery is
// the registry's line, and the markers go once the sink acknowledges.
func TestAPostgresStartDeliversTheSealsPendingFromItsReading(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	key := ed25519.NewKeyFromSeed(testSeed)
	other := otherInstanceLog(t, db)
	if err := other.createLog(); err != nil {
		t.Fatal(err)
	}
	appendRecords(t, other, sealLine(t, key, "pending-before", 1), sealLine(t, key, "sealed-acknowledged", 1))
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kind.close)
	kind.instance = instanceFor(&storageSpec{}, testSeed, "gateway:test", engineVersion)
	t.Setenv(envSourceHelper, "1")
	service, err := newGatewayServiceOn(kind, testSeed, "gateway:test", map[string]sourceSpec{"screening-a": {argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"}})
	if err != nil {
		t.Fatal(err)
	}
	// after the start's walk: another instance's seal, and its marker
	appendRecords(t, other, sealLine(t, key, "pending-after", 1))
	marks := service.sealForwarding()
	for _, session := range []string{"pending-before", "pending-after", "pending-unsealed"} {
		if err := marks.mark(session); err != nil {
			t.Fatal(err)
		}
	}
	sink, sinkServer := newStandInSink(t)
	service.forwarder = newReceiptForwarder(&receiptSinkSpec{url: sinkServer.URL, seals: true})
	service.forwarder.attemptTimeout = 300 * time.Millisecond
	service.forwarder.backoff = []time.Duration{time.Millisecond, time.Millisecond}

	var stderr bytes.Buffer
	if err := sealsAtStart(service, &stderr, fixedStamp("2026-12-01T00:00:01Z"), false); err != nil || stderr.Len() != 0 {
		t.Fatalf("the start: %v\n%s", err, stderr.String())
	}
	registry, err := kind.registry().readLog(0)
	if err != nil {
		t.Fatal(err)
	}
	seals, n := sealsSince(t, sink, 0)
	want := []string{registrySealDigest(t, string(registry), "pending-after"), registrySealDigest(t, string(registry), "pending-before")}
	if n != 2 || !slices.Equal(seals, want) {
		t.Fatalf("the start sent %d deliveries, seals %v; want %v", n, seals, want)
	}
	pending, err := marks.pending()
	if err != nil || !slices.Equal(pending, []string{"pending-unsealed"}) {
		t.Fatalf("the markers left: %v %v", pending, err)
	}
	if reading := &service.registryReading; reading.seeded != 1 || reading.wholeReads != 0 {
		t.Fatalf("the reading was seeded %d times and read whole %d", reading.seeded, reading.wholeReads)
	}
	if service.startRegistry != nil {
		t.Fatal("the start's bytes of the registry outlived its seals")
	}
}
