package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A renewal made outside the ring's lock takes time: a key whose window
// ends meanwhile does not sign the receipt that waited on it. The clock is
// read again after the renewal and the ended key retired, so a renewal
// that fails past the window's end leaves nothing to sign with.
func TestAKeyWhoseWindowEndsDuringAnUnlockedRenewalDoesNotSign(t *testing.T) {
	root := t.TempDir()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, _ := testRing(t, root, clock, time.Hour)
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	first := ring.keys[0]
	ring.deliver = func(*vObject) error {
		clock.at = first.notAfter.Add(time.Second)
		return errAdmissionNotAcknowledged
	}
	at := first.notAfter.Add(-ring.renewalLead())
	clock.at = at
	k, err := ring.keyFor(at)
	if err == nil || !errors.Is(err, errNoAdmittedKey) {
		t.Fatalf("a key past its notAfter signed: %v %v", k, err)
	}
	if first.held.(*ephemeralEd25519).private != nil || len(ring.keys) != 0 {
		t.Fatal("the ended key is not retired")
	}
}

// A receipt no key covers while another call renews is refused with that
// cause beside errNoAdmittedKey, not with errNoAdmittedKey alone.
func TestAReceiptUncoveredDuringAnotherCallsRenewalNamesTheRenewal(t *testing.T) {
	root := t.TempDir()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, _ := testRing(t, root, clock, time.Hour)
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	ring.renewing = true
	clock.at = ring.keys[0].notAfter
	_, err := ring.keyFor(clock.at)
	if !errors.Is(err, errNoAdmittedKey) || !strings.Contains(err.Error(), errAdmissionRenewing.Error()) {
		t.Fatalf("uncovered during another call's renewal: %v", err)
	}
	if len(admissionLines(t, root)) != 1 {
		t.Fatal("a second call admitted a key while one renews")
	}
}
