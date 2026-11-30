package main

import (
	"testing"
	"time"
)

// At the 60-second minimum the leeway takes half the window: renewal is
// timed against the usable part, so a key signs for three quarters of it
// before the next is admitted, not for a quarter of the window (which was
// four admissions a window).
func TestRenewalIsTimedAgainstTheUsableWindow(t *testing.T) {
	root := t.TempDir()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	window := time.Duration(minReceiptKeyWindow) * time.Second
	ring, keys := testRing(t, root, clock, window)
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	span := 10 * time.Minute
	for end := clock.at.Add(span); clock.at.Before(end); clock.at = clock.at.Add(250 * time.Millisecond) {
		if _, err := ring.keyFor(clock.at); err != nil {
			t.Fatalf("at %v: %v", clock.at, err)
		}
	}
	usable := window - admissionLeeway
	lines := admissionLines(t, root)
	if most := int(span/(usable*3/4)) + 2; len(lines) > most {
		t.Fatalf("%d admissions in %v of a %v window, want at most %d", len(lines), span, window, most)
	}
	var last time.Time
	for i, line := range lines {
		a, ok := loadAdmission([]byte(line), keys)
		if !ok {
			t.Fatalf("admission %d does not load", i)
		}
		if i > 0 && a.notBefore.Sub(last) < usable*3/4-time.Second {
			t.Fatalf("admission %d follows the one before by %v, want about %v", i, a.notBefore.Sub(last), usable*3/4)
		}
		last = a.notBefore
	}
}

// A loader made by onceAdmissions reads its admissions once, and checks
// them once for each set of keys it is asked under.
func TestOnceAdmissionsReadsOnceAndChecksOncePerKeys(t *testing.T) {
	root := t.TempDir()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, keys := testRing(t, root, clock, time.Hour)
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	reads := 0
	load := onceAdmissions(func() []byte {
		reads++
		return []byte(admissionLines(t, root)[0] + "\n")
	})
	first := load(keys)
	if _, ok := first.covering(ring.keys[0].key.keyID, clock.at.Format(admissionStampLayout)); !ok {
		t.Fatal("the admission does not load")
	}
	if again := load(keys); again != first || reads != 1 {
		t.Fatalf("asked again under the same keys: %d reads, same set %v", reads, again == first)
	}
	other := load(nil)
	if other == first || reads != 1 || len(other.byKey) != 0 {
		t.Fatalf("under other keys the admissions are checked again, not read again: %d reads", reads)
	}
}
