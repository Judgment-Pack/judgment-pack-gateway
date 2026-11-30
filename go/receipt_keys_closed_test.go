package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A closed ring signs nothing and admits nothing: keyFor after close is
// errNoAdmittedKey, and no admission is drawn, signed or written.
func TestAClosedRingAdmitsNoKey(t *testing.T) {
	root := t.TempDir()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, _ := testRing(t, root, clock, time.Hour)
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	ring.close()
	writes := 0
	write := ring.write
	ring.write = func(line []byte, id string) error {
		writes++
		return write(line, id)
	}
	_, err := ring.keyFor(clock.at)
	if !errors.Is(err, errNoAdmittedKey) || !strings.Contains(err.Error(), errReceiptKeysClosed.Error()) {
		t.Fatalf("a closed ring: %v", err)
	}
	if writes != 0 || len(admissionLines(t, root)) != 1 || ring.keys != nil {
		t.Fatalf("a closed ring admitted a key: %d writes, %d lines", writes, len(admissionLines(t, root)))
	}
}
