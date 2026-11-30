//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// key-admissions.jsonl is read and written following no link: a link in
// its place, whatever it leads to (here a file in the store directory
// itself, which the directory's root alone would let it reach), refuses
// the ring's start and every write, and the file it leads to is neither
// read nor appended to.
func TestTheAdmissionsFileIsReadAndWrittenFollowingNoLink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "led-to.jsonl")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// a relative link, which stays inside the store directory
	if err := os.Symlink(filepath.Base(target), filepath.Join(root, admissionsFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := openFsAdmissionIndex(root); err == nil {
		t.Fatal("the index read the admissions through a link")
	}
	x := &fsAdmissionIndex{root: root, byID: map[string][]byte{}}
	if err := x.write([]byte(`{"admission":1}`), "00000000000000000000000000000000"); err == nil {
		t.Fatal("an admission was written through a link")
	}
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, _ := testRing(t, root, clock, time.Hour)
	if err := ring.start(); err == nil {
		t.Fatal("the ring started on admissions behind a link")
	}
	if data, err := os.ReadFile(target); err != nil || len(data) != 0 {
		t.Fatalf("the file the link leads to was written: %q %v", data, err)
	}
	// a regular file is read and appended to as before
	if err := os.Remove(filepath.Join(root, admissionsFile)); err != nil {
		t.Fatal(err)
	}
	if err := x.write([]byte(`{"admission":1}`), "00000000000000000000000000000000"); err != nil {
		t.Fatal(err)
	}
	if again, err := openFsAdmissionIndex(root); err != nil || len(again.byID) != 0 {
		t.Fatalf("a regular file of one line that names no key id: %v", err)
	}
	if err := os.Remove(filepath.Join(root, admissionsFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, admissionsFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openFsAdmissionIndex(root); !errors.Is(err, errAdmissionsNotRegular) {
		t.Fatalf("a directory in the file's place: %v", err)
	}
}
