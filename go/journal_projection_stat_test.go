package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A file of journals/ that verify looks at to decide whether it reads the
// operator journal's projection -- the projection, the operator journal and
// its staged entry -- and that cannot be looked at for a reason other than
// its absence gives no verdict: an error that names which file it is, never
// the projection passed over as a file of no journal (journal-unknown) nor
// read as though the journal were absent. verify-ts holds the same
// (test/projection-stat.test.ts).
func TestAJournalFileThatCannotBeLookedAtIsNoVerdict(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, journalsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, projectionFile), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lstat = os.Lstat })

	if readable, err := projectionReadable(root); !readable || err != nil {
		t.Fatalf("the projection alone: %v %v, want it read", readable, err)
	}
	for name, role := range map[string]string{
		projectionFile:               "the operator journal's projection",
		operatorJournal + ".jsonl":   "the operator journal",
		operatorJournal + ".pending": "the operator journal's staged entry",
	} {
		failing := filepath.Join(dir, name)
		lstat = func(path string) (fs.FileInfo, error) {
			if path == failing {
				return nil, &fs.PathError{Op: "lstat", Path: path, Err: syscall.EACCES}
			}
			return os.Lstat(path)
		}
		readable, err := projectionReadable(root)
		var r report
		unknownErr := r.judgeUnknownJournals(root)
		lstat = os.Lstat
		if readable || err == nil || !errors.Is(err, syscall.EACCES) || !strings.Contains(err.Error(), role+" cannot be looked at") {
			t.Fatalf("%s: %v %v, want no verdict naming %s", name, readable, err, role)
		}
		if unknownErr == nil || len(r.Findings) != 0 {
			t.Fatalf("%s: journal-unknown judged %v with %v, want no verdict and no finding", name, unknownErr, r.Findings)
		}
	}
}
