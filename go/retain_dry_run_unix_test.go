//go:build unix

package main

import (
	"strings"
	"testing"
)

// A dry run takes no lock on the registry: beside a gateway holding it, a
// run answers 3 and the dry run reads the store and answers 0.
func TestRetainDryRunRunsBesideAHeldRegistry(t *testing.T) {
	config, acks, now, roots := retainJournalStore(t)
	cfg, err := parseEngineConfig([]byte(readFile(t, config)))
	if err != nil {
		t.Fatal(err)
	}
	held, err := lockRegistry(cfg.registry)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if code, _, stderr := runRetain(config, acks, now); code != 3 {
		t.Fatalf("the run beside the lock: %d %q", code, stderr)
	}
	before := fileState(t, roots...)
	code, _, stderr := runRetain(config, acks, now, "--dry-run")
	if code != 0 || !strings.Contains(lastSaid(stderr), "removed=1 ") || !retainDrySummaryForm.MatchString(lastSaid(stderr)) {
		t.Fatalf("the dry run beside the lock: %d %q", code, stderr)
	}
	sameFileState(t, before, fileState(t, roots...))
}
