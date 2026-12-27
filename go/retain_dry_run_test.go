package main

// gateway retain --dry-run on the filesystem kind (ADR-0094, amendment of
// 2026-12-27): it reads and judges as a run does and writes nothing.

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// retainDrySummaryForm is the summary line of a dry run, as the guides
// state it: the run's line with dryRun=true after cleared.
var retainDrySummaryForm = regexp.MustCompile(strings.TrimSuffix(retainSummaryForm.String(), "$") + ` dryRun=true$`)

// fileState is, for every file and directory under each root, its kind,
// mode, modification time and the digest of its bytes.
func fileState(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	state := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			what := info.Mode().String() + " " + info.ModTime().UTC().Format(time.RFC3339Nano)
			if d.Type().IsRegular() {
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				sum := sha256.Sum256(data)
				what += " " + hex.EncodeToString(sum[:])
			}
			state[path] = what
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return state
}

// sameFileState fails the test where two states differ.
func sameFileState(t *testing.T, before, after map[string]string) {
	t.Helper()
	for path, was := range before {
		if now, ok := after[path]; !ok || now != was {
			t.Errorf("%s: %q, then %q", path, was, now)
		}
	}
	for path, now := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("%s: made, %q", path, now)
		}
	}
}

// retainJournalStore is retainStore's store at the operator journal's
// version, so that a run writes its entry, with a1 acknowledged past its
// window and a kept line of a session the store no longer holds: the
// configuration, the acknowledgments, the time a run runs at, and the
// directories a run may write in.
func retainJournalStore(t *testing.T) (config, acks string, now time.Time, roots []string) {
	t.Helper()
	g, config := retainStore(t)
	text := strings.Replace(readFile(t, config), `"engineVersion":"`+retentionVersion+`"`, `"engineVersion":"`+operatorJournalVersion+`"`, 1)
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	now = sealTime(t, a1).Add(31 * 24 * time.Hour)
	acks = writeAcks(t, retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1).Add(time.Hour))))
	return config, acks, now, []string{g.storeRoot, filepath.Dir(g.regPath), filepath.Dir(config), filepath.Dir(acks)}
}

// A dry run writes nothing -- no record, no journal entry, no file removed
// or touched, in the store, the registry's directory, the configuration's
// directory or the acknowledgments' -- prints nothing on its output, and
// says the run's summary with dryRun=true; the run that follows on the
// unchanged store removes what the dry run counted, its summary the same
// counts.
func TestRetainDryRunWritesNothingAndCountsWhatTheRunRemoves(t *testing.T) {
	config, acks, now, roots := retainJournalStore(t)
	before := fileState(t, roots...)
	code, stdout, stderr := runRetain(config, acks, now, "--dry-run")
	if code != 0 || stdout != "" || !retainDrySummaryForm.MatchString(lastSaid(stderr)) {
		t.Fatalf("the dry run: %d %q %q", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "a dry run") || !strings.Contains(lastSaid(stderr), "removed=1 ") {
		t.Fatalf("the dry run's words: %q", stderr)
	}
	sameFileState(t, before, fileState(t, roots...))

	code, stdout, stderr2 := runRetain(config, acks, now)
	if code != 0 || len(removedSessions(stdout)) != 1 || removedSessions(stdout)[0] != "a1" {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr2)
	}
	if got, want := lastSaid(stderr), lastSaid(stderr2)+" dryRun=true"; got != want {
		t.Fatalf("the dry run counted %q, the run %q", got, want)
	}
	// the run wrote its journal entry; a torn piece after it, which a run
	// cuts away before its own entry, a dry run leaves, and still writes
	// nothing
	journal := filepath.Join(roots[0], journalsDir, operatorJournal+".jsonl")
	f, err := os.OpenFile(journal, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("the run's journal: %v", err)
	}
	if _, err := f.WriteString(`{"kind":"torn`); err != nil {
		t.Fatal(err)
	}
	f.Close()
	after := fileState(t, roots...)
	if code, _, stderr := runRetain(config, acks, now, "--dry-run"); code != 0 || !strings.Contains(lastSaid(stderr), "removed=0 ") {
		t.Fatalf("the dry run after the run: %d %q", code, stderr)
	}
	sameFileState(t, after, fileState(t, roots...))
}

// A dry run signs nothing: the seed's signer it is given refuses to sign,
// and a dry run that reached a signature would fail.
func TestRetainDryRunSignsNothing(t *testing.T) {
	config, acks, now, _ := retainJournalStore(t)
	cfg, err := parseEngineConfig([]byte(readFile(t, config)))
	if err != nil {
		t.Fatal(err)
	}
	priv, _, _, err := retainSigner(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := priv.signVerified([]byte("x")); err == nil {
		t.Fatal("a dry run's signer signed")
	}
	if code, _, stderr := runRetain(config, acks, now, "--dry-run"); code != 0 {
		t.Fatalf("the dry run: %d %q", code, stderr)
	}
}

// --dry-run is a flag of no value, given once, beside --acknowledgments-kept
// in either order; the usage names it.
func TestRetainDryRunUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--dry-run", "--dry-run"},
		{"--acknowledgments-kept", "--dry-run", "--dry-run"},
	} {
		if _, why := parseRetain(append([]string{"--config", "c", "--by", "b"}, args...)); !strings.Contains(why, "--dry-run is given twice") {
			t.Errorf("%v: %q", args, why)
		}
	}
	for _, args := range [][]string{
		{"--dry-run", "--acknowledgments-kept"},
		{"--acknowledgments-kept", "--dry-run"},
	} {
		o, why := parseRetain(append([]string{"--config", "c", "--by", "b"}, args...))
		if why != "ok" || !o.dryRun || !o.kept {
			t.Errorf("%v: %q %+v", args, why, o)
		}
	}
	if o, why := parseRetain([]string{"--config", "c", "--acknowledgments", "a", "--by", "b"}); why != "ok" || o.dryRun {
		t.Errorf("no --dry-run: %q %v", why, o.dryRun)
	}
	for _, usage := range []string{retainUsage, storeRetainUsage} {
		if !strings.Contains(strings.SplitN(usage, "\n", 2)[0], " [--dry-run]") || !strings.Contains(usage, "\n--dry-run ") {
			t.Errorf("the usage does not name --dry-run: %q", usage)
		}
	}
}
