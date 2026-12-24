package main

// The operator journal's follower and the PostgreSQL journal's writer read
// the journal as a verifier reads it, under the registry's walk (ADR-0092;
// gateway #808). Synthetic stores and keys only.

import (
	"fmt"
	"strings"
	"testing"
)

// The journal's follower, on each kind, reads an entry under a removal key
// as verify reads it, under the registry's walk: the command seal after
// the run the removal key signs is the one seal no entry names.
func TestTheJournalFollowerReadsEntriesUnderARemovalKey(t *testing.T) {
	w := newRKWorld(t)
	s := w.retained(rkCase{})
	seal := `{"finalCount":1,"kind":"seal-after-interruption","sealedVia":"command","sessionId":"s9"}`
	s.add(seal)
	registry, removal := []byte(s.registry()), []byte(s.removal())
	journal := []byte(strings.Join(s.journal, "\n") + "\n")
	walk, err := engineWalk(registry, w.k0.sk.held())
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprint([]string{seal + "\n"})
	unnamed := func(seals []commandSeal) string {
		var lines []string
		for _, s := range seals {
			lines = append(lines, string(s.line))
		}
		return fmt.Sprint(lines)
	}
	fs := &operatorJournalCall{}
	fs.follow(journal, walk, registry, removal)
	if got := unnamed(fs.unnamed); got != want || fs.ordinal != int64(len(s.journal)) {
		t.Fatalf("the filesystem follower: %d %s", fs.ordinal, got)
	}
	pg := beginPgOperatorJournalFrom(journal, operatorJournalVersion, w.k0.sk, walk, registry, removal, nil)
	if got := unnamed(pg.unnamed); got != want {
		t.Fatalf("the PostgreSQL journal: %s", got)
	}
}
