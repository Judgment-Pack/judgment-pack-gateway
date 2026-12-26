package main

// The one refusal of an export by scope (docs/adr/0098, §7): the counts of
// each reason before any id, at most ten ids of each, and the same line with
// or without --sealed-only.

import (
	"fmt"
	"strings"
)

// exportRefusedAs is one reason of the refusal and the ids under it, sorted.
type exportRefusedAs struct {
	reason string
	ids    []string
}

// refusedFor is the reason and ids given.
func refusedFor(reason string, ids ...string) exportRefusedAs {
	return exportRefusedAs{reason: reason, ids: ids}
}

// wantRefusal is the refusal's line, written out from the record rather
// than by exportRefusal, for reasons of at most ten ids each, in the
// record's order.
func wantRefusal(reasons ...exportRefusedAs) string {
	var counts, lists []string
	for _, r := range reasons {
		counts = append(counts, fmt.Sprintf("%s %d", r.reason, len(r.ids)))
		lists = append(lists, r.reason+": "+strings.Join(r.ids, ", "))
	}
	return "the export by scope is refused, and nothing was written: " + strings.Join(counts, ", ") + "; " +
		strings.Join(lists, "; ") + "; gateway export --dry-run lists every one, and gateway verify --scope over a whole export says what it finds of each"
}
