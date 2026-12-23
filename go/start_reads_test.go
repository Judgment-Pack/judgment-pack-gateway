package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The statements a start reads every scope's series with ask of each series,
// by the entries' primary key, for one entry: a LATERAL subquery with a
// LIMIT, which the planner cannot make a join over all of gateway.entries
// (#762). An EXISTS or a DISTINCT ON over the scope's entries was read as
// one where the table's statistics were older than the scope, and the start
// passed its deadline.
func TestTheStartsSeriesReadsProbeEntriesOncePerSeries(t *testing.T) {
	probe := regexp.MustCompile(`(?s)FROM gateway\.series s\s+CROSS JOIN LATERAL \(SELECT .* FROM gateway\.entries e WHERE e\.series = s\.name AND e\.scope = s\.scope.*LIMIT 1\) \w+\s+WHERE s\.scope = \$1 ORDER BY s\.name$`)
	for name, statement := range map[string]string{"pgSeriesHoldingEntries": pgSeriesHoldingEntries, "pgFirstEntries": pgFirstEntries} {
		if !probe.MatchString(statement) {
			t.Errorf("%s is not one primary-key probe for each series:\n%s", name, statement)
		}
	}
	// no statement of the package reads a scope's entries for all its series
	// in the two forms this replaced
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	whole := regexp.MustCompile(`(?s)DISTINCT ON \(e\.series\)|WHERE s\.scope = \$1\s+AND EXISTS \(SELECT 1 FROM gateway\.entries`)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if at := whole.Find(source); at != nil {
			t.Errorf("%s reads a scope's entries for all its series: %s", file, at)
		}
	}
}
