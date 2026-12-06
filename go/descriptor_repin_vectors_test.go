package main

import (
	"os"
	"strings"
	"testing"
)

// The repin vector of corpus/v3/stores (ADR-0073 §8): v3-journal-holds with
// a second operator entry, a descriptor-repin's, signed by the corpus's
// TEST-SEED, its pairs written by hand. Both verifiers run it by
// TestStoreVectors and verify-ts's corpus test; this test writes it again
// where GATEWAY_WRITE_DESCRIPTOR_REPIN_VECTORS is 1.
func TestDescriptorRepinVectorIsWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_DESCRIPTOR_REPIN_VECTORS") != "1" {
		t.Skip("writes the corpus's descriptor-repin vector where GATEWAY_WRITE_DESCRIPTOR_REPIN_VECTORS is 1")
	}
	digest := rereadDigest([]byte("a corpus engine configuration"))
	pair := func(snapshot, statement string) descriptorProvenance {
		return descriptorProvenance{snapshot: "sha256:" + strings.Repeat(snapshot, 64), statement: "sha256:" + strings.Repeat(statement, 64), binding: "corpus-binding@sha256:" + strings.Repeat("3", 64)}
	}
	writeOperatorEntryVectors(t, []operatorEntryVector{
		{"v3-journal-descriptor-repin", "v3-journal-holds with a second operator entry, a repin's: outcome applied, corpus-p of the scope corpus-b repinned from one snapshot and statement to another under the same binding, overlapSeconds 300, and config the SHA-256 of the file read (ADR-0073 §8). It names no record range: no finding, and journal-from as in v3-journal-holds.",
			func() *vObject {
				return descriptorRepinBody(rereadApplied, []repinEntry{{platform: "corpus-p", scope: "corpus-b", from: pair("1", "2"), to: pair("4", "5")}}, 300, digest, "")
			}, nil},
	})
}
