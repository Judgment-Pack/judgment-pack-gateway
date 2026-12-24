package main

// The permit-line vectors (ADR-0092 §6; SPEC.md §3i),
// corpus/retention-permit/*.json: each an acknowledgedBy list, a window, a
// seal, an acknowledgment line and a permit line, the job's clock, and the
// answer a reader gives the two lines as a record under a removal key
// carries them, and gateway retain's where it differs. They are run in
// process, with no process-contract command: a verifier reads the lines
// inside a store's records, which the store vectors hold.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type retentionPermitVector struct {
	Name string `json:"name"`
	Note string `json:"note"`
	// AcknowledgedBy is the acknowledging keys, read as
	// retention.acknowledgedBy and as a statement's acknowledgedBy are, and
	// Window the window in days.
	AcknowledgedBy json.RawMessage `json:"acknowledgedBy"`
	Window         int64           `json:"window"`
	Seal           struct {
		SessionID  string `json:"sessionId"`
		Signature  string `json:"signature"`
		FinalCount int64  `json:"finalCount"`
		SealedAt   string `json:"sealedAt"`
	} `json:"seal"`
	Acknowledgment string `json:"acknowledgment"`
	Line           string `json:"line"`
	// Now is the job's clock, which gateway retain holds a permit to and no
	// reader reads.
	Now string `json:"now"`
	// Expected is {"accepted": true}, or {"refused": <why>, "finding":
	// <status>}: why the sentence retain gives, status the session's
	// finding a reader gives where a record carries the two lines. Retain
	// is retain's answer where it is not the reader's.
	Expected struct {
		Accepted bool                   `json:"accepted"`
		Refused  string                 `json:"refused"`
		Finding  string                 `json:"finding"`
		Retain   *retentionPermitRetain `json:"retain"`
	} `json:"expected"`
}

type retentionPermitRetain struct {
	Accepted bool   `json:"accepted"`
	Refused  string `json:"refused"`
}

func retentionPermitVectorPaths(corpusDir string) ([]string, error) {
	found, err := filepath.Glob(filepath.Join(corpusDir, "retention-permit", "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(found)
	return found, nil
}

// readRetentionPermitVector reads one vector strictly: no member it does not
// name, none given twice, exactly one of the two answers, a refusal with
// its finding and an acceptance with none.
func readRetentionPermitVector(path string) (retentionPermitVector, error) {
	var vector retentionPermitVector
	raw, err := os.ReadFile(path)
	if err != nil {
		return vector, err
	}
	if err := noMemberTwice(raw); err != nil {
		return vector, fmt.Errorf("%s: %v", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&vector); err != nil {
		return vector, fmt.Errorf("%s: %v", path, err)
	}
	if dec.More() {
		return vector, fmt.Errorf("%s: more than one JSON value", path)
	}
	if vector.Name != strings.TrimSuffix(filepath.Base(path), ".json") {
		return vector, fmt.Errorf("%s: named %q", path, vector.Name)
	}
	e := vector.Expected
	if e.Accepted == (e.Refused != "") || (e.Refused != "") != (e.Finding != "") ||
		e.Retain != nil && e.Retain.Accepted == (e.Retain.Refused != "") {
		return vector, fmt.Errorf("%s: expected is exactly one of accepted and refused, a refusal with its finding", path)
	}
	return vector, nil
}

// permitLineAnswers is what a reader and gateway retain answer the vector's
// two lines: the reader's finding and sentence ("" where they hold), and
// retain's sentence. Retain reads each line as a file gives it, canonical
// and bounded, then as a reader does, then holds the permit to its clock.
func permitLineAnswers(vector retentionPermitVector, cfg *retentionConfig) (finding, why, retainWhy string) {
	object := func(line string) *vObject {
		v, err := parseJSON([]byte(line))
		if err != nil {
			return nil
		}
		obj, _ := v.(*vObject)
		return obj
	}
	s := sealRead{sessionID: vector.Seal.SessionID, signature: vector.Seal.Signature, finalCount: vector.Seal.FinalCount, sealedAt: vector.Seal.SealedAt}
	finding, why = judgeCarried(s, object(vector.Acknowledgment), object(vector.Line), cfg.keyFor, vector.Window, "retention.acknowledgedBy")
	if _, w := retentionAckOf([]byte(vector.Acknowledgment), cfg); w != "" {
		return finding, why, "acknowledgment " + w
	}
	permit, w := retentionPermitOf([]byte(vector.Line), cfg)
	if w != "" && why == "" {
		return finding, why, "permit " + w
	}
	if why != "" {
		return finding, why, why
	}
	now, ok := removalInstant(vector.Now)
	if !ok {
		return finding, why, "the job's clock is not a time of the form YYYY-MM-DDThh:mm:ssZ"
	}
	if permitPastClock(permit.permittedAt, now) {
		return finding, why, fmt.Sprintf("permit is stamped more than %d seconds past the job's clock", permitClockTolerance)
	}
	return finding, why, ""
}

// runRetentionPermitVectors holds a reader's and gateway retain's reading of
// the two lines to every permit-line vector, and answers the disagreements
// and how many vectors it read.
func runRetentionPermitVectors(corpusDir string) ([]string, int, error) {
	paths, err := retentionPermitVectorPaths(corpusDir)
	if err != nil {
		return nil, 0, err
	}
	var failures []string
	for _, path := range paths {
		vector, err := readRetentionPermitVector(path)
		if err != nil {
			return nil, 0, err
		}
		retention, err := parseJSON([]byte(fmt.Sprintf(`{"window":%d,"acknowledgedBy":%s}`, vector.Window, vector.AcknowledgedBy)))
		if err != nil {
			return nil, 0, fmt.Errorf("%s: acknowledgedBy: %v", path, err)
		}
		cfg, err := parseRetentionConfig(retention, p256SignerVersion)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %v", path, err)
		}
		finding, why, retainWhy := permitLineAnswers(vector, cfg)
		e := vector.Expected
		switch {
		case e.Accepted && why != "":
			failures = append(failures, fmt.Sprintf("retention-permit %s: expected accepted, refused: %s (%s)", vector.Name, why, finding))
		case !e.Accepted && (why != e.Refused || finding != e.Finding):
			failures = append(failures, fmt.Sprintf("retention-permit %s: expected refused %q (%s), answered %q (%s)", vector.Name, e.Refused, e.Finding, why, finding))
		}
		want := e.Refused
		if e.Retain != nil {
			want = e.Retain.Refused
		}
		if retainWhy != want {
			failures = append(failures, fmt.Sprintf("retention-permit %s: retain expected %q, answered %q", vector.Name, want, retainWhy))
		}
	}
	return failures, len(paths), nil
}
