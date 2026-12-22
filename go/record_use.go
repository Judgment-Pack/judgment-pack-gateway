package main

// One action key per signed record under a tool, and a record's age
// (docs/adr/0085-a-signed-record-is-acted-on-once-within-its-age-and-a-policy-may-require-an-approval.md, engineVersion
// 67). A decision policy that sets singleUse lets the first action key that
// acts on a record under the tool take it, in the gateway's own store, just
// before that key's dispatch marker is written: a retry under the same key
// finds its own take and is answered as it always was, and any other key is
// refused before anything is sent. A policy that sets maxRecordAgeSeconds
// refuses a write that would be sent later than that after the time the
// signed record states, or more than the clock allowance before it.
//
// What a take writes, on the filesystem kind:
//
//	actions/<entry>/record-use.json   the key's mark: the use it takes, and a
//	                                  nonce drawn for it
//	actions/used/<use>                the take: the record, the platform, the
//	                                  tool, the entry and the mark's nonce
//
// (a scoped key's entry is under actions/scopes/<journal>/; the takes of
// every scope are in the one actions/used). The mark is written first and
// the take second, each whole or not at all and the take exclusively, so a
// process that dies between them leaves a mark a retry of the same key
// takes the record with, and a take whose mark its key holds is that key's
// own. A take is never removed by the gateway: not by journal compact, which
// retires entries and leaves actions/used alone, nor by a scope's removal,
// nor by retention; a store rotation carries every take into the new store.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// recordUseDirectory holds the takes, in the journal of none.
	recordUseDirectory = "used"
	// recordUseMark is a key's mark in its entry.
	recordUseMark = "record-use.json"
	// recordUseLimit bounds a take and a mark.
	recordUseLimit = 4096
	// recordUseVersion1 is the version of a take and of a mark.
	recordUseVersion1 = "1"
)

// The fixed sentences of the refusals (ADR-0085): none names a directory, a
// record or another key.
const (
	recordUsed       = "the decision record was relied on already by another action key under this tool, and the tool's decision policy lets one action key alone act on a record"
	recordTooOld     = "the decision record is older than the tool's decision policy lets a write rely on"
	recordTooNew     = "the decision record states a time later than the gateway's clock, and a write does not rely on a record from later than now"
	recordTimeUnread = `the decision record states no time it was made in the runtime's form, "at" in RFC 3339 in UTC, and the tool's decision policy bounds a record's age`
	approvalRequired = "the tool's decision policy requires a resolved approval of a kind it names, and the request cites none"
	recordUseNoKey   = "the tool's decision policy lets one action key alone act on a record, and the request names no actionKey"
)

// recordAgeClock is the clock a record's age is read against: the engine's
// own, never the database's. A test sets it, and sets it back after.
var recordAgeClock = time.Now

// recordUseCrash is a test seam: a test stops a single-use write at a named
// point, as a process dying there would, nothing after it written or sent.
// "marked" follows the mark, "taken" the take, "dispatch-marked" the
// dispatch marker. It is nil-error but in a test, which sets it back after.
var recordUseCrash = func(point string) error { return nil }

// approvalEvidence is the request's approval citations, as step 16a left
// them: resolved only where every one of them resolved (ADR-0063).
type approvalEvidence struct {
	citations value
	resolved  bool
}

// satisfies is whether a resolved citation is of one of the kinds: an
// unresolved citation never is (gateway #622).
func (a approvalEvidence) satisfies(kinds []string) bool {
	if !a.resolved {
		return false
	}
	for _, c := range approvalList(a.citations) {
		if contains(kinds, c.kind) {
			return true
		}
	}
	return false
}

// runtimeRecordTime is the time a runtime record states it was made: "at",
// RFC 3339 in UTC, a "Z" and no offset, with a fraction of up to nine
// digits or none, as the runtime writes it.
func runtimeRecordTime(record *vObject) (time.Time, bool) {
	at, ok := memberString(record, "at")
	if !ok || !strings.HasSuffix(at, "Z") || strings.ContainsAny(at, ",+") || len(at) < len("2006-01-02T15:04:05Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// recordUse is what a write held to a policy with singleUse or
// maxRecordAgeSeconds is held to where it would be sent, once holdToPolicy
// admitted the record.
type recordUse struct {
	id                            string // the take's name; "" when the policy sets no singleUse
	record, platform, tool, scope string
	maxAge                        time.Duration
	madeAt                        time.Time
}

// newRecordUse is nil for a policy that sets neither member.
func newRecordUse(policy *decisionPolicy, platform, tool, scope, recordDigest string, madeAt time.Time) *recordUse {
	if policy == nil || (!policy.singleUse && policy.maxAge == 0) {
		return nil
	}
	u := &recordUse{record: recordDigest, platform: platform, tool: tool, scope: scope, maxAge: policy.maxAge, madeAt: madeAt}
	if policy.singleUse {
		u.id = recordUseID(platform, tool, recordDigest)
	}
	return u
}

// recordUseID names the take of a record under a tool: the record's digest,
// which a trusted key signed, and the tool by its platform's name and its
// own, the place the operator's policy holds it. Neither the binding's
// digest nor the policy's enters it, so a binding or a policy edited after
// a take does not open the record again.
func recordUseID(platform, tool, recordDigest string) string {
	v := newObject()
	v.set("platform", vString(platform))
	v.set("tool", vString(tool))
	v.set("record", vString(recordDigest))
	return actionHash("record-use", v)
}

// holdAge refuses a record past the policy's age, or from later than the
// engine's clock by more than its allowance for clocks that disagree.
func (u *recordUse) holdAge() error {
	if u == nil || u.maxAge == 0 {
		return nil
	}
	now := recordAgeClock()
	if u.madeAt.After(now.Add(tokenLeeway)) {
		return actRefusal{"policy-record-age", recordTooNew}
	}
	if now.Sub(u.madeAt) > u.maxAge {
		return actRefusal{"policy-record-age", recordTooOld}
	}
	return nil
}

// holdUnusedIn refuses a record another key took, reading and writing
// nothing else: the check a write makes before it is admitted, and a
// dry-run's. entry is the request's reservation, nil for a dry-run, which
// has none and finds any take, its own key's too.
func (u *recordUse) holdUnusedIn(actions actionSpace, entry actionEntry) error {
	if u == nil || u.id == "" {
		return nil
	}
	taken, err := actions.recordTaken(u.id)
	if err != nil {
		return actRefusal{"action-key", err.Error()}
	}
	if taken == nil {
		return nil
	}
	if entry != nil {
		if ours, err := entry.ownsTake(u, taken); err != nil {
			return actRefusal{"action-key", err.Error()}
		} else if ours {
			return nil
		}
	}
	return actRefusal{"policy-record-used", recordUsed}
}

// take takes the record for the key whose reservation claim is, just before
// its dispatch marker: the key's mark, then the take, exclusively. A take
// there already is the key's own where its mark is the key's, and otherwise
// the refusal. A take that cannot be written refuses, and nothing is sent.
func (u *recordUse) take(storeRoot string, claim *actionClaim, namespace string) error {
	if u == nil || u.id == "" {
		return nil
	}
	nonce, err := u.mark(claim)
	if err != nil {
		return actRefusal{"action-key", err.Error()}
	}
	if err := recordUseCrash("marked"); err != nil {
		return err
	}
	journal, err := openActionJournal(storeRoot)
	if err != nil {
		return actRefusal{"action-key", err.Error()}
	}
	defer journal.close()
	used, err := openActionChild(journal.root, recordUseDirectory)
	if err != nil {
		return actRefusal{"action-key", err.Error()}
	}
	defer used.Close()
	switch err := publishActionRecord(used, actionRecord{u.id, u.takeRecord(namespace, nonce), recordUseLimit}); {
	case errors.Is(err, errActionRecordExists):
		taken, err := readRecordTakeIn(used, u.id)
		if err != nil || taken == nil {
			return actRefusal{"action-key", fmt.Sprintf("action-journal-invalid: the record's take does not read: %v", err)}
		}
		if ours, err := u.ours(claim, namespace, taken); err != nil {
			return actRefusal{"action-key", err.Error()}
		} else if !ours {
			return actRefusal{"policy-record-used", recordUsed}
		}
	case err != nil:
		return actRefusal{"action-key", err.Error()}
	}
	return recordUseCrash("taken")
}

// takeRecord is the take of this use by the key whose entry is namespace
// and whose mark holds nonce: the record, the platform, the tool, the scope
// where there is one, the entry and the nonce.
func (u *recordUse) takeRecord(namespace, nonce string) []byte {
	take := newObject()
	take.set("useVersion", vString(recordUseVersion1))
	take.set("record", vString(u.record))
	take.set("platform", vString(u.platform))
	take.set("tool", vString(u.tool))
	if u.scope != "" {
		take.set("scope", vString(u.scope))
	}
	take.set("entry", vString(namespace))
	take.set("nonce", vString(nonce))
	return canon(take)
}

// newMark is a mark of this use with a nonce drawn for it.
func (u *recordUse) newMark() ([]byte, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, errors.New("action-journal-unavailable: no nonce could be drawn for the record's take")
	}
	mark := newObject()
	mark.set("useVersion", vString(recordUseVersion1))
	mark.set("use", vString(u.id))
	mark.set("nonce", vString(hex.EncodeToString(b[:])))
	return canon(mark), nil
}

// mark is the nonce of the key's mark for this use: the one its entry
// holds, or one drawn now and written whole, exclusively. Another request
// of the key that wrote one first is read back.
func (u *recordUse) mark(claim *actionClaim) (string, error) {
	if nonce, err := u.markNonce(claim); err != nil || nonce != "" {
		return nonce, err
	}
	mark, err := u.newMark()
	if err != nil {
		return "", err
	}
	if err := claim.publish(recordUseMark, mark, recordUseLimit); err != nil && !errors.Is(err, errActionRecordExists) {
		return "", err
	}
	nonce, err := u.markNonce(claim)
	if err == nil && nonce == "" {
		err = errors.New("action-journal-invalid: the key's record-use mark was not there once written")
	}
	return nonce, err
}

// markNonce is the nonce of the key's mark, "" where it has none. A mark
// that does not read, or names another use, is the entry's damage: refused,
// never read as no mark.
func (u *recordUse) markNonce(claim *actionClaim) (string, error) {
	return u.markNonceOf(claim.read(recordUseMark, recordUseLimit))
}

// markNonceOf is markNonce of a mark read as raw, or not read as err: ""
// where err is the mark's absence.
func (u *recordUse) markNonceOf(raw []byte, err error) (string, error) {
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("action-journal-invalid: the key's record-use mark does not read: %v", err)
	}
	var mark struct {
		Version string `json:"useVersion"`
		Use     string `json:"use"`
		Nonce   string `json:"nonce"`
	}
	if json.Unmarshal(raw, &mark) != nil || mark.Version != recordUseVersion1 || mark.Use != u.id || !isLowerHexOfLen(mark.Nonce, 32) {
		return "", errors.New("action-journal-invalid: the key's record-use mark is not one this engine reads for this record")
	}
	return mark.Nonce, nil
}

// recordTake is what a take says of the key that took it.
type recordTake struct {
	Version string `json:"useVersion"`
	Entry   string `json:"entry"`
	Nonce   string `json:"nonce"`
}

// ours is whether the take is the key's own: its entry, and the nonce of
// the mark the key's entry holds. A key whose entry was retired and made
// again holds another nonce, or none: the record is not its own any more.
func (u *recordUse) ours(claim *actionClaim, namespace string, taken *recordTake) (bool, error) {
	nonce, err := u.markNonce(claim)
	if err != nil {
		return false, err
	}
	return nonce != "" && taken.Entry == namespace && taken.Nonce == nonce, nil
}

// readRecordTake reads the take of a use, nil where there is none, making
// nothing: a store with no action journal, or none of its takes, holds none.
func readRecordTake(storeRoot, id string) (*recordTake, error) {
	if !filepath.IsAbs(storeRoot) {
		return nil, errors.New("action-journal-unavailable: durable keyed actions require a supported filesystem store")
	}
	store, err := os.OpenRoot(storeRoot)
	if err != nil {
		return nil, errors.New("action-journal-unavailable: cannot hold store directory")
	}
	defer store.Close()
	actions, err := openActionDirectoryIfThere(store, "actions")
	if err != nil || actions == nil {
		return nil, err
	}
	defer actions.Close()
	used, err := openActionDirectoryIfThere(actions, recordUseDirectory)
	if err != nil || used == nil {
		return nil, err
	}
	defer used.Close()
	return readRecordTakeIn(used, id)
}

// openActionDirectoryIfThere is openActionDirectory, nil where the name is
// not there.
func openActionDirectoryIfThere(parent *os.Root, name string) (*os.Root, error) {
	if _, err := parent.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return openActionDirectory(parent, name)
}

// readRecordTakeIn reads a take in the takes' directory, nil where there is
// none. One that does not read is refused, never read as none.
func readRecordTakeIn(used *os.Root, id string) (*recordTake, error) {
	raw, err := readActionRecord(used, id, recordUseLimit)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("action-journal-invalid: the record's take does not read: %v", err)
	}
	return parseRecordTake(raw)
}

// parseRecordTake reads a take's bytes: one of another version, or not a
// take, is refused.
func parseRecordTake(raw []byte) (*recordTake, error) {
	var taken recordTake
	if json.Unmarshal(raw, &taken) != nil || taken.Version != recordUseVersion1 {
		return nil, errors.New("action-journal-invalid: the record's take is not one this engine reads")
	}
	return &taken, nil
}
