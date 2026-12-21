package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A signed record acted on once within its age, and an approval a policy
// requires (ADR-0085, engineVersion 67; gateway #379 and #622).

// recordUseHarness is the action-key harness with its write, query, held to
// a decision policy, and runtime records signed by the runtime's test key in
// the decision-record directory.
type recordUseHarness struct {
	root      string
	g         *gatewayService
	policy    *decisionPolicy
	key       runtimeKey
	signature string // the cited read's receipt signature
	cites     json.RawMessage
	sequence  int64
}

const recordUseTrail = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"

// recordUseAt is the time runtimeLine's record states.
var recordUseAt = time.Date(2026, 9, 30, 10, 0, 0, 123456789, time.UTC)

func newRecordUseHarness(t *testing.T, policy string) *recordUseHarness {
	t.Helper()
	root, _, c := actionKeysSetup(t)
	var cites []map[string]any
	if err := json.Unmarshal(c.Cites, &cites); err != nil {
		t.Fatal(err)
	}
	h := &recordUseHarness{root: root, key: keyFromSeed(t, vectorSeed1), signature: cites[0]["signature"].(string), cites: c.Cites}
	h.policy = mustPolicy(t, strings.ReplaceAll(policy, "KEY", h.key.public))
	h.g = h.service(t)
	return h
}

// service is a gateway on the harness's store, as a restart starts one, or
// as another instance serving the same store does: nothing in memory is
// shared with another.
func (h *recordUseHarness) service(t *testing.T) *gatewayService {
	t.Helper()
	return h.serviceWith(t, os.Args[0])
}

func (h *recordUseHarness) serviceWith(t *testing.T, program string) *gatewayService {
	t.Helper()
	sources := actionKeysSources(t, h.root, program)
	spec := sources["tickets/write"]
	spec.policies = map[string]*decisionPolicy{"query": h.policy}
	sources["tickets/write"] = spec
	return actionKeysService(t, h.root, sources)
}

// record writes a runtime record citing the harness's read, at the next
// sequence of a chained trail, and the signature of it beside it; edits
// are runtimeLine's. It gives the record's digest.
func (h *recordUseHarness) record(t *testing.T, edits ...string) string {
	t.Helper()
	h.sequence++
	line := runtimeLine(t, h.signature, append([]string{`"sessionId":"act-p"`, `"sessionId":"read"`}, edits...)...)
	line = strings.Replace(line, `"recordVersion":"1",`, `"recordVersion":"1","trail":"`+recordUseTrail+`","sequence":`+strconv.FormatInt(h.sequence, 10)+`,"previous":"sha256:`+strings.Repeat("7c", 32)+`",`, 1)
	digest := "sha256:" + hexOf([]byte(line))
	dir := filepath.Join(h.root, "decisions")
	useAppend(t, filepath.Join(dir, "evaluations.jsonl"), line+"\n")
	useAppend(t, filepath.Join(dir, sidecarName), signedLine(h.key, recordUseTrail, h.sequence, digest)+"\n")
	return digest
}

func useAppend(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

// act sends a write of the record under key, through g; members, when
// given, sets the request's other members.
func (h *recordUseHarness) act(g *gatewayService, digest, session, key string, members func(*actionKeyMembers)) (map[string]any, error) {
	m := actionKeyMembers{key: json.RawMessage(`"` + key + `"`)}
	if members != nil {
		members(&m)
	}
	decision := json.RawMessage(`{"recordDigest":"` + digest + `","packDigest":"` + packA + `"}`)
	return g.actKeyed(json.RawMessage(`"`+session+`"`), json.RawMessage(`"tickets"`), json.RawMessage(`"query"`), json.RawMessage(`{"ticket":"T-1"}`), decision, h.cites, actionKeysWho, m)
}

func useDryRun(m *actionKeyMembers) { m.dryRun = true }

// taken is whether the store holds a take of the record under the write.
func (h *recordUseHarness) taken(t *testing.T, digest string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(h.root, "store", "actions", recordUseDirectory, recordUseID("tickets", "query", digest)))
	return err == nil
}

func useAnswered(t *testing.T, step string, out map[string]any, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: refused: %v", step, err)
	}
	if _, ok := out["receipt"]; !ok {
		t.Fatalf("%s: no receipt: %v", step, out)
	}
}

func useRefused(t *testing.T, step string, err error, want string) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("%s: answered %v, want %q", step, err, want)
	}
}

const singleUsePolicy = `{"outcomes":["approve"],"requireSignedRecord":["KEY"],"singleUse":true}`

var (
	usedRefusal     = "policy-record-used: " + recordUsed
	tooOldRefusal   = "policy-record-age: " + recordTooOld
	tooNewRefusal   = "policy-record-age: " + recordTooNew
	unreadRefusal   = "policy-record-age: " + recordTimeUnread
	approvalRefusal = "policy-approvals: " + approvalRequired
)

func useKey(n int) string { return fmt.Sprintf("%064x", n) }

// The first key that acts on a record takes it; a retry under that key is
// answered from its first result, and any other key, or a dry-run under any
// key, is refused before anything is sent, in one fixed sentence.
func TestASingleUseRecordIsActedOnByOneKey(t *testing.T) {
	h := newRecordUseHarness(t, singleUsePolicy)
	digest := h.record(t)
	a, b := useKey(1), useKey(2)

	// a dry-run before any write takes nothing
	if out, err := h.act(h.g, digest, "dry", a, useDryRun); err != nil || out["dryRun"] == nil {
		t.Fatalf("a dry-run of an unused record: %v %v", out, err)
	}
	if h.taken(t, digest) {
		t.Fatal("a dry-run took the record")
	}
	first, err := h.act(h.g, digest, "s-1", a, nil)
	useAnswered(t, "the first key", first, err)
	wantSent(t, h.root, a, 1)
	if !h.taken(t, digest) {
		t.Fatal("the first write took nothing")
	}
	again, err := h.act(h.g, digest, "s-2", a, nil)
	useAnswered(t, "the same key again", again, err)
	if fmt.Sprint(again["receipt"]) != fmt.Sprint(first["receipt"]) {
		t.Fatal("the same key's retry was not answered from its first result")
	}
	wantSent(t, h.root, a, 1)
	_, err = h.act(h.g, digest, "s-3", b, nil)
	useRefused(t, "another key", err, usedRefusal)
	wantSent(t, h.root, b, 0)
	_, err = h.act(h.g, digest, "dry-2", b, useDryRun)
	useRefused(t, "a dry-run under another key", err, usedRefusal)
	_, err = h.act(h.g, digest, "dry-3", a, useDryRun)
	useRefused(t, "a dry-run under the key that took it", err, usedRefusal)
	// a restarted gateway reads the take from the store alone
	restarted := h.service(t)
	_, err = h.act(restarted, digest, "s-4", useKey(3), nil)
	useRefused(t, "another key after a restart", err, usedRefusal)
	again, err = h.act(restarted, digest, "s-5", a, nil)
	useAnswered(t, "the same key after a restart", again, err)
	wantSent(t, h.root, a, 1)
	// the sentence names no record, no directory and no key
	for _, named := range []string{digest, strings.TrimPrefix(digest, "sha256:"), h.root, a} {
		if strings.Contains(recordUsed, named) {
			t.Fatalf("the refusal names %s", named)
		}
	}
	// another record is its own
	other := h.record(t, `"amount":12.5`, `"amount":12.75`)
	out, err := h.act(h.g, other, "s-6", useKey(4), nil)
	useAnswered(t, "another record under a new key", out, err)
}

// A write the program never started takes the record for its key: that key
// may retry, and no other key may act on it.
func TestARecordTakenByAWriteNeverStartedStaysTheKeys(t *testing.T) {
	h := newRecordUseHarness(t, singleUsePolicy)
	digest := h.record(t)
	a, b := useKey(1), useKey(2)
	broken := h.serviceWith(t, filepath.Join(t.TempDir(), "absent-program"))
	if _, err := h.act(broken, digest, "s-1", a, nil); err == nil || !strings.HasPrefix(err.Error(), "action-not-dispatched") {
		t.Fatalf("a program never started: %v", err)
	}
	if !h.taken(t, digest) {
		t.Fatal("the attempt took nothing")
	}
	_, err := h.act(h.g, digest, "s-2", b, nil)
	useRefused(t, "another key", err, usedRefusal)
	out, err := h.act(h.g, digest, "s-3", a, nil)
	useAnswered(t, "the key's retry", out, err)
	wantSent(t, h.root, a, 1)
	wantSent(t, h.root, b, 0)
}

// A write refused before its take takes nothing: here, by the record's age.
func TestARefusedWriteTakesNothing(t *testing.T) {
	h := newRecordUseHarness(t, `{"outcomes":["approve"],"requireSignedRecord":["KEY"],"singleUse":true,"maxRecordAgeSeconds":3600}`)
	digest := h.record(t)
	useClock(t, recordUseAt.Add(2*time.Hour))
	_, err := h.act(h.g, digest, "s-1", useKey(1), nil)
	useRefused(t, "a record past its age", err, tooOldRefusal)
	if h.taken(t, digest) {
		t.Fatal("a refused write took the record")
	}
	useClock(t, recordUseAt.Add(time.Minute))
	out, err := h.act(h.g, digest, "s-2", useKey(2), nil)
	useAnswered(t, "another key within the age", out, err)
}

func useClock(t *testing.T, at time.Time) {
	t.Helper()
	recordAgeClock = func() time.Time { return at }
	t.Cleanup(func() { recordAgeClock = time.Now })
}

// crashAt stops a single-use write at point, as a process dying there.
func useCrashAt(t *testing.T, point string) {
	t.Helper()
	recordUseCrash = func(p string) error {
		if p == point {
			return errors.New("crashed at " + p)
		}
		return nil
	}
	t.Cleanup(func() { recordUseCrash = func(string) error { return nil } })
}

// Every crash window of a take: a gateway stops there, another starts on
// the store, and the requests that follow are answered as the table in
// ADR-0085 says, the write sent at most once under all keys together.
func TestSingleUseCrashWindows(t *testing.T) {
	type step struct {
		key  int
		want string // "" answered by a receipt, "uncertain" by the key's uncertain record
		sent int
	}
	for _, tc := range []struct {
		point string
		steps []step
	}{
		// the mark is the key's, and nothing is taken yet
		{"marked", []step{{1, "", 1}, {2, usedRefusal, 0}}},
		{"marked", []step{{2, "", 1}, {1, usedRefusal, 0}}},
		// taken, and no marker: the key's retry sends, once
		{"taken", []step{{2, usedRefusal, 0}, {1, "", 1}, {1, "", 1}}},
		// the marker is there: the key never sends again
		{"dispatch-marked", []step{{2, usedRefusal, 0}, {1, "uncertain", 0}, {1, "uncertain", 0}}},
	} {
		t.Run(tc.point, func(t *testing.T) {
			h := newRecordUseHarness(t, singleUsePolicy)
			digest := h.record(t)
			useCrashAt(t, tc.point)
			if _, err := h.act(h.g, digest, "dying", useKey(1), nil); err == nil || err.Error() != "crashed at "+tc.point {
				t.Fatalf("the write did not stop at %s: %v", tc.point, err)
			}
			recordUseCrash = func(string) error { return nil }
			restarted := h.service(t)
			total := 0
			for i, s := range tc.steps {
				out, err := h.act(restarted, digest, fmt.Sprintf("after-%d", i), useKey(s.key), nil)
				switch s.want {
				case "":
					useAnswered(t, fmt.Sprintf("step %d", i), out, err)
				case "uncertain":
					// the key's dispatch is recorded uncertain and read back
					if err != nil || out["action"] == nil || out["reconciliation"] == nil {
						t.Fatalf("step %d: %v %v", i, err, out)
					}
				default:
					useRefused(t, fmt.Sprintf("step %d", i), err, s.want)
				}
				wantSent(t, h.root, useKey(s.key), s.sent)
			}
			for _, k := range []int{1, 2} {
				total += actionKeysSent(h.root, useKey(k))
			}
			if total > 1 {
				t.Fatalf("the write was sent %d times under one record", total)
			}
		})
	}
}

// Two gateways serving one store race one record under two keys, each past
// its own mark before either takes: one write is sent, and the other is
// refused before it is.
func TestTwoInstancesRaceOneRecord(t *testing.T) {
	h := newRecordUseHarness(t, singleUsePolicy)
	digest := h.record(t)
	other := h.service(t)
	arrived, release := make(chan struct{}, 2), make(chan struct{})
	recordUseCrash = func(p string) error {
		if p == "marked" {
			arrived <- struct{}{}
			select {
			case <-release:
			case <-time.After(10 * time.Second):
				return errors.New("the other instance never arrived")
			}
		}
		return nil
	}
	defer func() { recordUseCrash = func(string) error { return nil } }()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, g := range []*gatewayService{h.g, other} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = h.act(g, digest, fmt.Sprintf("race-%d", i), useKey(i+1), nil)
		}()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(10 * time.Second):
			t.Fatal("both instances did not reach their marks")
		}
	}
	close(release)
	wg.Wait()
	won := 0
	for i, err := range errs {
		switch {
		case err == nil:
			won++
		case err.Error() != usedRefusal:
			t.Fatalf("instance %d: %v", i, err)
		}
	}
	if sent := actionKeysSent(h.root, useKey(1)) + actionKeysSent(h.root, useKey(2)); won != 1 || sent != 1 {
		t.Fatalf("%d writes admitted, %d sent", won, sent)
	}
}

// A compaction that retires the key's answered entry leaves the take: the
// key, made again, is a new reservation and the record is not its own.
func TestCompactionLeavesATakeInPlace(t *testing.T) {
	h := newRecordUseHarness(t, singleUsePolicy)
	digest := h.record(t)
	a := useKey(1)
	out, err := h.act(h.g, digest, "s-1", a, nil)
	useAnswered(t, "the first write", out, err)
	take := readFile(t, filepath.Join(h.root, "store", "actions", recordUseDirectory, recordUseID("tickets", "query", digest)))
	report, err := compactAt(filepath.Join(h.root, "store"), filepath.Join(t.TempDir(), "archive"), 0, farFuture)
	if err != nil || !strings.Contains(report, "1 retired") || strings.Contains(report, "kept "+recordUseDirectory) {
		t.Fatalf("the compaction: %v\n%s", err, report)
	}
	if after := readFile(t, filepath.Join(h.root, "store", "actions", recordUseDirectory, recordUseID("tickets", "query", digest))); after != take {
		t.Fatal("the compaction changed the take")
	}
	_, err = h.act(h.service(t), digest, "s-2", a, nil)
	useRefused(t, "the key after its entry was retired", err, usedRefusal)
	wantSent(t, h.root, a, 1)
}

// A record's age is read from the time it states, against the engine's
// clock: past the policy's age, or later than the clock by more than its
// allowance, it is refused where the write would be sent; a retry of an
// answered key is answered from its first result however old the record.
func TestARecordsAge(t *testing.T) {
	h := newRecordUseHarness(t, `{"outcomes":["approve"],"requireSignedRecord":["KEY"],"maxRecordAgeSeconds":3600}`)
	digest := h.record(t)
	for i, tc := range []struct {
		now  time.Time
		want string
	}{
		{recordUseAt.Add(3601 * time.Second), tooOldRefusal},
		{recordUseAt.Add(-tokenLeeway - time.Second), tooNewRefusal},
		{recordUseAt.Add(-tokenLeeway), ""},
		{recordUseAt.Add(3600 * time.Second), ""},
	} {
		useClock(t, tc.now)
		for _, members := range []func(*actionKeyMembers){useDryRun, nil} {
			out, err := h.act(h.g, digest, fmt.Sprintf("age-%d", i), useKey(10+i), members)
			if tc.want == "" {
				if err != nil || out == nil {
					t.Fatalf("case %d: %v", i, err)
				}
				continue
			}
			useRefused(t, fmt.Sprintf("case %d", i), err, tc.want)
		}
	}
	// the key answered at the last case, retried a year on
	useClock(t, recordUseAt.Add(366*24*time.Hour))
	out, err := h.act(h.g, digest, "late", useKey(13), nil)
	useAnswered(t, "an answered key's retry past the record's age", out, err)
	wantSent(t, h.root, useKey(13), 1)
	_, err = h.act(h.g, digest, "late-2", useKey(14), nil)
	useRefused(t, "a new key past the record's age", err, tooOldRefusal)

	// a record that states no time, or one not in UTC's "Z", is refused
	// whatever the clock
	for _, edit := range [][]string{
		{`"at":"2026-09-30T10:00:00.123456789Z",`, ``},
		{`"at":"2026-09-30T10:00:00.123456789Z"`, `"at":"2026-09-30T10:00:00.123456789+00:00"`},
		{`"at":"2026-09-30T10:00:00.123456789Z"`, `"at":1790000000`},
		{`"at":"2026-09-30T10:00:00.123456789Z"`, `"at":"2026-09-30T10:00:00,5Z"`},
		{`"at":"2026-09-30T10:00:00.123456789Z"`, `"at":"2026-09-30 10:00:00Z"`},
	} {
		bad := h.record(t, edit...)
		_, err := h.act(h.g, bad, "unread", useKey(20), nil)
		useRefused(t, edit[1], err, unreadRefusal)
	}
}

// The policy's members, from engine version 67: refused by name below it,
// held to their form, singleUse and maxRecordAgeSeconds only beside
// requireSignedRecord, and each in the policy's digest.
func TestRecordUsePolicyMembers(t *testing.T) {
	if engineVersion != recordUseVersion || recordUseVersion != "67" || !engineVersions["67"] {
		t.Fatalf("the engine's version: %q", engineVersion)
	}
	key := keyFromSeed(t, vectorSeed1).public
	signed := `"requireSignedRecord":["` + key + `"]`
	parse := func(version, text string) (*decisionPolicy, error) {
		v, err := parseJSON([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return parseDecisionPolicy(v, "platform tickets: decisionPolicy.query", version)
	}
	for _, member := range []string{`"singleUse":true`, `"maxRecordAgeSeconds":60`, `"requireApproval":["single"]`} {
		name := strings.Trim(strings.SplitN(member, ":", 2)[0], `"`)
		_, err := parse(handOverVersion, `{"outcomes":["approve"],`+signed+`,`+member+`}`)
		want := fmt.Sprintf("platform tickets: decisionPolicy.query: %s is a version-67 member; engineVersion 66 has no %s", name, name)
		if err == nil || err.Error() != want {
			t.Fatalf("%s below 67: %v", name, err)
		}
	}
	for _, tc := range []struct {
		members, want string // want "" loads
	}{
		{`"singleUse":true,` + signed, ""},
		{`"singleUse":false`, ""},
		{`"maxRecordAgeSeconds":60,` + signed, ""},
		{`"maxRecordAgeSeconds":31622400,` + signed, ""},
		{`"requireApproval":["standing","single"]`, ""},
		{`"singleUse":true`, "singleUse and maxRecordAgeSeconds hold a write to a record a trusted runtime key signed, and the policy sets no requireSignedRecord"},
		{`"maxRecordAgeSeconds":3600`, "singleUse and maxRecordAgeSeconds hold a write to a record a trusted runtime key signed, and the policy sets no requireSignedRecord"},
		{`"singleUse":"true",` + signed, "singleUse, when present, is a boolean"},
		{`"maxRecordAgeSeconds":59,` + signed, "maxRecordAgeSeconds is an integer from 60 to 31622400"},
		{`"maxRecordAgeSeconds":31622401,` + signed, "maxRecordAgeSeconds is an integer from 60 to 31622400"},
		{`"maxRecordAgeSeconds":"60",` + signed, "maxRecordAgeSeconds is an integer from 60 to 31622400"},
		{`"requireApproval":[]`, "requireApproval must be a non-empty array"},
		{`"requireApproval":"single"`, "requireApproval must be a non-empty array"},
		{`"requireApproval":["single","single"]`, "requireApproval names one entry twice"},
		{`"requireApproval":["sole"]`, `each of requireApproval must be "single" or "standing"`},
	} {
		policy, err := parse(recordUseVersion, `{"outcomes":["approve"],`+tc.members+`}`)
		if tc.want == "" {
			if err != nil {
				t.Fatalf("%s: %v", tc.members, err)
			}
			continue
		}
		if err == nil || err.Error() != "platform tickets: decisionPolicy.query: "+tc.want {
			t.Fatalf("%s: %v %+v", tc.members, err, policy)
		}
	}
	// each member is in the digest, false as much as true
	digests := map[string]bool{}
	for _, members := range []string{signed, signed + `,"singleUse":false`, signed + `,"singleUse":true`, signed + `,"maxRecordAgeSeconds":60`, signed + `,"requireApproval":["single"]`} {
		policy, err := parse(recordUseVersion, `{"outcomes":["approve"],`+members+`}`)
		if err != nil {
			t.Fatal(err)
		}
		digests[policy.digest] = true
	}
	if len(digests) != 5 {
		t.Fatalf("%d digests of five policies", len(digests))
	}
}

// requireApproval needs an approval-record directory for the write when the
// configuration is read: with none, no citation resolves.
func TestRequireApprovalNeedsADirectory(t *testing.T) {
	policy := mustPolicy(t, `{"outcomes":["approve"],"requireApproval":["single"]}`)
	unscoped := platformConfig{name: "tickets", write: true, policies: map[string]*decisionPolicy{"query": policy}}
	scoped := platformConfig{name: "tenant", write: true, scope: "tenant-a", policies: map[string]*decisionPolicy{"query": policy}}
	want := func(name string) string {
		return "engine configuration: platform " + name + ": decisionPolicy.query: requireApproval holds a write to an approval cited and resolved in an approval-record directory, and the write has none (approvalRecords)"
	}
	for _, tc := range []struct {
		gateway  string
		platform platformConfig
		want     string
	}{
		{"", unscoped, want("tickets")},
		{"/approvals", unscoped, ""},
		{"", scoped, want("tenant")},
		{"/approvals", scoped, want("tenant")}, // a scoped write resolves in its own alone
	} {
		err := approvalsRequiredResolve(tc.gateway, []platformConfig{tc.platform})
		if (err == nil) != (tc.want == "") || (err != nil && err.Error() != tc.want) {
			t.Fatalf("%q %s: %v", tc.gateway, tc.platform.name, err)
		}
	}
	tc := scoped
	tc.approvalRecords = "/tenant-approvals"
	if err := approvalsRequiredResolve("", []platformConfig{tc}); err != nil {
		t.Fatal(err)
	}
}

// A policy's requireApproval admits a write only with a resolved citation of
// a kind it names; a dry-run reports the requirement unmet as it reports
// the policy's others, and the sentence names no directory and no record.
func TestAPolicyRequiresAResolvedApproval(t *testing.T) {
	h := newRecordUseHarness(t, `{"outcomes":["approve"],"requireApproval":["standing"]}`)
	approvals := t.TempDir()
	h.g.approvalRecords = approvals
	cite := func(kind, id string, body string) string {
		if body != "" {
			if err := os.MkdirAll(filepath.Join(approvals, kind), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(approvals, kind, id), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		sum := sha256.Sum256([]byte(body))
		return `{"kind":"` + kind + `","id":"` + id + `","digest":"sha256:` + hex.EncodeToString(sum[:]) + `"}`
	}
	single := cite("single", "approval-one", "approved once")
	standing := cite("standing", "approval-two", "approved standing")
	absent := cite("standing", "approval-three", "")
	digest := h.record(t)
	with := func(list ...string) func(*actionKeyMembers) {
		return func(m *actionKeyMembers) {
			if len(list) > 0 {
				m.approvals = json.RawMessage("[" + strings.Join(list, ",") + "]")
			}
		}
	}
	for i, tc := range []struct {
		members func(*actionKeyMembers)
		want    string
	}{
		{with(), approvalRefusal},
		{with(single), approvalRefusal},
		{with(absent), "approvals: " + approvalUnresolved},
		{with(standing, absent), "approvals: " + approvalUnresolved},
		{with(standing), ""},
		{with(single, standing), ""},
	} {
		for _, dry := range []bool{true, false} {
			members := tc.members
			if dry {
				members = func(m *actionKeyMembers) { tc.members(m); m.dryRun = true }
			}
			out, err := h.act(h.g, digest, fmt.Sprintf("approval-%d", i), useKey(30+i), members)
			if tc.want == "" {
				if err != nil || out == nil {
					t.Fatalf("case %d (dry %t): %v", i, dry, err)
				}
				continue
			}
			useRefused(t, fmt.Sprintf("case %d (dry %t)", i, dry), err, tc.want)
		}
	}
	for _, named := range []string{approvals, "approval-one", digest} {
		if strings.Contains(approvalRequired, named) {
			t.Fatalf("the refusal names %s", named)
		}
	}
	// an unresolved citation never satisfies it, of whatever kind
	if (approvalEvidence{citations: useValue(t, "["+standing+"]"), resolved: false}).satisfies([]string{"standing"}) {
		t.Fatal("an unresolved citation satisfied the policy")
	}
}

func useValue(t *testing.T, text string) value {
	t.Helper()
	v, err := parseJSON([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A take is the key's own by the nonce of the mark its entry holds, not by
// the entry's name alone: an entry whose mark is another's -- made by hand,
// or put back from another incarnation of the key -- does not act on the
// record its key's take holds.
func TestATakeIsTheKeysByItsMark(t *testing.T) {
	h := newRecordUseHarness(t, singleUsePolicy)
	digest := h.record(t)
	a := useKey(1)
	useCrashAt(t, "taken")
	if _, err := h.act(h.g, digest, "dying", a, nil); err == nil {
		t.Fatal("the write did not stop after its take")
	}
	recordUseCrash = func(string) error { return nil }
	mark := filepath.Join(h.root, "store", "actions", h.g.actionNamespaceIn(actionKeysWho, a, ""), recordUseMark)
	raw := readFile(t, mark)
	var held map[string]any
	if err := json.Unmarshal([]byte(raw), &held); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(raw, held["nonce"].(string), strings.Repeat("0", 32), 1)
	if err := os.Remove(mark); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mark, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := h.act(h.service(t), digest, "after", a, nil)
	useRefused(t, "a key whose mark is not its take's", err, usedRefusal)
	wantSent(t, h.root, a, 0)
}
