package main

// The receipt sink's signed acknowledgment of a seal (engineVersion 68,
// receiptSink.retentionAcks; ADR-0048, amendment of 2026-12-22, §1; ADR-0049,
// amendment of 2026-12-22; gateway #764, part B). With the member on, each
// seal delivered to the sink asks for a retention-ack line, and the sink's
// answer acknowledges the seal only where it carries one: the line of
// docs/design/engine-config.md ("Retention by acknowledgment"), signed under
// a key retention.acknowledgedBy pins, naming this seal's session, signature
// and count. The gateway checks it as gateway retain does, keeps it in the
// store before the seal's forwarding marker is removed, and gateway retain
// --acknowledgments-kept reads it back and checks it again: what the serving
// process wrote is never taken on its word. Without the member nothing here
// runs, and a seal's delivery and answer are as before.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// sinkRetentionAcksVersion is the engine configuration version that admits
// receiptSink.retentionAcks: 68, the version that gives retention its 1-day
// window (shortWindowVersion), so both come at one version. engine.go lists
// 68 in engineVersions once, as shortWindowVersion.
const sinkRetentionAcksVersion = shortWindowVersion

const (
	// retentionAckRequested is the value of the member a seal's delivery
	// carries under the member, "retentionAck", in the "2" form and the "3"
	// envelope alike; a sink not asked is never sent it.
	retentionAckRequested = "requested"
	// maxRetentionAckAnswer bounds the sink's answer to a seal under the
	// member: an answer longer is not read past it, and acknowledges
	// nothing. A line is bounded as a removal record is; an Ed25519 answer is
	// about 570 bytes.
	maxRetentionAckAnswer = 4096
	// retentionAckClockTolerance is how far past this gateway's clock a
	// line's acknowledgedAt may be: the sink's clock and the gateway's are
	// two clocks.
	retentionAckClockTolerance = 300 * time.Second
	// retentionAcksDir is the filesystem kind's directory of kept lines, in
	// the store's root beside seal-forwarding/: one file per session, named
	// by its id, holding the line and a line feed.
	retentionAcksDir = "retention-acks"
	// retentionAckDocument prefixes a kept line's name among the PostgreSQL
	// kind's documents of no scope, as sealForwardingDocument does a marker's.
	retentionAckDocument = "retention-ack."
)

// acknowledgedByOwnKey refuses a key retention.acknowledgedBy pins that is
// one of own, the keys this gateway signs with: with the sink's lines a
// session is removed unattended, on a signature that must come from a key
// no host of the gateway holds, or the serving host could sign its own
// removal. Keys are one key where they are of one algorithm and one
// encoding, an ES256 key its compressed point in both (heldKey.is).
func acknowledgedByOwnKey(cfg *retentionConfig, own []heldKey) error {
	if cfg == nil {
		return nil
	}
	for i, pinned := range cfg.acknowledgedBy {
		for _, k := range own {
			if pinned.is(k) {
				return fmt.Errorf("engine configuration: retention.acknowledgedBy[%d] is a key this gateway signs with; the sink's lines, on which sessions are removed unattended, are signed by a key no host of the gateway holds", i)
			}
		}
	}
	return nil
}

// keysSignedWith are the keys this gateway signs with, as a start and
// retain --acknowledgments-kept count them: own (the key in force: a key
// service's, or the seed's), the seed's key, and every key the registry's
// walk reached, its signing-key history.
func keysSignedWith(seed []byte, own heldKey, history []reachedKey) []heldKey {
	keys := []heldKey{own}
	if len(seed) == ed25519.SeedSize {
		keys = append(keys, edKey(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)))
	}
	for _, k := range history {
		keys = append(keys, heldKey{alg: k.alg, key: k.key})
	}
	return keys
}

// acknowledgingKeysAtStart is, under receiptSink.retentionAcks, a start's
// refusal of an acknowledging key this gateway signs with (acknowledgedByOwnKey,
// keysSignedWith), and of a retention.removalKey naming one (removalKeyAtStart).
// Without either member nothing is refused, as before.
func acknowledgingKeysAtStart(cfg engineConfig, seed []byte, own heldKey, history []reachedKey) error {
	if err := removalKeyAtStart(cfg, seed, own, history); err != nil {
		return err
	}
	if cfg.receiptSink == nil || !cfg.receiptSink.retentionAcks {
		return nil
	}
	return acknowledgedByOwnKey(cfg.retention, keysSignedWith(seed, own, history))
}

// protectionRetentionAcks is the posture line the member adds.
const protectionRetentionAcks = "receipt-sink-retention-acks"

// retentionAckPostureLines is the member's posture line, given only where it
// is on: that a seal is answered once the sink signs a line under the keys
// retention pins, and how many keys are pinned. No key is named.
func retentionAckPostureLines(cfg *retentionConfig) []postureLine {
	if cfg == nil {
		return nil
	}
	return []postureLine{{protectionRetentionAcks, postureEnforced, fmt.Sprintf(
		"a seal is answered only once the receipt sink acknowledges it with a retention-ack line naming the seal, signed under one of the %d key(s) retention.acknowledgedBy pins; the line is kept in the store until gateway retain removes its session, and checked again there", len(cfg.acknowledgedBy))}}
}

// retentionAcksOf is retention, where the sink's member is on and the
// configuration set it beside; nil otherwise.
func retentionAcksOf(spec *receiptSinkSpec) *retentionConfig {
	if !spec.retentionAcks {
		return nil
	}
	return spec.retention
}

// sealWanted is what the sink's line must name of the seal delivered: its
// session, its signature and its count, at or after its time.
type sealWanted struct {
	sessionID, signature string
	finalCount           int64
	sealedAt             time.Time
	// timed is whether the seal's sealedAt was read; a line is not taken for
	// a seal of no time this reads
	timed bool
}

// sealWantedOf is what the seal's record states.
func sealWantedOf(record *vObject) *sealWanted {
	w := &sealWanted{}
	w.sessionID, _ = memberString(record, "sessionId")
	w.signature, _ = memberString(record, "signature")
	if n, ok := record.get("finalCount"); ok {
		if count, isInt := n.(vInt); isInt {
			w.finalCount = int64(count)
		}
	}
	if at, ok := memberString(record, "sealedAt"); ok {
		if when, err := time.Parse(time.RFC3339, at); err == nil {
			w.sealedAt, w.timed = when, true
		}
	}
	return w
}

// retentionAckAnswerOf is the line the sink's answer to a seal carries, or
// why the answer acknowledges nothing. The answer is exactly the canonical
// {"acknowledged": "<digest>", "retentionAck": <line>}, with at most one
// line feed after it; the line is held to what gateway retain holds a line
// of a file to (retentionAckOf: its form, and its signature under a key
// retention.acknowledgedBy lists by its keyId), and to the seal: its
// session, its signature and its count, stamped no earlier than the seal
// and no later than now and the tolerance. The reasons name no key and
// quote nothing of the answer.
func retentionAckAnswerOf(body []byte, digest string, want *sealWanted, cfg *retentionConfig, now time.Time) ([]byte, string) {
	text := bytes.TrimSuffix(body, []byte{'\n'})
	if string(text) == `{"acknowledged":"`+digest+`"}` {
		return nil, "the receipt sink acknowledged it with no retention-ack line"
	}
	form := `the receipt sink's answer is not {"acknowledged", "retentionAck"} naming this seal, in canonical form`
	v, err := parseJSON(text)
	if err != nil {
		return nil, form
	}
	obj, ok := v.(*vObject)
	if !ok || len(obj.byName) != 2 || !bytes.Equal(canon(obj), text) {
		return nil, form
	}
	named, _ := memberString(obj, "acknowledged")
	inner, _ := obj.get("retentionAck")
	line, isObject := inner.(*vObject)
	if named != digest || !isObject {
		return nil, form
	}
	ack, why := retentionAckOf(canon(line), cfg)
	switch {
	case why != "":
		return nil, "its retention-ack line " + why
	case ack.sessionID != want.sessionID:
		return nil, "its retention-ack line names another session"
	case ack.sealSignature != want.signature:
		return nil, "its retention-ack line names another seal of the session"
	case ack.finalCount != want.finalCount:
		return nil, "its retention-ack line names another count of receipts"
	case !want.timed:
		return nil, "the seal states no time this gateway reads"
	case ack.acknowledgedAt.Before(want.sealedAt):
		return nil, "its retention-ack line is stamped earlier than the seal"
	case ack.acknowledgedAt.After(now.Add(retentionAckClockTolerance)):
		return nil, fmt.Sprintf("its retention-ack line is stamped more than %d seconds past this gateway's clock", int(retentionAckClockTolerance/time.Second))
	}
	return canon(line), ""
}

// signedAcknowledges is attempt's check of an answer to a seal under the
// member: the line checked, then kept, before the answer counts. An answer
// of the sink that does not carry a line for this seal is said, with its
// reason, and marks the seal answered (r.answered): the sink was reached
// and declined this seal, so the seals after it are still asked.
func (f *receiptForwarder) signedAcknowledges(body []byte, r heldReceipt) bool {
	answered := func() {
		if r.answered != nil {
			*r.answered = true
		}
	}
	line, why := retentionAckAnswerOf(body, r.digest, r.want, f.retentionAcks, f.clock())
	if why != "" {
		answered()
		f.said(fmt.Sprintf("the seal of session %s is held: %s", r.want.sessionID, why))
		return false
	}
	if r.keep == nil {
		f.said(fmt.Sprintf("the seal of session %s is held: there is no store to keep its retention-ack line in", r.want.sessionID))
		return false
	}
	err := r.keep(line)
	switch {
	case err == nil:
		return true
	case errors.Is(err, errRetentionAckFirstKept):
		f.said(fmt.Sprintf("the seal of session %s is acknowledged: %v", r.want.sessionID, err))
		return true
	case errors.Is(err, errRetentionAckOther):
		answered()
	}
	f.said(fmt.Sprintf("the seal of session %s is held: %v", r.want.sessionID, err))
	return false
}

// clock is the forwarder's time, the system's unless a test sets now.
func (f *receiptForwarder) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

// said gives a line to the forwarder's diagnostics, where it has any.
func (f *receiptForwarder) said(line string) {
	if f.say != nil {
		f.say(line)
	}
}

// askRetentionAck readies a seal's delivery under the member: what its line
// must name, and where the line is kept, beside the seal's markers.
func (f *receiptForwarder) askRetentionAck(held *heldReceipt, record *vObject, marks sealForwarding) {
	if f.retentionAcks == nil {
		return
	}
	held.want = sealWantedOf(record)
	if keeper := retentionAcksBeside(marks); keeper != nil {
		session := held.want.sessionID
		held.keep = func(line []byte) error { return keeper.keep(session, line) }
	}
}

var (
	// errRetentionAckFirstKept is a line answered for a seal whose session
	// has a line for the same seal kept already, which differs from it: a
	// line signed again for a seal delivered again. The first is kept, and
	// the seal is acknowledged (ADR-0048, amendment §1.7).
	errRetentionAckFirstKept = errors.New("a retention-ack line for the same seal is kept already and differs from the one answered; the first is kept")
	// errRetentionAckOther is a line answered for a seal whose session has
	// a line for another seal kept: the one answered is refused, not kept,
	// and the seal is held.
	errRetentionAckOther = errors.New("a retention-ack line naming another seal is kept for the session; the line answered is not kept")
)

// retentionAckKeeping keeps the lines the sink signs, one per session: the
// first written stays, and is never replaced by the run-time login.
type retentionAckKeeping interface {
	// keep writes the line, without its line feed, as the session's,
	// durably, where none is kept. A line kept already that is the same
	// bytes is nil; one naming the same seal is errRetentionAckFirstKept;
	// one naming another is errRetentionAckOther.
	keep(sessionID string, line []byte) error
}

// retentionAcksBeside is where lines are kept beside the seals' markers: the
// store's directory on the filesystem kind, the documents of no scope on the
// PostgreSQL kind; nil for markers of another form.
func retentionAcksBeside(marks sealForwarding) retentionAckKeeping {
	switch m := marks.(type) {
	case fsSealForwarding:
		return fsRetentionAcks{m.root}
	case pgSealForwarding:
		return pgRetentionAcks{m.docs}
	}
	return nil
}

// keepFirst is keep over a store's put, which writes data only where nothing
// is there and reports whether it wrote, and its get of what is there.
func keepFirst(line []byte, put func([]byte) (bool, error), get func() ([]byte, error)) error {
	data := append(append([]byte{}, line...), '\n')
	written, err := put(data)
	if err != nil {
		return err
	}
	if written {
		return nil
	}
	there, err := get()
	if err != nil {
		return err
	}
	if bytes.Equal(there, data) {
		return nil
	}
	if sameSealNamed(bytes.TrimSuffix(there, []byte{'\n'}), line) {
		return errRetentionAckFirstKept
	}
	return errRetentionAckOther
}

// sameSealNamed is whether two lines name the same session, seal signature
// and count, read as they are, without a signature checked.
func sameSealNamed(a, b []byte) bool {
	named := func(line []byte) (string, bool) {
		v, err := parseJSON(line)
		if err != nil {
			return "", false
		}
		obj, ok := v.(*vObject)
		if !ok {
			return "", false
		}
		session, okS := memberString(obj, "sessionId")
		sig, okSig := memberString(obj, "sealSignature")
		count, _ := obj.get("finalCount")
		n, okN := count.(vInt)
		return fmt.Sprintf("%s %s %d", session, sig, n), okS && okSig && okN
	}
	x, okA := named(a)
	y, okB := named(b)
	return okA && okB && x == y
}

// fsRetentionAcks is the filesystem kind's kept lines: one file per session
// under retention-acks/ in the store's root, named by the session id and
// holding the line and a line feed, staged, synced and linked into place, so
// a file there is never replaced.
type fsRetentionAcks struct{ root string }

func (f fsRetentionAcks) dir() string { return filepath.Join(f.root, retentionAcksDir) }

func (f fsRetentionAcks) keep(sessionID string, line []byte) error {
	if err := requireSession(sessionID); err != nil {
		return err
	}
	if err := os.Mkdir(f.dir(), 0o700); err == nil {
		syncDir(f.root)
	} else if !errors.Is(err, fs.ErrExist) {
		return err
	}
	path := filepath.Join(f.dir(), sessionID)
	return keepFirst(line, func(data []byte) (bool, error) {
		err := fsWriteFile(path, data, true)
		if faultOf(err) == faultTaken {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		syncDir(f.dir())
		return true, nil
	}, func() ([]byte, error) { return readBounded(path, removalLineBound) })
}

// fsStagingName is a staging file a write cut off left: the target's name,
// the process id, twelve hexadecimal characters and .tmp (fsWriteFile).
var fsStagingName = regexp.MustCompile(`\.[0-9]+\.[0-9a-f]{12}\.tmp$`)

// keptNameBound is how much of the name a kept line is kept under a note
// quotes, where the line names no session it can be held to.
const keptNameBound = 80

// keptAck is one line kept, as the store holds it: under its name (the
// session id on the filesystem kind, the document's name on the PostgreSQL
// kind) and its bytes, the line and its line feed.
type keptAck struct {
	name string
	data []byte
}

// kept reads every kept line, in name order. A staging file is passed over;
// any other file is read and judged by the reader.
func (f fsRetentionAcks) kept() ([]keptAck, error) {
	entries, err := os.ReadDir(f.dir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var all []keptAck
	for _, entry := range entries {
		name := entry.Name()
		if fsStagingName.MatchString(name) {
			continue
		}
		if !entry.Type().IsRegular() {
			all = append(all, keptAck{name: name})
			continue
		}
		data, err := readBounded(filepath.Join(f.dir(), name), removalLineBound)
		if err != nil {
			return nil, err
		}
		all = append(all, keptAck{name: name, data: data})
	}
	return all, nil
}

// pgRetentionAcks is the PostgreSQL kind's kept lines: documents of no
// scope, each named retentionAckDocument and the lowercase hexadecimal
// SHA-256 of its session id, as a marker is, written by the run-time login
// under the grants it holds on gateway.documents already: no table, no
// migration and no grant is added. A document there is never replaced: it is
// written only where none is (a compare-and-set against no revision).
type pgRetentionAcks struct{ docs documentSpace }

// pgRetentionAckName is the document the session's line is.
func pgRetentionAckName(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return retentionAckDocument + hex.EncodeToString(sum[:])
}

func (p pgRetentionAcks) keep(sessionID string, line []byte) error {
	if err := requireSession(sessionID); err != nil {
		return err
	}
	name := pgRetentionAckName(sessionID)
	return keepFirst(line, func(data []byte) (bool, error) {
		_, err := p.docs.putDocument(name, data, noRevision)
		if faultOf(err) == faultConflict {
			return false, nil
		}
		return err == nil, err
	}, func() ([]byte, error) {
		data, _, err := p.docs.getDocument(name)
		return data, err
	})
}

// --- gateway retain --acknowledgments-kept ----------------------------------

// retainAcknowledgments is the acknowledgments a retention call acts on: a
// file's lines, then the kept lines of every session the file does not name,
// each checked again under the keys pinned now (keptRetentionAck), in
// session-id order. Their bytes, the file's and then each kept line's, are
// the call's acknowledgments, whose SHA-256 its summary and its operator
// journal entry name as they name a file's. nameOf is the name the store
// keeps a session's line under.
func retainAcknowledgments(fileAcks []retentionAck, fileData []byte, kept []keptAck, cfg *retentionConfig, nameOf func(string) string) ([]retentionAck, string) {
	fromFile := map[string]bool{}
	for _, ack := range fileAcks {
		fromFile[ack.sessionID] = true
	}
	type read struct {
		key  string
		ack  retentionAck
		data []byte
	}
	var all []read
	for _, k := range kept {
		ack, key := keptRetentionAck(k, cfg, nameOf)
		if ack.sessionID != "" && fromFile[ack.sessionID] {
			continue
		}
		all = append(all, read{key, ack, k.data})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].key < all[j].key })
	acks := append([]retentionAck{}, fileAcks...)
	data := append([]byte{}, fileData...)
	for _, r := range all {
		acks = append(acks, r.ack)
		data = append(data, r.data...)
	}
	sum := sha256.Sum256(data)
	return acks, "sha256:" + hex.EncodeToString(sum[:])
}

// keptRetentionAck is the acknowledgment one kept line states, checked as a
// line of a file is (retentionAckOf: its form and its signature under a key
// retention.acknowledgedBy lists now) and held to the name it is kept under;
// what the serving process checked when it kept it is not taken on its word.
// A line that is not taken is an acknowledgment of its session's problem
// alone, which keeps the session, named (chooseRetained). The key is what it
// sorts by: its session id, or the name it is kept under where it names
// none.
func keptRetentionAck(k keptAck, cfg *retentionConfig, nameOf func(string) string) (retentionAck, string) {
	n := len(k.data)
	line := bytes.TrimSuffix(k.data, []byte{'\n'})
	// the session the line names, read with no signature checked, only to
	// name it, and only where it is the session the line is kept under
	session := ""
	if v, err := parseJSON(line); err == nil && n <= removalLineBound {
		if obj, ok := v.(*vObject); ok {
			if id, ok := memberString(obj, "sessionId"); ok && requireSession(id) == nil && nameOf(id) == k.name {
				session = id
			}
		}
	}
	problem := func(why string) (retentionAck, string) {
		if session == "" {
			// the name is whatever a writer of the store gave it: printed
			// bounded, and with no control character
			return retentionAck{kept: true, problem: fmt.Sprintf("the acknowledgment kept as %s %s", printable(boundedText(k.name, keptNameBound)), why)}, k.name
		}
		return retentionAck{sessionID: session, kept: true, problem: fmt.Sprintf("the acknowledgment kept for session %s %s", session, why)}, session
	}
	if n > removalLineBound {
		return problem(fmt.Sprintf("is larger than %d bytes", removalLineBound))
	}
	if n == 0 || k.data[n-1] != '\n' || bytes.IndexByte(line, '\n') >= 0 {
		return problem("is not one line and a line feed")
	}
	ack, why := retentionAckOf(line, cfg)
	if why != "" {
		return problem(why)
	}
	if nameOf(ack.sessionID) != k.name {
		return problem("names another session than the one it is kept under")
	}
	ack.kept = true
	return ack, ack.sessionID
}

// removeKeptAck removes the session's kept line on the filesystem kind; one
// not there is no failure.
func removeKeptAck(storeRoot, sessionID string) error {
	dir := filepath.Join(storeRoot, retentionAcksDir)
	if err := os.Remove(filepath.Join(dir, sessionID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the acknowledgment kept for session %s could not be removed: %v; the records stand, and a second run completes the removal", sessionID, err)
	}
	syncDir(dir)
	return nil
}

// pgDeleteKeptAcks removes the kept lines of the sessions, documents of no
// scope, in the transaction the caller holds as the owner role: one
// statement, a session with none being no failure.
func pgDeleteKeptAcks(c *pgConn, sessions []string) error {
	if len(sessions) == 0 {
		return nil
	}
	names := make([]string, len(sessions))
	for i, session := range sessions {
		names[i] = pgRetentionAckName(session)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
		return err
	}
	_, err := c.exec(`DELETE FROM gateway.documents WHERE scope = $1 AND name = ANY (pg_catalog.string_to_array($2, E'\n'))`, pgNoScope, strings.Join(names, "\n"))
	return err
}

// pgKeptAcks reads every kept line, documents of no scope, in the
// transaction the caller holds with gateway.scope set to no scope. Each is
// read to one byte past removalLineBound, as the filesystem kind's file is
// read to the bound: a longer document is its session's problem
// (keptRetentionAck), never a failure of the run, and never read whole.
func pgKeptAcks(tx pgTx) ([]keptAck, error) {
	docs, err := tx.exec(`SELECT name, pg_catalog.substr(data, 1, $3::pg_catalog.int4) FROM gateway.documents WHERE scope = $1 AND pg_catalog.starts_with(name, $2) ORDER BY name`,
		pgNoScope, retentionAckDocument, int64(removalLineBound+1))
	if err != nil {
		return nil, err
	}
	kept := make([]keptAck, 0, len(docs.rows))
	for _, d := range docs.rows {
		kept = append(kept, keptAck{name: string(d[0]), data: d[1]})
	}
	return kept, nil
}
