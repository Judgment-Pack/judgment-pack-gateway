package main

// The refusal journal of each scope (ADR-0059, accepted with conditions):
// a refused request that ADR-0057 charged to a scope, and whose charge took
// that scope's hold, becomes a signed entry in that scope's own journal,
// written after the answer is flushed and never on any answer's path. The
// journal is ADR-0056's envelope with a derived name and two bodies,
// "refusal" and "tally"; one writer for the gateway signs and appends.

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// refusalJournalVersion is the first engine configuration version that
// reads refusalJournal (ADR-0059 §6), after 46 (scope binding) and 47
// (admission read version 2).
const refusalJournalVersion = "48"

const (
	refusalJournalPrefix = "refusal-"
	refusalNameContext   = "judgment-pack-gateway/refusal-journal-name/1:"
	refusalSaltContext   = "judgment-pack-gateway/refusal-salt/1:"
	refusalRequestLabel  = "refusal-request:"
	refusalKeyPrefix     = "refusal-key."
	// refusalQueueBound is each scope's queue (ADR-0059 §5, open question 6)
	refusalQueueBound = 256
	// refusalRecordBound is a record's bound, its body's canonical bytes
	refusalRecordBound = 2048
	// refusalHeldBound is the most of an answer kept until its handler
	// returns; a longer one is written through as it comes
	refusalHeldBound   = 64 << 10
	refusalDefaultCap  = 64 << 20
	refusalLeastCap    = 1 << 20
	refusalMostCap     = 1 << 30
	refusalTallyEvery  = time.Minute
	refusalDrainWithin = 5 * time.Second
	// pgRefusalJournalLockClass is the first key of the two-int4 advisory
	// lock each refusal journal takes on the PostgreSQL kind (condition C7):
	// the gateway's other advisory locks take the one-bigint form, whose keys
	// PostgreSQL keeps apart from these.
	pgRefusalJournalLockClass int64 = 0x52464a4c
)

// The causes a record is dropped for, and the limits a limit refusal is
// counted by (ADR-0059 §3, tally).
const (
	dropQueueFull = iota
	dropWriteFailed
	dropJournalFull
	dropCauses
)

var dropNames = [dropCauses]string{"queue-full", "write-failed", "journal-full"}

var limitCountNames = []string{limitScopeRate, limitScopeInFlight, limitCallerRate, limitCallerInFlight, limitCallers}

// refusalReasons are the closed lists of ADR-0059 §4, by route.
var refusalReasons = map[string]map[string]bool{
	"/acquire": setOf("session", "source", "scope", "trail", "body", "publisher-policy", "grant", "delegation"),
	"/act": setOf("session", "platform", "tool", writeRequestersStep, "arguments", "action-key", "decision", "cites", "approvals",
		"record", "consistency", "policy-bind", "policy-signed", "policy-packs", "policy-reviewed", "policy-outcome", "policy-handoff",
		"policy-approvals", "policy-record-age", "policy-record-used", "receipt-version", "dry-run", "scope-identifier", "delegation", "grant"),
	"/seal": setOf("session", "scope", "body"),
}

func setOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// --- configuration (ADR-0059 §6) ---------------------------------------------

// refusalJournalConfig is the refusalJournal member.
type refusalJournalConfig struct {
	maxBytes int64
}

var (
	errRefusalJournalForm     = errors.New("engine configuration: refusalJournal is an object whose one optional member is maxBytesPerScope")
	errRefusalJournalCap      = errors.New("engine configuration: refusalJournal: maxBytesPerScope is an integer from 1048576 to 1073741824, written with no fraction and no exponent")
	errRefusalJournalIdentity = errors.New("engine configuration: refusalJournal needs identity: with no caller authenticated the journal would hold nothing")
	errRefusalJournalRate     = errors.New("engine configuration: refusalJournal needs a request rate for every scope (limits)")
	errRefusalJournalNames    = errors.New("engine configuration: refusalJournal: two scopes give one journal name")
)

// parseRefusalJournal reads the member; the refusals name the member and
// quote no value.
func parseRefusalJournal(v value) (*refusalJournalConfig, error) {
	obj, ok := v.(*vObject)
	if !ok || exactlyMembers(obj, map[string]bool{"maxBytesPerScope": false}, "") != nil {
		return nil, errRefusalJournalForm
	}
	cfg := &refusalJournalConfig{maxBytes: refusalDefaultCap}
	if raw, given := obj.get("maxBytesPerScope"); given {
		n, isInt := raw.(vInt)
		if !isInt || n < refusalLeastCap || n > refusalMostCap {
			return nil, errRefusalJournalCap
		}
		cfg.maxBytes = int64(n)
	}
	return cfg, nil
}

// holdRefusalJournal is the load's check of the member against the rest of
// the configuration: identity, a request rate for every scope, and one
// journal name for each scope.
func holdRefusalJournal(rj *refusalJournalConfig, identity bool, limits *limitsConfig, scopes map[string]bool) error {
	if rj == nil {
		return nil
	}
	if !identity {
		return errRefusalJournalIdentity
	}
	if limits == nil {
		return errRefusalJournalRate
	}
	entries := limits.entries(scopes)
	names := map[string]bool{}
	for key := range scopes {
		if e, ok := entries[key]; !ok || e.scope.requestsPerMinute < 1 {
			return errRefusalJournalRate
		}
		name := refusalJournalName(key)
		if names[name] {
			return errRefusalJournalNames
		}
		names[name] = true
	}
	return nil
}

// --- the name and the commitment (ADR-0059 §1, §3) ---------------------------

// refusalJournalName is the journal of a scope key: "refusal-" and the
// first 12 bytes of SHA-256 over the name's context and the key, each
// half-byte a letter from a (0) to p (15).
func refusalJournalName(scopeKey string) string {
	sum := sha256.Sum256([]byte(refusalNameContext + scopeKey))
	out := make([]byte, 0, 32)
	out = append(out, refusalJournalPrefix...)
	for _, c := range sum[:12] {
		out = append(out, 'a'+c>>4, 'a'+c&0x0f)
	}
	return string(out)
}

// isRefusalJournalName is the form of a refusal journal's name.
func isRefusalJournalName(s string) bool {
	rest, ok := strings.CutPrefix(s, refusalJournalPrefix)
	if !ok || len(rest) != 24 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < 'a' || rest[i] > 'p' {
			return false
		}
	}
	return true
}

// refusalKeyName is the name K_scope is kept under on the PostgreSQL kind.
func refusalKeyName(journal string) string {
	return refusalKeyPrefix + journalDigest([]byte(journal))
}

// refusalSalt is the salt of an entry: HMAC-SHA-256 under K_scope of the
// salt's context and the nonce's bytes.
func refusalSalt(key, nonce []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(refusalSaltContext))
	mac.Write(nonce)
	return mac.Sum(nil)
}

// refusalCommitment is an entry's request member: SHA-256 over the salt,
// the label, the route, 0x0A and the body bytes read.
func refusalCommitment(salt []byte, route string, read []byte) string {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(refusalRequestLabel + route + "\n"))
	h.Write(read)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// --- the journals of a serving gateway (ADR-0059 §5) -------------------------

// refusalScope is one scope's journal: its queue and counts, which answers
// touch by a non-blocking send and atomic increments alone, and the
// writer's own view of the journal's end.
type refusalScope struct {
	key, name string
	queue     chan *vObject
	secret    []byte // K_scope, read or made at start; nil where missing
	tally     [dropCauses]atomic.Int64
	limits    [5]atomic.Int64
	minute    atomic.Int64
	// storeRemoved is a scope a write found removed from the store
	// (discard): nothing more of it is written, entry or tally
	storeRemoved atomic.Bool

	// the writer's alone
	since        time.Time
	end          refusalEnd
	loaded       bool
	refusalsFull bool
	closed       bool
	// found and seen are the filesystem kind's: found is whether the
	// journal's file was there at start or this writer has opened it since
	// (a missing file is then a removal, never made again), and seen is
	// the file whose end the writer holds
	found bool
	seen  os.FileInfo
	// lost is where the journal's key went, or became another, or its file
	// went, while the gateway served (remove-scope): its records are
	// dropped from then on
	lost bool
}

// refusalEnd is a journal's end as its lock holder read it.
type refusalEnd struct {
	ordinal   int64
	previous  string
	bytes     int64
	lastKeyID string
	closed    bool
}

// refusalStore is where a kind keeps the journals.
type refusalStore interface {
	// key is the journal's K_scope: read, or made where the journal holds
	// no entry; missing reports a journal holding entries and no key.
	// A scope removed from the store answers faultScopeRemoved.
	key(scopeKey, name string) (k []byte, missing bool, err error)
	// append runs entry at the journal's end, under its lock, and appends
	// the line it answers; nil appends nothing.
	append(s *refusalScope, entry func(end refusalEnd) ([]byte, error)) error
	close()
}

// refusalJournals is the gateway's journals and its one writer.
type refusalJournals struct {
	cfg refusalJournalConfig
	// scopes and order are made with the journals; a platform re-read adds
	// and retires scopes under orderMu (platform_reread.go), and the writer
	// walks order as it stands
	orderMu sync.Mutex
	scopes  map[string]*refusalScope
	order   []*refusalScope
	// retiring are the scopes a re-read removed, each closed once the writer
	// has written its queue and its tally and taken it out of order
	retiring map[*refusalScope]chan struct{}
	store    refusalStore
	signer   func() *signingKey
	keys     func() ([]reachedKey, error)
	clock    func() time.Time
	stderr   io.Writer
	wake     chan struct{}

	// beforeSign, where a test sets it, runs before each signing
	beforeSign func()

	startOnce, stopOnce sync.Once
	stopping            chan struct{}
	done                chan struct{}
	lastMinute          time.Time
}

// newRefusalJournals makes the journals of the scope keys given and reads
// or makes each scope's key, before the gateway serves.
func newRefusalJournals(cfg *refusalJournalConfig, keys map[string]bool, store refusalStore, signer func() *signingKey, walk func() ([]reachedKey, error), stderr io.Writer) (*refusalJournals, error) {
	j := &refusalJournals{cfg: *cfg, scopes: map[string]*refusalScope{}, store: store, signer: signer, keys: walk,
		clock: time.Now, stderr: stderr, wake: make(chan struct{}, 1), stopping: make(chan struct{}), done: make(chan struct{})}
	sorted := make([]string, 0, len(keys))
	for key := range keys {
		sorted = append(sorted, key)
	}
	sort.Strings(sorted)
	// every journal's leftovers, a scope's no longer configured among them
	// (gateway #611)
	if fs, ok := store.(interface {
		removeStagedKeys(only string) (int, error)
	}); ok {
		if _, err := fs.removeStagedKeys(""); err != nil {
			return nil, fmt.Errorf("refusal journal: a key's staged file could not be removed: %v", err)
		}
	}
	now := j.clock()
	for _, key := range sorted {
		s, err := j.newScope(key, now)
		if err != nil {
			return nil, err
		}
		j.scopes[key] = s
		j.order = append(j.order, s)
	}
	j.lastMinute = now
	return j, nil
}

// newScope is the journal of the scope key, its key read or made, as of now.
func (j *refusalJournals) newScope(key string, now time.Time) (*refusalScope, error) {
	store, stderr := j.store, j.stderr
	s := &refusalScope{key: key, name: refusalJournalName(key), queue: make(chan *vObject, refusalQueueBound), since: now}
	if fs, ok := store.(interface {
		redrawShortKey(name string) (bool, error)
	}); ok {
		redrawn, err := fs.redrawShortKey(s.name)
		if err != nil {
			return nil, fmt.Errorf("refusal journal: the key of journal %s could not be read or made: %v", s.name, err)
		}
		if redrawn {
			fmt.Fprintf(stderr, "refusal journal: journal %s: its key file is not a whole key and no entry is beside it, as a draw ended part way leaves it; the key is drawn again\n", s.name)
		}
	}
	secret, missing, err := store.key(key, s.name)
	if faultOf(err) == faultScopeRemoved {
		// removed from the store as this instance began the journal: nothing
		// of it is written, and the instance tears the scope down when one
		// of its writes meets the removal
		fmt.Fprintf(stderr, "refusal journal: journal %s: its scope was removed from the store; nothing of it is written\n", s.name)
		s.storeRemoved.Store(true)
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("refusal journal: the key of journal %s could not be read or made: %v", s.name, err)
	}
	if missing {
		// a new key would leave the entries unopenable without a word
		fmt.Fprintf(stderr, "refusal journal: journal %s holds entries and no key; its records are not written (write-failed)\n", s.name)
	}
	s.secret = secret
	if fs, ok := store.(interface{ foundAtStart(name string) bool }); ok {
		s.found = fs.foundAtStart(s.name)
	}
	return s, nil
}

// orderNow is the scopes the writer walks, as they stand.
func (j *refusalJournals) orderNow() []*refusalScope {
	j.orderMu.Lock()
	defer j.orderMu.Unlock()
	return slices.Clone(j.order)
}

// addScopes puts scopes a platform re-read added in the writer's walk.
func (j *refusalJournals) addScopes(added []*refusalScope) {
	j.orderMu.Lock()
	defer j.orderMu.Unlock()
	for _, s := range added {
		j.scopes[s.key] = s
		j.order = append(j.order, s)
	}
}

// retire hands the writer a scope a platform re-read removed: once its queue
// is written, its tally is written and it leaves the walk, and the channel
// answered is closed. A writer that has stopped wrote both at its stop.
func (j *refusalJournals) retire(s *refusalScope) <-chan struct{} {
	j.orderMu.Lock()
	defer j.orderMu.Unlock()
	done := make(chan struct{})
	if j.retiring == nil {
		j.retiring = map[*refusalScope]chan struct{}{}
	}
	j.retiring[s] = done
	select {
	case j.wake <- struct{}{}:
	default:
	}
	return done
}

// discard takes s, the journal of a scope a write found removed from the
// store (ADR-0095 §6), out of the writer's walk with nothing more of it
// written: its queue is left unwritten and its tally is not written, since
// the removal took its key, its records and its cursor. A record handed
// off to it later is never written either.
func (j *refusalJournals) discard(s *refusalScope) {
	s.storeRemoved.Store(true)
	j.orderMu.Lock()
	defer j.orderMu.Unlock()
	j.order = slices.DeleteFunc(j.order, func(x *refusalScope) bool { return x == s })
	if j.scopes[s.key] == s {
		delete(j.scopes, s.key)
	}
}

// settleRetiring is the writer's step for the scopes retiring: each whose
// queue is empty has its tally written, leaves the walk and is closed.
func (j *refusalJournals) settleRetiring() {
	j.orderMu.Lock()
	var ready []*refusalScope
	for s := range j.retiring {
		if len(s.queue) == 0 {
			ready = append(ready, s)
		}
	}
	j.orderMu.Unlock()
	for _, s := range ready {
		j.writeTally(s, j.clock())
		j.orderMu.Lock()
		j.order = slices.DeleteFunc(j.order, func(x *refusalScope) bool { return x == s })
		if j.scopes[s.key] == s {
			delete(j.scopes, s.key)
		}
		close(j.retiring[s])
		delete(j.retiring, s)
		j.orderMu.Unlock()
	}
}

func (s *refusalScope) drop(cause int) {
	s.tally[cause].Add(1)
	s.minute.Add(1)
}

// countLimit counts a limit refusal of the scope for its tally: an atomic
// increment, after the limiter chose its answer.
func (s *refusalScope) countLimit(limit string) {
	if s == nil {
		return
	}
	for i, name := range limitCountNames {
		if name == limit {
			s.limits[i].Add(1)
			return
		}
	}
}

// refusalNote is what a handler says of its refusal, beside its answer.
type refusalNote struct {
	reason, refusal, outOfScope string
	noDelegation                bool
	// tool is the tool the route resolved, one its source's configuration
	// names, "" before then; descriptorDigest is that tool's digest in the
	// operation's pinned snapshot (sourceSpec.versions), "" where none is
	// pinned, and never without tool (ADR-0059's amendment).
	tool, descriptorDigest string
}

// handOff makes the record of an answered refusal and offers it to its
// scope's queue, never waiting: a full queue drops it and counts it.
func (j *refusalJournals) handOff(s *refusalScope, route string, note refusalNote, status int, who *caller, read []byte, answeredAt time.Time) {
	if s.secret == nil {
		s.drop(dropWriteFailed)
		return
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		s.drop(dropWriteFailed)
		return
	}
	body := newObject()
	body.set("kind", vString("refusal"))
	body.set("scope", vString(s.key))
	body.set("route", vString(route))
	body.set("reason", vString(note.reason))
	if note.refusal != "" {
		body.set("refusal", vString(note.refusal))
		if note.outOfScope != "" {
			body.set("outOfScope", vString(note.outOfScope))
		}
	}
	if note.tool != "" {
		body.set("tool", vString(note.tool))
		if note.descriptorDigest != "" {
			body.set("descriptorDigest", vString(note.descriptorDigest))
		}
	}
	body.set("status", vInt(int64(status)))
	body.set("answeredAt", vString(answeredAt.UTC().Format("2006-01-02T15:04:05.000Z")))
	body.set("caller", identityObject(who))
	if !note.noDelegation && who.delegated != nil && who.delegated.credential != nil && who.delegated.credential.chain != nil {
		body.set("delegation", refusalDelegationMember(who.delegated.credential.chain))
	}
	body.set("nonce", vString(hex.EncodeToString(nonce)))
	body.set("request", vString(refusalCommitment(refusalSalt(s.secret, nonce), route, read)))
	if len(canon(body)) > refusalRecordBound {
		s.drop(dropWriteFailed)
		return
	}
	select {
	case s.queue <- body:
		select {
		case j.wake <- struct{}{}:
		default:
		}
	default:
		s.drop(dropQueueFull)
	}
}

// refusalDelegationMember is §11.7's member without admittedAt.
func refusalDelegationMember(c *delegationChain) *vObject {
	leaf := c.leaf()
	v := newObject()
	v.set("id", vString(leaf.id))
	v.set("host", vString(leaf.host))
	v.set("actor", vString(leaf.agent))
	v.set("subject", leaf.sub.value())
	v.set("chain", c.digests())
	return v
}

// --- the writer ----------------------------------------------------------------

// start runs the writer, off every answer path.
func (j *refusalJournals) start() {
	j.startOnce.Do(func() { go j.run() })
}

// stop gives the writer refusalDrainWithin to empty the queues, then
// writes what is left as one stderr line.
func (j *refusalJournals) stop() {
	j.stopOnce.Do(func() {
		close(j.stopping)
		select {
		case <-j.done:
		case <-time.After(refusalDrainWithin + time.Second):
		}
		j.store.close()
	})
}

func (j *refusalJournals) run() {
	defer close(j.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		j.settleRetiring()
		if j.round() {
			select {
			case <-j.stopping:
				j.drain(time.Now().Add(refusalDrainWithin))
				return
			case <-ticker.C:
				j.tick()
			default:
			}
			continue
		}
		select {
		case <-j.wake:
		case <-ticker.C:
			j.tick()
		case <-j.stopping:
			j.drain(time.Now().Add(refusalDrainWithin))
			return
		}
	}
}

// round takes one record from each queue that holds one, in turn.
func (j *refusalJournals) round() bool {
	took := false
	for _, s := range j.orderNow() {
		select {
		case body := <-s.queue:
			took = true
			j.writeRefusal(s, body)
		default:
		}
	}
	return took
}

// drain empties the queues by deadline, then writes every scope's tally
// and the stderr line of what was not written.
func (j *refusalJournals) drain(deadline time.Time) {
	for time.Now().Before(deadline) && j.round() {
	}
	for _, s := range j.orderNow() {
		for {
			select {
			case <-s.queue:
				s.drop(dropWriteFailed)
				continue
			default:
			}
			break
		}
	}
	j.minuteLine(true)
}

// tick writes each journal's tally once a minute, and the gateway's stderr
// line of the records not written.
func (j *refusalJournals) tick() {
	now := j.clock()
	for _, s := range j.orderNow() {
		if now.Sub(s.since) >= refusalTallyEvery {
			j.writeTally(s, now)
		}
	}
	if now.Sub(j.lastMinute) >= refusalTallyEvery {
		j.lastMinute = now
		j.minuteLine(false)
	}
}

func (j *refusalJournals) minuteLine(atStop bool) {
	var n, k int64
	for _, s := range j.orderNow() {
		if m := s.minute.Swap(0); m > 0 {
			n += m
			k++
		}
	}
	if n == 0 {
		return
	}
	when := "in the last minute"
	if atStop {
		when = "at stop"
	}
	fmt.Fprintf(j.stderr, "refusal journal: %d records were not written %s, in %d journals; each journal's tally holds its counts\n", n, when, k)
}

// refusalRoom is the bytes refusal entries may take; the rest of the cap is
// kept for tallies (condition C6).
func (j *refusalJournals) refusalRoom() int64 {
	return j.cfg.maxBytes - j.cfg.maxBytes/16
}

// sign is an entry of the scope's journal at end, refused where the key in
// force comes earlier in the key walk than the last entry's.
func (j *refusalJournals) sign(s *refusalScope, end refusalEnd, body *vObject) ([]byte, error) {
	key := j.signer()
	if key == nil {
		return nil, errors.New("no key is in force")
	}
	if end.lastKeyID != "" && end.lastKeyID != key.keyID {
		walk, err := j.keys()
		if err != nil {
			return nil, err
		}
		at, last := -1, -1
		for i, k := range walk {
			switch k.keyID {
			case key.keyID:
				at = i
			case end.lastKeyID:
				last = i
			}
		}
		if at < 0 || at < last {
			return nil, errors.New("the key in force comes earlier in the key walk than the journal's last entry's")
		}
	}
	if j.beforeSign != nil {
		j.beforeSign()
	}
	return signedJournalEntry(key, s.name, end.ordinal, end.previous, j.clock().UTC().Format("2006-01-02T15:04:05Z"), body)
}

func (j *refusalJournals) writeRefusal(s *refusalScope, body *vObject) {
	if s.storeRemoved.Load() {
		return
	}
	if s.closed || s.refusalsFull {
		s.drop(dropJournalFull)
		return
	}
	if s.secret == nil {
		s.drop(dropWriteFailed)
		return
	}
	full := false
	err := j.store.append(s, func(end refusalEnd) ([]byte, error) {
		if end.closed {
			full = true
			return nil, nil
		}
		line, err := j.sign(s, end, body)
		if err != nil {
			return nil, err
		}
		if end.bytes+int64(len(line)) > j.refusalRoom() {
			full = true
			return nil, nil
		}
		return line, nil
	})
	switch {
	case err != nil:
		s.drop(dropWriteFailed)
	case full:
		s.refusalsFull = true
		s.drop(dropJournalFull)
	}
}

// tallyBody is the scope's counts since its last tally, taken from the
// counters; restore gives them back where the tally is not written.
func (s *refusalScope) tallyBody(from, to time.Time) (*vObject, func()) {
	var limits [5]int64
	var dropped [dropCauses]int64
	any := false
	for i := range s.limits {
		limits[i] = s.limits[i].Swap(0)
		any = any || limits[i] > 0
	}
	for i := range s.tally {
		dropped[i] = s.tally[i].Swap(0)
		any = any || dropped[i] > 0
	}
	restore := func() {
		for i := range limits {
			s.limits[i].Add(limits[i])
		}
		for i := range dropped {
			s.tally[i].Add(dropped[i])
		}
	}
	if !any {
		return nil, restore
	}
	body := newObject()
	body.set("kind", vString("tally"))
	body.set("scope", vString(s.key))
	body.set("from", vString(from.UTC().Format("2006-01-02T15:04:05Z")))
	body.set("to", vString(to.UTC().Format("2006-01-02T15:04:05Z")))
	l := newObject()
	for i, n := range limits {
		if n > 0 {
			l.set(limitCountNames[i], vInt(n))
		}
	}
	body.set("limit", l)
	d := newObject()
	for i, n := range dropped {
		if n > 0 {
			d.set(dropNames[i], vInt(n))
		}
	}
	body.set("dropped", d)
	return body, restore
}

func (j *refusalJournals) writeTally(s *refusalScope, now time.Time) {
	if s.closed || s.storeRemoved.Load() {
		return
	}
	body, restore := s.tallyBody(s.since, now)
	if body == nil {
		s.since = now
		return
	}
	if s.secret == nil {
		// a journal with no key takes no tally either; the counts stay
		restore()
		return
	}
	closing := false
	err := j.store.append(s, func(end refusalEnd) ([]byte, error) {
		if end.closed {
			closing = true
			return nil, nil
		}
		line, err := j.sign(s, end, body)
		if err != nil {
			return nil, err
		}
		if end.bytes+int64(len(line))+journalLineBound+1 > j.cfg.maxBytes {
			body.set("full", vBool(true))
			closing = true
			return j.sign(s, end, body)
		}
		return line, nil
	})
	if err != nil {
		restore()
		s.tally[dropWriteFailed].Add(1)
		return
	}
	s.since = now
	if closing {
		s.closed = true
	}
}

// lastEntryOf is what the writer reads of a journal's last line.
func lastEntryOf(line []byte) (keyID string, closed bool) {
	v, err := parseRecordJSON(line)
	if err != nil {
		return "", false
	}
	obj, ok := v.(*vObject)
	if !ok {
		return "", false
	}
	keyID, _ = memberString(obj, "keyId")
	if raw, ok := obj.get("body"); ok {
		if body, ok := raw.(*vObject); ok {
			if full, ok := body.get("full"); ok {
				b, isBool := full.(vBool)
				closed = isBool && bool(b)
			}
		}
	}
	return keyID, closed
}

// --- the filesystem kind -----------------------------------------------------

// refusalFS keeps the journals at <root>/journals/<name>.jsonl and each key
// at <name>.key, 0600 in 0700.
type refusalFS struct{ root string }

func (f refusalFS) dir() string { return filepath.Join(f.root, journalsDir) }

func (f refusalFS) key(_, name string) ([]byte, bool, error) {
	path := filepath.Join(f.dir(), name+".key")
	read := func() ([]byte, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		k, err := hex.DecodeString(strings.TrimSuffix(string(raw), "\n"))
		if err != nil || len(k) != 32 {
			return nil, errors.New("the key file is not 32 bytes in hexadecimal")
		}
		return k, nil
	}
	if k, err := read(); err == nil {
		return k, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	if info, err := os.Lstat(filepath.Join(f.dir(), name+".jsonl")); err == nil && info.Size() > 0 {
		return nil, true, nil
	}
	if err := os.MkdirAll(f.dir(), 0o700); err != nil {
		return nil, false, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, false, err
	}
	err := f.drawKey(name, path, []byte(hex.EncodeToString(k)+"\n"))
	if errors.Is(err, os.ErrExist) {
		k, err := read()
		return k, false, err
	}
	if err != nil {
		return nil, false, err
	}
	return k, false, nil
}

// stagedKeyAge is how long a staged key file stands before a sweep takes it
// for a leftover. A draw writes, syncs and links its file within moments;
// five minutes is far past any draw under way.
const stagedKeyAge = 5 * time.Minute

// stagedKeyForm is the name a key is drawn under before it is linked into
// place (ADR-0059 §8, as built 2026-11-24): in the store's root, outside
// journals/, whose names both readers judge, a dot, the journal's name,
// .key, the process's identifier and twelve lowercase hexadecimal digits,
// then .tmp. A start ended mid-draw leaves it, and never a short key. The
// first group is the journal's name, the second the process's identifier.
var stagedKeyForm = regexp.MustCompile(`^\.(refusal-[a-p]{24})\.key\.([0-9]{1,10})\.[0-9a-f]{12}\.tmp$`)

// keyDrawCut, where a test sets it, runs once a drawn key's staged file is
// synced and before it is linked into place: a test's way of ending a draw
// there.
var keyDrawCut func() error

// drawKey puts text at path, the journal's key file: written to a staged
// file of stagedKeyForm, synced, and linked to path, which fails where a
// key is there and never overwrites it (os.ErrExist); the staged file is
// then removed. A draw ended at any step leaves no file at path, or the
// whole key.
func (f refusalFS) drawKey(name, path string, text []byte) error {
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	staged := filepath.Join(f.root, fmt.Sprintf(".%s.key.%d.%s.tmp", name, os.Getpid(), hex.EncodeToString(suffix[:])))
	file, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(staged)
	_, err = file.Write(text)
	if err == nil {
		err = file.Sync()
	}
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err == nil && keyDrawCut != nil {
		err = keyDrawCut()
	}
	if err != nil {
		return err
	}
	if err := keyLink(staged, path); err != nil {
		if !linkUnsupported(err) {
			return err
		}
		// a store whose journals/ is on another filesystem, or one that
		// links no file: the staged file goes, and the key is drawn in
		// place, as before; a draw ended there leaves a short key, which
		// the next start draws again where no entry is beside it
		// (redrawShortKey)
		os.Remove(staged)
		return drawKeyInPlace(path, text)
	}
	syncDir(f.dir())
	return nil
}

// keyLink links a staged key into place; a test's seam for a store that
// links no file.
var keyLink = os.Link

// linkUnsupported is whether a link failed because the store cannot link
// the staged file to the key's path: another filesystem, links refused, or
// no links at all. Any other failure refuses the draw.
func linkUnsupported(err error) bool {
	for _, cause := range []error{syscall.EXDEV, syscall.EPERM, syscall.ENOTSUP, syscall.EOPNOTSUPP, errors.ErrUnsupported} {
		if errors.Is(err, cause) {
			return true
		}
	}
	return false
}

// drawKeyInPlace makes the key file at path under O_EXCL, writes text and
// syncs it: drawKey's fallback where the store links no file.
func drawKeyInPlace(path string, text []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(text)
	if err == nil {
		err = file.Sync()
	}
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// refusalKeyFileBound is the most a key file is read for: its full form is
// 64 hexadecimal digits and a line feed.
const refusalKeyFileBound = 4096

// refusalKeyDecodes is whether a key file's bytes are a key as the start
// reads one (refusalFS.key): 32 bytes in hexadecimal, a line feed after
// them or none.
func refusalKeyDecodes(raw []byte) bool {
	k, err := hex.DecodeString(strings.TrimSuffix(string(raw), "\n"))
	return err == nil && len(k) == 32
}

// redrawShortKey removes a key file that does not decode as a key where the
// journal beside it is absent or empty: what a draw in place ended part
// way leaves, and never a key an entry was made under. A whole key, with
// its line feed or without, is left. It answers whether it removed one, so
// the key is drawn again. A key file that does not decode beside a journal
// holding entries, or one that cannot be looked at, is left, and reading
// it refuses the start, as before.
func (f refusalFS) redrawShortKey(name string) (bool, error) {
	path := filepath.Join(f.dir(), name+".key")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false, nil
	}
	if info.Size() <= refusalKeyFileBound {
		raw, err := os.ReadFile(path)
		if err != nil || refusalKeyDecodes(raw) {
			return false, nil
		}
	}
	if journal, err := os.Lstat(filepath.Join(f.dir(), name+".jsonl")); err == nil && journal.Size() > 0 || err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := os.Remove(path); err != nil {
		return false, err
	}
	syncDir(f.dir())
	return true, nil
}

// removeStagedKeys removes the staged files a start ended mid-draw left in
// the store's root: before any key is read, every journal's, a scope's no
// longer configured among them; and, from remove-scope, the scope's own
// (only, its journal's name). Only a regular file of exactly
// stagedKeyForm, never a link, a directory or a near miss, and only one
// last written stagedKeyAge ago or longer: several gateway processes may
// serve one store, and a younger file may be another's draw under way,
// between its write and its link. It answers how many it removed.
func (f refusalFS) removeStagedKeys(only string) (int, error) {
	entries, err := os.ReadDir(f.root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, e := range entries {
		m := stagedKeyForm.FindStringSubmatch(e.Name())
		if m == nil || only != "" && m[1] != only || !e.Type().IsRegular() {
			continue
		}
		if info, err := e.Info(); err != nil || time.Since(info.ModTime()) < stagedKeyAge {
			continue // gone since, or perhaps a draw under way
		}
		if err := os.Remove(filepath.Join(f.root, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed++
	}
	if removed > 0 {
		syncDir(f.root)
	}
	return removed, nil
}

// foundAtStart is whether the journal's file is there as the gateway
// starts: from then on its absence is a removal, never a journal to begin.
// A look that fails takes it as there, so a doubt never makes a file.
func (f refusalFS) foundAtStart(name string) bool {
	_, err := os.Lstat(filepath.Join(f.dir(), name+".jsonl"))
	return !errors.Is(err, os.ErrNotExist)
}

// openRound opens the journal's file and takes its lock, for one append
// round (ADR-0059 §8, as built). Only a journal the writer has not found,
// at start or since, is made: under O_EXCL, and only while the key it holds
// is at its path. Once found, a missing file is a removal, whole or cut off
// before the key went, and the scope is lost until the next start. created
// is whether this round made the file.
func (f refusalFS) openRound(s *refusalScope) (file *os.File, created bool, err error) {
	path := filepath.Join(f.dir(), s.name+".jsonl")
	for try := 0; try < 2; try++ {
		created = false
		if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
			return nil, false, errJournalNotRegular
		}
		file, err = os.OpenFile(path, os.O_RDWR, 0)
		if errors.Is(err, os.ErrNotExist) {
			if s.found {
				s.lost = true
				return nil, false, errRefusalKeyLost
			}
			if err := f.heldKey(s); err != nil {
				return nil, false, err
			}
			if err := os.MkdirAll(f.dir(), 0o700); err != nil {
				return nil, false, err
			}
			file, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
			if errors.Is(err, os.ErrExist) {
				continue
			}
			created = err == nil
		}
		if err != nil {
			return nil, false, err
		}
		s.found = true
		if err := lockJournalFile(file); err != nil {
			if created {
				f.unmake(s, file)
			}
			file.Close()
			return nil, false, err
		}
		// remove-scope may have taken the path between the open and the
		// lock: the file is the path's, or the round looks again
		held, serr := file.Stat()
		if at, aerr := os.Lstat(path); serr == nil && aerr == nil && os.SameFile(held, at) {
			return file, created, nil
		}
		unlockJournalFile(file)
		file.Close()
		if serr != nil {
			return nil, false, serr
		}
	}
	return nil, false, errors.New("the journal's file changed while it was opened")
}

// unmake takes away an empty journal file the round made and wrote nothing
// to, while the path is still that file: it was never a journal, so the
// scope has not found one either.
func (f refusalFS) unmake(s *refusalScope, file *os.File) {
	path := filepath.Join(f.dir(), s.name+".jsonl")
	held, err := file.Stat()
	at, aerr := os.Lstat(path)
	if err != nil || aerr != nil || !os.SameFile(held, at) || held.Size() != 0 {
		return
	}
	if !journalFilesLock {
		// no flock here: a handle open on the file keeps the platform from
		// deleting it, and nothing else holds it (ADR-0059 §8, as built)
		file.Close()
	}
	if os.Remove(path) == nil {
		syncDir(f.dir())
		s.found = false
	}
}

// load reads the journal's end, truncating a torn last piece first: nothing
// else writes the file, and appending after it would make a forged line.
func (f refusalFS) load(s *refusalScope, file *os.File, info os.FileInfo) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	lines, torn := journalLines(data)
	if torn > 0 {
		if err := file.Truncate(int64(len(data) - torn)); err != nil {
			return err
		}
		if err := file.Sync(); err != nil {
			return err
		}
	}
	end := refusalEnd{ordinal: int64(len(lines)), bytes: int64(len(data) - torn)}
	if len(lines) > 0 {
		last := lines[len(lines)-1]
		end.previous = journalDigest(last)
		end.lastKeyID, end.closed = lastEntryOf(last)
	}
	s.end, s.loaded, s.seen = end, true, info
	if end.closed {
		s.closed = true
	}
	return nil
}

// errRefusalKeyLost is an entry's whose journal no longer holds the key it
// was made under; the entry is dropped and counted (write-failed).
var errRefusalKeyLost = errors.New("the journal's key is gone, or is another than the one its records were made under")

// heldKey is whether the journal's key file still holds the key the queued
// entries were made under. A key that is gone or another loses the scope
// until the next start (remove-scope); any other failure of the read is
// this entry's alone, dropped and counted, and the next entry reads again.
func (f refusalFS) heldKey(s *refusalScope) error {
	raw, err := os.ReadFile(filepath.Join(f.dir(), s.name+".key"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		k, derr := hex.DecodeString(strings.TrimSuffix(string(raw), "\n"))
		if derr == nil && len(k) == 32 && bytes.Equal(k, s.secret) {
			return nil
		}
	}
	s.lost = true
	return errRefusalKeyLost
}

// refusalSync syncs a journal's file: a test seam.
var refusalSync = func(file *os.File) error { return file.Sync() }

// cutBack takes the journal's file back to at, the end before a line whose
// write or sync failed, and syncs it, still under the round's lock: the
// size the lock shows (fsRefusalEntries, durableSize) must never count a
// line that may not be on disk, since a power loss could then put another
// entry at its ordinal. Where the cut or its sync fails too, the scope is
// lost until the next start, which judges the file: no later entry is
// written after a line that may not be durable. The entry is dropped and
// counted (write-failed) by the caller either way.
func (refusalFS) cutBack(s *refusalScope, file *os.File, at int64) {
	if err := file.Truncate(at); err != nil {
		s.lost = true
		return
	}
	if err := refusalSync(file); err != nil {
		s.lost = true
	}
}

// append is one round: the journal's file opened and locked, its key
// checked, the entry appended and synced, the lock let go and the file
// closed. The writer holds no file between rounds; it trusts the end it
// holds while the file is the one it read and of the length it left.
func (f refusalFS) append(s *refusalScope, entry func(end refusalEnd) ([]byte, error)) error {
	if s.lost {
		return errRefusalKeyLost
	}
	file, created, err := f.openRound(s)
	if err != nil {
		return err
	}
	defer file.Close()
	defer unlockJournalFile(file)
	written := false
	if created {
		// a round that made the file and wrote nothing leaves no file
		defer func() {
			if !written {
				f.unmake(s, file)
			}
		}()
	}
	if err := f.heldKey(s); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !s.loaded || s.seen == nil || !os.SameFile(s.seen, info) || info.Size() != s.end.bytes {
		if err := f.load(s, file, info); err != nil {
			s.loaded = false
			return err
		}
	}
	line, err := entry(s.end)
	if err != nil || line == nil {
		return err
	}
	if _, err := file.WriteAt(line, s.end.bytes); err != nil {
		s.loaded = false
		f.cutBack(s, file, s.end.bytes)
		return err
	}
	if err := refusalSync(file); err != nil {
		s.loaded = false
		f.cutBack(s, file, s.end.bytes)
		return err
	}
	written = true
	keyID, closed := lastEntryOf(line[:len(line)-1])
	s.end = refusalEnd{ordinal: s.end.ordinal + 1, previous: journalDigest(line[:len(line)-1]), bytes: s.end.bytes + int64(len(line)), lastKeyID: keyID, closed: closed}
	return nil
}

func (f refusalFS) close() {}

// --- the answer's side (ADR-0059 §5, condition C10) --------------------------

// refusalAnswer is the response of a request while the journal is
// configured: a refusal of a request that holds one scope is kept until its
// handler returns, then written with the Content-Length the server would
// have set, flushed, and only then handed off.
type refusalAnswer struct {
	http.ResponseWriter
	j     *refusalJournals
	pass  *limitPass
	route string
	note  refusalNote
	noted bool
	// resolvedTool and resolvedDigest are what noteResolved held: a later
	// note replaces a.note, never these
	resolvedTool, resolvedDigest string
	wrote                        bool
	held                         bool
	status                       int
	body                         bytes.Buffer
	read                         *refusalTee
}

func (a *refusalAnswer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// heldScope is the one scope whose hold the request's charge took, if any
// (condition C3).
func (p *limitPass) heldScope() *refusalScope {
	if p == nil || len(p.holds) != 1 || p.who == nil {
		return nil
	}
	return p.holds[0].s.journal
}

func (a *refusalAnswer) WriteHeader(code int) {
	if a.wrote {
		a.ResponseWriter.WriteHeader(code)
		return
	}
	a.wrote = true
	if code >= 400 && code < 500 && refusalReasons[a.route] != nil && a.pass.heldScope() != nil {
		a.held, a.status = true, code
		return
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *refusalAnswer) Write(p []byte) (int, error) {
	if !a.wrote {
		a.WriteHeader(http.StatusOK)
	}
	if a.held {
		if a.body.Len()+len(p) <= refusalHeldBound {
			return a.body.Write(p)
		}
		a.letGo()
	}
	return a.ResponseWriter.Write(p)
}

// Flush writes what is held as the server would have, and journals nothing.
func (a *refusalAnswer) Flush() {
	a.letGo()
	if f, ok := a.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// letGo writes a held answer through, unjournaled.
func (a *refusalAnswer) letGo() {
	if !a.held {
		return
	}
	a.held = false
	a.ResponseWriter.WriteHeader(a.status)
	_, _ = a.ResponseWriter.Write(a.body.Bytes())
}

// finish writes the held answer, flushes it, and then hands its record off.
func (a *refusalAnswer) finish() {
	if !a.held {
		return
	}
	a.held = false
	body := a.body.Bytes()
	if a.ResponseWriter.Header().Get("Content-Length") == "" {
		a.ResponseWriter.Header().Set("Content-Length", strconv.Itoa(len(body)))
	}
	a.ResponseWriter.WriteHeader(a.status)
	_, _ = a.ResponseWriter.Write(body)
	_ = http.NewResponseController(a.ResponseWriter).Flush()
	answeredAt := a.j.clock()
	s := a.pass.heldScope()
	note, ok := a.classify(body)
	if !ok || s == nil {
		return
	}
	var read []byte
	if a.read != nil {
		read = a.read.bytes
	}
	a.j.handOff(s, a.route, note, a.status, a.pass.who, read, answeredAt)
}

// classify is the answer's code from section 4's closed list: what the
// handler noted, or, on /act, the step its answer names.
func (a *refusalAnswer) classify(body []byte) (refusalNote, bool) {
	note := a.note
	note.tool, note.descriptorDigest = a.resolvedTool, a.resolvedDigest
	if a.route == "/act" && !a.noted {
		var answer struct {
			RefusedAt string `json:"refusedAt"`
		}
		if json.Unmarshal(body, &answer) != nil {
			return note, false
		}
		note.reason = answer.RefusedAt
	}
	return note, note.reason != "" && refusalReasons[a.route][note.reason]
}

// noteResolved is the tool the route resolved, as soon as it is one its
// source's configuration names, and its descriptor digest from versions:
// an entry made from then on names them. A tool of "" notes nothing.
func noteResolved(w http.ResponseWriter, tool string, versions map[string]string) {
	if a, ok := w.(*refusalAnswer); ok && tool != "" {
		a.resolvedTool, a.resolvedDigest = tool, versions[tool]
	}
}

// noteRefusal is a handler's code for the refusal it is about to answer.
func noteRefusal(w http.ResponseWriter, reason string) {
	if a, ok := w.(*refusalAnswer); ok {
		a.note, a.noted = refusalNote{reason: reason}, reason != ""
	}
}

// noteDelegationRefusal is the code of a delegation refusal (SPEC.md §11.5):
// action-key for the key's own, grant for the grant's, delegation otherwise.
func noteDelegationRefusal(w http.ResponseWriter, r *delegationRefusal) {
	a, ok := w.(*refusalAnswer)
	if !ok {
		return
	}
	switch {
	case strings.HasPrefix(r.name, "action-key"):
		a.note = refusalNote{reason: "action-key"}
	case r.at == "grant":
		a.note = refusalNote{reason: "grant", refusal: r.name}
	default:
		a.note = refusalNote{reason: "delegation", refusal: r.name}
		if r.name == refusalOutOfScope {
			a.note.outOfScope = r.scopeReason
		}
		// a chain that did not hold names no delegation
		a.note.noDelegation = r.name == refusalCredentialMismatch
	}
	a.noted = true
}

// refusalTee keeps the body bytes the gateway reads, for the commitment.
type refusalTee struct {
	io.ReadCloser
	bytes []byte
}

func (t *refusalTee) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	t.bytes = append(t.bytes, p[:n]...)
	return n, err
}

// teeBody wraps r.Body, already capped, so the bytes read are kept.
func teeBody(w http.ResponseWriter, r *http.Request) {
	if a, ok := w.(*refusalAnswer); ok {
		t := &refusalTee{ReadCloser: r.Body}
		a.read = t
		r.Body = t
	}
}

// sessionRefused marks a refusal of /acquire's session -- not a flat token,
// sealed, held by another instance or by the store, the registry unreadable
// -- for its code "session" (ADR-0059 §4); its text is the refusal's.
type sessionRefused struct{ error }

// ofSession marks a badRequest as a refusal of the session; any other
// error is as it was.
func ofSession(err error) error {
	if b, ok := err.(badRequest); ok {
		return badRequest{sessionRefused{b.error}}
	}
	return err
}

// acquireRefusalCode is the code of an error acquireScoped answers.
func acquireRefusalCode(err error) string {
	var delegationRefused *delegationRefusal
	if errors.As(err, &delegationRefused) {
		return ""
	}
	var elsewhere sessionHeldElsewhere
	if errors.As(err, &elsewhere) {
		return "session"
	}
	if errors.As(err, new(sessionHandingOver)) {
		return "session"
	}
	// a descriptor snapshot the source is not served under (ADR-0073 §5)
	// is the source refused, by the closed list's code for it
	if errors.As(err, new(snapshotNotServed)) {
		return "source"
	}
	var caller badRequest
	if errors.As(err, &caller) {
		text := caller.Error()
		switch {
		// a granted caller's answers of a scope the source does not serve
		// (ADR-0078 §2) are the scope refused, as at version 59
		case text == scopeRefusal, text == scopeUnknownAnswer, text == scopeRevokedAnswer, text == scopeStoreRevokedAnswer:
			return "scope"
		case strings.HasPrefix(text, "unknown source: "):
			return "source"
		case strings.HasPrefix(text, "trail: "):
			return "trail"
		}
		if _, ok := caller.error.(sessionRefused); ok {
			return "session"
		}
		// a refusal no code is made for is answered as before and not
		// journaled (ADR-0059 §4)
		return ""
	}
	if strings.HasPrefix(err.Error(), "publisher-") {
		return "publisher-policy"
	}
	return ""
}

// sealRefusalCode is the code of an error /seal answers.
func sealRefusalCode(err error) string {
	var caller badRequest
	if errors.As(err, &caller) && (caller.Error() == scopeRefusal || caller.Error() == sealScopeRevokedAnswer) {
		return "scope"
	}
	return "session"
}

// --- posture (ADR-0059 §10) --------------------------------------------------

const protectionRefusalJournal = "refusal-journal"

const refusalJournalEnforced = "refusals of authenticated requests charged to this caller's scopes are signed into the operator's refusal journal after they are answered; nothing of the journal is served"

const refusalJournalNoSource = "no source is reached, so no refusal is charged to a scope; nothing of the journal is served"

// refusalJournalLines is the fixed line, given only where the member is
// configured: computed from the configuration and the reach alone.
func refusalJournalLines(in postureInput) []postureLine {
	if in.refusalJournal == nil {
		return nil
	}
	if len(in.sources) == 0 {
		return []postureLine{{protectionRefusalJournal, postureNotApplicable, refusalJournalNoSource}}
	}
	return []postureLine{{protectionRefusalJournal, postureEnforced, refusalJournalEnforced}}
}

// refusalStartLine is the start's line where the member is configured.
func refusalStartLine(scopes int) string {
	return fmt.Sprintf("refusal journal: %d scopes are journaled, each bounded by its request rate", scopes)
}

// completeCutOffRefusalRemovals completes, before any key is read, each
// removal of a configured scope's refusal journal that a remove-scope run
// was cut off in, and the reset of the sources of no scope's journal a
// gateway journal reset --unscoped run was cut off in where a source of no
// scope is configured, on the filesystem kind (ADR-0059 §8, as built): a key
// left beside a journal that run took would otherwise make the journal
// again under the old key, with no word. Each completion is one stderr line.
// A journal holding bytes the entry does not name is the scope's since the
// removal, under its new key, and is left with no line.
func (g *gatewayService) completeCutOffRefusalRemovals(stderr io.Writer) error {
	// the scope keys the start journals: each scope identifier, and
	// unscopedMarker where a source has none, whose journal a cut-off
	// gateway journal reset --unscoped run leaves (gateway #611)
	scopes := limitScopeKeys(g.sources)
	if len(scopes) == 0 {
		return nil
	}
	keys, err := g.provenanceKeys()
	if err != nil {
		return fmt.Errorf("refusal journal: the registry's keys could not be read: %v", err)
	}
	sorted := make([]string, 0, len(scopes))
	for scope := range scopes {
		sorted = append(sorted, scope)
	}
	sort.Strings(sorted)
	for _, scope := range sorted {
		var out removalOutcome
		if err := completeClaimedRefusalRemoval(g.storeRoot, scope, keys, &out); err != nil {
			return fmt.Errorf("refusal journal: journal %s: %v", refusalJournalName(scope), err)
		}
		for _, note := range out.notes {
			switch note {
			case refusalRemovalCompletedNote:
				fmt.Fprintf(stderr, "refusal journal: journal %s: a remove-scope run was cut off; %s\n", refusalJournalName(scope), note)
			case refusalResetCompletedNote:
				fmt.Fprintf(stderr, "refusal journal: journal %s: a journal reset run was cut off; %s\n", refusalJournalName(scope), note)
			}
		}
	}
	return nil
}

// openRefusalJournals makes the gateway's journals over the scopes its
// limiter holds, on its store's kind, before it serves.
func (g *gatewayService) openRefusalJournals(cfg *refusalJournalConfig, stderr io.Writer) error {
	var store refusalStore = refusalFS{root: g.storeRoot}
	if kind, onKind := g.kind.(*pgKind); onKind {
		store = newRefusalPG(kind)
	} else if err := g.completeCutOffRefusalRemovals(stderr); err != nil {
		return err
	}
	j, err := newRefusalJournals(cfg, limitScopeKeys(g.sources), store, g.store.signing.key, g.provenanceKeys, stderr)
	if err != nil {
		return err
	}
	if g.limiter != nil {
		for key, s := range j.scopes {
			if held := g.limiter.scopes[key]; held != nil {
				held.journal = s
			}
		}
	}
	g.refusals, g.refusalConfig = j, cfg
	return nil
}
