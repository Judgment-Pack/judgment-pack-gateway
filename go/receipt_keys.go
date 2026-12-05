package main

// Receipts signed by a short-lived key that the key-service key admits
// (docs/adr/0068-receipts-signed-by-a-short-lived-key-the-key-service-key-admits.md;
// SPEC.md §3g). With receiptKeyWindow (engine configuration version 53) the
// store signs each receipt with a key drawn in memory, of the key-service
// key's algorithm, that the key-service key has admitted for at most the
// window. The admission is written to the store, and acknowledged by the
// sink where there is one, before the key signs anything. No admission
// that covers a receipt's servedAt means no signature. A key is zeroed when
// it is retired. Seals and every other statement are still signed by the
// key-service key (signerHolder).

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// receiptKeyWindowVersion is the engine configuration version that takes
// receiptKeyWindow (ADR-0068 §1); the one to renumber if another version
// lands first.
const receiptKeyWindowVersion = "53"

const (
	// minReceiptKeyWindow is the shortest window a configuration may name.
	minReceiptKeyWindow = 60
	// admissionLeeway is how far before its admission a key's notBefore
	// is put, so that a receipt whose servedAt was stamped as the call
	// began, a moment before a renewal, is still covered.
	admissionLeeway = 30 * time.Second
	// admissionDraws is how many keys one admission draws before it gives
	// up on a key id already held: a collision is not expected once.
	admissionDraws = 3
	// admissionRoute is the open path that answers one admission.
	admissionRoute = "/publickey/admission/"
	// pgAdmissionDocument prefixes an admission's document of no scope.
	pgAdmissionDocument = "key-admission."
	// sinkKindKeyAdmission is the "3" envelope's kind for an admission.
	sinkKindKeyAdmission = "key-admission"
)

var (
	// errAdmittedKeyIDHeld is a key id the store already holds an
	// admission of: the key is never admitted, and another is drawn.
	errAdmittedKeyIDHeld = errors.New("the store already holds an admission of that key id")
	// errNoAdmittedKey is a receipt no admitted key covers, with none
	// admitted in its stead: nothing is signed (fail closed).
	errNoAdmittedKey = errors.New("no admitted receipt key covers the receipt's servedAt, and none could be admitted; nothing was signed")
	// errAdmissionNotAcknowledged is an admission the sink did not
	// acknowledge: it admits nothing, and the key is zeroed.
	errAdmissionBackingOff      = errors.New("the last key admission failed; the next is tried after a pause")
	errReceiptKeysClosed        = errors.New("the gateway is stopping, and admits no receipt key")
	errAdmissionRenewing        = errors.New("another call is admitting the next receipt key")
	errAdmissionNotAcknowledged = errors.New("the receipt sink did not acknowledge the key admission; nothing was signed")
)

// parseReceiptKeyWindow is the configuration's receiptKeyWindow in seconds,
// 0 where it names none.
func parseReceiptKeyWindow(obj *vObject, version string, keyService bool, sink *receiptSinkSpec) (int, error) {
	v, present := obj.get("receiptKeyWindow")
	if !present {
		return 0, nil
	}
	if !versionAtLeast(version, receiptKeyWindowVersion) {
		return 0, fmt.Errorf("engine configuration: receiptKeyWindow is a version-%s member; engineVersion %s has no receiptKeyWindow", receiptKeyWindowVersion, version)
	}
	n, ok := v.(vInt)
	if !ok || n < minReceiptKeyWindow || n > admissionWindowCeiling {
		return 0, fmt.Errorf("engine configuration: receiptKeyWindow is an integer number of seconds from %d to %d", minReceiptKeyWindow, admissionWindowCeiling)
	}
	if !keyService {
		return 0, errors.New("engine configuration: receiptKeyWindow needs signingKeyVersion: the key that admits a receipt key is a key service's")
	}
	if sink != nil && !sink.deliveryV3 {
		return 0, errors.New(`engine configuration: receiptKeyWindow needs receiptSink.deliveryVersion "3", whose envelope delivers the key admission before the receipts it admits`)
	}
	return int(n), nil
}

// ephemeralSigner is a key drawn in memory, which zero overwrites. A key
// is shared by every request keyFor hands it to: each sign holds the key's
// read lock across the signature, and zero takes its write lock, so a key
// is zeroed only once the signatures in flight under it are made, and a
// sign after that finds no key (errNoAdmittedKey), never a key half gone.
type ephemeralSigner interface {
	signer
	zero()
}

type ephemeralEd25519 struct {
	mu      sync.RWMutex
	private ed25519.PrivateKey
}

func (e *ephemeralEd25519) publicKey() []byte {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.private == nil {
		return nil
	}
	return append([]byte(nil), e.private[32:]...)
}
func (e *ephemeralEd25519) algorithm() string { return algEd25519 }
func (e *ephemeralEd25519) sign(m []byte) ([]byte, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.private == nil {
		return nil, errNoAdmittedKey
	}
	return ed25519.Sign(e.private, m), nil
}

// zero drops the key, overwriting the bytes the gateway holds first, once
// the signatures in flight under it are made. Go gives no guarantee that
// no other copy is left in memory, so what is held is that a dropped key
// is not kept, not that every copy of it is erased (ADR-0068 §5).
func (e *ephemeralEd25519) zero() {
	e.mu.Lock()
	defer e.mu.Unlock()
	clear(e.private)
	e.private = nil
}

type ephemeralP256 struct {
	mu      sync.RWMutex
	private *ecdsa.PrivateKey
}

func (e *ephemeralP256) publicKey() []byte {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.private == nil {
		return nil
	}
	return elliptic.MarshalCompressed(elliptic.P256(), e.private.X, e.private.Y)
}
func (e *ephemeralP256) algorithm() string { return algES256 }
func (e *ephemeralP256) sign(m []byte) ([]byte, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.private == nil {
		return nil, errNoAdmittedKey
	}
	d := sha256.Sum256(m)
	der, err := ecdsa.SignASN1(rand.Reader, e.private, d[:])
	if err != nil {
		return nil, err
	}
	rs, ok := p256SignatureOfDER(der)
	if !ok {
		return nil, errSignatureNotVerified
	}
	return rs, nil
}

// zero drops the key, overwriting the scalar's words the gateway holds
// first (big.Int.Bits shares them), once the signatures in flight under it
// are made. The standard library's own form of the key, and any copy the
// runtime made, are beyond reach: as for Ed25519, a dropped key is not
// kept, which is not that every copy is erased.
func (e *ephemeralP256) zero() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.private != nil && e.private.D != nil {
		clear(e.private.D.Bits())
	}
	e.private = nil
}

// drawEphemeral is a new key of alg.
func drawEphemeral(alg string) (ephemeralSigner, error) {
	if alg == algES256 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return &ephemeralP256{private: k}, nil
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &ephemeralEd25519{private: private}, nil
}

// admittedKey is one key the ring holds, with its window.
type admittedKey struct {
	key       *signingKey
	held      ephemeralSigner
	notBefore time.Time
	notAfter  time.Time
	line      []byte
	record    *vObject
}

// receiptKeyRing is the instance's admitted keys: at most two, the newest
// last, each used for the receipts whose servedAt its window covers.
type receiptKeyRing struct {
	mu        sync.Mutex
	window    time.Duration
	admitting *signerHolder
	instance  string
	now       func() time.Time
	// write keeps an admission in the store, durably, before its key signs:
	// errAdmittedKeyIDHeld for a key id already there
	write func(line []byte, admittedKeyID string) error
	// deliver has the sink acknowledge it; nil where there is no sink
	deliver func(record *vObject) error
	// lookup is the admission line the store holds for an admitted key id,
	// which GET /publickey/admission/{keyId} answers; nil answers none
	lookup func(admittedKeyID string) ([]byte, bool)
	keys   []*admittedKey
	// pending is a key whose admission the store holds and the sink has not
	// acknowledged. It signs nothing; the next try delivers its admission
	// again rather than draw, sign for and write another
	pending *admittedKey
	// renewing is set while one caller admits the next key outside mu, the
	// current key signing the other receipts meanwhile; failures and
	// nextTry space the tries after a failure
	renewing bool
	failures int
	nextTry  time.Time
	closed   bool
}

// admissionBackoffCeiling is the longest pause between two tries.
const admissionBackoffCeiling = 30 * time.Second

func newReceiptKeyRing(window time.Duration, admitting *signerHolder, write func([]byte, string) error, deliver func(*vObject) error) (*receiptKeyRing, error) {
	instance := make([]byte, 16)
	if _, err := rand.Read(instance); err != nil {
		return nil, err
	}
	return &receiptKeyRing{
		window: window, admitting: admitting, instance: hex.EncodeToString(instance),
		now: time.Now, write: write, deliver: deliver,
	}, nil
}

// start admits the first key: a start that cannot is refused, and a key
// whose admission was written but not acknowledged is dropped.
func (r *receiptKeyRing) start() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.renew(r.now(), false); err != nil {
		r.dropPending()
		return err
	}
	return nil
}

// renewalLead is how much of the newest key's window is left when the next
// is admitted: a quarter of the usable window, the window less the leeway
// its notBefore was put back by, since only that part of it lies ahead of
// the admission. Taken from the whole window it renewed when half the
// usable part was left at the 60-second minimum, four admissions a window.
func (r *receiptKeyRing) renewalLead() time.Duration {
	return (r.window - admissionLeeway) / 4
}

// keyFor is the key that signs a receipt served at: the newest admitted key
// whose window covers it, and none once the ring is closed. A ring whose newest key has renewalLead or less
// left admits the next first, outside mu while a key still covers the
// receipt, and no sooner than nextTry after a failure; where that fails, a
// key that still covers the receipt signs it, and otherwise nothing does.
func (r *receiptKeyRing) keyFor(at time.Time) (*signingKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// a stopping gateway signs nothing, and asks the key service, the
	// store and the sink for nothing
	if r.closed {
		return nil, signingFailure{fmt.Errorf("%w: %v", errNoAdmittedKey, errReceiptKeysClosed)}
	}
	now := r.now()
	r.retire(now)
	var admitErr error
	if n := len(r.keys); n == 0 || r.keys[n-1].notAfter.Sub(now) <= r.renewalLead() {
		switch {
		case r.renewing:
			// another call admits the next key outside mu: a receipt no key
			// covers meanwhile is refused for that reason
			admitErr = errAdmissionRenewing
		case now.Before(r.nextTry):
			admitErr = errAdmissionBackingOff
		default:
			unlocked := r.covering(at, now) != nil
			admitErr = r.renew(now, unlocked)
			if unlocked {
				// mu was given up across the key service, the store and the
				// sink: the clock is read again, and a key whose window
				// ended meanwhile is retired before one is chosen, so no
				// key signs past its notAfter
				now = r.now()
				r.retire(now)
			}
		}
	}
	if k := r.covering(at, now); k != nil {
		return k.key, nil
	}
	if admitErr != nil {
		return nil, signingFailure{fmt.Errorf("%w: %v", errNoAdmittedKey, admitErr)}
	}
	return nil, signingFailure{errNoAdmittedKey}
}

// covering is the newest key whose window covers at and has not ended at
// now; nil where none does.
func (r *receiptKeyRing) covering(at, now time.Time) *admittedKey {
	for i := len(r.keys) - 1; i >= 0; i-- {
		k := r.keys[i]
		if !at.Before(k.notBefore) && at.Before(k.notAfter) && now.Before(k.notAfter) {
			return k
		}
	}
	return nil
}

// current is the newest key's window, for the posture; false with none.
func (r *receiptKeyRing) current() (time.Time, time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.keys) == 0 {
		return time.Time{}, time.Time{}, false
	}
	k := r.keys[len(r.keys)-1]
	return k.notBefore, k.notAfter, true
}

// retire drops every key whose window has ended at now, the pending one
// among them.
func (r *receiptKeyRing) retire(now time.Time) {
	kept := r.keys[:0]
	for _, k := range r.keys {
		if now.Before(k.notAfter) {
			kept = append(kept, k)
			continue
		}
		k.held.zero()
	}
	r.keys = kept
	if r.pending != nil && !now.Before(r.pending.notAfter) {
		r.dropPending()
	}
}

func (r *receiptKeyRing) dropPending() {
	if r.pending != nil {
		r.pending.held.zero()
		r.pending = nil
	}
}

// close drops every key: the gateway is stopping, and nothing more is
// admitted.
func (r *receiptKeyRing) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for _, k := range r.keys {
		k.held.zero()
	}
	r.keys = nil
	r.dropPending()
}

// backoff is the pause after the failures so far: a second, doubled with
// each failure, up to admissionBackoffCeiling and a sixteenth of the window.
func (r *receiptKeyRing) backoff() time.Duration {
	return min(time.Second<<min(max(r.failures-1, 0), 5), admissionBackoffCeiling, r.window/16)
}

// renew admits the next key, the caller holding mu: the pending key's
// admission delivered again, or a new key's (admission). With unlocked, mu
// is given up across the key service, the store and the sink. Only a key
// the store holds and the sink has acknowledged joins the ring; a failure
// spaces the next try.
func (r *receiptKeyRing) renew(now time.Time, unlocked bool) error {
	p := r.pending
	r.pending = nil
	if unlocked {
		r.renewing = true
		r.mu.Unlock()
	}
	var err error
	if p == nil {
		p, err = r.admission(now)
	}
	if err == nil && r.deliver != nil {
		err = r.deliver(p.record)
	}
	if unlocked {
		r.mu.Lock()
		r.renewing = false
	}
	if err != nil {
		if p != nil {
			r.pending = p
			if r.closed {
				r.dropPending()
			}
		}
		r.failures++
		r.nextTry = now.Add(r.backoff())
		return err
	}
	r.failures, r.nextTry = 0, time.Time{}
	if r.closed {
		p.held.zero()
		return errNoAdmittedKey
	}
	r.keys = append(r.keys, p)
	for len(r.keys) > 2 {
		r.keys[0].held.zero()
		r.keys = r.keys[1:]
	}
	return nil
}

// admission draws a key, has the key-service key sign its admission and
// keeps the admission in the store; anything that fails drops the key. It
// reads nothing of the ring that changes, so it runs outside mu.
func (r *receiptKeyRing) admission(now time.Time) (*admittedKey, error) {
	admitting := r.admitting.key()
	notBefore := now.UTC().Truncate(time.Second).Add(-admissionLeeway)
	notAfter := notBefore.Add(r.window)
	for draw := 0; draw < admissionDraws; draw++ {
		held, err := drawEphemeral(admitting.alg)
		if err != nil {
			return nil, err
		}
		key := newSigningKey(held)
		record := newObject()
		record.set("admissionVersion", vString(admissionVersion1))
		record.set("kind", vString(admissionKind))
		record.set("keyId", vString(admitting.keyID))
		setAlg(record, "alg", admitting.alg)
		record.set("admittedKey", vString(hex.EncodeToString(key.public)))
		record.set("admittedKeyId", vString(key.keyID))
		record.set("instance", vString(r.instance))
		record.set("notBefore", vString(notBefore.Format(admissionStampLayout)))
		record.set("notAfter", vString(notAfter.Format(admissionStampLayout)))
		record.set("windowBound", vInt(int64(r.window/time.Second)))
		signature, err := admitting.signVerified(recordSigningInput(admissionContext, record))
		if err != nil {
			held.zero()
			return nil, err
		}
		record.set("signature", vString(hex.EncodeToString(signature)))
		line := canon(record)
		if err := r.write(line, key.keyID); err != nil {
			held.zero()
			if errors.Is(err, errAdmittedKeyIDHeld) {
				continue
			}
			return nil, err
		}
		return &admittedKey{key: key, held: held, notBefore: notBefore, notAfter: notAfter, line: line, record: record}, nil
	}
	return nil, errAdmittedKeyIDHeld
}

// fsAdmissionIndex is the filesystem kind's key-admissions.jsonl by admitted
// key id: read once when the ring starts and kept as the ring writes, since
// one process writes the file, under the store's lock. The route reads it,
// never the file.
type fsAdmissionIndex struct {
	mu   sync.RWMutex
	root string
	byID map[string][]byte
}

// openFsAdmissionIndex reads storeRoot's admissions: the first line naming
// each admitted key id is the one the route answers.
func openFsAdmissionIndex(storeRoot string) (*fsAdmissionIndex, error) {
	x := &fsAdmissionIndex{root: storeRoot, byID: map[string][]byte{}}
	data, err := readAdmissionsFile(storeRoot)
	if err != nil {
		return nil, err
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		v, err := parseJSON(line)
		if err != nil {
			continue
		}
		obj, ok := v.(*vObject)
		if !ok {
			continue
		}
		id, ok := obj.get("admittedKeyId")
		if s, isString := id.(vString); ok && isString {
			if _, held := x.byID[string(s)]; !held {
				x.byID[string(s)] = bytes.Clone(line)
			}
		}
	}
	return x, nil
}

// errAdmissionsNotRegular is a key-admissions.jsonl that is not a regular
// file: a link, whatever it leads to, among them. It is neither read nor
// written, and the ring does not start (fail closed).
var errAdmissionsNotRegular = errors.New(admissionsFile + " is not a regular file; it is neither read nor written through a link")

// readAdmissionsFile is storeRoot's key-admissions.jsonl, opened inside the
// store directory and following no link, as the operator journal is
// (operator_journal.go): none where it is not there.
func readAdmissionsFile(storeRoot string) ([]byte, error) {
	root, err := os.OpenRoot(storeRoot)
	if err != nil {
		if absent(err) {
			return nil, nil
		}
		return nil, err
	}
	defer root.Close()
	f, err := openAdmissionsEntry(root, openNoFollow)
	if err != nil {
		if absent(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// openAdmissionsEntry opens the admissions file of root by open, as
// openRemovalEntry opens the removal file: the entry judged by lstat a
// regular file, opened following no link, and the file opened the one the
// entry named. A root follows a link that stays inside it, so the entry's
// own lstat is what refuses one.
func openAdmissionsEntry(root *os.Root, open func(*os.Root, string) (*os.File, error)) (*os.File, error) {
	entry, err := root.Lstat(admissionsFile)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, errAdmissionsNotRegular
	}
	f, err := open(root, admissionsFile)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !os.SameFile(entry, info) {
		f.Close()
		return nil, errAdmissionsNotRegular
	}
	return f, nil
}

// fsAdmissionWriter is a fresh index's writer of storeRoot's admissions.
func fsAdmissionWriter(storeRoot string) func([]byte, string) error {
	x, err := openFsAdmissionIndex(storeRoot)
	if err != nil {
		return func([]byte, string) error { return err }
	}
	return x.write
}

// write appends an admission to key-admissions.jsonl and syncs the file and
// its directory; a key id the index holds already is errAdmittedKeyIDHeld.
func (x *fsAdmissionIndex) write(line []byte, admittedKeyID string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	if _, held := x.byID[admittedKeyID]; held {
		return errAdmittedKeyIDHeld
	}
	// opened inside the store directory following no link, and made
	// exclusively where it is not there (operator_journal.go)
	root, err := os.OpenRoot(x.root)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := openAdmissionsEntry(root, openAppendNoFollow)
	if err != nil && absent(err) {
		f, err = root.OpenFile(admissionsFile, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o644)
	}
	if err != nil {
		return err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return errAdmissionsNotRegular
	}
	if _, err := f.Write(append(append([]byte(nil), line...), '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	syncDir(x.root)
	x.byID[admittedKeyID] = bytes.Clone(line)
	return nil
}

// line is the admission the index holds for admittedKeyID.
func (x *fsAdmissionIndex) line(admittedKeyID string) ([]byte, bool) {
	x.mu.RLock()
	defer x.mu.RUnlock()
	line, ok := x.byID[admittedKeyID]
	return line, ok
}

// pgAdmissionWriter keeps an admission as its document of no scope, made
// once: two instances cannot hold one key id (ADR-0068 §4).
func pgAdmissionWriter(docs documentSpace) func([]byte, string) error {
	return func(line []byte, admittedKeyID string) error {
		_, err := docs.putDocument(pgAdmissionDocument+admittedKeyID, line, noRevision)
		if faultOf(err) == faultConflict {
			return errAdmittedKeyIDHeld
		}
		return err
	}
}

// pgAdmissions is the loader of a PostgreSQL kind's admissions: the
// documents key-admission.<admittedKeyId> of no scope, read by one
// statement in one read transaction (pgAdmissionLines) and checked once
// under each set of keys, so that a run that reads the store a session at
// a time shares one loader and reads and verifies each admission once, not
// once a session. The store keeps every admission (ADR-0068 §3), so a
// read of one document at a time would grow a round trip per admission
// with the store's age (#678). A read that fails admits nothing.
func pgAdmissions(k *pgKind) admissionLoader {
	view := k.ofNoScope()
	return onceAdmissions(func() []byte {
		var lines []byte
		err := view.transact(pgRead, func(tx pgTx) error {
			var err error
			lines, err = pgAdmissionLines(tx)
			return err
		})
		if err != nil {
			return nil
		}
		return lines
	})
}

// pgAdmissionLines is every admission of no scope as tx reads it, one line
// each in the order of their names: the one statement both PostgreSQL
// loaders read the admissions by.
func pgAdmissionLines(tx pgTx) ([]byte, error) {
	rows, err := tx.exec(`SELECT name, data FROM gateway.documents WHERE scope = $1 AND name LIKE $2 ORDER BY name COLLATE "C"`,
		pgNoScope, pgAdmissionDocument+"%")
	if err != nil {
		return nil, err
	}
	var lines []byte
	for _, r := range rows.rows {
		if strings.HasPrefix(string(r[0]), pgAdmissionDocument) {
			lines = append(append(lines, r[1]...), '\n')
		}
	}
	return lines, nil
}

// pgAdmissionsTx is pgAdmissions read in tx, whose gateway.scope is no
// scope: the documents key-admission.<admittedKeyId> of no scope, as the
// kind's loader reads them, for a command that holds the store in one
// transaction (gateway store rotate-key). They are read on the loader's
// first call, so a store whose first receipts are all under keys the walk
// reached reads none; readErr is that read's failure, nil until then. A
// read that fails admits nothing.
func pgAdmissionsTx(tx pgTx) (admissions admissionLoader, readErr func() error) {
	var failed error
	return onceAdmissions(func() []byte {
		lines, err := pgAdmissionLines(tx)
		if err != nil {
			failed = fmt.Errorf("the store's key admissions could not be read: %w", err)
			return nil
		}
		return lines
	}), func() error { return failed }
}

// kindAdmissions is the loader of the admissions kind keeps (ADR-0068 §4):
// the PostgreSQL kind's documents of no scope, which every scope's view
// shares, or the filesystem kind's key-admissions.jsonl at its store; none,
// which admits nothing, for a kind that keeps no admission.
func kindAdmissions(kind storeKind) admissionLoader {
	switch k := kind.(type) {
	case *pgKind:
		if k != nil {
			return pgAdmissions(k)
		}
	case *fsKind:
		if k != nil && k.layout.store != "" {
			return fsAdmissions(k.layout.store)
		}
	}
	return nil
}

// admissionLine is the admission of admittedKeyID the service's store
// holds: from the ring's index of the filesystem kind's file, kept as it is
// written, or the PostgreSQL kind's one document; none without a ring.
func (g *gatewayService) admissionLine(admittedKeyID string) ([]byte, bool) {
	if g.store == nil || g.store.receiptKeys == nil || g.store.receiptKeys.lookup == nil {
		return nil, false
	}
	return g.store.receiptKeys.lookup(admittedKeyID)
}

// serveAdmission answers GET /publickey/admission/{keyId}, with no token.
func (g *gatewayService) serveAdmission(w http.ResponseWriter, r *http.Request) {
	const none = "no admission names the key id"
	keyID := strings.TrimPrefix(r.URL.Path, admissionRoute)
	if r.Method != http.MethodGet {
		answerJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !isLowerHexOfLen(keyID, 32) {
		answerJSON(w, http.StatusNotFound, map[string]any{"error": none})
		return
	}
	line, ok := g.admissionLine(keyID)
	if !ok {
		answerJSON(w, http.StatusNotFound, map[string]any{"error": none})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(line)
}

// startReceiptKeys gives the service's store its ring (ADR-0068): the
// store's writer by its kind, the sink's acknowledgment where there is a
// sink, and the first admission, without which the start is refused.
func (g *gatewayService) startReceiptKeys(window int) error {
	if window == 0 || g.store == nil {
		return nil
	}
	var write func([]byte, string) error
	var lookup func(string) ([]byte, bool)
	if kind, onKind := g.kind.(*pgKind); onKind {
		docs := kind.ofNoScope().documents()
		write = pgAdmissionWriter(docs)
		lookup = func(admittedKeyID string) ([]byte, bool) {
			data, _, err := docs.getDocument(pgAdmissionDocument + admittedKeyID)
			return data, err == nil
		}
	} else {
		index, err := openFsAdmissionIndex(g.storeRoot)
		if err != nil {
			return fmt.Errorf("receiptKeyWindow: %s: %w", admissionsFile, err)
		}
		write, lookup = index.write, index.line
	}
	var deliver func(*vObject) error
	if g.forwarder != nil {
		forwarder := g.forwarder
		deliver = func(record *vObject) error {
			body, digest := sinkDeliveryV3Envelope(sinkKindKeyAdmission, canon(record), func(o *vObject) {
				o.set("admission", record)
			})
			if !forwarder.deliverOne(context.Background(), heldReceipt{index: sealIndex, body: body, digest: digest}) {
				return errAdmissionNotAcknowledged
			}
			return nil
		}
	}
	ring, err := newReceiptKeyRing(time.Duration(window)*time.Second, g.store.signing, write, deliver)
	if err != nil {
		return err
	}
	ring.lookup = lookup
	if err := ring.start(); err != nil {
		return fmt.Errorf("receiptKeyWindow: the first key admission failed, and nothing is signed without one: %w", err)
	}
	// one ring for the instance: the store of no scope and every scope's
	// view sign through it, as they sign through the one key-service key
	g.store.receiptKeys = ring
	for _, st := range g.scoped {
		st.receiptKeys = ring
	}
	return nil
}

// closeReceiptKeys drops every key the ring holds: the gateway is stopping.
func (g *gatewayService) closeReceiptKeys() {
	if g.store != nil && g.store.receiptKeys != nil {
		g.store.receiptKeys.close()
	}
}

// answerJSON writes body as the answer's JSON, with code.
func answerJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

// exportAdmissions is the store's key admissions at the cut, one per line,
// as an export carries them: the documents the kind keeps at the cut (the
// PostgreSQL kind's), or the key-admissions.jsonl of the store directory
// named beside it, as the removal records are read; a kind that keeps some
// beside a directory whose file holds some is refused, as the export could
// take neither for the other. None is nil.
func exportAdmissions(cut *storeCut, storeRoot string) ([]byte, error) {
	var kept []byte
	for _, name := range slices.Sorted(maps.Keys(cut.documents)) {
		if strings.HasPrefix(name, pgAdmissionDocument) {
			kept = append(append(kept, cut.documents[name]...), '\n')
		}
	}
	if storeRoot == "" {
		return kept, nil
	}
	file, err := os.ReadFile(filepath.Join(storeRoot, admissionsFile))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	switch {
	case len(kept) > 0 && len(file) > 0:
		return nil, errors.New("the kind keeps key admissions, and the store directory named beside it holds key-admissions.jsonl; the export takes neither for the other")
	case len(kept) > 0:
		return kept, nil
	case len(file) > 0:
		return file, nil
	}
	return nil, nil
}
