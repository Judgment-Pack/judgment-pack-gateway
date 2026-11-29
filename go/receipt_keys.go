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
	"net/http"
	"os"
	"path/filepath"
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
	pgAdmissionDocument = "key-admission/"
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

// ephemeralSigner is a key drawn in memory, which zero overwrites.
type ephemeralSigner interface {
	signer
	zero()
}

type ephemeralEd25519 struct{ private ed25519.PrivateKey }

func (e *ephemeralEd25519) publicKey() []byte { return append([]byte(nil), e.private[32:]...) }
func (e *ephemeralEd25519) algorithm() string { return algEd25519 }
func (e *ephemeralEd25519) sign(m []byte) ([]byte, error) {
	if e.private == nil {
		return nil, errNoAdmittedKey
	}
	return ed25519.Sign(e.private, m), nil
}
func (e *ephemeralEd25519) zero() { clear(e.private); e.private = nil }

type ephemeralP256 struct{ private *ecdsa.PrivateKey }

func (e *ephemeralP256) publicKey() []byte {
	return elliptic.MarshalCompressed(elliptic.P256(), e.private.X, e.private.Y)
}
func (e *ephemeralP256) algorithm() string { return algES256 }
func (e *ephemeralP256) sign(m []byte) ([]byte, error) {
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

// zero overwrites the scalar the gateway holds; the library's own copy of
// it is beyond reach, so this is the gateway's part only.
func (e *ephemeralP256) zero() {
	if e.private != nil && e.private.D != nil {
		e.private.D.SetInt64(0)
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
	keys    []*admittedKey
}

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

// start admits the first key: a start that cannot is refused.
func (r *receiptKeyRing) start() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.admit(r.now())
}

// keyFor is the key that signs a receipt served at: the newest admitted key
// whose window covers it. A ring whose newest key has a quarter of its
// window or less left admits the next first; where that fails, a key that
// still covers the receipt signs it, and otherwise nothing does.
func (r *receiptKeyRing) keyFor(at time.Time) (*signingKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.retire(now)
	var admitErr error
	if n := len(r.keys); n == 0 || r.keys[n-1].notAfter.Sub(now) <= r.window/4 {
		admitErr = r.admit(now)
	}
	for i := len(r.keys) - 1; i >= 0; i-- {
		k := r.keys[i]
		if !at.Before(k.notBefore) && at.Before(k.notAfter) && now.Before(k.notAfter) {
			return k.key, nil
		}
	}
	if admitErr != nil {
		return nil, signingFailure{fmt.Errorf("%w: %v", errNoAdmittedKey, admitErr)}
	}
	return nil, signingFailure{errNoAdmittedKey}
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

// retire zeroes and drops every key whose window has ended at now.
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
}

// close zeroes every key: the gateway is stopping.
func (r *receiptKeyRing) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range r.keys {
		k.held.zero()
	}
	r.keys = nil
}

// admit draws a key, has the key-service key sign its admission, keeps the
// admission in the store and has the sink acknowledge it, and only then
// holds the key. Anything that fails zeroes it.
func (r *receiptKeyRing) admit(now time.Time) error {
	admitting := r.admitting.key()
	notBefore := now.UTC().Truncate(time.Second).Add(-admissionLeeway)
	notAfter := notBefore.Add(r.window)
	for draw := 0; draw < admissionDraws; draw++ {
		held, err := drawEphemeral(admitting.alg)
		if err != nil {
			return err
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
			return err
		}
		record.set("signature", vString(hex.EncodeToString(signature)))
		line := canon(record)
		if err := r.write(line, key.keyID); err != nil {
			held.zero()
			if errors.Is(err, errAdmittedKeyIDHeld) {
				continue
			}
			return err
		}
		if r.deliver != nil {
			if err := r.deliver(record); err != nil {
				held.zero()
				return err
			}
		}
		r.keys = append(r.keys, &admittedKey{key: key, held: held, notBefore: notBefore, notAfter: notAfter, line: line})
		for len(r.keys) > 2 {
			r.keys[0].held.zero()
			r.keys = r.keys[1:]
		}
		return nil
	}
	return errAdmittedKeyIDHeld
}

// fsAdmissionWriter appends an admission to the store's key-admissions.jsonl
// and syncs the file and its directory; a key id the file holds already is
// errAdmittedKeyIDHeld. One process writes the file, under the store's lock.
func fsAdmissionWriter(storeRoot string) func([]byte, string) error {
	path := filepath.Join(storeRoot, admissionsFile)
	return func(line []byte, admittedKeyID string) error {
		if held, err := os.ReadFile(path); err == nil {
			if strings.Contains(string(held), `"admittedKeyId":"`+admittedKeyID+`"`) {
				return errAdmittedKeyIDHeld
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
		if err != nil {
			return err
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
		syncDir(storeRoot)
		return nil
	}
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

// pgAdmissions is the loader of a PostgreSQL kind's admissions.
func pgAdmissions(docs documentSpace) admissionLoader {
	var once sync.Once
	var lines []byte
	return func(keys []reachedKey) *admissionSet {
		once.Do(func() {
			names, err := docs.listDocuments()
			if err != nil {
				return
			}
			for _, name := range names {
				if !strings.HasPrefix(name, pgAdmissionDocument) {
					continue
				}
				if data, _, err := docs.getDocument(name); err == nil {
					lines = append(append(lines, data...), '\n')
				}
			}
		})
		return loadAdmissions(lines, keys)
	}
}

// admissionLine is the admission of admittedKeyID the service's store
// holds, its line without the line feed; false where it holds none.
func (g *gatewayService) admissionLine(admittedKeyID string) ([]byte, bool) {
	if kind, onKind := g.kind.(*pgKind); onKind {
		data, _, err := kind.ofNoScope().documents().getDocument(pgAdmissionDocument + admittedKeyID)
		return data, err == nil
	}
	data, err := os.ReadFile(filepath.Join(g.storeRoot, admissionsFile))
	if err != nil {
		return nil, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, `"admittedKeyId":"`+admittedKeyID+`"`) {
			return []byte(line), true
		}
	}
	return nil, false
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
	write := fsAdmissionWriter(g.storeRoot)
	if kind, onKind := g.kind.(*pgKind); onKind {
		write = pgAdmissionWriter(kind.ofNoScope().documents())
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
	if err := ring.start(); err != nil {
		return fmt.Errorf("receiptKeyWindow: the first key admission failed, and nothing is signed without one: %w", err)
	}
	g.store.receiptKeys = ring
	return nil
}

// answerJSON writes body as the answer's JSON, with code.
func answerJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

// exportAdmissions is the store's key admissions, one per line, as an
// export carries them: the filesystem kind's file, or the PostgreSQL
// kind's documents; none is nil.
func exportAdmissions(kind storeKind, storeRoot string) ([]byte, error) {
	if k, onKind := kind.(*pgKind); onKind {
		docs := k.ofNoScope().documents()
		names, err := docs.listDocuments()
		if err != nil {
			return nil, err
		}
		var lines []byte
		for _, name := range names {
			if !strings.HasPrefix(name, pgAdmissionDocument) {
				continue
			}
			data, _, err := docs.getDocument(name)
			if err != nil {
				return nil, err
			}
			lines = append(append(lines, data...), '\n')
		}
		return lines, nil
	}
	if storeRoot == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(storeRoot, admissionsFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	return data, err
}
