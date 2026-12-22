package main

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gatedSigner is the key service's key in a ring test: each signature
// waits for the test's answer on gate -- nil signs, an error fails it -- so
// a renewal is as slow as the test makes it, and calls counts the asks.
type gatedSigner struct {
	inner seedSigner
	gate  chan error
	calls atomic.Int64
}

func (s *gatedSigner) publicKey() []byte { return s.inner.publicKey() }
func (s *gatedSigner) algorithm() string { return s.inner.algorithm() }
func (s *gatedSigner) sign(m []byte) ([]byte, error) {
	s.calls.Add(1)
	if err := <-s.gate; err != nil {
		return nil, err
	}
	return s.inner.sign(m)
}

// signedUnder is one concurrent signer's outcome: the key id that signed,
// or the error.
type signedUnder struct {
	keyID string
	err   error
}

// signAt chooses the key for at and signs with it, as a receipt step does
// outside the service's lock (stampOwningAfter), checking the signature.
func signAt(ring *receiptKeyRing, at time.Time) signedUnder {
	key, err := ring.keyFor(at)
	if err != nil {
		return signedUnder{err: err}
	}
	if _, err := key.signVerified([]byte("receipt at " + at.String())); err != nil {
		return signedUnder{err: err}
	}
	return signedUnder{keyID: key.keyID}
}

// Under -race: many receipt steps choose keys and sign at once across a
// renewal boundary, the key service slow, then failing, then answering.
// While one renewal is in flight no other is started, and each signer
// signs under the key that covers it; with none covering, a renewal under
// the ring's lock is waited for, and one outside it is named in the
// refusal; a failed renewal admits nothing, and the next try is one
// admission, written and delivered once; a key retired between its choice
// and its signature fails closed.
func TestManySignersAcrossARenewalBoundary(t *testing.T) {
	const signers = 24
	root := t.TempDir()
	clock := &lockedClock{at: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
	admitting := &gatedSigner{inner: seedSigner{ksKey("admitting")}, gate: make(chan error, 1)}
	var delivered atomic.Int64
	ring, err := newReceiptKeyRing(time.Minute, newSignerHolder(admitting), fsAdmissionWriter(root), func(*vObject) error {
		delivered.Add(1)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ring.now = clock.now
	admitting.gate <- nil
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	first := ring.keys[0]
	lead := ring.renewalLead()
	signAll := func(at time.Time) []signedUnder {
		out := make([]signedUnder, signers)
		var wg sync.WaitGroup
		for i := range signers {
			wg.Add(1)
			go func() { defer wg.Done(); out[i] = signAt(ring, at) }()
		}
		wg.Wait()
		return out
	}

	// 1. In the renewal's lead: one signer renews outside the ring's lock,
	// slowly; every other signs under the first key meanwhile.
	clock.set(first.notAfter.Add(-lead + time.Second))
	at := clock.now()
	results := make(chan signedUnder, signers)
	for range signers {
		go func() { results <- signAt(ring, at) }()
	}
	for range signers - 1 {
		select {
		case r := <-results:
			if r.err != nil || r.keyID != first.key.keyID {
				t.Fatalf("a signer while a renewal is in flight: %+v", r)
			}
		case <-time.After(stepWait):
			t.Fatal("a signer waited for a renewal while a key covered it")
		}
	}
	if n := admitting.calls.Load(); n != 2 {
		t.Fatalf("%d asks of the key service, want the start's and one renewal's", n)
	}
	// the key service fails the renewal: the renewer signs under the
	// covering key, nothing is admitted, and the next tries back off
	admitting.gate <- errors.New("the key service is unavailable")
	if r := <-results; r.err != nil || r.keyID != first.key.keyID {
		t.Fatalf("the renewer after a failed renewal: %+v", r)
	}
	for _, r := range signAll(at) {
		if r.err != nil || r.keyID != first.key.keyID {
			t.Fatalf("a signer backing off: %+v", r)
		}
	}
	if n := admitting.calls.Load(); n != 2 || len(admissionLines(t, root)) != 1 || delivered.Load() != 1 {
		t.Fatalf("after a failed renewal: %d asks, %d admissions, %d deliveries", n, len(admissionLines(t, root)), delivered.Load())
	}

	// 2. Past the pause, the first key now ended and the renewal slow
	// again: every signer, none covered, waits for the one renewal and
	// signs under the next key.
	clock.set(first.notAfter.Add(time.Second))
	at = clock.now()
	for range signers {
		go func() { results <- signAt(ring, at) }()
	}
	waitUntil(t, "one renewal to ask the key service", func() bool { return admitting.calls.Load() == 3 })
	// the first key, chosen before its end by a signer that signs after
	held := first.key
	admitting.gate <- nil
	var next string
	for range signers {
		r := <-results
		if r.err != nil || r.keyID == first.key.keyID || (next != "" && r.keyID != next) {
			t.Fatalf("a signer no key covered while the renewal ran: %+v", r)
		}
		next = r.keyID
	}
	if n := admitting.calls.Load(); n != 3 || len(admissionLines(t, root)) != 2 || delivered.Load() != 2 {
		t.Fatalf("after the renewal: %d asks, %d admissions, %d deliveries", n, len(admissionLines(t, root)), delivered.Load())
	}
	// retired once its window ended: a signature under it fails closed
	if _, err := held.signVerified([]byte("late")); !errors.Is(err, errNoAdmittedKey) {
		t.Fatalf("a signature under a retired key: %v", err)
	}
	// every key the ring signed with is the admission's, which the store
	// holds for a verifier
	index, err := openFsAdmissionIndex(root)
	if err != nil {
		t.Fatal(err)
	}
	if line, ok := index.line(next); !ok || len(line) == 0 {
		t.Fatal("the next key's admission is not where a verifier reads it")
	}

	// 3. In the next key's lead a renewal starts outside the ring's lock,
	// slowly, and the next key's window ends while it runs: a signer no key
	// covers is refused, naming the renewal (fail closed, as the ring has
	// always answered it, ADR-0087), and nothing more is admitted; once the
	// renewal ends the renewer, and every signer asking again, signs under
	// the key it admitted.
	second := ring.keys[len(ring.keys)-1]
	clock.set(second.notAfter.Add(-lead + time.Second))
	renewer := make(chan signedUnder, 1)
	go func() { renewer <- signAt(ring, clock.now()) }()
	waitUntil(t, "the renewal to ask the key service", func() bool { return admitting.calls.Load() == 4 })
	clock.set(second.notAfter.Add(time.Second))
	at = clock.now()
	for _, r := range signAll(at) {
		if !errors.Is(r.err, errNoAdmittedKey) || !strings.Contains(r.err.Error(), errAdmissionRenewing.Error()) {
			t.Fatalf("a signer no key covers while another renews: %+v", r)
		}
	}
	admitting.gate <- nil
	r := <-renewer
	if r.err != nil || r.keyID == second.key.keyID {
		t.Fatalf("the renewer: %+v", r)
	}
	for _, again := range signAll(at) {
		if again.err != nil || again.keyID != r.keyID {
			t.Fatalf("a signer asking again after the renewal: %+v", again)
		}
	}
	if n := admitting.calls.Load(); n != 4 || len(admissionLines(t, root)) != 3 || delivered.Load() != 3 {
		t.Fatalf("after the third renewal: %d asks, %d admissions, %d deliveries", n, len(admissionLines(t, root)), delivered.Load())
	}
}

// lockedClock is an admission clock that a test moves while signers read
// it.
type lockedClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *lockedClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.at }
func (c *lockedClock) set(at time.Time) {
	c.mu.Lock()
	c.at = at
	c.mu.Unlock()
}
