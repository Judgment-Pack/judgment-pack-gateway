package main

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// A key retired while requests sign under it (keyFor handed it out before
// retire, close or a third admission zeroed it) is zeroed only once those
// signatures are made: each one in flight is a whole signature that
// verifies, and each after the drop is errNoAdmittedKey, never a race on
// the key's bytes or a panic. Run under -race.
func TestAKeyIsZeroedOnlyAfterTheSignaturesInFlightUnderIt(t *testing.T) {
	message := []byte("judgment-pack-gateway/receipt/3:{}")
	for _, alg := range []string{algEd25519, algES256} {
		held, err := drawEphemeral(alg)
		if err != nil {
			t.Fatal(err)
		}
		key := newSigningKey(held)
		var made atomic.Int64
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range 200 {
					signature, err := key.signVerified(message)
					if err != nil {
						if !errors.Is(err, errNoAdmittedKey) {
							t.Errorf("%s: a signature in flight as the key was dropped: %v", alg, err)
						}
						return
					}
					if !verifyByAlgorithm(alg, key.held(), message, signature) {
						t.Errorf("%s: a signature that does not verify", alg)
						return
					}
					made.Add(1)
				}
			}()
		}
		close(start)
		// dropped while the signers are under way
		for made.Load() < 16 {
			runtime.Gosched()
		}
		held.zero()
		wg.Wait()
		if _, err := key.signVerified(message); !errors.Is(err, errNoAdmittedKey) {
			t.Fatalf("%s: a dropped key still signs: %v", alg, err)
		}
		if held.publicKey() != nil {
			t.Fatalf("%s: a dropped key still answers its public key", alg)
		}
	}
}
