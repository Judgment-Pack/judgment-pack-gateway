package main

import "errors"

// storeUnavailableCode is the code of a request the store could not serve,
// for a reason that is not the caller's, before anything ran (ADR-0074 §3).
const storeUnavailableCode = "store_unavailable"

// storeUnavailableRetryAfter is the Retry-After, in seconds, of that answer:
// a connection the pool opens for the request is one the sentence's cause
// most often does not touch, so the call sent again soon is the remedy.
const storeUnavailableRetryAfter = 1

// storeUnavailable is a refusal made because the store could not be read or
// written, not because of what the caller sent: a connection that failed, a
// row that did not read. It is answered 503 with Retry-After (failAs), and
// its sentence is the one the refusal had before it had a class of its own.
// What it refused is still refused: nothing was taken for empty or unused,
// and nothing ran.
type storeUnavailable struct{ error }

// storeRefusal is the refusal of a request whose store call failed with err,
// in sentence. A store failure is the store's (storeUnavailable); a store's
// refusal of an argument (faultRefused) is the caller's and stays a plain
// refusal, answered as it was.
func storeRefusal(err error, sentence string) error {
	if faultOf(err) == faultRefused {
		return errors.New(sentence)
	}
	return storeUnavailable{errors.New(sentence)}
}

// isStoreUnavailable is whether err is, or wraps, a storeUnavailable.
func isStoreUnavailable(err error) bool {
	return errors.As(err, new(storeUnavailable))
}
