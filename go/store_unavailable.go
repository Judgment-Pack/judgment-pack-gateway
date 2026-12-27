package main

import "errors"

// storeUnavailableCode is the code of a request the store could not serve,
// for a reason that is not the caller's, before this call ran anything
// (ADR-0074 §3).
const storeUnavailableCode = "store_unavailable"

// storeUnavailableRetryAfter is the Retry-After, in seconds, of that answer:
// a connection the pool opens for the request is one the sentence's cause
// most often does not touch, so the call sent again soon is the remedy.
const storeUnavailableRetryAfter = 1

// storeUnavailable is a refusal made because the store could not be read or
// written, not because of what the caller sent: a connection that failed,
// a statement the database answered with an error (storeFaulted). It is answered 503 with Retry-After (failAs), and
// its sentence is the one the refusal had before it had a class of its own.
// What it refused is still refused: nothing was taken for empty or unused,
// and nothing ran.
type storeUnavailable struct{ error }

// storeFaulted is whether err, a failure of a store call, is the store's
// own and may pass: the connection to the database failed
// (pgTransportError), or the database answered the statement with an error
// (pgError). A store's refusal of an argument (faultRefused) is the
// caller's. Every other failure -- a label file that names another label, a
// row that does not read as this gateway's, a file the process may not
// open -- is a state that the same call sent again meets again, and is
// answered as it was before this class.
func storeFaulted(err error) bool {
	if err == nil || faultOf(err) == faultRefused {
		return false
	}
	// a scope's removal in progress (ADR-0095 §2) is the store's, and the
	// call sent again once the removal ends is answered as it then stands
	if faultOf(err) == faultScopeRemoving {
		return true
	}
	return errors.As(err, new(*pgTransportError)) || errors.As(err, new(*pgError))
}

// storeRefusal is the refusal of a request whose store call failed with err,
// in sentence: storeUnavailable where the failure is the store's own
// (storeFaulted), and a plain refusal, answered as it was, otherwise.
func storeRefusal(err error, sentence string) error {
	if storeFaulted(err) {
		return storeUnavailable{errors.New(sentence)}
	}
	return errors.New(sentence)
}

// isStoreUnavailable is whether err is, or wraps, a storeUnavailable.
func isStoreUnavailable(err error) bool {
	return errors.As(err, new(storeUnavailable))
}
