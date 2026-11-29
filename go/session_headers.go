package main

// The session and its holding instance in headers (gateway #638;
// docs/adr/0066-a-session-and-its-holding-instance-named-in-headers.md;
// SPEC.md §6, "Session headers"). Where instances serve one PostgreSQL
// database beside one another, a session is served by the instance that
// admitted its first call (store_pg_instances.go), and the request body,
// which names it, is not what a load balancer routes on. So:
//
//   - every answer that opens or continues a session -- an /acquire or an
//     /act answered 200 -- names the session id its receipt carries in
//     Gateway-Session;
//   - a request to /acquire, /act or /seal may name the session id in
//     Gateway-Session. One value of the session id's form, or the request is
//     refused before its body is read; where the body names the session, the
//     header must name the same session id (from labelsVersion, the id the
//     label names in its namespace), or the request is refused before
//     anything is admitted, claimed or run. The body's session stays
//     required: a header names no session the body does not.
//   - the 409 of a session another live instance holds names that
//     instance's row of the start lease, its holder, in Gateway-Instance;
//     and every answer that opens or continues a session names this
//     instance's there, so a front pairs a session with its backend from
//     the answer alone. Either is answered only to a caller that reaches the
//     session's scope: a 200 only to one admitted into it.
//
// Nothing signed changes: no receipt, seal, registry line or verify-ts
// reading carries either header.

import (
	"errors"
	"net/http"
)

const (
	// sessionHeader names a session id, on a request and on an answer that
	// opens or continues a session.
	sessionHeader = "Gateway-Session"
	// instanceHeader names, on the 409 of a session another live instance
	// holds, that instance's holder in the start lease
	// ("instance-" and 32 hexadecimal digits, drawn at its start).
	instanceHeader = "Gateway-Instance"

	// refusalSessionHeaderForm is a Gateway-Session header out of form: sent
	// more than once, or not a session id. It is answered before the body is
	// read.
	refusalSessionHeaderForm = "the Gateway-Session header must be sent once, naming one session id of the form ^[A-Za-z0-9._-]{1,128}$"
	// refusalSessionHeaderMismatch is a Gateway-Session header naming another
	// session than the body. It names neither, so it tells the caller nothing
	// it did not send, from labelsVersion nothing of the label's mapping
	// either: a label in use and an unused one get the same sentence.
	refusalSessionHeaderMismatch = "the Gateway-Session header names another session than the request's session member: a request names one session, so send the header with the session id the session member names, or send no header"
)

// requestSessionHeader is the session id a request names in Gateway-Session,
// "" where it names none, or the refusal of a header out of form.
func requestSessionHeader(r *http.Request) (string, error) {
	values := r.Header.Values(sessionHeader)
	switch {
	case len(values) == 0:
		return "", nil
	case len(values) > 1:
		return "", errors.New(refusalSessionHeaderForm)
	}
	if requireSession(values[0]) != nil {
		return "", errors.New(refusalSessionHeaderForm)
	}
	return values[0], nil
}

// sessionHeaderHeld is nil where the request names no session in its header,
// or names the one the body names (id, the session id the body's member
// names, a label resolved); otherwise the mismatch's refusal.
func sessionHeaderHeld(named, id string) error {
	if named == "" || named == id {
		return nil
	}
	return errors.New(refusalSessionHeaderMismatch)
}

// headerSession names, on an answer that opens or continues a session, the
// session id its receipt carries, and instance, this instance's holder in
// the start lease ("" where instances do not serve one database beside one
// another), which holds the session now; an answer with no receipt names
// neither.
func headerSession(w http.ResponseWriter, out map[string]any, instance string) {
	receipt, _ := out["receipt"].(map[string]any)
	id, _ := receipt["sessionId"].(string)
	if id == "" {
		return
	}
	w.Header().Set(sessionHeader, id)
	if instance != "" {
		w.Header().Set(instanceHeader, instance)
	}
}

// instanceName is this instance's holder in the start lease where instances
// serve one database beside one another, and "" elsewhere.
func (g *gatewayService) instanceName() string {
	if g.claimer == nil {
		return ""
	}
	return g.claimer.instanceName()
}
