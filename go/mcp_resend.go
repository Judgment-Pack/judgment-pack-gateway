package main

// The resend at the MCP front (ADR-0084 decision 7). A /acquire the front
// forwarded for its own receipt session, the one it generated for a
// transport session and not one the caller named in _meta, is refused by the
// signer before the source runs where the session is held by another
// instance (409 session_held_elsewhere) or was left open by a process that
// has stopped (400 session_left_open). A session drawn this moment cannot be
// either, so from frontResendVersion the front puts a new one in the
// transport session's place and sends the call once more, within the same
// forward slot and deadline. What that answers, whatever it is, is the
// call's answer, and it names the session it was resent from in resentFrom.
//
// Nothing else is resent: not a seal, not a session the caller named, not
// another code of the signer's, and not an answer that did not arrive, since
// a receipt may have been minted. A session being handed over
// (session_handing_over, 503 with Retry-After) is relayed with its
// Retry-After and the session kept, so the caller's next call is taken up.

import (
	"net/http"
	"strconv"
	"strings"
)

// resendRefusal is whether a signer's answer to the front's own /acquire is
// one of the two session refusals a resend answers: the code with the status
// the signer gives it. Both are refused before the source runs.
func resendRefusal(status int, answer []byte) bool {
	switch signerCode(answer) {
	case sessionHeldElsewhereCode:
		return status == http.StatusConflict
	case sessionLeftOpenCode:
		return status == http.StatusBadRequest
	}
	return false
}

// replaceReceiptSession puts a new receipt session in place of refused, the
// one a call was refused in, and returns the session the call is sent in:
// under the server's lock, a call that finds the session already replaced
// by another of the transport session's calls uses that replacement and
// draws none of its own.
func (s *mcpServer) replaceReceiptSession(sess *mcpSession, refused string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.receiptSession == refused {
		sess.receiptSession = s.newID()
	}
	return sess.receiptSession
}

// retryAfterSeconds is a signer answer's Retry-After in whole seconds, as
// the signer writes it (delta-seconds); false where there is none or it is
// not that.
func retryAfterSeconds(h http.Header) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
