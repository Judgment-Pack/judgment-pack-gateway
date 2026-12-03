package main

// A DPoP nonce challenge (ADR-0070, decision 10): a remote MCP live
// binding that passes a caller's DPoP proof through, whose server answered
// the tool call 401 asking for a proof made with its nonce (RFC 9449 §9),
// has adapter-mcp exit with sourceExitDPoPNonce and report the nonce on
// stdout beside the status. /acquire answers its caller with the code and
// the gateway's own sentence, which ends with the nonce, and the nonce in
// a member of its own; the MCP front carries both into its tool error.
// The nonce is no secret and goes in no receipt: nothing was minted. It is
// read from the report and not from stderr, whose quoted text is bounded
// below a nonce's own bound. Any other exit, and a report out of its form,
// are a failed source as before.

import "bytes"

// sourceExitDPoPNonce is the exit status a nonce challenge is reported by
// (adapters/mcp, DPoPNonceStatus).
const sourceExitDPoPNonce = 11

// maxDPoPNonce is the longest nonce a report may carry (adapters/mcphttp,
// maxNonce).
const maxDPoPNonce = 256

// sourceDPoPNonceCode is the code /acquire's answer carries beside its
// sentence.
const sourceDPoPNonceCode = "dpop_nonce_required"

// sourceDPoPNonce is an acquisition whose source reported a nonce
// challenge: the nonce, of dpopNonceForm.
type sourceDPoPNonce struct{ nonce string }

// Error is the one sentence for the class: it begins as every failure of a
// source's own does ("source failed: ") and ends with the nonce, the one
// thing of the server's answer said.
func (e *sourceDPoPNonce) Error() string {
	return "source failed: dpop-nonce-required: the source's server asks for a DPoP proof made with its nonce; nothing was retried or minted; DPoP-Nonce " + e.nonce
}

// dpopNonceForm is whether s is a nonce a report may carry: 1 to
// maxDPoPNonce bytes of RFC 9449's NQCHAR, visible ASCII but '"' and '\'.
func dpopNonceForm(s string) bool {
	if len(s) == 0 || len(s) > maxDPoPNonce {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// dpopNonceReport reads adapter-mcp's stdout beside sourceExitDPoPNonce:
// exactly {"dpopNonce":"NONCE"}, the nonce of dpopNonceForm and so written
// without an escape, and nothing before or after it, whitespace included.
// Anything else is not a report, and false.
func dpopNonceReport(stdout []byte) (string, bool) {
	const open, closing = `{"dpopNonce":"`, `"}`
	if !bytes.HasPrefix(stdout, []byte(open)) || !bytes.HasSuffix(stdout, []byte(closing)) || len(stdout) < len(open)+len(closing) {
		return "", false
	}
	nonce := string(stdout[len(open) : len(stdout)-len(closing)])
	if !dpopNonceForm(nonce) {
		return "", false
	}
	return nonce, true
}
