package mcphttp

import (
	"net/http"
	"strings"
)

// NonceChallenge is a server's 401 to a tool call that passed values
// through, asking for a DPoP proof made with its nonce (RFC 9449 §9,
// use_dpop_nonce). The client does not retry: the nonce goes back to the
// caller, who alone holds the key a new proof is made with (ADR-0070). A
// nonce is no secret, and it is the one thing of the answer said.
type NonceChallenge struct{ Nonce string }

func (n *NonceChallenge) Error() string {
	return "dpop-nonce-required: the server asks for a DPoP proof made with its nonce; nothing was retried; DPoP-Nonce " + n.Nonce
}

// maxNonce bounds the nonce handed back.
const maxNonce = 256

// dpopNonceChallenge is the nonce of a 401 that asks for one: a DPoP
// challenge naming error="use_dpop_nonce", and exactly one DPoP-Nonce of 1
// to maxNonce bytes of RFC 9449's NQCHAR (visible ASCII but '"' and '\').
func dpopNonceChallenge(h http.Header) (string, bool) {
	nonces := h.Values("DPoP-Nonce")
	if len(nonces) != 1 || len(nonces[0]) == 0 || len(nonces[0]) > maxNonce {
		return "", false
	}
	for i := 0; i < len(nonces[0]); i++ {
		if c := nonces[0][i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return "", false
		}
	}
	for _, challenge := range h.Values("WWW-Authenticate") {
		if strings.Contains(strings.ToLower(challenge), "dpop") && strings.Contains(challenge, `error="use_dpop_nonce"`) {
			return nonces[0], true
		}
	}
	return "", false
}
