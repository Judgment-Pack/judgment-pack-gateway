package mcp

import (
	"errors"
	"fmt"
	"strings"
)

// A call's passthrough headers (ADR-0070): the gateway names each upstream
// name on the command line (--passthrough-header, at most twice) and hands
// each call's values in on stdin, in the request's passthroughHeaders
// member. The values go to a remote server as given, on the tools/call
// request alone, beside the bearer; they are among the secrets every error
// is redacted of, and an answer that repeats one is refused.

// PassthroughValueForm is what a passthrough value is held to: RFC 9110
// field-value's visible characters, with no quote or backslash, so the
// form an answer could repeat it in is the form it was sent in, and no
// comma, so no two values folded into one pass as one.
const PassthroughValueForm = "8 to 8192 bytes of visible ASCII with no quote, backslash or comma"

// DPoPNonceStatus is the exit status a DPoP nonce challenge to a call that
// passed values through is reported by, its report on stdout beside it
// (DPoPNonceRequired.Report): the nonce whole, which the gateway hands the
// caller, never cut as a quoted stderr line is (ADR-0070, decision 10).
const DPoPNonceStatus = 11

// DPoPNonceRequired is a call's failure to a server's DPoP nonce
// challenge: the nonce, of RFC 9449's NQCHAR and at most 256 bytes
// (mcphttp.NonceChallenge), and the redacted text the failure is said in.
type DPoPNonceRequired struct {
	Nonce string
	text  string
}

func (e *DPoPNonceRequired) Error() string { return e.text }

// Report is what goes on stdout beside DPoPNonceStatus:
// {"dpopNonce":"NONCE"}, the nonce written as it is, since its form needs
// no escape.
func (e *DPoPNonceRequired) Report() []byte {
	return []byte(`{"dpopNonce":"` + e.Nonce + `"}`)
}

// maxPassthrough is how many headers a call passes through, at most.
const maxPassthrough = 2

// PassthroughValueProblem is whether v is not a value a call may pass
// through: 8 to 8192 bytes, each 0x21 to 0x7E and none of '"', '\' and ','.
func PassthroughValueProblem(v string) bool {
	if len(v) < 8 || len(v) > 8192 {
		return true
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' || c == ',' {
			return true
		}
	}
	return false
}

// passthroughValues reads the request's passthroughHeaders: 1 to 2
// entries, each a header name given once and a value of its form. The
// refusal quotes no value.
func passthroughValues(list []wirePassthrough) (map[string]string, error) {
	if len(list) == 0 || len(list) > maxPassthrough {
		return nil, fmt.Errorf("request: passthroughHeaders holds 1 to %d entries", maxPassthrough)
	}
	values := map[string]string{}
	seen := map[string]bool{}
	for _, entry := range list {
		lower := strings.ToLower(entry.Name)
		if !headerName.MatchString(entry.Name) || seen[lower] {
			return nil, errors.New("request: passthroughHeaders names a header twice, or a name that is not a header's")
		}
		if PassthroughValueProblem(entry.Value) {
			return nil, errors.New("request: a passthroughHeaders value is not " + PassthroughValueForm)
		}
		seen[lower] = true
		values[entry.Name] = entry.Value
	}
	return values, nil
}

// passthroughRefusal is why a remote configuration's passthrough headers
// are not ones this adapter sends, or nil: at most two header names of 1
// to 64 bytes, none the client or the transport writes or a credential's
// (reservedHeaders), none beginning mcp-, none a --header fixes, none given
// twice; and values, when given, under those names alone and of their
// form. The refusal quotes no value.
func (cfg Config) passthroughRefusal() error {
	if len(cfg.PassthroughHeaders)+len(cfg.PassthroughSession) > maxPassthrough {
		return fmt.Errorf("--passthrough-header and --passthrough-session-header are given at most %d times together", maxPassthrough)
	}
	for _, name := range cfg.PassthroughSession {
		if strings.EqualFold(name, "DPoP") {
			return errors.New("--passthrough-session-header names DPoP, a single-use proof, which goes on the tool call alone")
		}
	}
	named := map[string]bool{}
	for _, name := range append(append([]string(nil), cfg.PassthroughHeaders...), cfg.PassthroughSession...) {
		if len(name) > 64 || !headerName.MatchString(name) {
			return errors.New("--passthrough-header must be a header name of 1 to 64 bytes")
		}
		lower := strings.ToLower(name)
		if _, reserved := reservedHeaders[lower]; reserved || strings.HasPrefix(lower, "mcp-") {
			return fmt.Errorf("--passthrough-header names %s, which is not a header a caller passes through", name)
		}
		for _, pair := range cfg.Headers {
			if fixed, _, _ := strings.Cut(pair, "="); strings.EqualFold(fixed, name) {
				return fmt.Errorf("--passthrough-header names %s, which a --header fixes", name)
			}
		}
		if named[lower] {
			return fmt.Errorf("--passthrough-header names %s twice", name)
		}
		named[lower] = true
	}
	for name, v := range cfg.PassthroughValues {
		if !contains(cfg.PassthroughHeaders, name) && !contains(cfg.PassthroughSession, name) {
			return errors.New("a passthrough value is given under a name no --passthrough-header names")
		}
		if PassthroughValueProblem(v) {
			return errors.New("a passthrough value is not " + PassthroughValueForm)
		}
	}
	return nil
}
