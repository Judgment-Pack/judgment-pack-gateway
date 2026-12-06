package main

// A remote MCP live binding's passthrough headers (ADR-0070): at most two
// headers a caller sends with a call -- a user's sender-constrained token
// and its DPoP proof, say -- read by the MCP front and by /acquire under
// their client-side names, and sent by adapter-mcp to the binding's server
// under their upstream names, on the tools/call request alone, beside the
// binding's bearer. The values pass unchanged and are never on a command
// line or in an environment, never in a receipt, journal, diagnostic or
// refusal: the front relays them as headers of its /acquire request, which
// the refusal journal's commitment does not cover (it is over the body),
// and the signer hands them to the adapter on stdin, beside the canonical
// arguments and outside what the receipt digests.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// passthroughHeaderVersion is the engine configuration version from which
// a remote mcp live server's passthroughHeaders is read; under an earlier
// version a binding naming it is refused by name.
const passthroughHeaderVersion = "54"

// passthroughHeader is one entry of a live server's passthroughHeaders.
type passthroughHeader struct {
	// name is the client-side name: the header the front and /acquire read.
	name string
	// upstream is the name adapter-mcp sends the value under.
	upstream string
	// refuseWhenAbsent is whenAbsent "refuse": a call without the header is
	// refused, at the front and at the signer, before anything runs. False
	// is "omit": the call is made without it.
	refuseWhenAbsent bool
	// session is on "session": the value goes on every request of the
	// call's own upstream session. False is on "call", the default: on the
	// tools/call request alone, as a single-use DPoP proof must be.
	session bool
}

// passthroughStdinMember is the member of adapter-mcp's request on stdin
// that carries the values (adapters/mcp, ParseRequest): an array of
// {name, value}, name the upstream name.
const passthroughStdinMember = "passthroughHeaders"

// The bounds: at most two entries; names of at most 64 bytes; values of 8
// to 8192 bytes of visible ASCII (RFC 9110 field-value's VCHAR) with no
// quote and no backslash, so the form an answer could repeat one in is the
// form it was sent in and the adapter's refusal of an answer that repeats
// it finds it there; and no comma, so two values folded into one field
// ("a,b") do not pass the one-value rule as one. No space, tab, CR, LF, NUL or other control byte, and
// nothing outside ASCII.
const (
	passthroughMaxEntries = 2
	passthroughMinValue   = 8
	passthroughMaxValue   = 8192
	passthroughMaxName    = 64
	passthroughValueForm  = "8 to 8192 bytes of visible ASCII with no quote, backslash or comma"
)

// passthroughReserved are the client-side names a passthrough header may
// not take, past reservedRemoteHeaders and any name beginning mcp-: the
// gateway's own request headers, which the front and the signer read for
// themselves -- DPoP among them, a delegated call's proof (ADR-0069) -- and
// the ones a proxy or the transport writes.
var passthroughReserved = map[string]bool{
	"gateway-session": true, "gateway-instance": true, "dpop": true, "delegation-authorization": true, "delegation-chain": true,
	"origin": true, "te": true, "trailer": true, "upgrade": true, "keep-alive": true, "proxy-connection": true, "expect": true,
	"forwarded": true, "x-real-ip": true, "via": true, "connection": true, "transfer-encoding": true, "host": true,
}

// passthroughNameReserved is whether a client-side name is not one a
// passthrough header may take.
func passthroughNameReserved(name string) bool {
	lower := strings.ToLower(name)
	return reservedRemoteHeaders[lower] || passthroughReserved[lower] || strings.HasPrefix(lower, "mcp-") || strings.HasPrefix(lower, "x-forwarded-")
}

// passthroughHopByHop are the names the transport owns, end to end or hop
// by hop, that no upstream name may take: the client drops or refuses them.
var passthroughHopByHop = map[string]bool{
	"te": true, "trailer": true, "upgrade": true, "keep-alive": true, "proxy-connection": true, "expect": true,
	"connection": true, "transfer-encoding": true, "host": true,
}

// passthroughUpstreamReserved is whether an upstream name is one the
// adapter's client writes itself or a credential's (the adapter's list,
// reservedRemoteHeaders): DPoP is not among them.
func passthroughUpstreamReserved(name string) bool {
	lower := strings.ToLower(name)
	return reservedRemoteHeaders[lower] || passthroughHopByHop[lower] || strings.HasPrefix(lower, "mcp-")
}

// passthroughValueProblem is whether v is not a value a call may pass
// through.
func passthroughValueProblem(v string) bool {
	if len(v) < passthroughMinValue || len(v) > passthroughMaxValue {
		return true
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x21 || c > 0x7e || c == '"' || c == '\\' || c == ',' {
			return true
		}
	}
	return false
}

// parsePassthroughHeaders reads server.passthroughHeaders: one or two
// entries of exactly name, upstreamName and whenAbsent, each name a header
// name no one else writes, none given twice, none a fixed header's. The
// refusals name the member, never a value.
func parsePassthroughHeaders(v value, operation string, fixed []string) ([]passthroughHeader, error) {
	where := "operation " + operation + " server.passthroughHeaders"
	list, ok := v.(vArray)
	if !ok || len(list) == 0 || len(list) > passthroughMaxEntries {
		return nil, fmt.Errorf("%s is an array of 1 to %d entries", where, passthroughMaxEntries)
	}
	var out []passthroughHeader
	taken := map[string]bool{}
	for _, fixedPair := range fixed {
		name, _, _ := strings.Cut(fixedPair, "=")
		taken["upstream "+strings.ToLower(name)] = true
	}
	for _, item := range list {
		obj, ok := item.(*vObject)
		if !ok {
			return nil, fmt.Errorf("%s holds objects of name, upstreamName and whenAbsent", where)
		}
		if err := exactlyMembers(obj, map[string]bool{"name": true, "upstreamName": true, "whenAbsent": true, "on": false}, where); err != nil {
			return nil, err
		}
		var h passthroughHeader
		for _, member := range []struct {
			key      string
			to       *string
			reserved func(string) bool
		}{{"name", &h.name, passthroughNameReserved}, {"upstreamName", &h.upstream, passthroughUpstreamReserved}} {
			name, err := requireString(obj, member.key)
			if err != nil || name == "" || len(name) > passthroughMaxName || !remoteHeaderName.MatchString(name) {
				return nil, fmt.Errorf("%s: %s is a header name of 1 to %d bytes", where, member.key, passthroughMaxName)
			}
			if member.reserved(name) {
				return nil, fmt.Errorf("%s: %s names %s, which the gateway, the client or the transport writes", where, member.key, name)
			}
			key := strings.TrimSuffix(member.key, "Name") + " " + strings.ToLower(name)
			if taken[key] {
				return nil, fmt.Errorf("%s: %s names %s, which another entry or server.headers names", where, member.key, name)
			}
			taken[key] = true
			*member.to = name
		}
		whenAbsent, err := requireString(obj, "whenAbsent")
		if err != nil || (whenAbsent != "refuse" && whenAbsent != "omit") {
			return nil, fmt.Errorf(`%s: whenAbsent is "refuse" or "omit"`, where)
		}
		h.refuseWhenAbsent = whenAbsent == "refuse"
		if onValue, present := obj.get("on"); present {
			on, ok := onValue.(vString)
			if !ok || (on != "call" && on != "session") {
				return nil, fmt.Errorf(`%s: on is "call" or "session"`, where)
			}
			h.session = on == "session"
		}
		if h.session && strings.EqualFold(h.upstream, "DPoP") {
			return nil, fmt.Errorf(`%s: upstreamName DPoP is a single-use proof, which goes on the tool call alone; its on is "call"`, where)
		}
		out = append(out, h)
	}
	return out, nil
}

// passthroughMatch holds a platform's binding's passthroughHeaders to the
// engine configuration: a member of version 54, on a live operation alone,
// and only where the engine has an identity, so a call that carries one is
// made by a caller whose bearer was verified, the header standing in for
// no one.
func passthroughMatch(b binding, version string, identity bool) error {
	for _, op := range []*operation{b.history, b.write} {
		if op != nil && len(op.passthrough) > 0 {
			return fmt.Errorf("binding %s names server.passthroughHeaders on its %s operation; a live operation's remote server alone takes them", b.platform, op.name)
		}
	}
	if b.live == nil || len(b.live.passthrough) == 0 {
		return nil
	}
	if !versionAtLeast(version, passthroughHeaderVersion) {
		return fmt.Errorf("binding %s's live server names passthroughHeaders, a version-%s member; engineVersion %s has none", b.platform, passthroughHeaderVersion, version)
	}
	if !identity {
		return fmt.Errorf("binding %s's live server names passthroughHeaders, which needs the engine's identity: a call that carries one is made by a caller whose bearer was verified", b.platform)
	}
	// from frontUnitVersion the front's own two headers are reserved: a
	// passthrough header of either name would stand where the front's own
	// goes, which the front sets after the passthrough headers so that none
	// replaces it (ADR-0075 §2)
	if versionAtLeast(version, frontUnitVersion) {
		for _, h := range b.live.passthrough {
			if frontReservedHeaders[strings.ToLower(h.name)] {
				return fmt.Errorf("binding %s's live server passes a header through under %s or %s, the MCP front's own, which engineVersion %s reserves", b.platform, frontAuthorizationHeader, frontConfigurationHeader, version)
			}
		}
	}
	return nil
}

// passthroughGiven reads, from one request's headers, every value of each
// name in names: the client-side names some binding passes through, and no
// other header.
func passthroughGiven(header http.Header, names map[string]bool) map[string][]string {
	var given map[string][]string
	for name := range names {
		if values := header.Values(name); len(values) > 0 {
			if given == nil {
				given = map[string][]string{}
			}
			given[http.CanonicalHeaderKey(name)] = values
		}
	}
	return given
}

// passthroughNamesOf is the client-side names the sources pass through.
func passthroughNamesOf(sources map[string]sourceSpec) map[string]bool {
	names := map[string]bool{}
	for _, spec := range sources {
		for _, h := range spec.passthrough {
			names[http.CanonicalHeaderKey(h.name)] = true
		}
	}
	return names
}

// passedHeader is one value a call passes through: the client-side name
// the front relays it to /acquire under, and the upstream name the adapter
// sends it under.
type passedHeader struct{ name, upstream, value string }

// passthroughFrom is the values a call passes through to the binding whose
// entries are own, none for a call that passes none, or the refusal: one
// of this one's given more than once or off its form, or one absent where
// its entry says refuse. A header this binding does not name is ignored,
// whether another binding names it or none does, so a call learns nothing
// of another binding's names. The front and the signer each hold a call to
// it. A refusal names the header and the call, never a value.
func passthroughFrom(own []passthroughHeader, given map[string][]string, call string) ([]passedHeader, error) {
	var passed []passedHeader
	for _, h := range own {
		values := given[http.CanonicalHeaderKey(h.name)]
		switch {
		case len(values) > 1:
			return nil, fmt.Errorf("header %s is given %d times; %s passes it through once or not at all, and nothing was forwarded", h.name, len(values), call)
		case len(values) == 1:
			if passthroughValueProblem(values[0]) {
				return nil, fmt.Errorf("header %s is not %s; nothing was forwarded", h.name, passthroughValueForm)
			}
			passed = append(passed, passedHeader{name: h.name, upstream: h.upstream, value: values[0]})
		case h.refuseWhenAbsent:
			return nil, fmt.Errorf("header %s is required by %s, whose binding passes it through to its server; nothing was forwarded", h.name, call)
		}
	}
	return passed, nil
}

// passthroughArray is a binding's entries as a tool of the front holds
// them: an array, so the tool stays comparable.
func passthroughArray(list []passthroughHeader) (out [passthroughMaxEntries]passthroughHeader) {
	copy(out[:], list)
	return out
}

// passthroughEntries is the entries a tool's array holds.
func passthroughEntries(a [passthroughMaxEntries]passthroughHeader) []passthroughHeader {
	var out []passthroughHeader
	for _, h := range a {
		if h.name != "" {
			out = append(out, h)
		}
	}
	return out
}

// withPassthrough is the adapter's stdin for a call that passes values
// through: the canonical arguments with passthroughStdinMember added, each
// value under its upstream name. The member is spliced in ahead of the
// canonical bytes, which stay byte for byte what they were: the statement
// the adapter writes from them, and the receipt's commitments, are the same
// as for a call that passes nothing (a re-encoding would escape <, > and &;
// v0.43.0's clean room).
func withPassthrough(canonicalArgs []byte, passed []passedHeader) ([]byte, error) {
	var request map[string]json.RawMessage
	if err := json.Unmarshal(canonicalArgs, &request); err != nil || request == nil {
		return nil, errors.New("a passthrough header goes with a request of an mcp source, an object")
	}
	if _, taken := request[passthroughStdinMember]; taken {
		return nil, errors.New("the request already names " + passthroughStdinMember)
	}
	type entry struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	entries := make([]entry, 0, len(passed))
	for _, p := range passed {
		entries = append(entries, entry{Name: p.upstream, Value: p.value})
	}
	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(entries); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(canonicalArgs)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return nil, errors.New("a passthrough header goes with a request of an mcp source, an object")
	}
	out := append([]byte(`{"`+passthroughStdinMember+`":`), bytes.TrimSpace(encoded.Bytes())...)
	if rest := bytes.TrimSpace(trimmed[1:]); len(rest) > 0 && rest[0] != '}' {
		out = append(out, ',')
	}
	return append(out, trimmed[1:]...), nil
}

// readPassthrough holds a call to its tool's passthrough headers, as the
// signer holds it (passthroughFrom): none for a call that passes none. The
// seal tool names none, so a passthrough header on its call is ignored, as
// any header its binding does not name is (ADR-0070).
func (s *mcpServer) readPassthrough(tool mcpTool, given map[string][]string) ([]passedHeader, *jsonrpcError) {
	passed, err := passthroughFrom(passthroughEntries(tool.passthrough), given, "tool "+tool.name)
	if err != nil {
		return nil, &jsonrpcError{rpcInvalidParams, err.Error()}
	}
	return passed, nil
}

// passthroughURLOf is an operation's server.url where it passes headers
// through, "" where it passes none.
func passthroughURLOf(o *operation) string {
	if o == nil || len(o.passthrough) == 0 {
		return ""
	}
	return o.url
}

// whenAbsentText is the entry's whenAbsent as configured.
func (h passthroughHeader) whenAbsentText() string {
	if h.refuseWhenAbsent {
		return "refuse"
	}
	return "omit"
}

// onText is the entry's on as configured.
func (h passthroughHeader) onText() string {
	if h.session {
		return "session"
	}
	return "call"
}
