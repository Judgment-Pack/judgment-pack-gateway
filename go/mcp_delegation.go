package main

// A delegated call through the MCP front (ADR-0069; docs/design/mcp-server.md,
// "Delegated calls"): on the streamable HTTP transport a caller may present,
// beside the bearer the front admits it under, the delegation credential it
// would present to /acquire itself, the DPoP proof of that credential's key
// for the front's URL (mcp.publicURL) or the /acquire request the front
// makes, and the chain it believes it acts under. The front holds the three
// to form and size alone, relays them to the
// one /acquire of the one call they came with, and decides nothing about
// them: the credential, the proof, the chain, the admission read and the
// scope binding are /acquire's to check (SPEC.md §11.4, §11.5). Nothing is
// kept: no value outlives its call, none reaches another call, another
// transport session or another caller, and none is made, changed or re-signed
// here. The stdio transport carries none: its one caller is fixed at start.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// mcpPublicURLVersion is the engine configuration version from which mcp
// names publicURL (ADR-0069): the URL a client POSTs this server's messages
// to, which a standard DPoP client names as its proof's htu, and which
// /acquire then accepts beside its own URL. An earlier version refuses the
// member by name.
const mcpPublicURLVersion = "53"

// wireFrontURL hands the delegation service the MCP server's URL, mcp.publicURL,
// for a delegated call's proof (ADR-0069), and mcp.signer.url, which a proof
// names on the second listener alone (ADR-0075 §8a); the start calls it
// once, after the delegation service is loaded.
func wireFrontURL(d *delegationService, m *mcpConfig) {
	if d != nil && m != nil {
		d.frontURL = m.publicURL
		if m.signer != nil {
			d.signerURL = m.signer.url.text
		}
	}
}

// validPublicURL is what mcp.publicURL must be: an absolute https URL, or an
// http URL of a loopback host, with a path and no user information, query
// or fragment, spelled as it parses, since a proof's htu is compared with
// it byte for byte: the host in lower case, and no port that is the
// scheme's default (:443 for https, :80 for http), which a client leaves
// out of the htu it signs.
func validPublicURL(s string) error {
	bad := fmt.Errorf("%q is not an absolute https URL, or an http URL of a loopback host, with a path and no user information, query or fragment", s)
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Host == "" || u.Opaque != "" || !strings.HasPrefix(u.Path, "/") || strings.ContainsAny(s, "?#") || u.String() != s || u.Host != strings.ToLower(u.Host) {
		return bad
	}
	switch {
	case strings.HasPrefix(s, "https://"):
		if u.Port() == "443" {
			return bad
		}
	case strings.HasPrefix(s, "http://"):
		if u.Port() == "80" {
			return bad
		}
		host := u.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return bad
		}
	default:
		return bad
	}
	return nil
}

const (
	// mcpDelegationAuthorization carries the Authorization value the caller
	// would send to /acquire under a delegation: "DPoP <credential>" or, for a
	// credential bound with no key, "Bearer <credential>" (SPEC.md §11.4).
	mcpDelegationAuthorization = "Delegation-Authorization"
	// mcpDPoP is RFC 9449's header, carrying the proof for the front's URL
	// (mcp.publicURL) or for the /acquire request the front makes, which
	// /acquire accepts alike (delegation_credential.go, verifyProof).
	mcpDPoP = "DPoP"
	// mcpDelegationChain carries the chain the caller believes it acts
	// under, the /acquire body's delegation member, as unpadded base64url of
	// its JSON bytes.
	mcpDelegationChain = "Delegation-Chain"
	// mcpMaxDelegationAuthorization bounds the first: a scheme, a space and
	// a credential, which /acquire holds to 128 bytes.
	mcpMaxDelegationAuthorization = 256
	// mcpMaxDelegationChain bounds the third, encoded: a chain is at most
	// maxDelegationDepth+1 signed links. The proof is bounded by
	// maxProofSize, /acquire's own bound. The three together, with the
	// bearer, stay within the transport's 64 KiB of headers, which is not
	// raised for them.
	mcpMaxDelegationChain = 32 << 10
)

// mcpDelegation is what one HTTP request carried under the three headers,
// as received: every value of each, so a header named twice is seen twice.
type mcpDelegation struct {
	authorization, proof, chain []string
	// passthrough is every value of each header a served binding passes
	// through (ADR-0070), read from the same request; not a delegation's.
	passthrough map[string][]string
	// table is the table passthrough was read under, which the call is
	// looked up in; nil over stdio, where the table in force is read
	table *mcpTable
}

// delegationOf reads the three headers of one request.
func delegationOf(header http.Header) mcpDelegation {
	return mcpDelegation{authorization: header.Values(mcpDelegationAuthorization), proof: header.Values(mcpDPoP), chain: header.Values(mcpDelegationChain)}
}

func (d mcpDelegation) given() bool {
	return len(d.authorization) > 0 || len(d.proof) > 0 || len(d.chain) > 0
}

// mcpRelay is a delegation held to form, as it is relayed: the Authorization
// value and the proof as they arrived, and the chain's JSON bytes as the
// caller encoded them. nil is no delegation.
type mcpRelay struct {
	authorization string
	proof         string // "" when none was given
	chain         []byte // nil when none was given
}

// readDelegation holds a call's delegation to form and size, and nothing
// else: each header at most once and within its bound, the credential in a
// scheme /acquire reads as a delegation credential, the chain one JSON value.
// A refusal names the header and not its value, and nothing is forwarded. A
// front whose configuration names no delegation refuses one, since its signer
// would not read it and the call would otherwise run under the bearer alone.
func (s *mcpServer) readDelegation(d mcpDelegation) (*mcpRelay, *jsonrpcError) {
	if !d.given() {
		return nil, nil
	}
	invalid := func(why string) (*mcpRelay, *jsonrpcError) {
		return nil, &jsonrpcError{rpcInvalidParams, why + "; nothing was forwarded"}
	}
	if s.cfg.delegation == nil {
		return invalid("this engine admits no delegated calls")
	}
	if len(d.authorization) != 1 {
		return invalid("a delegated call carries exactly one " + mcpDelegationAuthorization + " header")
	}
	relay := &mcpRelay{authorization: d.authorization[0]}
	if len(relay.authorization) > mcpMaxDelegationAuthorization {
		return invalid(mcpDelegationAuthorization + " exceeds its bound")
	}
	scheme, token, found := strings.Cut(relay.authorization, " ")
	if !found || !(strings.EqualFold(scheme, "DPoP") || strings.EqualFold(scheme, "Bearer")) || !strings.HasPrefix(strings.TrimSpace(token), credentialPrefix) {
		return invalid(mcpDelegationAuthorization + " is a delegation credential, as DPoP or Bearer")
	}
	switch len(d.proof) {
	case 0:
	case 1:
		if len(d.proof[0]) == 0 || len(d.proof[0]) > maxProofSize {
			return invalid(mcpDPoP + " is a proof within its bound")
		}
		relay.proof = d.proof[0]
	default:
		return invalid("a delegated call carries at most one " + mcpDPoP + " header")
	}
	switch len(d.chain) {
	case 0:
	case 1:
		if len(d.chain[0]) > mcpMaxDelegationChain {
			return invalid(mcpDelegationChain + " exceeds its bound")
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(d.chain[0])
		if err != nil || len(raw) == 0 || !json.Valid(raw) {
			return invalid(mcpDelegationChain + " is one JSON value, in unpadded base64url")
		}
		relay.chain = raw
	default:
		return invalid("a delegated call carries at most one " + mcpDelegationChain + " header")
	}
	return relay, nil
}
