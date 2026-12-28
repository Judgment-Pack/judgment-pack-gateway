package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// frontUnitVersion is the engine configuration version from which mcp.signer
// is read (ADR-0075): the MCP front may run in a unit of its own and reach
// the signer at mcp.signer.url, and the signer serves it on a second
// listener, mcp.signer.listen, that admits the front's platform-issued
// identity token and two routes. An earlier version refuses the member by
// name.
const frontUnitVersion = "57"

// The two request headers of the front's hop (ADR-0075 §2, §6): the front's
// identity token, read on mcp.signer.listen alone, and the digest of the
// front's configuration, compared there and admitting nothing. From
// frontUnitVersion no passthrough header takes either name
// (passthroughMatch), since a passthrough header is set after the front's
// own and would replace it.
const (
	frontAuthorizationHeader = "Gateway-Front-Authorization"
	frontConfigurationHeader = "Gateway-Front-Configuration"
)

// frontReservedHeaders are the two names, as a passthrough header's
// client-side name is compared: in lower case.
var frontReservedHeaders = map[string]bool{
	strings.ToLower(frontAuthorizationHeader): true,
	strings.ToLower(frontConfigurationHeader): true,
}

// frontTokenLifetime bounds a front token's exp less its iat (ADR-0075 §2):
// the hour for which a fetched identity token is held.
const frontTokenLifetime = 3600

// The token kinds of frontIdentity.token (ADR-0075 §3). The signer reads
// the kind's form alone; the front obtains the token.
const frontTokenFile = "file"

// mcpSignerConfig is mcp.signer (ADR-0075 §1): where the front reaches the
// signer, where the signer listens for it, and the front's identity.
type mcpSignerConfig struct {
	url signerURL
	// listen is the second listener's address as it is bound, and
	// listenLoopback whether it is a loopback address
	listen         string
	listenLoopback bool
	front          frontIdentitySpec
}

// frontIdentitySpec is mcp.signer.frontIdentity: the token's kind and
// audience, which the front reads, and the issuer, the subject and the key
// file the signer holds a front token to.
type frontIdentitySpec struct {
	tokenKind string
	// tokenPath is the file kind's path; "" for the metadata kind
	tokenPath string
	audience  string
	issuer    string
	subject   string
	keys      string
	// keysNamed is keys as the configuration names it, and keysEUID the uid
	// besides root the file may be owned by, where the start held keys to
	// the trusted-file rule (keysHeld; engineRefusals)
	keysNamed string
	keysHeld  bool
	keysEUID  int
}

// signerURL is mcp.signer.url as it was read: the scheme, the host as
// written (an IPv6 literal without its brackets), the address where the
// host is an IP literal, and the port, 0 where the url names none.
type signerURL struct {
	text  string
	https bool
	host  string
	addr  netip.Addr
	port  int
}

// effectivePort is the port the url reaches: its own, or the scheme's.
func (u signerURL) effectivePort() int {
	switch {
	case u.port != 0:
		return u.port
	case u.https:
		return 443
	}
	return 80
}

// namesListen is whether the url reaches the address listen, an IP address
// and a port: its host the same IP literal, its port the same.
func (u signerURL) namesListen(listen string) bool {
	at, err := netip.ParseAddrPort(listen)
	return err == nil && u.addr.IsValid() && u.addr.Unmap() == at.Addr().Unmap() && u.effectivePort() == int(at.Port())
}

// namesThisHost is whether the url's host reaches the signer's own host by
// its name or its address: a loopback IP literal, the unspecified address,
// localhost, or a name under localhost (RFC 6761).
func (u signerURL) namesThisHost() bool {
	if u.addr.IsValid() {
		a := u.addr.Unmap()
		return a.IsLoopback() || a.IsUnspecified()
	}
	return u.host == "localhost" || strings.HasSuffix(u.host, ".localhost")
}

// signerURLForm is the form mcp.signer.url's refusal states.
const signerURLForm = "https:// or http:// and a host -- a DNS name of lower-case letters, digits, - and ., whose last label begins with a letter, " +
	"or an IP literal, IPv6 in brackets -- with an optional port from 1 to 65535 that is not the scheme's default, written as it parses, " +
	"and nothing else: no path, user information, query or fragment"

// parseSignerURL reads mcp.signer.url in its one spelling (ADR-0075 §1).
func parseSignerURL(s string) (signerURL, bool) {
	u := signerURL{text: s}
	rest, ok := strings.CutPrefix(s, "https://")
	if ok {
		u.https = true
	} else if rest, ok = strings.CutPrefix(s, "http://"); !ok {
		return signerURL{}, false
	}
	var port string
	hasPort := false
	if bracketedHost, isIPv6 := strings.CutPrefix(rest, "["); isIPv6 {
		inner, after, closed := strings.Cut(bracketedHost, "]")
		if !closed {
			return signerURL{}, false
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || addr.Zone() != "" || addr.String() != inner {
			return signerURL{}, false
		}
		u.host, u.addr = inner, addr
		if after != "" {
			if port, hasPort = strings.CutPrefix(after, ":"); !hasPort {
				return signerURL{}, false
			}
		}
	} else {
		u.host, port, hasPort = strings.Cut(rest, ":")
		if addr, err := netip.ParseAddr(u.host); err == nil {
			if !addr.Is4() || addr.String() != u.host {
				return signerURL{}, false
			}
			u.addr = addr
		} else if !signerHostName(u.host) {
			return signerURL{}, false
		}
	}
	if hasPort {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return signerURL{}, false
		}
		u.port = n
		if u.port == u.effectivePortOfScheme() {
			return signerURL{}, false
		}
	}
	return u, true
}

// effectivePortOfScheme is the scheme's default port.
func (u signerURL) effectivePortOfScheme() int {
	if u.https {
		return 443
	}
	return 80
}

// signerHostName is whether host is a DNS name of lower-case letters,
// digits, - and ., each label 1 to 63 of them and neither beginning nor
// ending with -, at most 253 in all, whose last label begins with a letter,
// so that no name reads as an address to a resolver that takes one.
func signerHostName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return last[0] >= 'a' && last[0] <= 'z'
}

var (
	mcpSignerMembers     = map[string]bool{"url": true, "listen": true, "frontIdentity": true}
	frontIdentityMembers = map[string]bool{"token": true, "issuer": true, "subject": true, "keys": true}
)

// parseMCPSigner reads mcp.signer's own form (ADR-0075 §1): exactly url,
// listen and frontIdentity, each in its form. The rules that hold it to the
// rest of the configuration are frontUnitRefusal's. A refusal names the
// member and repeats no value.
func parseMCPSigner(v value) (*mcpSignerConfig, error) {
	obj, ok := v.(*vObject)
	if !ok {
		return nil, errors.New("mcp.signer must be an object of url, listen and frontIdentity")
	}
	if err := exactlyMembers(obj, mcpSignerMembers, "mcp.signer"); err != nil {
		return nil, err
	}
	s := &mcpSignerConfig{}
	text, _ := memberString(obj, "url")
	if s.url, ok = parseSignerURL(text); !ok {
		return nil, errors.New("mcp.signer.url must be " + signerURLForm)
	}
	listen, _ := memberString(obj, "listen")
	if listenIsLoopback(listen) {
		held, err := loopbackAddress(listen)
		if err != nil {
			return nil, errors.New("mcp.signer.listen is not a literal loopback address and a valid port")
		}
		s.listen, s.listenLoopback = held, true
	} else {
		at, err := otherHostsListen(listen)
		if err != nil {
			return nil, errors.New("mcp.signer.listen is not an IP address and a port, written as it parses: IPv4 in dotted decimal, or IPv6 in brackets, with no zone; a name is not one, localhost included")
		}
		s.listen = at.String()
	}
	if portIsZero(s.listen) {
		return nil, errors.New("mcp.signer.listen names port 0; the front reaches the signer at an address it is given, so the port is explicit")
	}
	front, err := parseFrontIdentity(obj)
	if err != nil {
		return nil, err
	}
	s.front = front
	return s, nil
}

// parseFrontIdentity reads mcp.signer.frontIdentity: token, of the form
// tokenStep.identityToken has (parseIdentityToken), or of the file kind with
// its path; issuer and subject, non-empty strings; keys, an absolute clean
// path.
func parseFrontIdentity(signer *vObject) (frontIdentitySpec, error) {
	const where = "mcp.signer.frontIdentity"
	v, _ := signer.get("frontIdentity")
	obj, ok := v.(*vObject)
	if !ok {
		return frontIdentitySpec{}, errors.New(where + " must be an object of token, issuer, subject and keys")
	}
	if err := exactlyMembers(obj, frontIdentityMembers, where); err != nil {
		return frontIdentitySpec{}, err
	}
	f := frontIdentitySpec{}
	tokenValue, _ := obj.get("token")
	token, ok := tokenValue.(*vObject)
	if !ok {
		return frontIdentitySpec{}, errors.New(where + ".token must be an object of kind and audience")
	}
	f.tokenKind, _ = memberString(token, "kind")
	switch f.tokenKind {
	case federatedTokenMetadata:
		if err := exactlyMembers(token, map[string]bool{"kind": true, "audience": true}, where+".token"); err != nil {
			return frontIdentitySpec{}, err
		}
	case frontTokenFile:
		if err := exactlyMembers(token, map[string]bool{"kind": true, "audience": true, "path": true}, where+".token"); err != nil {
			return frontIdentitySpec{}, err
		}
		f.tokenPath, _ = memberString(token, "path")
		if _, err := cleanAbsolutePath("path", f.tokenPath); err != nil {
			return frontIdentitySpec{}, errors.New(where + ".token.path must be a non-empty, absolute and clean path")
		}
	default:
		return frontIdentitySpec{}, fmt.Errorf("%s.token.kind is %q, the platform's metadata server, or %q, a token file the platform writes", where, federatedTokenMetadata, frontTokenFile)
	}
	if f.audience, ok = memberString(token, "audience"); !ok || !audienceForm.MatchString(f.audience) {
		return frontIdentitySpec{}, errors.New(where + ".token.audience is 1 to 256 ASCII letters, digits and the characters . _ ~ : / @ -")
	}
	if f.issuer, ok = memberString(obj, "issuer"); !ok || f.issuer == "" {
		return frontIdentitySpec{}, errors.New(where + ".issuer must be the issuer the front's tokens name, a non-empty string")
	}
	if f.subject, ok = memberString(obj, "subject"); !ok || f.subject == "" {
		return frontIdentitySpec{}, errors.New(where + ".subject must be the subject the front's tokens name, a non-empty string")
	}
	f.keys, _ = memberString(obj, "keys")
	if _, err := cleanAbsolutePath("keys", f.keys); err != nil {
		return frontIdentitySpec{}, errors.New(where + ".keys must be a non-empty, absolute and clean path")
	}
	return f, nil
}

// frontHopMayAcknowledge is whether acceptOtherHostsOverPlainHTTP may stand
// beside a loopback listen for the front's hop (ADR-0075 §4): from
// frontUnitVersion, where mcp names signer. frontUnitRefusal then decides
// whether the hop needs it.
func frontHopMayAcknowledge(obj *vObject, version string) bool {
	if !versionAtLeast(version, frontUnitVersion) {
		return false
	}
	mcp, ok := obj.get("mcp")
	if !ok {
		return false
	}
	m, ok := mcp.(*vObject)
	if !ok {
		return false
	}
	_, present := m.get("signer")
	return present
}

// crossesHostsInPlainHTTP is whether the front's hop crosses hosts in plain
// HTTP: url is http, which names no host of the signer's own, or
// mcp.signer.listen is not a loopback address (ADR-0075 §4).
func (s *mcpSignerConfig) crossesHostsInPlainHTTP() bool {
	return !s.url.https || !s.listenLoopback
}

// frontUnitRefusal holds mcp.signer to the rest of the configuration
// (ADR-0075 §1, §4, §8), where accept is acceptOtherHostsOverPlainHTTP. A
// refusal names the member and repeats no value.
func frontUnitRefusal(cfg engineConfig, accept bool) error {
	s := cfg.mcp.signer
	// with no identity the signer admits every request (authenticate), on
	// either listener and over either transport of the front
	if cfg.identity == nil {
		return errors.New("mcp.signer needs identity: the caller's token decides each call the front forwards, and with no identity configured the signer admits every request")
	}
	if cfg.witness != nil {
		return errors.New("mcp.signer beside witness is refused: a witness's signer listens on a loopback address behind its own front, and a second listener would be a second way into it")
	}
	// apart from the loopback refusal below, which would otherwise meet the
	// same file first, so that keeping the front off the main listener
	// rests on this check too
	if s.url.namesListen(cfg.listen) {
		return errors.New("mcp.signer.url names listen, the main listener, which never reads the front's identity token; the front reaches the signer at mcp.signer.listen")
	}
	if s.url.namesThisHost() {
		return errors.New("mcp.signer.url names a loopback host, localhost or an unspecified address: a front that reaches the signer there shares its network namespace, and is configured without mcp.signer")
	}
	if at, err := netip.ParseAddrPort(cfg.listen); err == nil {
		if again, err := netip.ParseAddrPort(s.listen); err == nil && again.Port() == at.Port() {
			return errors.New("mcp.signer.listen names the port listen names; the second listener has a port of its own")
		}
	}
	switch s.front.audience {
	case cfg.identity.audience:
		return errors.New("mcp.signer.frontIdentity.token.audience is identity.audience: the front's audience names the front alone, or its token would serve as a caller's")
	case cfg.mcp.resource:
		return errors.New("mcp.signer.frontIdentity.token.audience is mcp.resource: the front's audience names the front's hop to the signer alone")
	}
	crosses := s.crossesHostsInPlainHTTP()
	switch {
	case crosses && !accept:
		return errors.New("mcp.signer: the front's hop crosses hosts in plain HTTP -- mcp.signer.url is http, or mcp.signer.listen is not a loopback address -- " +
			"so both tokens cross the network in the clear, and the configuration says so with acceptOtherHostsOverPlainHTTP: true")
	case !crosses && accept:
		return errors.New("acceptOtherHostsOverPlainHTTP is true, and nothing crosses hosts in plain HTTP: listen is a loopback address, mcp.signer.url is https, " +
			"and mcp.signer.listen is a loopback address; the member acknowledges plaintext between hosts, and is true only where some")
	}
	return nil
}

// holdFrontKeys holds mcp.signer.frontIdentity.keys to the trusted-file
// rule at start, as identity.keys is held (holdKeyFile), and reads the
// resolved path from here on.
func holdFrontKeys(cfg *engineConfig, host engineHost) error {
	if cfg.mcp == nil || cfg.mcp.signer == nil {
		return nil
	}
	f := &cfg.mcp.signer.front
	resolved, err := holdKeyFile(f.keys, host)
	if err != nil {
		return err
	}
	f.keysNamed, f.keys = f.keys, resolved
	f.keysHeld, f.keysEUID = true, host.euid
	return nil
}

// frontIdentity is the front's identity as the signer holds it (ADR-0075
// §2): the verifier of its token -- the issuer, the key set read from the
// keys file, and the front's audience -- its subject, and the url the
// front reaches the signer at.
type frontIdentity struct {
	verifier identityConfig
	subject  string
	url      string
}

// loadFrontIdentity reads mcp.signer.frontIdentity.keys, as loadIdentity
// reads identity.keys, and gives id the front's identity. Nothing is
// fetched: the key set is the file's.
func loadFrontIdentity(id *identityConfig, s *mcpSignerConfig) error {
	if s == nil {
		return nil
	}
	if id == nil {
		return errors.New("mcp.signer needs identity")
	}
	f := s.front
	var data []byte
	var err error
	if f.keysHeld {
		var untrusted error
		data, untrusted, err = readKeyFileHeld(f.keys, f.keysEUID)
		if err == nil && untrusted != nil {
			err = untrusted
		}
	} else {
		data, err = readBounded(f.keys, maxKeySetBytes)
	}
	if err != nil {
		return fmt.Errorf("mcp.signer.frontIdentity.keys: %v", err)
	}
	keys, err := parseKeySet(data)
	if err != nil {
		return fmt.Errorf("mcp.signer.frontIdentity.keys: %v", err)
	}
	// the file as the configuration names it, which a re-read holds and
	// reads again (front_keys_reread.go), and the digest of the bytes read
	named := f.keys
	if f.keysHeld {
		named = f.keysNamed
	}
	id.front = &frontIdentity{verifier: identityConfig{issuer: f.issuer, audience: f.audience, keys: keys, keysPath: named, keysDigest: rereadDigest(data)}, subject: f.subject, url: s.url.text}
	return nil
}

// errFrontIdentityHere is the refusal, on every endpoint that authenticates
// a caller and on either listener, of a token the front's identity could
// be given (ADR-0075 §2): the front is never a caller.
var errFrontIdentityHere = errors.New("a token of the MCP front's own identity, or naming the front's audience, is refused here: the front is never a caller")

// isFront is whether a verified caller token is one the front's identity
// could be given: one naming the front's audience, among others or alone,
// or one of the front's issuer and subject. nil holds none.
func (f *frontIdentity) isFront(who *caller) bool {
	if f == nil {
		return false
	}
	return slices.Contains(who.audiences, f.verifier.audience) ||
		(who.issuer == f.verifier.issuer && who.subject == f.subject)
}

// admit holds a request's Gateway-Front-Authorization values to the front's
// identity (ADR-0075 §2): nil where the token is the front's. Otherwise
// missing says the header is to be taken as missing -- no single header,
// an empty one, another scheme, or a token over the bound -- and the error
// says which check failed, for the signer's stderr alone.
func (f *frontIdentity) admit(values []string, now time.Time) (missing bool, err error) {
	if len(values) != 1 {
		return true, errors.New("the request carries no single " + frontAuthorizationHeader + " header")
	}
	token := bearerToken(values[0])
	if token == "" {
		return true, errors.New("the header is empty or of another scheme than Bearer")
	}
	if len(token) > maxTokenBytes {
		return true, errors.New("the header's token is longer than a token")
	}
	if f == nil {
		return false, errors.New("no front identity is loaded")
	}
	who, err := verifyToken(token, f.verifier, now)
	if err != nil {
		return false, errors.New(frontVerifyCategory(err))
	}
	if who.subject != f.subject {
		return false, errors.New("the token's sub is not frontIdentity.subject")
	}
	if len(who.audiences) != 1 {
		return false, errors.New("the token names an audience besides the front's")
	}
	iat, present, exp := frontTokenTimes(token)
	switch {
	case !present:
		return false, errors.New("the token has no iat, or one that is not an integer")
	case now.Add(tokenLeeway).Before(time.Unix(iat, 0)):
		return false, errors.New("the token's iat is in the future")
	case iat < 0 || exp < iat || exp-iat > frontTokenLifetime:
		// an iat below zero is refused before the subtraction, which it
		// could carry past the cap
		return false, errors.New("the token's lifetime, exp less iat, is over an hour")
	}
	return false, nil
}

// frontVerifyCategory is the fixed category of a front token verifyToken
// refused, for the signer's stderr alone (#708): it names the check that
// failed and quotes nothing the token carries, its kid and alg among them.
func frontVerifyCategory(err error) string {
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "token is signed by key "):
		return "the token's kid is not in the front's key set"
	case strings.HasPrefix(msg, "token says alg "):
		return "the token's alg is not its key's"
	case msg == "token signature does not verify":
		return "the token's signature does not verify"
	case msg == "token is not from the configured issuer":
		return "the token's iss is not frontIdentity.issuer"
	case errors.Is(err, errNotEngineAudience):
		return "the token's aud does not name the front's audience"
	case msg == "token has expired":
		return "the token has expired"
	case msg == "token is not yet valid":
		return "the token is not yet valid"
	}
	return "the token, its header or its claims are not of a token's form"
}

// frontTokenTimes is a verified token's iat, whether it is present as an
// integer, and its exp (verifyTokenFor held exp present and an integer).
func frontTokenTimes(token string) (iat int64, present bool, exp int64) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0, false, 0
	}
	payload, err := segment("payload", parts[1])
	if err != nil {
		return 0, false, 0
	}
	claims, err := objectOf(payload, "token payload")
	if err != nil {
		return 0, false, 0
	}
	exp, _, _ = integerMember(claims, "exp")
	iat, present, err = integerMember(claims, "iat")
	return iat, present && err == nil, exp
}

// frontRoutes are the two routes mcp.signer.listen serves, to POST alone.
var frontRoutes = map[string]bool{"/acquire": true, "/seal": true}

// The answers of the second listener's own refusals: one fixed sentence
// each, naming the header and nothing of the request.
var (
	frontIdentitySentence = "this listener admits the MCP front alone, by its identity token in the " + frontAuthorizationHeader + " header, which this request does not carry or which was refused"
	frontRouteSentence    = "this listener serves the MCP front's POST /acquire and POST /seal alone"
)

// refuseOnFrontListener answers a refusal of mcp.signer.listen's own
// (ADR-0075 §2) with its code of the closed table, noted for the
// operator's line first: a 401 of the front's token, which closes the
// connection and sends no WWW-Authenticate, since it is no caller's
// challenge, or the 404 of a route not served there.
func refuseOnFrontListener(w http.ResponseWriter, status int, code string) {
	noteRefusalCode(w, code)
	sentence := frontRouteSentence
	if status == http.StatusUnauthorized {
		sentence = frontIdentitySentence
		w.Header().Set("Connection", "close")
	}
	payload, _ := json.Marshal(map[string]string{"code": code, "error": sentence})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// frontListenerKey marks a request admitted on mcp.signer.listen; its value
// is mcp.signer.url, the URL a delegated call's proof names there in place
// of the request's own (frontListenerURL).
type frontListenerKey struct{}

// frontListenerURL is mcp.signer.url where r was admitted on
// mcp.signer.listen, and false on the main listener.
func frontListenerURL(r *http.Request) (string, bool) {
	at, ok := r.Context().Value(frontListenerKey{}).(string)
	return at, ok
}

// frontHopRefusalRoute is the refusal line's route on mcp.signer.listen: every
// refusal there writes its line, and names its route only where it is one
// of the call routes, so that no other path the request names is written
// (ADR-0074 §4).
func frontHopRefusalRoute(r *http.Request) (string, bool) {
	if signerRefusalRoutes[r.URL.Path] {
		return r.URL.Path, true
	}
	return "", true
}

// frontHandler is mcp.signer.listen's handler (ADR-0075 §2, as amended
// for #708), in the order of its checks: the re-read's hold; a slot of the
// listener's own pool, held across the front's token check alone, which
// comes before the method, the path or any byte of the body is read; the
// two routes; the gateway-wide cap, with no route passed by its path,
// since none of those is served here; and then routes, as on the main
// listener. The refusal line of each refusal is written outside them all.
//
// GET and HEAD /ready, from drainVersion, are answered before all of them,
// with no token, as on the main listener and from the same state of the
// instance (ADR-0084, decision 6; ADR-0075 §2, as amended): a router's probe
// of this listener carries no front token, reads no body and names nothing.
// Every other request, any other method on that path included, is held to
// the front's token first, as ever; below that version readyHandler passes
// every request on.
func (g *gatewayService) frontHandler(routes http.Handler) http.Handler {
	return g.closeAfterReady(g.readyHandler(acquisitionLogHandler(g.acquisitionLog, refusalLogHandler(g.refusalLog, frontHopRefusalRoute, g.reread.heldHandler(g.frontAdmit(g.capHandler(routes, false)))))))
}

// closeAfterReady closes the connection after an answer of GET or HEAD
// /ready on mcp.signer.listen, as after a refused front token: the probe
// takes no token and no slot of the listener's pool, so without it a party
// with no token could hold connections open there to the idle bound, at the
// cost of one probe each (a review found it). A router's probe opens a
// connection for each probe; the answer is the main listener's otherwise.
func (g *gatewayService) closeAfterReady(next http.Handler) http.Handler {
	if !g.ready {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == readyRoute && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Connection", "close")
		}
		next.ServeHTTP(w, r)
	})
}

// frontListenerSlots is how many requests mcp.signer.listen holds in its
// front-token check at once (#708): a pool of the listener's own, apart
// from the gateway-wide cap, so that a flood of tokens refused there takes
// none of the slots the main listener's callers use, and bounded whether
// limits is configured or not. It is the largest mcp.concurrency, so one
// front's forwards at their bound never fill it; a slot is held across the
// token check alone, which reads no body and runs no source.
const frontListenerSlots = 64

// frontAdmit is the front's token check, under a slot of the listener's
// own pool, and the allowlist of routes. A request the pool is full for is
// refused 429 gateway-in-flight, and a refused token 401; each is counted
// as unauthenticated and journaled nowhere: it comes before any caller and
// any scope. A forward admitted has its Gateway-Front-Configuration
// compared, and admits nothing on it (front_drift.go).
func (g *gatewayService) frontAdmit(next http.Handler) http.Handler {
	var front *frontIdentity
	if g.identity != nil {
		front = g.identity.front
	}
	notes := &frontRefusalNotes{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !takeSlot(&g.frontHeld, frontListenerSlots) {
			g.limiter.noteUnauthenticated()
			writeLimitRefusal(w, limitFull(limitGatewayInFlight), "")
			return
		}
		// the slot is given back by a deferred call (#708), so that a check
		// that panics loses none of the pool's slots
		missing, err := func() (bool, error) {
			defer g.frontHeld.Add(-1)
			return front.admit(r.Header.Values(frontAuthorizationHeader), time.Now())
		}()
		if err != nil {
			code := codeFrontIdentityRefused
			if missing {
				code = codeFrontIdentityMissing
			}
			g.limiter.noteUnauthenticated()
			if g.reports != nil {
				// the refusal log bounds the line each refusal gets; this one
				// is the category, written once in a window for each
				line := fmt.Sprintf("serve: mcp.signer.listen: a request's front token refused (%s): %v", code, err)
				if notes.due(line, time.Now()) {
					g.reports.trafficf("%s", line)
				}
			}
			refuseOnFrontListener(w, http.StatusUnauthorized, code)
			return
		}
		if r.Method != http.MethodPost || !frontRoutes[r.URL.Path] {
			refuseOnFrontListener(w, http.StatusNotFound, codeFrontRouteNotServed)
			return
		}
		g.noteFrontConfiguration(r.Header.Values(frontConfigurationHeader), time.Now())
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), frontListenerKey{}, front.url)))
	})
}

// frontRefusalNotes holds when each category of a refused front token was
// last written to the diagnostics, so that a flood of refused tokens writes
// each category once in the refusal log's window (ADR-0074): the diagnostic
// queue drops only when its lines are all in use. The categories are the
// few fixed sentences the check gives; a set past frontRefusalCategories
// writes none beyond them.
type frontRefusalNotes struct {
	mu sync.Mutex
	at map[string]time.Time
}

const frontRefusalCategories = 32

// due is whether the category's line is to be written at now, and notes it.
func (n *frontRefusalNotes) due(category string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	last, seen := n.at[category]
	if seen && now.Sub(last) < refusalLogWindow {
		return false
	}
	if !seen && len(n.at) >= frontRefusalCategories {
		// a full table gives up the entries whose window has ended, so
		// a run of distinct lines cannot silence the lines after it for
		// longer than one window
		for c, t := range n.at {
			if now.Sub(t) >= refusalLogWindow {
				delete(n.at, c)
			}
		}
		if len(n.at) >= frontRefusalCategories {
			return false
		}
	}
	if n.at == nil {
		n.at = map[string]time.Time{}
	}
	n.at[category] = now
	return true
}

// frontServer is the server of mcp.signer.listen: the bounds of a listener
// off loopback, on loopback too (ADR-0075 §2), since every request there
// comes from another unit.
func (g *gatewayService) frontServer(addr net.Addr) *http.Server {
	server := listenerServer(addr, g.frontHandler(g.routes()))
	server.IdleTimeout = offLoopbackIdleTimeout
	server.MaxHeaderBytes = offLoopbackMaxHeaderBytes
	if g.readHeaderTimeout > 0 {
		server.ReadHeaderTimeout = g.readHeaderTimeout
	}
	return server
}

// listenFront binds mcp.signer.listen, in its own family where it is not
// loopback, as listenForConfig binds listen; it writes nothing, the
// readiness line naming it.
func listenFront(listen string) (net.Listener, error) {
	network := "tcp"
	if !listenIsLoopback(listen) {
		at, err := netip.ParseAddrPort(listen)
		if err != nil {
			return nil, fmt.Errorf("mcp.signer.listen %q is not an IP address and a port", listen)
		}
		network = listenNetwork(at.Addr())
	}
	return serveListen(network, listen)
}

// protectionFrontReach is the line a configuration with mcp.signer adds
// (ADR-0075 §4): how the front's hop to the second listener is protected.
// Like listener-reach, it names no address.
const protectionFrontReach = "front-reach"

// frontReach is what posture reads of mcp.signer: whether url is https,
// and whether the second listener is a loopback address.
// ready is whether that listener also answers GET /ready with no token
// (drainVersion), which the line then says.
type frontReach struct{ https, listenLoopback, ready bool }

// frontReachOf is mcp.signer's reach, nil without it.
func frontReachOf(m *mcpConfig) *frontReach {
	if m == nil || m.signer == nil {
		return nil
	}
	return &frontReach{https: m.signer.url.https, listenLoopback: m.signer.listenLoopback}
}

const frontReachEnforced = "the MCP front reaches the signer over TLS, to a terminator in the signer's unit that passes it to a listener on a loopback address, which admits the front's identity token and two routes alone"

// at is f at an engine version: from drainVersion the listener answers
// GET /ready with no token.
func (f *frontReach) at(version string) *frontReach {
	if f != nil {
		f.ready = versionAtLeast(version, drainVersion)
	}
	return f
}

// frontReachLines is the front-reach line: enforced where url is https and
// the second listener a loopback address, TLS to a terminator in the
// signer's unit; partial where the hop is plain HTTP across hosts under
// the acknowledgement. A configuration without mcp.signer adds no line.
func frontReachLines(f *frontReach) []postureLine {
	if f == nil {
		return nil
	}
	if f.https && f.listenLoopback {
		if f.ready {
			return []postureLine{{protectionFrontReach, postureEnforced, frontReachEnforced + ", and answers the probe GET /ready with no token"}}
		}
		return []postureLine{{protectionFrontReach, postureEnforced, frontReachEnforced}}
	}
	return []postureLine{{protectionFrontReach, posturePartial, "the MCP front reaches the signer in plain HTTP across hosts, as acceptOtherHostsOverPlainHTTP acknowledges: its identity token and its callers' bearer tokens can be read and replayed on the network between"}}
}
