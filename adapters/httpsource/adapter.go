// Package httpsource is the gateway's HTTP-shaped adapter: one bounded
// request over TLS to an endpoint the operator fixed -- a search
// provider's JSON API, a reader service that renders a page or a PDF as
// text, any resource a URL names -- with a credential this adapter holds,
// answering the envelope SPEC.md §6 states on stdout: the response as the
// result, and the acquisition as this adapter recorded it. It holds the
// endpoint's credentials and never the signing seed, and it imports
// nothing of the core module.
//
// What the receipt then records is byte lineage from the endpoint's
// answer: which endpoint, over which TLS identity, answered what, when. It
// says nothing about whether the answer is true, current, or the page
// its author meant: a reader service that rendered a page is the source
// of the bytes, and the page's own origin is what that service reports.
package httpsource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"adapters/internal/canon"
	"adapters/internal/redact"
)

// Version is what the adapter reports of itself in the receipt's adapter
// member, beside the digest of its own executable, which is what pins it.
var Version = "0"

// Config is the operator's configuration of one adapter invocation, from
// the command line the gateway spawned it with.
type Config struct {
	Connection   *Connection
	BatchProfile string
	// ResponseHeaders are observed only on the resource request.
	ResponseHeaders []string
	ProviderHeaders map[string][]string
	// Observation belongs to one invocation, never to a reusable connection.
	Observation *Observation
	// Endpoint is the base URL every request is sent under: https, or
	// http on a loopback host only. It carries no user, no query and no
	// fragment; a base path is allowed and the request's path follows it.
	Endpoint string
	// Credentials is the path of a JSON object of strings; empty for an
	// endpoint that needs none.
	Credentials string
	// Bearer names the credentials member sent as "Authorization: Bearer".
	Bearer string
	// CredentialHeader is NAME=MEMBER: the header NAME sent with the
	// credentials member MEMBER as its value, for an endpoint that takes
	// its key under its own header name.
	CredentialHeader string
	// Headers are NAME=VALUE pairs sent on every request as written: an
	// Accept, a format selector. A credential is not one of them.
	Headers     []string
	PathHeaders []string
	MaxBody     int64
	// Paths are the only request paths this source may be asked for,
	// each exactly as it will be sent under the endpoint, or a template
	// whose one {id} segment a GUID fills (target.go).
	Paths []string
	// MixedCaseIDs, --alnum-id-case=mixed, has {alnumId} admit upper-case
	// letters too, case preserved (ADR-0045, Amendment A2): the engine gives
	// it from engine version 53. Without it {alnumId} is lowercase alone.
	MixedCaseIDs bool
	// Methods are the methods a request may name; POST alone when empty.
	Methods []string
	// MaxOutput bounds the envelope in bytes, and so the response body.
	MaxOutput int64
	// CAFile, when given, is a PEM file whose certificates are the only
	// roots trusted for the endpoint, instead of the system's.
	CAFile string
	// CheckPath, when given, is a path a check requests with GET; without
	// one a check establishes the endpoint's TLS identity and nothing more.
	CheckPath string
	// Token, when given, is the token step (token.go): the credential sent
	// is the access token it obtains, as the bearer, and neither Bearer nor
	// CredentialHeader is given beside it.
	Token *TokenStep
	// SealedToken is a token the step obtained earlier, sealed
	// (ObtainSealed), which an acquisition opens and sends instead of
	// obtaining one; empty, it obtains one for its one request.
	SealedToken string
	// ErrorCodes, when given, is the binding's declaration of the
	// endpoint's error codes (error_code.go, ADR-0047): the pairs that
	// mean an expired reference, and the codes an access refusal passes
	// on. nil declares none.
	ErrorCodes *ErrorCodes
}

// Request is the canonical arguments the gateway hands the adapter on
// stdin: which path, by which method, with what query and body -- or, in
// place of the path and the query, a link the endpoint handed out, which
// names both (target.go).
type Request struct {
	Requests []BatchRead
	Path     string
	Link     string
	Method   string
	Query    map[string]string
	Body     json.RawMessage
}

const (
	adapterName = "adapter-http"
	stampLayout = "2006-01-02T15:04:05Z"
	// maxRequestBytes bounds what is read from stdin, as the gateway
	// bounds what it sends.
	maxRequestBytes = 1 << 20
	// maxHeaderBytes bounds the endpoint's response header.
	maxHeaderBytes = 64 << 10
	// diagnosticBodyBytes is how much of a refusing answer's body is read
	// for the diagnostic that names it.
	diagnosticBodyBytes = 4 << 10
	// maxOutputCeiling is the largest --max-output accepted: past it the
	// sentinel byte the bounded read needs would overflow, and a bound that
	// large is not a bound.
	maxOutputCeiling = 1 << 40
	// minRefusedSecret is the shortest credentials scalar an answer is
	// refused for repeating: below it a value is a substring of ordinary
	// text. The credential actually sent is refused at any length.
	minRefusedSecret = 8
)

var (
	requestMembers = map[string]bool{"path": true, "link": true, "method": true, "query": true, "body": true, "requests": true}
	// carriedHeaders are the response headers the result carries, by
	// their lowercase names: what says how the answer is encoded and
	// what the endpoint said about its currency, and nothing that could
	// carry a credential or a session back.
	carriedHeaders = []string{"cache-control", "content-length", "content-type", "date", "etag", "expires", "last-modified"}
	headerName     = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+$`)
	// credentialHeaders are the request headers a fixed --header may not
	// set: a value there is a credential, and a credential's place is the
	// credentials file, not a command line a process listing shows.
	credentialHeaders = map[string]bool{"authorization": true, "proxy-authorization": true, "cookie": true}
	// adapterHeaders are the request headers this adapter writes itself --
	// from the body, from its own identity, from the transport -- so a fixed
	// --header naming one would be silently overridden; it is refused instead.
	adapterHeaders = map[string]bool{"content-type": true, "content-length": true, "user-agent": true,
		"accept-encoding": true, "host": true, "transfer-encoding": true, "connection": true}
	allowedMethods = map[string]bool{"GET": true, "POST": true}
)

// ParseRequest reads the request strictly: one JSON object in the
// canonical domain, its members among path, link, method, query and body
// by their exact names; exactly one of a path that begins at the endpoint
// and a link, which carries its own query, so no query beside it; a method
// among GET and POST, a query of strings, and a body only where a POST
// carries one. A link is held here to its form alone, and to the endpoint
// and the paths where the request is admitted (linkTarget).
func ParseRequest(r io.Reader) (Request, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxRequestBytes+1))
	if err != nil {
		return Request{}, fmt.Errorf("request: %w", err)
	}
	if len(raw) > maxRequestBytes {
		return Request{}, fmt.Errorf("request exceeds %d bytes", maxRequestBytes)
	}
	// Held to the canonical domain first -- duplicate member names, a
	// number with a fraction, trailing content -- so that what is read
	// below is read once and the same way the gateway read it.
	canonical, err := canon.Canonicalize(raw, canon.RefuseNumbers)
	if err != nil {
		return Request{}, fmt.Errorf("request: %v", err)
	}
	// What is read from here on is the canonical text, so the body sent
	// and the statement committed to are one spelling whoever wrote the
	// request.
	members, err := exactMembers(canonical)
	if err != nil {
		return Request{}, errors.New("request: not a JSON object")
	}
	for name := range members {
		if !requestMembers[name] {
			return Request{}, fmt.Errorf("request: unknown member %q", name)
		}
	}
	if _, batch := members["requests"]; batch {
		return parseBatchRequest(canonical)
	}
	var req Request
	pathRaw, hasPath := members["path"]
	linkRaw, hasLink := members["link"]
	switch {
	case hasPath && hasLink:
		return Request{}, errors.New(`request: "path" and "link" each name what is requested; give one`)
	case hasLink:
		if err := json.Unmarshal(linkRaw, &req.Link); err != nil || linkRaw[0] != '"' {
			return Request{}, errors.New(`request: "link" must be a string`)
		}
		if err := linkFormProblem(req.Link); err != nil {
			return Request{}, err
		}
		if _, hasQuery := members["query"]; hasQuery {
			return Request{}, errors.New(`request: a "link" carries its own query, and "query" is not given beside it`)
		}
	case hasPath:
		if err := json.Unmarshal(pathRaw, &req.Path); err != nil || !json.Valid(pathRaw) || pathRaw[0] != '"' {
			return Request{}, errors.New(`request: "path" must be a string`)
		}
		if err := pathProblem(req.Path); err != nil {
			return Request{}, fmt.Errorf("request: %v", err)
		}
	default:
		return Request{}, errors.New(`request: "path" or "link" is required`)
	}
	req.Method = http.MethodPost
	if methodRaw, ok := members["method"]; ok {
		if err := json.Unmarshal(methodRaw, &req.Method); err != nil || methodRaw[0] != '"' {
			return Request{}, errors.New(`request: "method" must be a string`)
		}
		if !allowedMethods[req.Method] {
			return Request{}, fmt.Errorf(`request: "method" must be GET or POST, spelled so; got %q`, req.Method)
		}
	}
	if queryRaw, ok := members["query"]; ok {
		pairs, err := exactMembers(queryRaw)
		if err != nil {
			return Request{}, errors.New(`request: "query" must be an object of strings`)
		}
		req.Query = map[string]string{}
		for name, value := range pairs {
			var s string
			if name == "" || len(value) == 0 || value[0] != '"' || json.Unmarshal(value, &s) != nil {
				return Request{}, errors.New(`request: "query" must be an object of strings with non-empty names`)
			}
			req.Query[name] = s
		}
	}
	if bodyRaw, ok := members["body"]; ok {
		if req.Method == http.MethodGet {
			return Request{}, errors.New("request: a GET carries no body")
		}
		req.Body = bodyRaw
	}
	return req, nil
}

// pathProblem is why a request path is not one to send, or nil: it names
// a resource under the endpoint and nothing else -- no query, no fragment,
// no dot segment, no empty segment, nothing a header line could carry --
// and is sent as written: build leaves the path's escaping to the URL
// package, so a path holding a character that escaping would send
// percent-escaped (a percent sign among them) is refused, not sent as
// other bytes than the operator wrote.
func pathProblem(path string) error {
	switch {
	case path == "" || path[0] != '/':
		return errors.New(`"path" must begin with "/"`)
	case strings.ContainsAny(path, "?#\\"):
		return errors.New(`"path" carries a query, a fragment or a backslash`)
	case strings.ContainsAny(path, " \t\r\n\x00"):
		return errors.New(`"path" carries whitespace or a control character`)
	}
	for _, segment := range strings.Split(path[1:], "/") {
		if segment == "." || segment == ".." {
			return errors.New(`"path" carries a dot segment`)
		}
		if segment == "" && path != "/" {
			return errors.New(`"path" carries an empty segment`)
		}
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return errors.New(`"path" carries a control character`)
		}
	}
	if (&url.URL{Path: path}).EscapedPath() != path {
		return errors.New(`"path" carries a character that would be sent percent-escaped, not as written`)
	}
	return nil
}

// exactMembers reads an object by its members' exact names, refusing a
// name that appears twice: a decoder into a struct would let PATH stand in
// for path, and a second member overwrite the first.
func exactMembers(raw json.RawMessage) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("not an object")
	}
	members := map[string]json.RawMessage{}
	for dec.More() {
		nameTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := nameTok.(string)
		if !ok {
			return nil, errors.New("member name is not a string")
		}
		if _, dup := members[name]; dup {
			return nil, fmt.Errorf("member %q appears twice", name)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		members[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing content after the object")
	}
	return members, nil
}

// endpointOf parses and holds the endpoint: https, or http on a loopback
// host; no user, no query, no fragment.
func endpointOf(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("an endpoint is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("the endpoint is not an absolute URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, errors.New("the endpoint must be https; http is accepted on a loopback host only, since a credential sent in the clear is a credential given away")
		}
	default:
		return nil, errors.New("the endpoint must be an https URL")
	}
	if u.User != nil {
		return nil, errors.New("the endpoint carries a user: a credential's place is the credentials file")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return nil, errors.New("the endpoint carries a query or a fragment; the request names those")
	}
	return u, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// fixedHeaders parses the operator's NAME=VALUE headers.
func fixedHeaders(pairs []string) (http.Header, error) {
	h := http.Header{}
	for _, pair := range pairs {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || !headerName.MatchString(name) {
			return nil, fmt.Errorf("header %q is not NAME=VALUE with a header name", pair)
		}
		if credentialHeaders[strings.ToLower(name)] {
			return nil, fmt.Errorf("header %s is a credential's; it goes in the credentials file", name)
		}
		if adapterHeaders[strings.ToLower(name)] {
			return nil, fmt.Errorf("header %s is written by the adapter itself and cannot be fixed", name)
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("header %s carries a value a header line cannot", name)
		}
		h.Add(name, value)
	}
	return h, nil
}

// credentialsOf reads the credentials file as a JSON object of strings and
// returns the one member the configuration sends, with every value for
// redaction. Nothing here names a member in a refusal: a member's name may
// be another member's value.
func credentialsOf(cfg Config) (header, value string, secrets []string, err error) {
	member := cfg.Bearer
	header = "Authorization"
	if cfg.CredentialHeader != "" {
		if cfg.Bearer != "" {
			return "", "", nil, errors.New("one of --bearer and --credential-header names the credential, not both")
		}
		name, m, ok := strings.Cut(cfg.CredentialHeader, "=")
		if !ok || !headerName.MatchString(name) || m == "" {
			return "", "", nil, errors.New("--credential-header is NAME=MEMBER with a header name")
		}
		header, member = name, m
	}
	if member == "" {
		if cfg.Credentials != "" {
			return "", "", nil, errors.New("a credentials file is given but neither --bearer nor --credential-header names the member to send")
		}
		return "", "", nil, nil
	}
	if cfg.Credentials == "" {
		return "", "", nil, errors.New("a credential member is named but no --credentials file is given")
	}
	members, secrets, err := credentialMembers(cfg.Credentials)
	if err != nil {
		return "", "", nil, err
	}
	value, ok := members[member]
	if !ok {
		return "", "", nil, errors.New("the credentials file does not carry the member the configuration sends")
	}
	if value == "" || strings.ContainsAny(value, "\r\n\x00") {
		return "", "", nil, errors.New("the credential member has a value a header cannot carry")
	}
	if cfg.Bearer != "" {
		value = "Bearer " + value
	}
	return header, value, secrets, nil
}

// credentialMembers reads the credentials file as a JSON object of strings,
// its members by their exact names, with every scalar for redaction.
func credentialMembers(path string) (map[string]string, []string, error) {
	data, err := redact.ReadCredentials(path)
	if err != nil {
		return nil, nil, err
	}
	if _, err := canon.Canonicalize(data, canon.CarryNumbersAsText); err != nil {
		return nil, nil, redact.MalformedCredentials(err)
	}
	raw, err := exactMembers(data)
	if err != nil {
		return nil, nil, errors.New("credentials file is not a JSON object of strings")
	}
	members := make(map[string]string, len(raw))
	for name, value := range raw {
		var s string
		if trimmed := bytes.TrimSpace(value); len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(value, &s) != nil {
			return nil, nil, errors.New("a credentials member is not a string")
		}
		members[name] = s
	}
	return members, redact.SecretsOf(data), nil
}

// tokenCredentials holds a token step to its rules and reads its
// credential: the key member of the credentials file, which is then
// required, or a metadata step's sealKey there, which requires it too, or
// the federated token file, beside which a credentials file
// given is read for its values to be kept out of every diagnostic. A
// static credential named beside the step is refused, since the step's
// token is what is sent.
func tokenCredentials(cfg Config) (*tokenSigner, []string, error) {
	if cfg.Bearer != "" || cfg.CredentialHeader != "" {
		return nil, nil, errors.New("a token step sends the token it obtains as the bearer; --bearer and --credential-header name a static credential and are not given beside it")
	}
	if _, err := holdTokenStep(cfg.Token); err != nil {
		return nil, nil, err
	}
	var members map[string]string
	var secrets []string
	if cfg.Credentials != "" {
		var err error
		if members, secrets, err = credentialMembers(cfg.Credentials); err != nil {
			return nil, nil, tokenFailure(TokenNoCredential, "%v", err)
		}
	} else if cfg.Token.KeyMember != "" {
		return nil, nil, tokenFailure(TokenNoCredential, "the token step's key is a credentials member, and no --credentials file is given")
	} else if cfg.Token.MetadataAudience != "" {
		return nil, nil, tokenFailure(TokenNoCredential, "a metadata token step's seal key is the credentials member sealKey, and no --credentials file is given")
	} else if cfg.Token.ServiceAccount != "" {
		return nil, nil, tokenFailure(TokenNoCredential, "a credentials API token step's seal key is the credentials member sealKey, and no --credentials file is given")
	} else if cfg.Token.IdentityAudience != "" {
		return nil, nil, tokenFailure(TokenNoCredential, "an identity token step's seal key is the credentials member sealKey, and no --credentials file is given")
	}
	signer, err := readTokenCredential(cfg.Token, members)
	if err != nil {
		return nil, nil, err
	}
	return signer, secrets, nil
}

// prepared is a configuration held to its rules, ready to send under.
type prepared struct {
	base        *url.URL
	headers     http.Header
	pathHeaders map[string]http.Header
	credName    string
	credValue   string
	secrets     []string
	client      *http.Client
	identity    adapterIdentity
	loopback    bool
	transport   *http.Transport
	// signer is the token step's credential, read; nil without a step,
	// and then credName and credValue are the static credential.
	signer *tokenSigner
}

// useToken is the credential of a configuration with a token step: the
// sealed token handed in, or one obtained now, sent as the bearer.
func (p *prepared) useToken(ctx context.Context, cfg Config) error {
	if p.signer == nil {
		return nil
	}
	token, err := tokenFor(ctx, cfg, p.signer, &p.secrets)
	if err != nil {
		return err
	}
	p.credName, p.credValue = "Authorization", "Bearer "+token
	return nil
}

// redacted is err with every secret of p replaced in its text, its kind
// kept when it is a TokenFailure or a Throttled answer.
func (p *prepared) redacted(err error) error {
	var failure *TokenFailure
	if errors.As(err, &failure) {
		return &TokenFailure{Kind: failure.Kind, text: redact.Diagnostic(failure.text, false, p.secrets)}
	}
	var throttled *Throttled
	if errors.As(err, &throttled) {
		return &Throttled{Status: throttled.Status, RetryAfter: throttled.RetryAfter, text: redact.Diagnostic(throttled.text, false, p.secrets)}
	}
	safe := errors.New(redact.Diagnostic(err.Error(), false, p.secrets))
	if errors.As(err, new(*OutputLimitError)) {
		return &OutputLimitError{safe}
	}
	return safe
}

// prepare holds the configuration to its rules and reads the credentials,
// before any request is read or any connection made.
func prepare(cfg Config) (*prepared, error) {
	if err := batchConfigProblem(cfg); err != nil {
		return nil, err
	}
	base, err := endpointOf(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	if len(cfg.Paths) == 0 {
		return nil, errors.New("--paths must name at least one path this source may request")
	}
	for _, p := range cfg.Paths {
		if err := configuredPathProblem(p); err != nil {
			return nil, fmt.Errorf("--paths %q: %v", p, err)
		}
	}
	for _, m := range cfg.Methods {
		if !allowedMethods[m] {
			return nil, fmt.Errorf("--methods names %q; GET and POST are the methods", m)
		}
	}
	if cfg.MaxOutput < 1 || cfg.MaxOutput > maxOutputCeiling {
		return nil, fmt.Errorf("max-output must be positive and at most %d bytes", maxOutputCeiling)
	}
	if cfg.MaxBody < 0 || cfg.MaxBody > 1<<20 || cfg.MaxBody > 0 && (len(cfg.Methods) != 1 || cfg.Methods[0] != "POST") {
		return nil, errors.New("max-body requires a dedicated POST binding and at most 1048576 bytes")
	}
	pathHeaders, err := ParsePathHeaders(cfg)
	if err != nil {
		return nil, err
	}
	headers, err := fixedHeaders(cfg.Headers)
	if err != nil {
		return nil, err
	}
	var credName, credValue string
	var secrets []string
	var signer *tokenSigner
	if cfg.Token != nil {
		signer, secrets, err = tokenCredentials(cfg)
	} else {
		credName, credValue, secrets, err = credentialsOf(cfg)
	}
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("--ca-file could not be read: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("--ca-file carries no certificate")
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		TLSClientConfig:        tlsConfig,
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxHeaderBytes,
		TLSHandshakeTimeout:    10 * time.Second,
		// No Accept-Encoding is added and nothing is decoded on the way in:
		// the result carries the bytes the endpoint sent, and an answer the
		// endpoint encoded anyway is refused below rather than carried as
		// something it was not.
		DisableCompression: true,
	}
	client := &http.Client{
		Transport: transport,
		// A redirect is an answer from another resource than the one the
		// operator fixed, and following one would carry the credential
		// there: it is reported, never followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}
	identityForRun := ownIdentity
	if cfg.Connection != nil && runtime.GOOS == "linux" {
		identityForRun = workerIdentity
	}
	identity, err := identityForRun()
	if err != nil {
		return nil, err
	}
	return &prepared{base: base, headers: headers, pathHeaders: pathHeaders, credName: credName, credValue: credValue, secrets: secrets,
		client: client, identity: identity, loopback: base.Scheme == "http", transport: transport, signer: signer}, nil
}

// OutputLimitError identifies a refused successful body or encoded envelope.
type OutputLimitError struct{ error }

var errRedirect = errors.New("the endpoint answered with a redirect, which is not followed")

// A Linux connection worker can outlive a replacement of its launch path.
// Hash the image actually running once, never the replacement at that path.
var workerIdentity = sync.OnceValues(func() (adapterIdentity, error) {
	return digestImage("/proc/self/exe")
})

// ownIdentity is this adapter as the receipt names the program that
// fetched: its name, its version, and the digest of its own executable.
func ownIdentity() (adapterIdentity, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return adapterIdentity{}, fmt.Errorf("the adapter's own executable could not be located for its digest: %v", err)
	}
	return digestImage(exe)
}

func digestImage(exe string) (adapterIdentity, error) {
	file, err := os.Open(exe)
	if err != nil {
		return adapterIdentity{}, fmt.Errorf("the adapter's own executable could not be read for its digest: %v", err)
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return adapterIdentity{}, fmt.Errorf("the adapter's own executable could not be read for its digest: %v", err)
	}
	return adapterIdentity{Name: adapterName, Version: Version, Digest: "sha256:" + hex.EncodeToString(h.Sum(nil))}, nil
}

// requestTarget is what a request names under the endpoint, whichever
// form named it: the path, and the query as it is sent.
type requestTarget struct {
	path, rawQuery string
	// link is whether a link named it, so the statement records the query
	// as sent rather than as an object.
	link bool
}

// admits holds a request to the paths and the methods the configuration
// names, and returns its target: a path that is one of the paths, or a
// link linkTarget admits.
func (p *prepared) admits(cfg Config, req Request) (requestTarget, error) {
	var t requestTarget
	if req.Requests != nil {
		return p.admitBatch(cfg, req)
	}
	if req.Link != "" {
		path, rawQuery, err := linkTarget(p.base, cfg.Paths, req.Link, cfg.MixedCaseIDs)
		if err != nil {
			return t, err
		}
		t = requestTarget{path: path, rawQuery: rawQuery, link: true}
	} else {
		if !pathAdmitted(cfg.Paths, req.Path, cfg.MixedCaseIDs) {
			return t, fmt.Errorf("path %q is not one this source may request: %v", req.Path, cfg.Paths)
		}
		t.path = req.Path
		if len(req.Query) > 0 {
			t.rawQuery = formQuery(req.Query)
		}
	}
	methods := cfg.Methods
	if len(methods) == 0 {
		methods = []string{http.MethodPost}
	}
	if !contains(methods, req.Method) {
		return t, fmt.Errorf("method %s is not one this source may use: %v", req.Method, methods)
	}
	return t, nil
}

// build is the request as it will be sent: the path under the endpoint,
// the query -- an object's sorted, a link's as written -- the fixed
// headers, a JSON body, and the credential last.
func (p *prepared) build(ctx context.Context, cfg Config, req Request) (*http.Request, error) {
	t, err := p.admits(cfg, req)
	if err != nil {
		return nil, err
	}
	if req.Requests != nil {
		req, err = batchOuter(req)
		if err != nil {
			return nil, err
		}
	}
	target := *p.base
	target.Path = strings.TrimSuffix(p.base.Path, "/") + t.path
	target.RawPath = ""
	target.RawQuery = t.rawQuery
	var body io.Reader
	if req.Body != nil {
		body = bytes.NewReader(req.Body)
	}
	out, err := http.NewRequestWithContext(ctx, req.Method, target.String(), body)
	if err != nil {
		return nil, fmt.Errorf("the request could not be formed: %v", err)
	}
	for name, values := range p.headers {
		out.Header[name] = append([]string(nil), values...)
	}
	for name, values := range p.pathHeaders[t.path] {
		out.Header[name] = append([]string(nil), values...)
	}
	if out.Header.Get("Accept") == "" {
		out.Header.Set("Accept", "application/json")
	}
	if req.Body != nil {
		out.Header.Set("Content-Type", "application/json")
		out.ContentLength = int64(len(req.Body))
	}
	out.Header.Set("User-Agent", "judgment-pack-adapter-http/"+Version)
	if p.credName != "" {
		out.Header.Set(p.credName, p.credValue)
	}
	return out, nil
}

// answer is what the endpoint returned, read whole and bounded.
type answer struct {
	status       int
	header       http.Header
	body         []byte
	peerIdentity *string
	observedAt   string
	// oversized is a refusing answer past the output bound: body holds its
	// first MaxOutput bytes, for the diagnostic alone, and no code is read
	// from it.
	oversized bool
}

// send performs the request and reads the answer within the bound; the
// error it returns is not yet redacted.
func (p *prepared) send(ctx context.Context, cfg Config, req *http.Request) (*answer, error) {
	resp, err := p.client.Do(req)
	cfg.Observation.observe(resp, err)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the endpoint did not answer in time: %v", ctx.Err())
		}
		if errors.Is(err, errRedirect) {
			location := ""
			var uerr *url.Error
			if errors.As(err, &uerr) && uerr.URL != "" {
				location = " to " + uerr.URL
			}
			return nil, fmt.Errorf("%v%s", errRedirect, location)
		}
		// Said without the URL the client quotes: it carries the request's
		// query, or the link's, which a diagnostic has no need of.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, fmt.Errorf("the endpoint could not be reached: %v", err)
	}
	defer resp.Body.Close()
	if cfg.Connection != nil && resp.TLS != nil {
		for _, cert := range resp.TLS.PeerCertificates {
			if cert.NotAfter.Before(cfg.Connection.expires) {
				cfg.Connection.expires = cert.NotAfter
			}
		}
	}
	if cfg.ProviderHeaders != nil {
		p.collectQuotaHeaders(resp.Header, cfg)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxOutput+1))
	cfg.Observation.observe(resp, err)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the endpoint did not answer in time: %v", ctx.Err())
		}
		return nil, fmt.Errorf("the answer could not be read whole: %v", err)
	}
	observedAt := time.Now().UTC().Truncate(time.Second).Format(stampLayout)
	// A success past the bound is refused, never cut. A refusing answer past
	// it is still said by its status (a 401, 403, 410 or 429 keeps its
	// class), from its first bytes alone and with no code read from them.
	oversized := int64(len(body)) > cfg.MaxOutput
	if oversized && resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		return nil, &OutputLimitError{fmt.Errorf("the answer exceeds the output bound of %d bytes", cfg.MaxOutput)}
	}
	if oversized {
		body = body[:cfg.MaxOutput]
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return nil, fmt.Errorf("the endpoint answered with content-encoding %q; this adapter asks for none and carries bytes as sent", encoding)
	}
	a := &answer{status: resp.StatusCode, header: resp.Header, body: body, observedAt: observedAt, oversized: oversized}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		sum := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		a.peerIdentity = ptr("tls:sha256:" + hex.EncodeToString(sum[:]))
	}
	return a, nil
}

// Acquire sends the one request and returns the envelope.
func Acquire(ctx context.Context, cfg Config, req Request) ([]byte, error) {
	if req.Requests != nil {
		cfg.MaxOutput = min(cfg.MaxOutput, int64(batchMaxOutput))
	}
	p, err := prepare(cfg)
	if err != nil {
		return nil, err
	}
	// Every exit of the acquisition passes here: a diagnostic is redacted
	// and bounded before it crosses the source boundary, where the gateway
	// returns it to whoever called /acquire. What is raised before this --
	// a request that would not parse, a configuration refused above -- is
	// redacted by the command, against Secrets.
	finish := func(out []byte, err error) ([]byte, error) {
		if err != nil {
			return nil, p.redacted(err)
		}
		return out, nil
	}
	// The request is held to the binding before any token is obtained, so
	// a request that would be refused costs the token endpoint nothing.
	t, err := p.admits(cfg, req)
	if err != nil {
		return finish(nil, err)
	}
	if cfg.MaxBody > 0 && int64(len(req.Body)) > cfg.MaxBody {
		return finish(nil, errors.New("POST read body exceeds max-body"))
	}
	if err := p.useToken(ctx, cfg); err != nil {
		return finish(nil, err)
	}
	httpReq, err := p.build(ctx, cfg, req)
	if err != nil {
		return finish(nil, err)
	}
	if cfg.Connection != nil {
		if err := cfg.Connection.attach(p, httpReq); err != nil {
			return finish(nil, err)
		}
	}
	a, err := p.send(ctx, cfg, httpReq)
	if err != nil {
		return finish(nil, err)
	}
	if a.status == http.StatusUnauthorized && p.signer != nil {
		// The token was refused: said by its kind, so the caller holding
		// it drops it, and with nothing of the answer, which may quote
		// what was sent. The request is not sent again: a second request
		// to the source would be a second read under one acquisition.
		return finish(nil, tokenFailure(TokenRejectedBySource, "the endpoint refused the token the token step obtained (401); the request is not sent again"))
	}
	if a.status < 200 || a.status > 299 {
		// A refusal is a read that did not happen: nothing is minted for
		// it, and its first bytes say why, redacted, since an endpoint
		// may quote the credential it refused.
		head := a.body
		truncated := a.oversized
		if len(head) > diagnosticBodyBytes {
			head, truncated = head[:diagnosticBodyBytes], true
		}
		// The body a code is read from: none when the answer was cut.
		codeBody := a.body
		if a.oversized {
			codeBody = nil
		}
		// Redacted on the bytes as answered, and only then trimmed: a
		// credential that ends in whitespace is matched whole before the
		// whitespace goes.
		redacted := redact.Diagnostic(fmt.Sprintf("the endpoint answered %d %s: %s", a.status, http.StatusText(a.status), head), truncated, p.secrets)
		if throttles(a.status) {
			// The same diagnostic, said by its kind beside it: the class
			// and the wait asked for, and nothing else of the answer.
			return nil, throttled(a.status, a.header.Values("Retry-After"), time.Now(), strings.TrimSpace(redacted))
		}
		if expires(a.status) {
			// The same diagnostic, said by its kind beside it: the class,
			// and nothing else of the answer.
			return nil, &ReferenceExpired{text: strings.TrimSpace(redacted)}
		}
		if code, ok := cfg.ErrorCodes.expiredPair(a.status, codeBody); ok {
			// A pair the binding declares an expired reference: the
			// class, and the pair as the binding states it.
			return nil, &ReferenceExpired{Status: a.status, Code: code, text: strings.TrimSpace(redacted)}
		}
		if refusesAccess(a.status) {
			// The same diagnostic, said by its kind beside it: the status,
			// and the code when the binding lists it, never the body.
			return nil, &AccessRefused{Status: a.status, Code: cfg.ErrorCodes.accessCode(codeBody), text: strings.TrimSpace(redacted)}
		}
		return nil, errors.New(strings.TrimSpace(redacted))
	}
	var result []byte
	if req.Requests != nil {
		result, err = batchResult(cfg, req, a)
	} else {
		result, err = resultOf(a)
	}
	if err != nil {
		return finish(nil, err)
	}
	// An answer that repeats a credential would put it in the artifact and,
	// through the ETag, in the receipt, both signed and in the clear. It is
	// refused, never rewritten: a rewritten answer is not the endpoint's.
	if repeatsCredential(a, result, p.secrets, p.credValue) {
		return finish(nil, errors.New("the endpoint's answer repeats a credential, so nothing of it is carried and nothing is minted"))
	}
	return finish(buildEnvelope(cfg, p, httpReq, req, t, a, result))
}

// repeatsCredential reports whether the answer -- its body as sent, the
// result as it would be carried (a JSON body unescaped into the canon
// domain), or any header the result or the receipt would carry -- contains
// the credential that was sent, at any length, or any other scalar of the
// credentials file of at least minRefusedSecret bytes.
func repeatsCredential(a *answer, result []byte, secrets []string, sent string) bool {
	var texts []string
	texts = append(texts, string(a.body), string(result))
	for _, name := range carriedHeaders {
		texts = append(texts, a.header.Values(name)...)
	}
	texts = append(texts, a.header.Values("ETag")...)
	texts = append(texts, a.header.Values("Last-Modified")...)
	var needles []string
	if sent != "" {
		needles = append(needles, strings.TrimPrefix(sent, "Bearer "))
	}
	for _, secret := range secrets {
		if len(secret) >= minRefusedSecret {
			needles = append(needles, secret)
		}
	}
	for _, text := range texts {
		for _, needle := range needles {
			if needle != "" && strings.Contains(text, needle) {
				return true
			}
		}
	}
	return false
}

// Secrets is every scalar of the credentials file the configuration names,
// for redacting a diagnostic raised before an acquisition could be prepared
// -- a request that would not parse, a configuration that was refused. A
// file that cannot be read yields nothing; the refusal that names that is
// raised where the file is read for real.
func Secrets(cfg Config) []string {
	if cfg.Credentials == "" {
		return nil
	}
	data, err := redact.ReadCredentials(cfg.Credentials)
	if err != nil {
		return nil
	}
	return redact.SecretsOf(data)
}

// resultOf carries the answer into the canon domain: its status, the
// headers the result carries, and its body -- as a JSON value when the
// endpoint said it sent JSON, held to the domain with any non-integer
// number carried as its literal text, and otherwise as base64, so a PDF
// or a page is carried byte for byte.
func resultOf(a *answer) ([]byte, error) {
	headers := map[string]string{}
	for _, name := range carriedHeaders {
		if values := a.header.Values(name); len(values) > 0 {
			headers[name] = strings.Join(values, ", ")
		}
	}
	mediaType, _, _ := mime.ParseMediaType(a.header.Get("Content-Type"))
	encoding := "base64"
	var body json.RawMessage
	if mediaType == "application/json" || mediaType == "text/json" || strings.HasSuffix(mediaType, "+json") {
		canonical, err := canon.Canonicalize(a.body, canon.CarryNumbersAsText)
		if err != nil {
			return nil, fmt.Errorf("the endpoint said it sent JSON, and the answer is not JSON in the canonical domain: %v", err)
		}
		encoding, body = "json", canonical
	} else {
		encoded, err := json.Marshal(base64.StdEncoding.EncodeToString(a.body))
		if err != nil {
			return nil, err
		}
		body = encoded
	}
	return canon.EncodeJSON(result{Status: a.status, Headers: headers, BodyEncoding: encoding, Body: body})
}

type result struct {
	Status       int               `json:"status"`
	Headers      map[string]string `json:"headers"`
	BodyEncoding string            `json:"bodyEncoding"`
	Body         json.RawMessage   `json:"body"`
}

type adapterIdentity struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type acquisition struct {
	Adapter       adapterIdentity `json:"adapter"`
	Endpoint      *string         `json:"endpoint"`
	Statement     *string         `json:"statement"`
	Snapshot      *string         `json:"snapshot"`
	PeerIdentity  *string         `json:"peerIdentity"`
	Schema        *string         `json:"schema"`
	UpstreamToken *string         `json:"upstreamToken"`
	ObservedAt    string          `json:"observedAt"`
}

type envelope struct {
	Acquisition acquisition     `json:"acquisition"`
	Result      json.RawMessage `json:"result"`
}

// statement is the request as the receipt commits to it: method, path,
// the query and the body as sent. It is the one member of the acquisition
// the gateway commits under a salt, so a search query or a page URL in
// it is in the receipt only as a commitment. The path is the one sent
// under the endpoint, a template's {id} filled, whichever form named it;
// the query is the object a path request gave, or the query a link
// carried, as rawQuery, byte for byte as sent. A link's scheme, host and
// port are not in it: they are the endpoint's, which the acquisition's
// endpoint names as the request was sent.
type statement struct {
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Query    map[string]string `json:"query,omitempty"`
	RawQuery string            `json:"rawQuery,omitempty"`
	Body     json.RawMessage   `json:"body,omitempty"`
}

// buildEnvelope is the envelope of SPEC.md §6 for one request: the answer
// as the result, and the acquisition as this adapter recorded it -- itself
// as the adapter, the URL it sent to (without the query, which the
// statement carries) as the endpoint, the request as the statement, the
// answer's ETag or, failing that, its Last-Modified as the snapshot, the
// TLS peer's certificate as the peer identity, and null for what an HTTP
// answer does not carry: a schema, an integrity token of the upstream's.
func buildEnvelope(cfg Config, p *prepared, sent *http.Request, req Request, t requestTarget, a *answer, result []byte) ([]byte, error) {
	said := statement{Method: req.Method, Path: t.path, Query: req.Query, Body: req.Body}
	if t.link {
		said.Query, said.RawQuery = nil, t.rawQuery
	}
	var statementValue any = said
	if req.Requests != nil {
		statementValue = map[string]any{"requests": req.Requests}
	}
	encoded, err := canon.EncodeJSON(statementValue)
	if err != nil {
		return nil, err
	}
	text, err := canon.Canonicalize(encoded, canon.RefuseNumbers)
	if err != nil {
		return nil, err
	}
	endpoint := *sent.URL
	endpoint.RawQuery, endpoint.ForceQuery = "", false
	acq := acquisition{
		Adapter:      p.identity,
		Endpoint:     ptr(endpoint.String()),
		Statement:    ptr(string(text)),
		PeerIdentity: a.peerIdentity,
		ObservedAt:   a.observedAt,
	}
	if etag := a.header.Get("ETag"); etag != "" {
		acq.Snapshot = ptr(etag)
	} else if modified := a.header.Get("Last-Modified"); modified != "" {
		acq.Snapshot = ptr(modified)
	}
	out, err := canon.EncodeJSON(envelope{Acquisition: acq, Result: json.RawMessage(result)})
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > cfg.MaxOutput {
		return nil, &OutputLimitError{fmt.Errorf("the envelope exceeds the output bound of %d bytes", cfg.MaxOutput)}
	}
	return out, nil
}

// checkReport is what Check writes: the endpoint as the operator fixed it
// and the identity its TLS peer presented, and, where a check path was
// given, what that path answered. It is for the operator connecting a
// platform, and it is not an envelope: nothing is minted from it.
type checkReport struct {
	Status       string          `json:"status"`
	Adapter      adapterIdentity `json:"adapter"`
	Endpoint     string          `json:"endpoint"`
	PeerIdentity *string         `json:"peerIdentity"`
	Probe        *probeReport    `json:"probe,omitempty"`
}

type probeReport struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
}

// FailedCheck is the report of a check that did not succeed, for stdout
// beside the exit status: the same member the success carries, so a
// caller reads one shape, and the reason as the adapter reported it,
// already redacted.
func FailedCheck(reason string) []byte {
	out, _ := canon.EncodeJSON(map[string]any{"check": map[string]string{"status": "failed", "message": reason}})
	return out
}

// Check holds the configuration and the credentials to their rules, then
// reaches the endpoint: with a check path, one GET of it, which must
// answer 2xx; without one, the TLS handshake alone, which establishes the
// peer's identity and nothing about the credential.
func Check(ctx context.Context, cfg Config) ([]byte, error) {
	p, err := prepare(cfg)
	if err != nil {
		return nil, err
	}
	report := checkReport{Status: "succeeded", Adapter: p.identity, Endpoint: p.base.String()}
	finish := func(err error) ([]byte, error) {
		return nil, p.redacted(err)
	}
	// A check with a token step obtains a token, which is what holds the
	// step's credential and its endpoint to their rules; the check path,
	// when given, is asked with it.
	if err := p.useToken(ctx, cfg); err != nil {
		return finish(err)
	}
	if cfg.CheckPath != "" {
		// A fixed path: a template's {id} is a brace pathProblem refuses,
		// and a check names no GUID to fill it with.
		if err := pathProblem(cfg.CheckPath); err != nil {
			return finish(fmt.Errorf("--check-path: %v", err))
		}
		probe := Config{Paths: []string{cfg.CheckPath}, Methods: []string{http.MethodGet}, MaxOutput: cfg.MaxOutput}
		req, err := p.build(ctx, probe, Request{Path: cfg.CheckPath, Method: http.MethodGet})
		if err != nil {
			return finish(err)
		}
		a, err := p.send(ctx, cfg, req)
		if err != nil {
			return finish(err)
		}
		if a.status < 200 || a.status > 299 {
			return finish(fmt.Errorf("the check path answered %d %s", a.status, http.StatusText(a.status)))
		}
		report.PeerIdentity = a.peerIdentity
		report.Probe = &probeReport{Path: cfg.CheckPath, Status: a.status}
	} else if p.loopback {
		// Plaintext on loopback establishes no identity, but a check that
		// reached nothing must not say it succeeded: the port is dialled.
		host := p.base.Host
		if p.base.Port() == "" {
			host = net.JoinHostPort(p.base.Hostname(), "80")
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", host)
		if err != nil {
			return finish(fmt.Errorf("the endpoint could not be reached: %v", err))
		}
		conn.Close()
	} else {
		dialer := &tls.Dialer{NetDialer: &net.Dialer{}, Config: p.transport.TLSClientConfig.Clone()}
		host := p.base.Host
		if p.base.Port() == "" {
			host = net.JoinHostPort(p.base.Hostname(), "443")
		}
		conn, err := dialer.DialContext(ctx, "tcp", host)
		if err != nil {
			return finish(fmt.Errorf("the endpoint could not be reached: %v", err))
		}
		state := conn.(*tls.Conn).ConnectionState()
		conn.Close()
		if len(state.PeerCertificates) > 0 {
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			report.PeerIdentity = ptr("tls:sha256:" + hex.EncodeToString(sum[:]))
		}
	}
	out, err := canon.EncodeJSON(map[string]any{"check": report})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func ptr(s string) *string { return &s }
