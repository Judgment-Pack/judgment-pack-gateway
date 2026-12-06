package main

// The MCP front's hop to a signer in another unit (ADR-0075 §3, §5): with
// mcp.signer, gateway mcp sends /acquire and /seal to mcp.signer.url, under
// its own platform-issued identity token in Gateway-Front-Authorization
// beside the caller's Authorization, over a client that takes no proxy from
// its environment, follows no redirect, and connects to no loopback address
// and no address of this host's own, whatever name it was resolved from.
// Without mcp.signer none of this is built, and the front reaches
// http://<listen> as before.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// frontTokenMargin is how long before its exp a held token is let go,
	// and how far ahead an obtained token's exp must be (ADR-0067's Margin).
	frontTokenMargin = 60 * time.Second
	// frontTokenHold is the longest a token is held, whatever its exp.
	frontTokenHold = time.Hour
	// frontTokenLatch is how long after a failed fetch no other is made:
	// a source that is down is not asked by every call.
	frontTokenLatch = 2 * time.Second
	// frontMetadataAnswerLimit bounds the metadata server's answer.
	frontMetadataAnswerLimit = 16 << 10
	// frontHopHeaderBytes bounds the signer's answer header.
	frontHopHeaderBytes = 64 << 10
	// frontDialTimeout bounds one connection's dial.
	frontDialTimeout = 10 * time.Second
	// metadataIdentityPath is where the platform's metadata server answers
	// an identity token for an audience; metadataFlavor is the header
	// value it asks for, and answers with.
	metadataIdentityPath = "/computeMetadata/v1/instance/service-accounts/default/identity"
	metadataFlavor       = "Google"
)

// frontTokenWait is how long a call waits for the fetch in flight, and
// frontTokenFetchTimeout bounds one fetch; variables so that a test need
// not wait them out.
var (
	frontTokenWait         = 5 * time.Second
	frontTokenFetchTimeout = 5 * time.Second
)

// frontCompactJWS is a token's form as the front takes it from its source:
// three non-empty base64url parts.
var frontCompactJWS = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// The tool error sentences of a call the hop did not send, or the signer
// refused as the front's own (ADR-0075 §3). None names an address or a
// token.
const (
	frontIdentityUnavailableSentence = "the server could not obtain its own identity token; nothing was forwarded, so the call did not run"
	frontIdentityRefusedSentence     = "the engine refused this server's own identity; nothing ran, and the caller's token was not judged"
	frontDialRefusedSentence         = "the engine's address is one this server does not connect to; nothing was forwarded, so the call did not run"
)

// errFrontIdentityUnavailable is what every frontTokenProblem is: no token
// to be had, so nothing is forwarded.
var errFrontIdentityUnavailable = errors.New("the front's identity token could not be had")

// frontTokenProblem is why no token is held: the member it is a matter of
// and a sentence that names neither a value of the file, an address nor a
// token, which the start refuses with and the diagnostics stream says.
type frontTokenProblem struct{ member, why string }

func (p *frontTokenProblem) Error() string        { return p.member + ": " + p.why }
func (p *frontTokenProblem) Is(target error) bool { return target == errFrontIdentityUnavailable }

// frontDialRefusal is a connection the hop's dialer does not make: the
// category of the address, never the address.
type frontDialRefusal struct{ category string }

func (r *frontDialRefusal) Error() string {
	return "the signer's address is " + r.category + ", to which the front does not connect"
}

// frontHop is the front's way to the signer with mcp.signer: the url, the
// client and its dialer, and the source of the front's token.
type frontHop struct {
	url    string
	https  bool
	client *http.Client
	dialer *frontDialer
	tokens *frontTokenSource
}

// newFrontHop builds the hop of mcp.signer. The client takes no proxy from
// the environment -- the signer is no longer at a loopback address, which
// the standard library never proxies, and a proxy would be sent both
// tokens -- answers a redirect as the status it is, as the front's client
// always has, and bounds the answer's header; the url's host is resolved
// at dial, and held there (frontDialer).
func newFrontHop(s *mcpSignerConfig) *frontHop {
	d := &frontDialer{lookup: lookupNetIP, own: interfaceAddrs, dial: (&net.Dialer{Timeout: frontDialTimeout}).DialContext}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            d.dialContext,
		MaxResponseHeaderBytes: frontHopHeaderBytes,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    frontDialTimeout,
		IdleConnTimeout:        50 * time.Second,
		DisableCompression:     true,
	}
	return &frontHop{
		url:    s.url.text,
		https:  s.url.https,
		dialer: d,
		client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		tokens: newFrontTokenSource(s.front, keyServiceMetadataBase),
	}
}

// startLine is what the front says of its hop as it starts: its kind, and
// never the address (ADR-0075 §4).
func (h *frontHop) startLine() string {
	kind := "plain HTTP, acknowledged"
	if h.https {
		kind = "https"
	}
	return "the signer is reached in another unit, over " + kind + ", under this server's own identity token (kind " + h.tokens.spec.tokenKind + ")"
}

// frontDialer resolves the url's host when the hop dials and connects to
// none of its addresses where one is a loopback or unspecified address, or
// one an interface of this host holds: a front that shares the signer's
// network namespace could otherwise reach it by the unit's own address and
// pass as a unit of its own. The refusal comes before any byte is sent.
// Tests stand each of the three in.
type frontDialer struct {
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	own    func() ([]netip.Addr, error)
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
}

func lookupNetIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// interfaceAddrs is every address this host's interfaces hold.
func interfaceAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if held, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, held.Unmap())
		}
	}
	return out, nil
}

// dialContext is the hop's DialContext: the address resolved here, once,
// held to refusal, and dialed by the addresses resolved, so no second
// resolution chooses another.
func (d *frontDialer) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var addrs []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{literal}
	} else if addrs, err = d.lookup(ctx, host); err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("the signer's name resolved to no address")
	}
	if refused := d.refusal(addrs); refused != nil {
		return nil, refused
	}
	var last error
	for _, a := range addrs {
		conn, err := d.dial(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// refusal is why none of addrs is dialed, or nil: any one of them a
// loopback or unspecified address, or one this host's interfaces hold. A
// host whose addresses cannot be read is refused too.
func (d *frontDialer) refusal(addrs []netip.Addr) *frontDialRefusal {
	for _, a := range addrs {
		if a = a.Unmap().WithZone(""); a.IsLoopback() || a.IsUnspecified() {
			return &frontDialRefusal{category: "a loopback or unspecified address"}
		}
	}
	own, err := d.own()
	if err != nil {
		return &frontDialRefusal{category: "one this host's own addresses could not be read to hold apart from"}
	}
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		for _, o := range own {
			if o.Unmap().WithZone("") == a {
				return &frontDialRefusal{category: "an address of this host's own"}
			}
		}
	}
	return nil
}

// frontTokenSource is the front's one held token (ADR-0075 §3): obtained on
// demand, by one fetch at a time that the calls needing it wait for, held
// until frontTokenMargin before its exp and never past frontTokenHold, not
// fetched again for frontTokenLatch after a fetch failed or after it was
// dropped because the signer refused it as the front's.
type frontTokenSource struct {
	spec frontIdentitySpec
	// fetch obtains a token from the kind's source, in its form; the claims
	// are held to the configuration after (holdable). Tests stand it in.
	fetch func(ctx context.Context) (string, error)
	now   func() time.Time
	// metadata is the client of the platform's metadata server, at its
	// fixed address, for the metadata kind; euid is who besides root may
	// own the file kind's file.
	metadata     *http.Client
	metadataBase string
	euid         int

	mu          sync.Mutex
	held        string
	until       time.Time
	failed      error
	failedUntil time.Time
	// fetching is the fetch in flight, closed when it ends; nil for none
	fetching chan struct{}
	// reading is set while a call of fetch has not returned, which may be
	// after its fetch ended at frontTokenFetchTimeout: no other call of
	// fetch is made until it returns (#712), so a read that stays hung
	// holds one goroutine, not one more for each fetch.
	reading bool
}

// newFrontTokenSource is the source of frontIdentity.token: the metadata
// server at base, an IP literal over http, or the file the platform writes.
func newFrontTokenSource(spec frontIdentitySpec, base string) *frontTokenSource {
	s := &frontTokenSource{spec: spec, now: time.Now, metadataBase: base, euid: os.Geteuid()}
	s.fetch = s.fetchFile
	if spec.tokenKind == federatedTokenMetadata {
		s.metadata, _ = pinnedClient(base, nil)
		s.fetch = s.fetchMetadata
	}
	return s
}

// token is the token held, or the one a fetch obtains, waiting at most
// frontTokenWait for a fetch in flight; an error is a frontTokenProblem.
func (s *frontTokenSource) token(ctx context.Context) (string, error) {
	wait := time.NewTimer(frontTokenWait)
	defer wait.Stop()
	for {
		s.mu.Lock()
		now := s.now()
		if s.held != "" && now.Before(s.until) {
			held := s.held
			s.mu.Unlock()
			return held, nil
		}
		if s.failed != nil && now.Before(s.failedUntil) {
			failed := s.failed
			s.mu.Unlock()
			return "", failed
		}
		if s.fetching == nil {
			s.fetching = make(chan struct{})
			go s.obtain(s.fetching)
		}
		done := s.fetching
		s.mu.Unlock()
		select {
		case <-done:
		case <-wait.C:
			return "", &frontTokenProblem{member: "mcp.signer.frontIdentity.token", why: fmt.Sprintf("no token was obtained within %v", frontTokenWait)}
		case <-ctx.Done():
			return "", &frontTokenProblem{member: "mcp.signer.frontIdentity.token", why: "the call ended while its token was obtained"}
		}
	}
}

// obtain is the one fetch in flight, done closed once its outcome is held:
// the token and how long it is held, or the failure, latched. The fetch
// is held to frontTokenFetchTimeout whether its kind heeds the deadline or
// not (#708): a read of the file kind that hangs is a failure at the
// deadline, latched, and the fetch is no longer in flight, so a later one
// may be made after the latch, once the hung read has returned (#712):
// until then each fetch fails at once, latched. What the hung read
// returns, if it ever does, is let go.
func (s *frontTokenSource) obtain(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), frontTokenFetchTimeout)
	defer cancel()
	type fetched struct {
		token string
		err   error
	}
	got := make(chan fetched, 1)
	var token string
	var err error
	s.mu.Lock()
	busy := s.reading
	s.reading = true
	s.mu.Unlock()
	if busy {
		err = &frontTokenProblem{member: "mcp.signer.frontIdentity.token", why: "an earlier read of the token has not returned"}
	} else {
		go func() {
			token, err := s.fetch(ctx)
			s.mu.Lock()
			s.reading = false
			s.mu.Unlock()
			got <- fetched{token, err}
		}()
		select {
		case f := <-got:
			token, err = f.token, f.err
		case <-ctx.Done():
			err = &frontTokenProblem{member: "mcp.signer.frontIdentity.token", why: fmt.Sprintf("no token was obtained within %v", frontTokenFetchTimeout)}
		}
	}
	var until time.Time
	if err == nil {
		until, err = s.holdable(token, s.now())
	}
	// every failure is the token's problem, so that a forward never takes
	// one for an answer that did not arrive
	var problem *frontTokenProblem
	if err != nil && !errors.As(err, &problem) {
		err = &frontTokenProblem{member: "mcp.signer.frontIdentity.token", why: "no token could be obtained"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.held, s.failed, s.failedUntil = "", err, s.now().Add(frontTokenLatch)
	} else {
		s.held, s.until, s.failed = token, until, nil
	}
	s.fetching = nil
	close(done)
}

// drop lets token go where it is the one held, so that a forward obtains
// another: the signer refused it as the front's. The drop latches as a
// failed fetch does (#708): no other token is asked for within
// frontTokenLatch, so a signer that refuses every token the source gives
// is not met by a fetch on every call.
func (s *frontTokenSource) drop(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held == token {
		s.held = ""
		s.failed = &frontTokenProblem{member: "mcp.signer.frontIdentity.token", why: fmt.Sprintf("the signer refused the token held, and another is not asked for until %v after", frontTokenLatch)}
		s.failedUntil = s.now().Add(frontTokenLatch)
	}
}

// holdable holds an obtained token's claims, read without verifying them --
// the front holds no key set for them -- to the configuration (ADR-0075 §2,
// §3): its iss, its aud the front's audience alone (as a string, from the
// metadata server), its sub, an integer iat at most an hour before its exp
// and not ahead of now by more than the signer's tokenLeeway, and an exp
// more than frontTokenMargin ahead. It returns how long the token is held.
// A refusal names the member, never the value.
func (s *frontTokenSource) holdable(token string, now time.Time) (time.Time, error) {
	problem := func(member, why string) (time.Time, error) {
		return time.Time{}, &frontTokenProblem{member: "mcp.signer.frontIdentity." + member, why: why}
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return problem("token", "the token obtained is not a compact JWS")
	}
	payload, err := segment("payload", parts[1])
	if err != nil {
		return problem("token", "the token obtained has a payload that is not canonical base64url")
	}
	claims, err := objectOf(payload, "token payload")
	if err != nil {
		return problem("token", "the token obtained has a payload that is not a JSON object")
	}
	if iss, _, err := member(claims, "iss"); err != nil || iss != s.spec.issuer {
		return problem("issuer", "the token obtained names another iss, so the signer would refuse it")
	}
	audiences, _, err := stringsMember(claims, "aud", true)
	aud, _ := claims.get("aud")
	_, oneString := aud.(vString)
	if err != nil || len(audiences) != 1 || audiences[0] != s.spec.audience || (s.spec.tokenKind == federatedTokenMetadata && !oneString) {
		return problem("token.audience", "the token obtained does not name this audience alone, so the signer would refuse it")
	}
	if sub, _, err := member(claims, "sub"); err != nil || sub != s.spec.subject {
		return problem("subject", "the token obtained names another sub, so the signer would refuse it")
	}
	exp, expPresent, expErr := integerMember(claims, "exp")
	iat, iatPresent, iatErr := integerMember(claims, "iat")
	switch {
	case !expPresent || expErr != nil:
		return problem("token", "the token obtained has no integer exp")
	case !iatPresent || iatErr != nil:
		return problem("token", "the token obtained has no integer iat, so the signer would refuse it")
	case now.Add(tokenLeeway).Before(time.Unix(iat, 0)):
		// the signer's own check of the front's token (frontIdentity.admit)
		return problem("token", "the token obtained has an iat in the future, so the signer would refuse it")
	case iat < 0 || exp < iat || exp-iat > frontTokenLifetime:
		// an iat below zero is refused before the subtraction, which it
		// could carry past the cap
		return problem("token", "the token obtained lives more than an hour, exp less iat, so the signer would refuse it")
	case !now.Add(frontTokenMargin).Before(time.Unix(exp, 0)):
		return problem("token", "the token obtained lapses within 60 seconds")
	}
	until := time.Unix(exp, 0).Add(-frontTokenMargin)
	if most := now.Add(frontTokenHold); until.After(most) {
		until = most
	}
	return until, nil
}

// frontTokenForm holds what a source gave to a compact JWS of at most
// maxTokenBytes.
func frontTokenForm(token, from string) (string, error) {
	if len(token) > maxTokenBytes || !frontCompactJWS.MatchString(token) {
		return "", &frontTokenProblem{member: "mcp.signer.frontIdentity.token", why: from + " holds no compact JWS of at most 8192 bytes"}
	}
	return token, nil
}

// fetchMetadata asks the platform's metadata server, at its fixed address,
// for an identity token for the audience, by the rules the adapters' fetch
// holds (ADR-0067): over the pinned client -- the IP literal alone, no
// proxy, no redirect, a bounded header -- the flavor header asked and
// answered once, status 200, at most frontMetadataAnswerLimit of answer.
func (s *frontTokenSource) fetchMetadata(ctx context.Context) (string, error) {
	problem := func(why string) (string, error) {
		return "", &frontTokenProblem{member: "mcp.signer.frontIdentity.token", why: "the metadata server " + why}
	}
	if s.metadata == nil || !strings.HasPrefix(s.metadataBase, "http://") {
		return problem("is asked over http at an IP literal, and could not be")
	}
	query := url.Values{"audience": {s.spec.audience}, "format": {"full"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.metadataBase+metadataIdentityPath+"?"+query.Encode(), nil)
	if err != nil {
		return problem("could not be asked")
	}
	req.Header.Set("Metadata-Flavor", metadataFlavor)
	resp, err := s.metadata.Do(req)
	if err != nil {
		if errors.Is(err, errRedirectRefused) {
			return problem("answered with a redirect, which is not followed")
		}
		return problem("could not be reached: " + transportErrorCategory(err))
	}
	defer resp.Body.Close()
	if flavor := resp.Header.Values("Metadata-Flavor"); len(flavor) != 1 || flavor[0] != metadataFlavor {
		return problem("answered without its flavor header")
	}
	if resp.StatusCode != http.StatusOK {
		return problem(fmt.Sprintf("refused the request (%d)", resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, frontMetadataAnswerLimit+1))
	if err != nil {
		return problem("answered with a token that could not be read whole")
	}
	if len(raw) > frontMetadataAnswerLimit {
		return problem("answered with more than 16 KiB")
	}
	return frontTokenForm(strings.TrimSpace(string(raw)), "the metadata server's answer")
}

// fetchFile reads the token the platform writes into the front's unit,
// under the trusted-file rule as readKeyFileHeld holds a key file: a
// regular file, read through one descriptor and held by its fstat to an
// owner of root or this process and a mode no one but its owner may write.
// The path is read as it is named each time, never as it resolved at
// start: a platform replaces the token by swapping what the path leads to.
func (s *frontTokenSource) fetchFile(context.Context) (string, error) {
	problem := func(why string) (string, error) {
		return "", &frontTokenProblem{member: "mcp.signer.frontIdentity.token.path", why: why}
	}
	file, err := openRegular(s.spec.tokenPath)
	if err != nil {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return problem("the token file is not there")
		case errors.Is(err, fs.ErrPermission):
			return problem("the token file could not be opened: permission denied")
		}
		return problem("the token file is not a regular file, or could not be opened")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return problem("the token file could not be read")
	}
	if keyFileOwnerOf(s.spec.tokenPath, info, s.euid) != nil {
		return problem("the token file is owned by neither root nor this process, or is writable beyond its owner, so another user could put a token in it")
	}
	data, err := readBoundedFrom(file, "the token file", maxTokenBytes+1)
	if err != nil {
		return problem("the token file holds more than a token of at most 8192 bytes")
	}
	return frontTokenForm(strings.TrimSuffix(string(data), "\n"), "the token file")
}
