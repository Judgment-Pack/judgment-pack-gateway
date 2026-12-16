package httpsource

// The token step (gateway #421, docs/adr/0027-an-http-source-obtains-its-token-by-a-client-assertion.md):
// instead of sending a static member of its credentials file, the adapter
// obtains an access token from a token endpoint the operator fixed, by the
// OAuth 2.0 client-credentials grant with a client assertion (RFC 7523
// section 2.2, RFC 7521 section 4.2), and sends that token as the bearer.
// The assertion is either a JWT this adapter signs with a private key held
// as a member of its credentials file, or a federated identity token read
// from a file at each token request, or asked of the platform's metadata
// server at each token request (metadata.go). The key, the federated token, the
// assertion and the access token are this process's alone: none is written
// on stdout but sealed, and none appears in a diagnostic.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"adapters/internal/canon"
)

// TokenStep is how the adapter obtains the access token it sends: a token
// endpoint and a client identifier, and exactly one of KeyMember, the
// credentials member holding a PKCS#8 private key the adapter signs the
// assertion with, and FederatedTokenFile, a file whose content is the
// assertion, found again at each token request under FederatedTokenDir,
// its directory as resolved when the step was configured (the file's own
// directory as written when empty; federated.go), and MetadataAudience,
// the audience of an identity token asked of the platform's metadata server
// at each token request (metadata.go), and ServiceAccount, the service
// account the credentials API signs a JWT-bearer assertion as, naming
// Subject, beside which ClientID is empty (delegated.go). X5T and X5TS256 are a fixed certificate thumbprint for the
// assertion's header, at most one, beside KeyMember only. Algorithm, beside
// KeyMember only, is "RS256" or "PS256" for an RSA key; empty, the algorithm
// is the key's (ADR-0027, amendment #513). Scope, when given, is sent as the
// request's scope.
type TokenStep struct {
	Endpoint           string
	ClientID           string
	KeyMember          string
	FederatedTokenFile string
	FederatedTokenDir  string
	MetadataAudience   string
	ServiceAccount     string
	Subject            string
	X5T                string
	X5TS256            string
	Algorithm          string
	Scope              string
	// ScopeRule, with ServiceAccount, is "readonly" where Scope is held to
	// the read-only rule (delegated.go; ADR-0045, Amendment A1) in place of
	// the five Admin SDK scopes; "" holds it to those five.
	ScopeRule string
	// IdentityAudience is an identity token step's audience (ADR-0067): the
	// token asked of the metadata server for it is itself the bearer, and
	// every other member is empty (identity.go).
	IdentityAudience string
	// SealScope is --token-seal-scope (gateway ADR-0077 §4): the scope
	// identifier of a platform with scopes the step is run for. The sealed
	// token's key is then derived for it (sealKey), so a token sealed for
	// one scope is never opened for another; empty, the key is as before.
	SealScope string
}

// TokenFailure is a token step that did not produce, or could not use, an
// access token, by kind. Its text names no response body, token, assertion
// or key; the command exits with the kind's status, which is how the
// gateway tells the kinds apart without reading the text.
type TokenFailure struct {
	Kind TokenFailureKind
	text string
}

func (f *TokenFailure) Error() string { return f.text }

// TokenFailureKind is the exit status the command reports a TokenFailure by.
type TokenFailureKind int

const (
	// TokenNoCredential: the key member or the federated token is not
	// there, or is not one the step can authenticate with. No token
	// request was sent.
	TokenNoCredential TokenFailureKind = 3
	// TokenRefused: the token endpoint was not reached, refused the
	// request, or answered with no token this adapter takes.
	TokenRefused TokenFailureKind = 4
	// TokenRejectedBySource: the endpoint answered 401 to a request that
	// carried the token. The request was sent once and is not retried.
	TokenRejectedBySource TokenFailureKind = 5
	// TokenSealUnusable: the sealed token handed in could not be opened
	// under this configuration and credential, or is past its time. No
	// request was sent.
	TokenSealUnusable TokenFailureKind = 6
)

func tokenFailure(kind TokenFailureKind, format string, args ...any) error {
	return &TokenFailure{Kind: kind, text: fmt.Sprintf(format, args...)}
}

// SealedTokenVariable is the environment variable a sealed token is handed
// to an acquisition in. An environment is the adapter's own user's to read;
// what is in it is sealed under a key only that user's credential derives.
const SealedTokenVariable = "ADAPTER_HTTP_SEALED_TOKEN"

const (
	// assertionLifetime is how long a signed assertion is valid for: long
	// enough to cross to the endpoint, short enough that a captured one is
	// soon of no use.
	assertionLifetime = 5 * time.Minute
	// tokenRequestTimeout bounds the token request, inside the acquisition's
	// own time.
	tokenRequestTimeout = 10 * time.Second
	// maxTokenResponse bounds the token endpoint's answer.
	maxTokenResponse = 64 << 10
	// maxAccessToken bounds the access token taken from it.
	maxAccessToken = 16 << 10
	// maxExpiresIn is the longest lifetime a token is taken with; an answer
	// stating a longer one is refused as malformed.
	maxExpiresIn = 86400
	// maxFederatedToken bounds the federated token file.
	maxFederatedToken = 16 << 10
	// oneUseLifetime is how long a token whose answer stated no lifetime is
	// held, sealed, for the one acquisition it was obtained for.
	oneUseLifetime = 60 * time.Second
	// expiryMargin is how long before its stated expiry a sealed token is
	// no longer opened, so a request does not reach the source with a token
	// about to lapse.
	expiryMargin = 30 * time.Second
	// ps256SaltLength is PS256's salt: 32 bytes, SHA-256's length (RFC 7518
	// section 3.5), never the longest salt the key allows.
	ps256SaltLength = 32
	// maxSealed bounds a sealed token handed in.
	maxSealed = 64 << 10
	sealInfo  = "adapter-http sealed token 1"
)

var (
	// b64token is RFC 6750 section 2.1's form of a bearer token.
	b64token = regexp.MustCompile(`^[A-Za-z0-9\-._~+/]+=*$`)
	// scopeToken is RFC 6749 section 3.3's scope-token.
	scopeToken = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+$`)
	// base64urlText is unpadded base64url, the form of a JOSE thumbprint.
	base64urlText = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// decimalDigits is an expires_in answered as a string: its digits and
	// nothing else.
	decimalDigits = regexp.MustCompile(`^[0-9]+$`)
)

// holdTokenStep holds the step's configuration to its rules, before any
// credential is read: the endpoint https or loopback http, as the source's
// endpoint is held, and exactly one kind of assertion.
func holdTokenStep(t *TokenStep) (*url.URL, error) {
	if t.SealScope != "" && (!sealScopeForm(t.SealScope) || t.Endpoint == "" || t.ServiceAccount != "" || t.IdentityAudience != "") {
		return nil, errors.New("--token-seal-scope is a scope identifier, 1 to 128 bytes of UTF-8 with no control character, beside --token-endpoint and --client-id")
	}
	if t.IdentityAudience != "" {
		return nil, holdIdentityStep(t)
	}
	endpoint, err := endpointOf(t.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("--token-endpoint: %v", err)
	}
	if t.ServiceAccount == "" && (t.ClientID == "" || len(t.ClientID) > 256 || !visible(t.ClientID)) {
		return nil, errors.New("--client-id is 1 to 256 printable ASCII characters without spaces")
	}
	kinds := 0
	for _, given := range []bool{t.KeyMember != "", t.FederatedTokenFile != "", t.MetadataAudience != "", t.ServiceAccount != ""} {
		if given {
			kinds++
		}
	}
	switch {
	case kinds != 1 && t.ServiceAccount != "":
		return nil, errors.New("a token step takes exactly one of --assertion-key, --federated-token-file, --federated-token-metadata-audience and --signed-by-service-account")
	case kinds != 1:
		return nil, errors.New("a token step takes exactly one of --assertion-key, --federated-token-file and --federated-token-metadata-audience")
	case t.ServiceAccount == "" && t.Subject != "":
		return nil, errors.New("--token-subject is the subject of an assertion the credentials API signs, beside --signed-by-service-account")
	case t.MetadataAudience != "" && !audienceForm.MatchString(t.MetadataAudience):
		return nil, errors.New("--federated-token-metadata-audience is 1 to 256 ASCII letters, digits and the characters . _ ~ : / @ -")
	case t.FederatedTokenFile == "" && t.FederatedTokenDir != "":
		return nil, errors.New("--federated-token-dir is the directory of --federated-token-file, and only beside it")
	case t.FederatedTokenFile != "" && (!filepath.IsAbs(t.FederatedTokenFile) || filepath.Clean(t.FederatedTokenFile) != t.FederatedTokenFile):
		return nil, errors.New("--federated-token-file is an absolute path, written clean")
	case t.FederatedTokenDir != "" && (!filepath.IsAbs(t.FederatedTokenDir) || filepath.Clean(t.FederatedTokenDir) != t.FederatedTokenDir):
		return nil, errors.New("--federated-token-dir is an absolute path, written clean")
	case t.KeyMember == "" && (t.X5T != "" || t.X5TS256 != ""):
		return nil, errors.New("a certificate thumbprint is for an assertion this adapter signs, with --assertion-key")
	case t.X5T != "" && t.X5TS256 != "":
		return nil, errors.New("one of --assertion-x5t and --assertion-x5t-s256, not both")
	case t.X5T != "" && !thumbprintOf(t.X5T, sha1Size):
		return nil, errors.New("--assertion-x5t is the base64url, unpadded, of a 20-byte SHA-1 thumbprint")
	case t.X5TS256 != "" && !thumbprintOf(t.X5TS256, sha256.Size):
		return nil, errors.New("--assertion-x5t-s256 is the base64url, unpadded, of a 32-byte SHA-256 thumbprint")
	case t.KeyMember == "" && t.Algorithm != "":
		return nil, errors.New("--assertion-alg is the algorithm of an assertion this adapter signs, with --assertion-key")
	case t.Algorithm != "" && t.Algorithm != "RS256" && t.Algorithm != "PS256":
		return nil, errors.New("--assertion-alg is RS256 or PS256")
	case t.ScopeRule != "" && t.ServiceAccount == "":
		return nil, errors.New("--token-scope-rule is for a step signed by the credentials API, beside --signed-by-service-account")
	case t.ServiceAccount != "":
		if err := holdDelegated(t); err != nil {
			return nil, err
		}
	}
	if t.KeyMember != "" && !visible(t.KeyMember) {
		return nil, errors.New("--assertion-key names a credentials member in printable ASCII without spaces")
	}
	if t.Scope != "" {
		for _, token := range strings.Split(t.Scope, " ") {
			if !scopeToken.MatchString(token) {
				return nil, errors.New("--token-scope is scope tokens separated by single spaces (RFC 6749 section 3.3)")
			}
		}
	}
	return endpoint, nil
}

const sha1Size = 20

func thumbprintOf(s string, size int) bool {
	if !base64urlText.MatchString(s) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) == size
}

func visible(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return s != ""
}

// tokenSigner is the step's credential, read: the key and the algorithm
// its type gives, or the federated token, or the audience an identity token
// is asked of the metadata server for when a token is requested; and the
// material the seal's key is derived from.
type tokenSigner struct {
	key       crypto.Signer
	alg       string
	federated string
	metadata  string
	// delegated is a step whose assertion the credentials API signs
	// (delegated.go).
	delegated bool
	// identity is an identity token step's audience (identity.go): the
	// token asked for it is the bearer, and no token request is made.
	identity string
	material []byte
}

// readTokenCredential reads the step's credential: the PKCS#8 key under
// the credentials member, an RSA key of at least 2048 bits (RS256, or PS256
// when the step asks for it) or a P-256 key (ES256, and only when the step
// asks for no algorithm); or the federated token, the file's content without
// the white space around it, of at most 16 KiB of printable ASCII. A
// credential that is not there, or is not one of these, is
// TokenNoCredential, and the refusal quotes nothing of it. A metadata step
// reads no token here -- it is asked for when one is requested -- and its
// seal's material is the credentials member sealKey, of at least 32 bytes.
func readTokenCredential(t *TokenStep, members map[string]string) (*tokenSigner, error) {
	if t.IdentityAudience != "" {
		return identityCredential(t, members)
	}
	if t.ServiceAccount != "" {
		// No key is read: the credentials API signs. The seal's material is
		// sealKey, as a metadata step's is.
		key, ok := members[sealKeyMember]
		if !ok || len(key) < minSealKey {
			return nil, tokenFailure(TokenNoCredential, "the credentials file of a credentials API token step holds sealKey, a string of at least %d bytes the sealed token's key is derived from", minSealKey)
		}
		return &tokenSigner{delegated: true, material: []byte(key)}, nil
	}
	if t.MetadataAudience != "" {
		key, ok := members[sealKeyMember]
		if !ok || len(key) < minSealKey {
			return nil, tokenFailure(TokenNoCredential, "the credentials file of a metadata token step holds sealKey, a string of at least %d bytes the sealed token's key is derived from", minSealKey)
		}
		return &tokenSigner{metadata: t.MetadataAudience, material: []byte(key)}, nil
	}
	if t.FederatedTokenFile != "" {
		file, err := openFederatedToken(t)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, maxFederatedToken+1))
		if err != nil {
			return nil, tokenFailure(TokenNoCredential, "the token step's federated token file could not be read")
		}
		if len(raw) > maxFederatedToken {
			return nil, tokenFailure(TokenNoCredential, "the token step's federated token file exceeds 16 KiB")
		}
		text := strings.TrimSpace(string(raw))
		if text == "" || !visible(text) {
			return nil, tokenFailure(TokenNoCredential, "the token step's federated token file holds no token")
		}
		return &tokenSigner{federated: text, material: []byte(text)}, nil
	}
	value, ok := members[t.KeyMember]
	if !ok || value == "" {
		return nil, tokenFailure(TokenNoCredential, "the credentials file does not carry the token step's key")
	}
	block, rest := pem.Decode([]byte(value))
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, tokenFailure(TokenNoCredential, "the token step's key is not one PEM block of type PRIVATE KEY (PKCS #8)")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, tokenFailure(TokenNoCredential, "the token step's key is not a PKCS #8 private key")
	}
	signer := &tokenSigner{material: []byte(value)}
	switch key := parsed.(type) {
	case *rsa.PrivateKey:
		if key.N.BitLen() < 2048 {
			return nil, tokenFailure(TokenNoCredential, "the token step's RSA key is shorter than 2048 bits")
		}
		signer.key, signer.alg = key, "RS256"
		if t.Algorithm == "PS256" {
			signer.alg = "PS256"
		}
	case *ecdsa.PrivateKey:
		if key.Curve != elliptic.P256() {
			if t.Algorithm != "" {
				return nil, tokenFailure(TokenNoCredential, "the token step's EC key is not on P-256; --assertion-alg=%s is for an RSA key", t.Algorithm)
			}
			return nil, tokenFailure(TokenNoCredential, "the token step's EC key is not on P-256")
		}
		if t.Algorithm != "" {
			// holdTokenStep let through RS256 and PS256 alone, neither of
			// which an EC key signs; the sentence names the one asked.
			return nil, tokenFailure(TokenNoCredential, "the token step's key is EC P-256, which signs ES256; --assertion-alg=%s is for an RSA key", t.Algorithm)
		}
		signer.key, signer.alg = key, "ES256"
	default:
		if t.Algorithm != "" {
			return nil, tokenFailure(TokenNoCredential, "the token step's key is neither RSA nor EC P-256; --assertion-alg=%s is for an RSA key", t.Algorithm)
		}
		return nil, tokenFailure(TokenNoCredential, "the token step's key is neither RSA nor EC P-256")
	}
	return signer, nil
}

// assertion is the client assertion: the federated token as read, or a
// JWT this adapter signs -- iss and sub the client identifier, aud the
// token endpoint as configured, a fresh jti, and iat, nbf and exp five
// minutes apart; its header names the algorithm the key's type gives, or
// PS256 when the step asks for it beside an RSA key, typ JWT, and the
// configured thumbprint.
func (s *tokenSigner) assertion(t *TokenStep, now time.Time) (string, error) {
	if s.federated != "" {
		return s.federated, nil
	}
	header := struct {
		Alg     string `json:"alg"`
		Typ     string `json:"typ"`
		X5T     string `json:"x5t,omitempty"`
		X5TS256 string `json:"x5t#S256,omitempty"`
	}{Alg: s.alg, Typ: "JWT", X5T: t.X5T, X5TS256: t.X5TS256}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	claims := struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Jti string `json:"jti"`
		Iat int64  `json:"iat"`
		Nbf int64  `json:"nbf"`
		Exp int64  `json:"exp"`
	}{Iss: t.ClientID, Sub: t.ClientID, Aud: t.Endpoint, Jti: hex.EncodeToString(jti), Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(assertionLifetime).Unix()}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	digest := sha256.Sum256([]byte(input))
	var signature []byte
	switch key := s.key.(type) {
	case *rsa.PrivateKey:
		if s.alg == "PS256" {
			// RSASSA-PSS (RFC 8017 section 8.1), SHA-256 and MGF1 SHA-256,
			// a salt of 32 bytes (RFC 7518 section 3.5).
			if signature, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: ps256SaltLength, Hash: crypto.SHA256}); err != nil {
				return "", err
			}
			break
		}
		if signature, err = rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:]); err != nil {
			return "", err
		}
	case *ecdsa.PrivateKey:
		// JWS (RFC 7518 section 3.4): r and s, each 32 bytes big-endian.
		r, sv, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			return "", err
		}
		signature = make([]byte, 64)
		r.FillBytes(signature[:32])
		sv.FillBytes(signature[32:])
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// obtainedToken is an access token the endpoint answered with, and the
// lifetime it stated in seconds, or 0 when it stated none.
type obtainedToken struct {
	value     string
	expiresIn int
}

// tokenClient is the client a token request, and a credentials API call, is
// made with: TLS 1.2 or later to the system's roots, no redirect followed --
// a redirect would carry the assertion elsewhere -- and the request bounded
// in time. It goes through the proxy HTTPS_PROXY names, when the
// environment sets one; TLS is still to the request's own host.
func tokenClient() *http.Client {
	return &http.Client{
		Timeout: tokenRequestTimeout,
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: maxHeaderBytes,
			TLSHandshakeTimeout:    tokenRequestTimeout,
			DisableCompression:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}
}

// requestToken sends the one token request and reads the answer strictly:
// status 200, at most 64 KiB, JSON, no member named twice; access_token a
// string of RFC 6750's token form of at most 16 KiB; token_type Bearer, in
// any case; expires_in, when present, an integer from 1 to 86400, or a
// string of its decimal digits. Any other answer is TokenRefused, and the refusal names the status at most,
// never the body.
func requestToken(ctx context.Context, client *http.Client, t *TokenStep, assertion string, observation *Observation) (obtainedToken, error) {
	form := url.Values{}
	if t.ServiceAccount != "" {
		// RFC 7523, section 2.1: the assertion is the grant; its scope and
		// subject are in its claims, and no client is authenticated.
		form.Set("grant_type", jwtBearerGrant)
		form.Set("assertion", assertion)
	} else {
		form.Set("grant_type", "client_credentials")
		form.Set("client_id", t.ClientID)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
		if t.Scope != "" {
			form.Set("scope", t.Scope)
		}
	}
	body := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Endpoint, strings.NewReader(body))
	if err != nil {
		return obtainedToken{}, tokenFailure(TokenRefused, "the token request could not be formed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "judgment-pack-adapter-http/"+Version)
	resp, err := client.Do(req)
	observation.observe(resp, err)
	if err != nil {
		if errors.Is(err, errRedirect) {
			return obtainedToken{}, tokenFailure(TokenRefused, "the token endpoint answered with a redirect, which is not followed")
		}
		return obtainedToken{}, tokenFailure(TokenRefused, "the token endpoint could not be reached in time")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponse+1))
	observation.observe(resp, err)
	if err != nil {
		return obtainedToken{}, tokenFailure(TokenRefused, "the token endpoint's answer could not be read whole")
	}
	if throttles(resp.StatusCode) {
		// Said by its own kind, as an answer of the source's endpoint is,
		// with the same diagnostic: no token was obtained.
		return obtainedToken{}, throttled(resp.StatusCode, resp.Header.Values("Retry-After"), time.Now(), fmt.Sprintf("the token endpoint refused the token request (%d)", resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK {
		return obtainedToken{}, tokenFailure(TokenRefused, "the token endpoint refused the token request (%d)", resp.StatusCode)
	}
	if len(raw) > maxTokenResponse {
		return obtainedToken{}, tokenFailure(TokenRefused, "the token endpoint's answer exceeds 64 KiB")
	}
	if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mediaType != "application/json" {
		return obtainedToken{}, tokenFailure(TokenRefused, "the token endpoint's answer is not application/json")
	}
	return parseTokenAnswer(raw)
}

// parseTokenAnswer reads a token endpoint's 200 answer as requestToken
// states.
func parseTokenAnswer(raw []byte) (obtainedToken, error) {
	malformed := tokenFailure(TokenRefused, "the token endpoint answered with no token this adapter takes")
	if _, err := canon.Canonicalize(raw, canon.CarryNumbersAsText); err != nil {
		return obtainedToken{}, malformed
	}
	members, err := exactMembers(raw)
	if err != nil {
		return obtainedToken{}, malformed
	}
	var out obtainedToken
	var tokenType string
	if json.Unmarshal(members["access_token"], &out.value) != nil || !strings.HasPrefix(string(bytes.TrimSpace(members["access_token"])), `"`) {
		return obtainedToken{}, malformed
	}
	if out.value == "" || len(out.value) > maxAccessToken || !b64token.MatchString(out.value) {
		return obtainedToken{}, malformed
	}
	if json.Unmarshal(members["token_type"], &tokenType) != nil || !strings.EqualFold(tokenType, "Bearer") {
		return obtainedToken{}, malformed
	}
	if expires, present := members["expires_in"]; present {
		text := string(bytes.TrimSpace(expires))
		// Some token endpoints answer the lifetime as a string of its
		// decimal digits; that is taken as the number, under the same
		// bounds, and nothing else spelled as a string is.
		if digits, ok := strings.CutPrefix(text, `"`); ok {
			if text, ok = strings.CutSuffix(digits, `"`); !ok || !decimalDigits.MatchString(text) {
				return obtainedToken{}, malformed
			}
		}
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > maxExpiresIn {
			return obtainedToken{}, malformed
		}
		out.expiresIn = n
	}
	return out, nil
}

// sealed is what a sealed token holds: the token, and the time after which
// it is not opened.
type sealed struct {
	Token    string `json:"token"`
	NotAfter int64  `json:"notAfter"`
}

// federatedOrNone is the directory a federated token is held under, ""
// for a step that signs its own assertion.
func federatedOrNone(t *TokenStep) string {
	if t.FederatedTokenFile == "" {
		return ""
	}
	return federatedDir(t)
}

// sealAAD binds a sealed token to the configuration it was obtained under:
// the source's endpoint, the token endpoint, the client, the kind of
// assertion and the scope asked for, and a metadata step's audience. A
// token sealed for one is not opened under another, whatever hands it in.
// A step of the key or the file form is bound as it was before the
// metadata form existed, and one with no algorithm asked as it was before
// --assertion-alg existed.
func sealAAD(cfg Config) []byte {
	t := cfg.Token
	words := []string{sealInfo, cfg.Endpoint, t.Endpoint, t.ClientID, t.KeyMember, t.FederatedTokenFile, federatedOrNone(t), t.X5T, t.X5TS256, t.Scope}
	if t.MetadataAudience != "" {
		words = append(words, "metadata", t.MetadataAudience)
	}
	if t.ServiceAccount != "" {
		words = append(words, "credentials-api", t.ServiceAccount, t.Subject)
	}
	if t.Algorithm != "" {
		words = append(words, "assertion-alg", t.Algorithm)
	}
	if t.IdentityAudience != "" {
		words = append(words, "identity-token", t.IdentityAudience)
	}
	out, _ := json.Marshal(words)
	return out
}

// sealCipher is AES-256-GCM under a key derived by HKDF-SHA256 from the
// step's credential, the key's PEM text, the federated token, or a metadata
// step's sealKey: only the
// adapter's own user, which reads that credential, derives it. A
// credential that changes -- a federated token renewed, a key replaced --
// derives another key, and what was sealed before is no longer opened.
func sealCipher(material []byte, scope string) (cipher.AEAD, error) {
	key, err := sealKey(material, scope)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealToken(cfg Config, material []byte, token string, notAfter time.Time) (string, error) {
	aead, err := sealCipher(material, sealScopeOf(cfg))
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(sealed{Token: token, NotAfter: notAfter.Unix()})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, sealAAD(cfg))), nil
}

// openToken opens a sealed token under this configuration and credential,
// or refuses it as TokenSealUnusable: not sealed under them, past its time,
// or not a token.
func openToken(cfg Config, material []byte, text string, now time.Time) (string, error) {
	unusable := tokenFailure(TokenSealUnusable, "the sealed token handed in is not one this configuration and credential open, or is past its time")
	if len(text) > maxSealed {
		return "", unusable
	}
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return "", unusable
	}
	aead, err := sealCipher(material, sealScopeOf(cfg))
	if err != nil || len(raw) < aead.NonceSize() {
		return "", unusable
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], sealAAD(cfg))
	if err != nil {
		return "", unusable
	}
	var s sealed
	if json.Unmarshal(plain, &s) != nil || !now.Before(time.Unix(s.NotAfter, 0)) || s.Token == "" || !b64token.MatchString(s.Token) {
		return "", unusable
	}
	return s.Token, nil
}

// tokenFor is the access token an acquisition or a check sends: the sealed
// one handed in, opened, or else one obtained now for this one use. secrets
// gains the assertion and the token for every diagnostic after.
func tokenFor(ctx context.Context, cfg Config, signer *tokenSigner, secrets *[]string) (string, error) {
	if signer.federated != "" {
		*secrets = append(*secrets, signer.federated)
	}
	if cfg.SealedToken != "" {
		token, err := openToken(cfg, signer.material, cfg.SealedToken, time.Now())
		if err != nil {
			return "", err
		}
		*secrets = append(*secrets, token)
		return token, nil
	}
	obtained, err := obtain(ctx, cfg, signer, secrets)
	if err != nil {
		return "", err
	}
	return obtained.value, nil
}

// obtain makes the assertion -- for a metadata step, asks the metadata
// server for it -- and the token request.
func obtain(ctx context.Context, cfg Config, signer *tokenSigner, secrets *[]string) (obtainedToken, error) {
	if signer.identity != "" {
		obtained, err := identityObtained(ctx, signer.identity, time.Now(), cfg.Observation)
		if err != nil {
			return obtainedToken{}, err
		}
		*secrets = append(*secrets, obtained.value)
		return obtained, nil
	}
	var assertion string
	var err error
	if signer.delegated {
		if assertion, err = delegatedAssertion(ctx, cfg.Token, secrets, cfg.Observation); err != nil {
			return obtainedToken{}, err
		}
	} else if signer.metadata != "" {
		if assertion, err = metadataIdentityToken(ctx, signer.metadata, time.Now(), cfg.Observation); err != nil {
			return obtainedToken{}, err
		}
	} else if assertion, err = signer.assertion(cfg.Token, time.Now()); err != nil {
		return obtainedToken{}, tokenFailure(TokenNoCredential, "the token step's assertion could not be signed")
	}
	*secrets = append(*secrets, assertion)
	obtained, err := requestToken(ctx, tokenClient(), cfg.Token, assertion, cfg.Observation)
	if err != nil {
		return obtainedToken{}, err
	}
	*secrets = append(*secrets, obtained.value)
	return obtained, nil
}

// ObtainSealed is the token step alone, for a caller that holds the token
// between acquisitions without being able to read it: it obtains a token
// and answers it sealed (sealToken), with the lifetime the endpoint
// stated, or null when it stated none; such a token is sealed for one
// acquisition, a minute.
func ObtainSealed(ctx context.Context, cfg Config) ([]byte, error) {
	if cfg.Token == nil {
		return nil, errors.New("--token-only is for a token step")
	}
	p, err := prepare(cfg)
	if err != nil {
		return nil, err
	}
	finish := func(err error) ([]byte, error) { return nil, p.redacted(err) }
	obtained, err := obtain(ctx, cfg, p.signer, &p.secrets)
	if err != nil {
		return finish(err)
	}
	now := time.Now()
	notAfter := now.Add(oneUseLifetime)
	var expiresIn *int
	if obtained.expiresIn > 0 {
		// Opened until the margin before the stated expiry, or, for a
		// lifetime too short to keep a margin, until the expiry itself.
		lifetime := time.Duration(obtained.expiresIn) * time.Second
		if lifetime > 2*expiryMargin {
			lifetime -= expiryMargin
		}
		notAfter = now.Add(lifetime)
		expiresIn = &obtained.expiresIn
	}
	text, err := sealToken(cfg, p.signer.material, obtained.value, notAfter)
	if err != nil {
		return finish(err)
	}
	return canon.EncodeJSON(struct {
		Sealed    string `json:"sealed"`
		ExpiresIn *int   `json:"expiresIn"`
	}{Sealed: text, ExpiresIn: expiresIn})
}

// scopeSealSalt is the HKDF salt of a scope's seal key (gateway ADR-0077 §4).
const scopeSealSalt = "adapter-http sealed token scope 1"

// sealKey is the sealed token's AES-256 key: HKDF-SHA256 of material, with
// no salt and the info sealInfo, as since the token step; and, for a step
// run for one scope of a platform with scopes, HKDF-SHA256 of that key once
// more, with the salt scopeSealSalt and the info the scope identifier's
// bytes. The platform's one credential or sealKey derives every scope's key,
// and no scope's key derives another's.
func sealKey(material []byte, scope string) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, material, nil, sealInfo, 32)
	if err != nil || scope == "" {
		return key, err
	}
	return hkdf.Key(sha256.New, key, []byte(scopeSealSalt), scope, 32)
}

// sealScopeOf is the scope a configuration's sealed token is keyed for, ""
// for none.
func sealScopeOf(cfg Config) string {
	if cfg.Token == nil {
		return ""
	}
	return cfg.Token.SealScope
}

// sealScopeForm is --token-seal-scope's form: 1 to 128 bytes of UTF-8 with
// no control character. The gateway holds the identifier to its full form
// before it names one.
func sealScopeForm(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r == 0xfffd || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}
