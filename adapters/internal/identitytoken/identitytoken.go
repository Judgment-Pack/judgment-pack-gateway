// Package identitytoken asks the platform's metadata server for an identity
// token of one audience, and seals one for a holder that may not read it.
// adapter-http asks it for the client assertion of a metadata token step
// (gateway #502, docs/adr/0043-a-federated-token-from-the-platforms-metadata-server.md),
// and adapter-http and adapter-mcp for the upstream bearer of an identity
// token step (gateway #645,
// docs/adr/0067-an-upstream-bearer-is-an-identity-token-from-the-metadata-server.md).
// The request goes through the one metadata client the adapters share
// (adapters/internal/metadataclient): no proxy, a connection dialed to the
// pinned address alone, no redirect followed, the answer's header bounded.
// The base address is the caller's: each caller's package holds it in a
// variable only that package's tests point at a stand-in.
package identitytoken

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"adapters/internal/metadataclient"
)

const (
	// Path is the identity token's path on the metadata server, of the
	// compute's default service account.
	Path = "/computeMetadata/v1/instance/service-accounts/default/identity"
	// Timeout bounds the metadata request, inside the run's own time.
	Timeout = 5 * time.Second
	// MaxToken bounds the answer's body: an identity token is a few KiB.
	MaxToken = 16 << 10
	// Margin is how long before its exp a token is no longer taken: one
	// that lapses sooner is refused, so nothing presents a token about to
	// lapse on the way.
	Margin = 60 * time.Second
	// MaxLifetime is the longest a token is held for, whatever its exp
	// says: exp is read, not verified, and a token claiming a longer life
	// is held no longer than the metadata server issues one for.
	MaxLifetime = time.Hour
	// maxSealed bounds a sealed token handed in.
	maxSealed = 64 << 10
	sealInfo  = "identity token seal 1"
)

var (
	// AudienceForm is the audience's closed form: 1 to 256 ASCII letters,
	// digits and . _ ~ : / @ -, so it can add no query member and names no
	// host of its own; it is percent-encoded besides.
	AudienceForm = regexp.MustCompile(`^[A-Za-z0-9._~:/@-]{1,256}$`)
	// CompactJWS is a JWT in the compact serialization: three base64url
	// parts.
	CompactJWS = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

// Refused is a metadata request that produced no token: Why is a fixed
// clause, quoting nothing of the answer, that completes "the metadata
// server ...".
type Refused struct{ Why string }

func (r *Refused) Error() string { return "the metadata server " + r.Why }

// Throttled is an answer of 429 or 503 that carries the flavor header: the
// metadata server's own throttling, which the caller answers by its kind.
type Throttled struct {
	Status     int
	RetryAfter []string
}

func (t *Throttled) Error() string {
	return fmt.Sprintf("the metadata server refused the identity token request (%d)", t.Status)
}

// client is the client the identity token is asked with: the shared
// metadata client, unchanged.
func client(base string) (*http.Client, error) {
	return metadataclient.New(base, Timeout)
}

// Fetch asks the metadata server at base for an identity token of the
// audience and reads the answer strictly: Metadata-Flavor: Google, exactly
// once, before anything else is read of it; status 200, or 429 or 503,
// which are Throttled; at most MaxToken bytes, a compact JWS whose
// payload's aud is the audience asked, as a string, and whose exp is an
// integer more than Margin after now. The claims are read, not verified:
// the party the token is presented to verifies it. Any other answer, and
// none, is a Refused.
func Fetch(ctx context.Context, base, audience string, now time.Time) (token string, exp int64, err error) {
	return FetchObserved(ctx, base, audience, now, nil)
}

// FetchObserved is Fetch with an optional exchange observer. Report only
// status and deadline information, never headers, body or request data.
func FetchObserved(ctx context.Context, base, audience string, now time.Time, observe func(int, bool)) (token string, exp int64, err error) {
	refuse := func(why string) (string, int64, error) { return "", 0, &Refused{Why: why} }
	if !AudienceForm.MatchString(audience) {
		return refuse("was not asked, the audience being out of form")
	}
	c, err := client(base)
	if err != nil {
		return refuse("could not be asked")
	}
	query := url.Values{"audience": {audience}, "format": {"full"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+Path+"?"+query.Encode(), nil)
	if err != nil {
		return refuse("could not be asked")
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := c.Do(req)
	if observe != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		observe(status, errors.Is(err, context.DeadlineExceeded))
	}
	if err != nil {
		if errors.Is(err, metadataclient.ErrRedirect) {
			return refuse("answered with a redirect, which is not followed")
		}
		return refuse("could not be reached in time")
	}
	defer resp.Body.Close()
	if !metadataclient.Flavored(resp.Header) {
		return refuse("answered without Metadata-Flavor: Google")
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		return "", 0, &Throttled{Status: resp.StatusCode, RetryAfter: resp.Header.Values("Retry-After")}
	}
	if resp.StatusCode != http.StatusOK {
		return refuse(fmt.Sprintf("refused the identity token request (%d)", resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxToken+1))
	if observe != nil && err != nil {
		observe(resp.StatusCode, errors.Is(err, context.DeadlineExceeded))
	}
	if err != nil {
		return refuse("answered with an identity token that could not be read whole")
	}
	if len(raw) > MaxToken {
		return refuse("answered with more than 16 KiB")
	}
	token = strings.TrimSpace(string(raw))
	aud, exp, ok := Claims(token)
	switch {
	case !ok:
		return refuse("answered with no identity token this adapter takes")
	case aud != audience:
		return refuse("answered with an identity token of another audience")
	case !now.Add(Margin).Before(time.Unix(exp, 0)):
		return refuse("answered with an identity token that lapses within 60 seconds")
	}
	return token, exp, nil
}

// Claims reads a compact JWS's payload for its aud, a string, and its exp,
// an integer; ok is false when the token is not of that form.
func Claims(token string) (aud string, exp int64, ok bool) {
	if !CompactJWS.MatchString(token) {
		return "", 0, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		return "", 0, false
	}
	var claims map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil || claims == nil {
		return "", 0, false
	}
	if text := bytes.TrimSpace(claims["aud"]); len(text) == 0 || text[0] != '"' || json.Unmarshal(text, &aud) != nil {
		return "", 0, false
	}
	exp, err = strconv.ParseInt(string(bytes.TrimSpace(claims["exp"])), 10, 64)
	if err != nil || exp <= 0 {
		return "", 0, false
	}
	return aud, exp, true
}

// Lifetime is how long a token Fetch answered is held for: until its exp,
// and never longer than MaxLifetime, since exp is read and not verified.
func Lifetime(exp int64, now time.Time) time.Duration {
	lifetime := time.Unix(exp, 0).Sub(now)
	if lifetime > MaxLifetime {
		lifetime = MaxLifetime
	}
	return lifetime
}

// aead is AES-256-GCM under a key derived by HKDF-SHA256 from material,
// which only the adapter's own user reads.
func aead(material []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, material, nil, sealInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type sealed struct {
	Token    string `json:"token"`
	NotAfter int64  `json:"notAfter"`
}

// Seal is token sealed under material, bound to binding (the configuration
// it was obtained under), opened until notAfter and not after.
func Seal(material, binding []byte, token string, notAfter time.Time) (string, error) {
	a, err := aead(material)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(sealed{Token: token, NotAfter: notAfter.Unix()})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(a.Seal(nonce, nonce, plain, binding)), nil
}

// Open is the token Seal sealed under material and binding, while now is
// before its time; ok is false for anything else: another key, another
// binding, past its time, or not a compact JWS.
func Open(material, binding []byte, text string, now time.Time) (token string, ok bool) {
	if len(text) > maxSealed {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return "", false
	}
	a, err := aead(material)
	if err != nil || len(raw) < a.NonceSize() {
		return "", false
	}
	plain, err := a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], binding)
	if err != nil {
		return "", false
	}
	var s sealed
	if json.Unmarshal(plain, &s) != nil || !now.Before(time.Unix(s.NotAfter, 0)) || !CompactJWS.MatchString(s.Token) {
		return "", false
	}
	return s.Token, true
}
