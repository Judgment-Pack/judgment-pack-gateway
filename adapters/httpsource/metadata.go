package httpsource

// A federated token asked of the platform's metadata server (gateway #502,
// docs/adr/0043-a-federated-token-from-the-platforms-metadata-server.md):
// in place of a file, the identity token the token step presents as its
// client assertion is asked of the metadata server of the compute the
// adapter runs on, for the one audience the configuration names. The
// address is built in, as an IP literal: no configuration member, flag or
// environment variable names it, no resolver is asked where it is, no
// proxy carries the request, and the connection is dialed to it alone. The
// token is held in this process's memory for the one token request that
// presents it, and nothing writes it.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"adapters/internal/identitytoken"
	"adapters/internal/metadataclient"
)

// metadataBase is the metadata server: the platform's fixed link-local
// address, written as an IP literal so that no resolver is asked where it
// is. A test of this package points it at a stand-in; nothing a
// configuration, a flag or the environment holds changes it.
var metadataBase = metadataclient.Address

const (
	// metadataTimeout bounds the metadata request, inside the
	// acquisition's own time.
	metadataTimeout = 5 * time.Second
	// sealKeyMember is the credentials member a metadata token step's
	// sealed token is sealed under, at least minSealKey bytes: the
	// identity token changes at the metadata server's will, and an
	// acquisition handed a sealed token asks it nothing.
	sealKeyMember = "sealKey"
	minSealKey    = 32
	// identityMargin is how long before its exp an identity token is no
	// longer presented (identitytoken.Margin).
	identityMargin = identitytoken.Margin
	// metadataIdentityPath is the identity token's path on the metadata
	// server, of the compute's default service account.
	metadataIdentityPath = identitytoken.Path
)

var (
	// audienceForm is the audience's closed form: 1 to 256 ASCII letters,
	// digits and . _ ~ : / @ -, so it can add no query member and names no
	// host of its own; it is percent-encoded besides.
	audienceForm = identitytoken.AudienceForm
	// compactJWS is a JWT in the compact serialization: three base64url
	// parts.
	compactJWS = identitytoken.CompactJWS
)

// metadataClient is the client the identity token is asked with, the one
// the adapters share (adapters/internal/metadataclient): no proxy, a
// connection dialed to metadataBase's address and port alone, no redirect
// followed -- one would be an answer from somewhere else -- and the request
// bounded in time.
func metadataClient() (*http.Client, error) {
	return metadataclient.New(metadataBase, metadataTimeout)
}

// metadataIdentityToken asks the metadata server for an identity token of
// the audience (identitytoken.Fetch reads the answer strictly). Any answer
// but a token, and none, is TokenNoCredential -- no token request is sent
// -- by a fixed sentence that quotes nothing of it; a 429 or 503 carrying
// the flavor header is a throttled answer (throttle.go).
func metadataIdentityToken(ctx context.Context, audience string, now time.Time, observation *Observation) (string, error) {
	token, _, err := metadataIdentity(ctx, audience, now, observation)
	return token, err
}

// metadataIdentity is metadataIdentityToken with the token's exp, which an
// identity token step holds the token by (identity.go).
func metadataIdentity(ctx context.Context, audience string, now time.Time, observation *Observation) (string, int64, error) {
	token, exp, err := identitytoken.FetchObserved(ctx, metadataBase, audience, now, func(status int, timeout bool) {
		if observation != nil {
			*observation = Observation{Status: status, Timeout: timeout}
		}
	})
	var refused *identitytoken.Refused
	var limited *identitytoken.Throttled
	switch {
	case err == nil:
		return token, exp, nil
	case errors.As(err, &limited):
		// Said by its own kind, as the token endpoint's throttled answer
		// is: no token was obtained.
		return "", 0, throttled(limited.Status, limited.RetryAfter, now, fmt.Sprintf("the token step's metadata server refused the identity token request (%d)", limited.Status))
	case errors.As(err, &refused):
		return "", 0, tokenFailure(TokenNoCredential, "the token step's metadata server %s; no token was requested", refused.Why)
	default:
		return "", 0, tokenFailure(TokenNoCredential, "the token step's metadata server could not be asked; no token was requested")
	}
}

// identityClaims reads a compact JWS's payload for its aud, a string, and
// its exp, an integer; ok is false when the token is not of that form.
func identityClaims(token string) (aud string, exp int64, ok bool) {
	return identitytoken.Claims(token)
}
