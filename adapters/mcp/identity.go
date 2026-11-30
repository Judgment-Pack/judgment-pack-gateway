package mcp

// An identity token step on a remote server (gateway #645,
// docs/adr/0067-an-upstream-bearer-is-an-identity-token-from-the-metadata-server.md):
// in place of a credentials member named by --bearer, the bearer is an
// identity token the platform's metadata server issues for the one
// audience --identity-token-audience names, at the address built in
// (adapters/internal/identitytoken). The credentials file holds sealKey
// alone: with --token-only the adapter answers the token sealed under it,
// for the gateway's signer to hold between calls without reading it, and
// a call is handed it back in SealedTokenVariable. A run handed none -- a
// check, a capture of descriptors -- asks the metadata server itself.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"adapters/internal/canon"
	"adapters/internal/identitytoken"
	"adapters/internal/metadataclient"
	"adapters/internal/redact"
)

// metadataBase is the metadata server: the platform's fixed link-local
// address. A test of this package points it at a stand-in; nothing a
// configuration, a flag or the environment holds changes it.
var metadataBase = metadataclient.Address

// SealedTokenVariable is the environment variable a sealed identity token
// is handed to a call in: the one adapter-http is handed its sealed token
// in, which the engine refuses a platform's environment to set.
const SealedTokenVariable = "ADAPTER_HTTP_SEALED_TOKEN"

// The exit statuses an identity token step's failure is reported by: the
// token step's statuses adapter-http reports, which the gateway reads.
const (
	IdentityNoCredential = 3
	// IdentityRejectedBySource is the server refusing the token with a 401:
	// adapter-http's "the source refused the access token" (exit 5), so the
	// signer drops the token it holds as it does for the http path.
	IdentityRejectedBySource = 5
	IdentitySealUnusable     = 6
)

const (
	sealKeyMember = "sealKey"
	minSealKey    = 32
	// sealMargin is how long before the token's lifetime ends a sealed
	// token is no longer opened, so a call does not reach the server with
	// a token about to lapse.
	sealMargin = 30 * time.Second
)

// IdentityFailure is an identity token step that produced, or could use,
// no token. Its text is a fixed sentence naming no token and no key.
type IdentityFailure struct {
	Status int
	text   string
}

func (f *IdentityFailure) Error() string { return f.text }

func identityFailure(status int, text string) error {
	return &IdentityFailure{Status: status, text: text}
}

// identityRefusal is why an identity token step's configuration is out of
// its rules, or nil: with --url alone, not beside --bearer, the audience
// in its form, and a credentials file for the seal's key.
func (cfg Config) identityRefusal() error {
	switch {
	case cfg.IdentityAudience == "":
		return nil
	case cfg.URL == "":
		return errors.New("--identity-token-audience is the bearer of a remote server given by --url")
	case cfg.Bearer != "":
		return errors.New("--identity-token-audience and --bearer each name the bearer; a binding sends one or the other, never both")
	case !identitytoken.AudienceForm.MatchString(cfg.IdentityAudience):
		return errors.New("--identity-token-audience is 1 to 256 ASCII letters, digits and the characters . _ ~ : / @ -")
	case cfg.Credentials == "":
		return errors.New("an identity token step's seal key is the credentials member sealKey, and no --credentials file is given")
	}
	return nil
}

// identityBinding binds a sealed token to the configuration it was
// obtained under: the server and the audience.
func identityBinding(cfg Config) []byte {
	out, _ := json.Marshal([]string{"adapter-mcp identity token 1", cfg.URL, cfg.IdentityAudience})
	return out
}

// sealMaterial reads the credentials file of an identity token step: a
// JSON object of exactly sealKey, a string of at least minSealKey bytes,
// so no member of it supplies a bearer beside the identity token.
func sealMaterial(cfg Config) ([]byte, []string, error) {
	refused := identityFailure(IdentityNoCredential, fmt.Sprintf("the credentials file of an identity token step holds sealKey alone, a string of at least %d bytes the sealed token's key is derived from: no member of it supplies a bearer", minSealKey))
	data, err := redact.ReadCredentials(cfg.Credentials)
	if err != nil {
		return nil, nil, refused
	}
	secrets := redact.SecretsOf(data)
	if _, err := canon.Canonicalize(data, canon.CarryNumbersAsText); err != nil {
		return nil, secrets, refused
	}
	members, err := exactMembers(data)
	if err != nil || len(members) != 1 {
		return nil, secrets, refused
	}
	raw, ok := members[sealKeyMember]
	var key string
	if !ok || len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '"' || json.Unmarshal(raw, &key) != nil || len(key) < minSealKey {
		return nil, secrets, refused
	}
	return []byte(key), secrets, nil
}

// fetchIdentity asks the metadata server for the audience's token; every
// failure, a throttled answer among them, is no credential, by a fixed
// sentence that quotes nothing of the answer.
func fetchIdentity(ctx context.Context, cfg Config, now time.Time) (string, time.Duration, error) {
	token, exp, err := identitytoken.Fetch(ctx, metadataBase, cfg.IdentityAudience, now)
	if err == nil && len(token) > maxBearer {
		err = &identitytoken.Refused{Why: "answered with an identity token longer than a bearer is sent"}
	}
	if err != nil {
		why := "could not be asked"
		var refused *identitytoken.Refused
		var limited *identitytoken.Throttled
		if errors.As(err, &refused) {
			why = refused.Why
		} else if errors.As(err, &limited) {
			why = fmt.Sprintf("refused the identity token request (%d)", limited.Status)
		}
		return "", 0, identityFailure(IdentityNoCredential, "the identity token step's metadata server "+why+"; nothing was sent to the server")
	}
	return token, identitytoken.Lifetime(exp, now), nil
}

// identityBearer is the bearer of an identity token step: the sealed token
// handed in, opened, or else one asked of the metadata server now. The
// secrets are the credentials file's values and the token, for redaction.
func identityBearer(ctx context.Context, cfg Config) (string, []string, error) {
	material, secrets, err := sealMaterial(cfg)
	if err != nil {
		return "", secrets, err
	}
	if cfg.SealedToken != "" {
		token, ok := identitytoken.Open(material, identityBinding(cfg), cfg.SealedToken, time.Now())
		if !ok {
			return "", secrets, identityFailure(IdentitySealUnusable, "the sealed token handed in is not one this configuration and credential open, or is past its time")
		}
		return token, append(secrets, token), nil
	}
	token, _, err := fetchIdentity(ctx, cfg, time.Now())
	if err != nil {
		return "", secrets, err
	}
	return token, append(secrets, token), nil
}

// remoteBearer is the bearer a remote server is sent: an identity token
// step's, or the credentials member --bearer names.
func remoteBearer(cfg Config) (string, []string, error) {
	if cfg.IdentityAudience != "" {
		ctx, cancel := context.WithTimeout(context.Background(), identitytoken.Timeout)
		defer cancel()
		return identityBearer(ctx, cfg)
	}
	return bearerOf(cfg)
}

// ObtainSealed is the identity token step alone (--token-only): it asks
// the metadata server for the audience's token and answers it sealed under
// the credentials file's sealKey, with its lifetime in seconds, read from
// its exp and never longer than identitytoken.MaxLifetime. Nothing is sent
// to the server.
func ObtainSealed(ctx context.Context, cfg Config) ([]byte, error) {
	if cfg.IdentityAudience == "" {
		return nil, errors.New("--token-only is for an identity token step")
	}
	if err := cfg.Refusal(); err != nil {
		return nil, err
	}
	material, _, err := sealMaterial(cfg)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	token, lifetime, err := fetchIdentity(ctx, cfg, now)
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(lifetime - sealMargin)
	text, err := identitytoken.Seal(material, identityBinding(cfg), token, notAfter)
	if err != nil {
		return nil, identityFailure(IdentityNoCredential, "the identity token could not be sealed")
	}
	expiresIn := int(lifetime / time.Second)
	return canon.EncodeJSON(struct {
		Sealed    string `json:"sealed"`
		ExpiresIn int    `json:"expiresIn"`
	}{Sealed: text, ExpiresIn: expiresIn})
}
