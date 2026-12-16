package httpsource

// An identity token step (gateway #645,
// docs/adr/0067-an-upstream-bearer-is-an-identity-token-from-the-metadata-server.md):
// the bearer the source is sent is an identity token the platform's
// metadata server issues for the one audience the configuration names, at
// the address built in (metadata.go). No token endpoint is asked, and no
// credentials member is sent: the live credentials file holds sealKey
// alone, which the token is sealed under for the signer to hold between
// acquisitions as it holds an access token (ADR-0027, decision 5).

import (
	"context"
	"errors"
	"time"

	"adapters/internal/identitytoken"
)

// holdIdentityStep holds an identity token step to its rules: the audience
// in its form, and no other member of a token step beside it.
func holdIdentityStep(t *TokenStep) error {
	others := []string{t.Endpoint, t.ClientID, t.KeyMember, t.FederatedTokenFile, t.FederatedTokenDir, t.MetadataAudience, t.ServiceAccount, t.Subject, t.X5T, t.X5TS256, t.Algorithm, t.Scope}
	for _, other := range others {
		if other != "" {
			return errors.New("--identity-token-audience is the whole token step: no token endpoint, client, assertion or scope stands beside it")
		}
	}
	if !audienceForm.MatchString(t.IdentityAudience) {
		return errors.New("--identity-token-audience is 1 to 256 ASCII letters, digits and the characters . _ ~ : / @ -")
	}
	return nil
}

// identityCredential reads an identity token step's credentials file: it
// holds sealKey, of at least minSealKey bytes, and nothing else, so no
// member of it supplies a bearer beside the identity token.
func identityCredential(t *TokenStep, members map[string]string) (*tokenSigner, error) {
	key, ok := members[sealKeyMember]
	if !ok || len(key) < minSealKey || len(members) != 1 {
		return nil, tokenFailure(TokenNoCredential, "the credentials file of an identity token step holds sealKey alone, a string of at least %d bytes the sealed token's key is derived from: no member of it supplies a bearer", minSealKey)
	}
	return &tokenSigner{identity: t.IdentityAudience, material: []byte(key)}, nil
}

// identityObtained is the identity token the metadata server answers for
// the audience, as the token the step obtained: its lifetime is read from
// its exp, never longer than identitytoken.MaxLifetime, and more than a
// minute, since a token lapsing sooner is refused.
func identityObtained(ctx context.Context, audience string, now time.Time, observation *Observation) (obtainedToken, error) {
	token, exp, err := metadataIdentity(ctx, audience, now, observation)
	if err != nil {
		return obtainedToken{}, err
	}
	if len(token) > maxAccessToken || !b64token.MatchString(token) {
		return obtainedToken{}, tokenFailure(TokenNoCredential, "the token step's metadata server answered with no identity token this adapter takes; no token was requested")
	}
	return obtainedToken{value: token, expiresIn: int(identitytoken.Lifetime(exp, now) / time.Second)}, nil
}
