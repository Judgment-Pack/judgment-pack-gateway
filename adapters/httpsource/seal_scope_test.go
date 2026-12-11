package httpsource

import (
	"encoding/hex"
	"testing"
	"time"
)

// A sealed token's key for one scope of a platform with scopes (gateway
// ADR-0077 §4) is HKDF-SHA256 of the key the step derives as before, with
// the salt "adapter-http sealed token scope 1" and the scope identifier as
// the info. The vectors were computed by hand with an HKDF written from RFC
// 5869 over HMAC-SHA256, not by this package.
func TestSealKeyIsDerivedPerScope(t *testing.T) {
	material := []byte("0123456789abcdef0123456789abcdef")
	for _, v := range []struct{ scope, key string }{
		{"", "a5b1158f3795e47ec0a5dd51e83c00c50a73ab1be52e9f65c39d128c27de1ad7"},
		{"tenant-a", "6c26367843fac88c9143398ffd9dded361da228763d3c75b81fe155e5314f188"},
		{"tenant-b", "9a00e2d1ed024e77c4a9c66ddd0aa3157a792848030e90c8e80da085fadb52cf"},
	} {
		key, err := sealKey(material, v.scope)
		if err != nil || hex.EncodeToString(key) != v.key {
			t.Fatalf("scope %q: %x, %v; want %s", v.scope, key, err, v.key)
		}
	}
}

// A token sealed for one scope opens under that scope alone: not under
// another, and not under the step's key of no scope.
func TestATokenSealedForAScopeOpensForItAlone(t *testing.T) {
	material := []byte("0123456789abcdef0123456789abcdef")
	cfgOf := func(scope string) Config {
		return Config{Endpoint: "https://records.example.test", Token: &TokenStep{Endpoint: "https://login.example.test/00000000-0000-0000-0000-000000000001/token", ClientID: "client-7", SealScope: scope}}
	}
	now := time.Now()
	sealed, err := sealToken(cfgOf("tenant-a"), material, "access-token", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := openToken(cfgOf("tenant-a"), material, sealed, now); err != nil || got != "access-token" {
		t.Fatalf("its own scope: %q, %v", got, err)
	}
	for _, other := range []string{"tenant-b", ""} {
		if _, err := openToken(cfgOf(other), material, sealed, now); err == nil {
			t.Fatalf("a token sealed for tenant-a opened under %q", other)
		}
	}
}

// --token-seal-scope is a scope identifier beside a token endpoint.
func TestSealScopeIsHeldToItsForm(t *testing.T) {
	for _, step := range []TokenStep{
		{Endpoint: "https://login.example.test/token", ClientID: "client-7", KeyMember: "KEY", SealScope: "tenant\na"},
		{Endpoint: "https://login.example.test/token", ClientID: "client-7", KeyMember: "KEY", SealScope: string(make([]byte, 129))},
		{IdentityAudience: "https://records.example.test", SealScope: "tenant-a"},
	} {
		if _, err := holdTokenStep(&step); err == nil {
			t.Fatalf("held: %+v", step)
		}
	}
}
