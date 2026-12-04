package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// storeSocketVariable holds the socket form's connection string in the
// tests of the store commands' --config (#671).
const storeSocketVariable = "GATEWAY_TEST_STORE_COMMAND_DSN"

// storeSocketConfig writes an engine configuration of the version whose
// PostgreSQL storage names connectorUser 4242 (from version 53), and
// returns its path.
func storeSocketConfig(t *testing.T, version string) string {
	t.Helper()
	return storeSocketConfigWith(t, version, ``)
}

// storeSocketConfigWith is storeSocketConfig with extra members, and its
// seed written, for the commands that read more of it before they connect.
func storeSocketConfigWith(t *testing.T, version, extra string) string {
	t.Helper()
	storage := `{"kind":"postgresql","connection":{"environment":"` + storeSocketVariable + `"}}`
	if versionAtLeast(version, storeSocketLoginVersion) {
		storage = `{"kind":"postgresql","connection":{"environment":"` + storeSocketVariable + `"},"connectorUser":4242}`
	}
	text := strings.Replace(storageConfig(t, storage, extra, ``), `"engineVersion":"24"`, `"engineVersion":"`+version+`"`, 1)
	if extra != "" {
		var seed struct{ Seed string }
		if err := jsonUnmarshalLoose(text, &seed); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(seed.Seed, testSeed, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	path := abs(t, t.TempDir(), "engine.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The connection a store command is given by its flags is held to the
// configuration --config names: its version admits the socket form, and
// its connectorUser and held-apart users make the socket's owner policy;
// without --config, the socket form is refused, saying what to give.
func TestAStoreCommandsConnectionIsHeldToItsConfiguration(t *testing.T) {
	socket := "postgresql://migrator@/store?host=/run/connector&sslmode=disable"
	read := func(flags map[string]string) (pgDSN, string, error) {
		t.Setenv(storeSocketVariable, socket)
		var stderr bytes.Buffer
		spec, code := storeConnectionSpec(flags, "store migrate", &stderr)
		if code != 0 {
			return pgDSN{}, stderr.String(), nil
		}
		d, err := storageConnection(spec)
		return d, stderr.String(), err
	}
	d, said, err := read(map[string]string{"--connection-env": storeSocketVariable, "--config": storeSocketConfig(t, "53")})
	if err != nil || said != "" || d.socket == nil || d.socket.connector != 4242 || d.socket.heldApart[frontendUID] == "" || d.socket.own[os.Geteuid()] == "" {
		t.Fatalf("version 53: %+v %q %v", d.socket, said, err)
	}
	if _, _, err := read(map[string]string{"--connection-env": storeSocketVariable}); err == nil ||
		!strings.Contains(err.Error(), "no engine configuration states a version; give --config") || strings.Contains(err.Error(), "/run/connector") {
		t.Fatalf("no --config: %v", err)
	}
	if _, _, err := read(map[string]string{"--connection-env": storeSocketVariable, "--config": storeSocketConfig(t, "52")}); err == nil ||
		!strings.Contains(err.Error(), "is a version-53 form; engineVersion 52 takes a host over TCP") {
		t.Fatalf("version 52: %v", err)
	}
	// a configuration that names no PostgreSQL store is refused, not read
	// as no version
	fileStore := abs(t, t.TempDir(), "engine.json")
	if err := os.WriteFile(fileStore, []byte(strings.Replace(storageConfig(t, ``, ``, ``), `"engineVersion":"24"`, `"engineVersion":"53"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, said, _ := read(map[string]string{"--connection-env": storeSocketVariable, "--config": fileStore}); !strings.Contains(said, "names no PostgreSQL storage") {
		t.Fatalf("a file store's configuration: %q", said)
	}
	// a command's own login over TCP with a password is admitted beside the
	// configuration's connectorUser, as it was before --config held it
	t.Setenv(storeSocketVariable, "postgresql://migrator:pw@127.0.0.1/store?sslmode=disable")
	var tcp bytes.Buffer
	byTCP, _ := storeConnectionSpec(map[string]string{"--connection-env": storeSocketVariable, "--config": storeSocketConfig(t, "53")}, "store migrate", &tcp)
	if d, err := storageConnection(byTCP); err != nil || d.socket != nil || d.host != "127.0.0.1" {
		t.Fatalf("a TCP login beside connectorUser: %v", err)
	}
	// a TCP login without a password stays refused, with --config too
	t.Setenv(storeSocketVariable, "postgresql://migrator@127.0.0.1/store?sslmode=disable")
	var stderr bytes.Buffer
	spec, _ := storeConnectionSpec(map[string]string{"--connection-env": storeSocketVariable, "--config": storeSocketConfig(t, "53")}, "store migrate", &stderr)
	if _, err := storageConnection(spec); err == nil {
		t.Fatal("a TCP login without a password was admitted")
	}
}

// Each store command that takes its connection by flags holds it to the
// configuration it is given: under a version-52 configuration the socket
// form is refused as a version-53 form, and under version 53 it is not,
// the command going on to the socket's owner check, which /run/connector,
// absent, fails.
func TestEachStoreCommandHoldsItsConnectionToItsConfiguration(t *testing.T) {
	connection := []string{"--connection-env", storeSocketVariable, "--owner", "gateway_owner", "--runtime", "gateway_runtime", "--timeout", "1"}
	commands := []struct {
		name string
		args func(config string) []string
	}{
		{"migrate", func(c string) []string { return append([]string{"migrate", "--config", c}, connection...) }},
		{"retain", func(c string) []string {
			return append([]string{"retain", "--config", c, "--acknowledgments", storeSocketAcks(t), "--by", "operator"}, connection...)
		}},
		{"remove-scope", func(c string) []string {
			return append([]string{"remove-scope", "--config", c, "--scope", "east", "--by", "operator"}, connection...)
		}},
		{"journal-reset", func(c string) []string {
			return append([]string{"journal-reset", "--config", c, "--unscoped", "--by", "operator"}, connection...)
		}},
		{"rotate-key", func(c string) []string { return append([]string{"rotate-key", "--config", c}, connection...) }},
		{"rotate", func(c string) []string { return append([]string{"rotate", "--config", c}, connection...) }},
	}
	retention := `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}`
	// rotate-key rotates to a key service's key version, which the stand-in
	// serves: no request leaves the test
	keyed := retention + `,"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + hex.EncodeToString(ksKey("one").Public().(ed25519.PublicKey)) + `"`
	for _, command := range commands {
		t.Run(command.name, func(t *testing.T) {
			extra := retention
			if command.name == "rotate-key" {
				standInKeyService(t)
				extra = keyed
			}
			for _, version := range []string{"52", "53"} {
				t.Setenv(storeSocketVariable, "postgresql://migrator@/store?host=/run/connector&sslmode=disable")
				var stdout, stderr bytes.Buffer
				code := cmdStore(command.args(storeSocketConfigWith(t, version, extra)), &stdout, &stderr)
				refusedAsVersion := strings.Contains(stderr.String(), "is a version-53 form")
				// under version 53 the command goes on to the socket's
				// checks at the connect: on Linux the owner check, which the
				// absent directory fails; elsewhere the refusal of the socket
				// form off Linux
				reachedSocket := strings.Contains(stderr.String(), "the socket's directory could not be read") ||
					strings.Contains(stderr.String(), "the socket form of the connection string is admitted on Linux alone")
				if code == 0 || refusedAsVersion != (version == "52") || reachedSocket != (version == "53") {
					t.Fatalf("version %s: %d %q", version, code, stderr.String())
				}
			}
		})
	}
}

// storeSocketAcks is an acknowledgments file of one line for store retain.
func storeSocketAcks(t *testing.T) string {
	t.Helper()
	return writeAcks(t, ackLineMembers(retentionAckKey, "s-a", strings.Repeat("ab", 64), 1, "2026-12-01T00:00:00Z", "", ""))
}

// jsonUnmarshalLoose reads text's members into v, ignoring the others.
func jsonUnmarshalLoose(text string, v any) error {
	return json.Unmarshal([]byte(text), v)
}
