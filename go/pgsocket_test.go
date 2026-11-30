package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// The socket form of the connection string (#646): what it takes, and a
// login without a password over TCP, loopback included, still refused.
func TestTheSocketFormIsReadAndATCPLoginWithoutAPasswordStaysRefused(t *testing.T) {
	for _, tc := range []struct {
		text, dir, port, password string
	}{
		{"postgresql://gw@/store?host=/run/connector&sslmode=disable", "/run/connector", "5432", ""},
		{"postgres://gw@:6543/store?sslmode=disable&host=/run/connector", "/run/connector", "6543", ""},
		{"postgresql://gw:pw-of-the-test@/store?host=/run/connector&sslmode=disable&connect_timeout=5", "/run/connector", "5432", "pw-of-the-test"},
	} {
		d, err := parsePgDSN(tc.text)
		if err != nil || d.socketDir != tc.dir || d.port != tc.port || d.password != tc.password || d.tls || d.host != "" || d.socket != nil {
			t.Fatalf("the socket form %q was read as %+v, %v", tc.text, d, err)
		}
	}
	long := "/" + strings.Repeat("d", pgSocketMaxDir)
	for _, text := range []string{
		"postgresql://gw@/store?host=/run/connector",                                   // sslmode verify-full, the default
		"postgresql://gw@/store?host=/run/connector&sslmode=verify-full",               // no TLS on a socket
		"postgresql://gw@/store?host=run/connector&sslmode=disable",                    // not absolute
		"postgresql://gw@/store?host=/run/../connector&sslmode=disable",                // not clean
		"postgresql://gw@/store?host=/run/connector/&sslmode=disable",                  // not clean
		"postgresql://gw@db.example/store?host=/run/connector&sslmode=disable",         // a host besides
		"postgresql://gw@127.0.0.1/store?host=/run/connector&sslmode=disable",          // a host besides
		"postgresql://gw@/store?host=/run/a&host=/run/b&sslmode=disable",               // two
		"postgresql://gw@/store?host=/run/connector&sslmode=disable&sslrootcert=/x",    // a root for no TLS
		"postgresql://gw:@/store?host=/run/connector&sslmode=disable",                  // a blank password
		"postgresql://gw:%20@/store?host=/run/connector&sslmode=disable",               // a blank password
		"postgresql://gw@/store?host=" + long + "&sslmode=disable",                     // past the address
		"postgresql://gw@/store?host=/run/connector&sslmode=disable&application_name=", // an unread parameter
		"postgresql://gw@/store?sslmode=disable",                                       // no host at all
	} {
		if _, err := parsePgDSN(text); !errors.Is(err, errPgDSN) {
			t.Fatalf("%q was not refused as out of form: %v", text, err)
		}
	}
	for _, text := range []string{
		"postgresql://gw@127.0.0.1:5432/store?sslmode=disable",
		"postgresql://gw@localhost/store?sslmode=disable",
		"postgresql://gw@[::1]:5432/store?sslmode=disable",
		"postgresql://gw@db.example.internal/store",
	} {
		_, err := parsePgDSN(text)
		if !errors.Is(err, errPgDSN) || !strings.Contains(err.Error(), "admitted only in the socket form") {
			t.Fatalf("a login without a password over TCP, %q, was not refused with the pointer to the socket form: %v", text, err)
		}
	}
}

// The socket form and storage.connectorUser are version-53 forms.
func TestTheSocketFormIsAVersion53Form(t *testing.T) {
	file := abs(t, t.TempDir(), "connection")
	byFile := `"connection":{"file":"` + file + `"}`
	at := func(version, storage string) string {
		return strings.Replace(storageConfig(t, storage, ``, ``), `"engineVersion":"24"`, `"engineVersion":"`+version+`"`, 1)
	}
	if _, err := parseEngineConfig([]byte(at("52", `{"kind":"postgresql",`+byFile+`,"connectorUser":4242}`))); err == nil || !strings.Contains(err.Error(), "storage.connectorUser is a version-53 member") {
		t.Fatalf("connectorUser at version 52: %v", err)
	}
	cfg, err := parseEngineConfig([]byte(at("53", `{"kind":"postgresql",`+byFile+`,"connectorUser":4242}`)))
	if err != nil || cfg.storage.connectorUser != 4242 {
		t.Fatalf("connectorUser at version 53: %v", err)
	}
	for _, bad := range []string{`0`, `-1`, `"connector"`, `2147483647`} {
		if _, err := parseEngineConfig([]byte(at("53", `{"kind":"postgresql",`+byFile+`,"connectorUser":`+bad+`}`))); err == nil || !strings.Contains(err.Error(), "storage.connectorUser is the uid") {
			t.Fatalf("connectorUser %s: %v", bad, err)
		}
	}

	const variable = "GATEWAY_TEST_STORE_SOCKET_DSN"
	read := func(spec storageSpec, text string) (pgDSN, error) {
		t.Setenv(variable, text)
		spec.environment = variable
		return storageConnection(&spec)
	}
	socket := "postgresql://gw@/store?host=/run/connector&sslmode=disable"
	if _, err := read(storageSpec{version: "52"}, socket); err == nil || !strings.Contains(err.Error(), "is a version-53 form") || strings.Contains(err.Error(), "/run/connector") {
		t.Fatalf("the socket form under version 52: %v", err)
	}
	if _, err := read(storageSpec{version: "52"}, "postgresql://gw:pw@/store?host=/run/connector&sslmode=disable"); err == nil || !strings.Contains(err.Error(), "is a version-53 form") {
		t.Fatalf("the socket form with a password under version 52: %v", err)
	}
	d, err := read(storageSpec{version: "53", connectorUser: 4242, heldApart: map[int]string{65601: "platform a's user"}}, socket)
	if err != nil || d.socket == nil || d.socket.connector != 4242 || d.socket.heldApart[65601] == "" || d.socket.own[os.Geteuid()] != "the gateway's own user" {
		t.Fatalf("the socket form under version 53: %+v %v", d.socket, err)
	}
	if _, err := read(storageSpec{version: "53", connectorUser: 4242}, "postgresql://gw:pw@127.0.0.1/store?sslmode=disable"); err == nil || !strings.Contains(err.Error(), "not the socket form") {
		t.Fatalf("connectorUser beside a TCP host: %v", err)
	}
	if _, err := read(storageSpec{version: "53"}, "postgresql://gw@127.0.0.1/store?sslmode=disable"); !errors.Is(err, errPgDSN) {
		t.Fatalf("a TCP login without a password under version 53: %v", err)
	}

	held := engineConfig{storage: &storageSpec{connectorUser: 65601}, platforms: []platformConfig{{name: "a", uid: 65601}}}
	if err := holdStoreSocketApart(&held); err == nil || !strings.Contains(err.Error(), "platform a's user") {
		t.Fatalf("a connectorUser that is a platform's user: %v", err)
	}
	held = engineConfig{storage: &storageSpec{connectorUser: frontendUID}}
	if err := holdStoreSocketApart(&held); err == nil || !strings.Contains(err.Error(), "the MCP server's user") {
		t.Fatalf("a connectorUser that is the MCP server's user: %v", err)
	}
	// the gateway's own user, refused at the load as at the connect
	if euid := os.Geteuid(); euid != 0 {
		held = engineConfig{storage: &storageSpec{connectorUser: euid}}
		if err := holdStoreSocketApart(&held); err == nil || !strings.Contains(err.Error(), "the gateway's own user") {
			t.Fatalf("a connectorUser that is the gateway's own user: %v", err)
		}
	}
	held = engineConfig{storage: &storageSpec{connectorUser: 4242}, platforms: []platformConfig{{name: "a", uid: 65601, grant: &platformGrant{uid: 65602}}}}
	if err := holdStoreSocketApart(&held); err != nil || held.storage.heldApart[65601] == "" || held.storage.heldApart[65602] == "" || held.storage.heldApart[frontendUID] == "" {
		t.Fatalf("the held-apart uids: %v %v", held.storage.heldApart, err)
	}
}

// Each check of the socket and its directory, and of the peer, refuses on
// its own: judged on entries as lstat(2) and SO_PEERCRED would report them,
// so the refusals hold whoever runs the test, root included.
func TestEachCheckOfTheStoreSocketRefusesOnItsOwn(t *testing.T) {
	policy := &pgSocketPolicy{connector: 4242, heldApart: map[int]string{65601: "platform a's user", 1000: "the gateway's own user"}, group: 5000}
	good := pgSocketEntry{uid: 4242, perm: 0o755, kind: true}
	for _, dir := range []bool{true, false} {
		if err := policy.judge(dir, good); err != nil {
			t.Fatalf("an entry owned by the connector: %v", err)
		}
		if err := policy.judge(dir, pgSocketEntry{uid: 0, perm: 0o700, kind: true}); err != nil {
			t.Fatalf("an entry owned by root: %v", err)
		}
		for _, tc := range []struct {
			entry pgSocketEntry
			says  string
		}{
			{pgSocketEntry{uid: 4242, perm: 0o777, link: true, kind: false}, "is a symbolic link"},
			{pgSocketEntry{uid: 4242, perm: 0o755, kind: false}, "is not a"},
			{pgSocketEntry{uid: 4343, perm: 0o755, kind: true}, "neither root nor storage.connectorUser"},
			{pgSocketEntry{uid: 65601, perm: 0o755, kind: true}, "platform a's user"},
			{pgSocketEntry{uid: 1000, perm: 0o755, kind: true}, "the gateway's own user"},
			{pgSocketEntry{uid: 4242, gid: 4343, perm: 0o775, kind: true}, "written by"},
			{pgSocketEntry{uid: 4242, gid: 5000, perm: 0o757, kind: true}, "written by others"},
			{pgSocketEntry{uid: 4242, perm: 0o755, kind: true, acl: true}, "carries a POSIX ACL"},
		} {
			if err := policy.judge(dir, tc.entry); err == nil || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "nothing was sent") {
				t.Fatalf("directory %v, %+v: %v", dir, tc.entry, err)
			}
		}
	}
	// a default ACL is a directory's alone: a socket carries none to judge
	if err := policy.judge(true, pgSocketEntry{uid: 4242, perm: 0o755, kind: true, defaultACL: true}); err == nil || !strings.Contains(err.Error(), "carries a POSIX ACL") {
		t.Fatalf("a directory carrying a default ACL: %v", err)
	}
	if err := policy.judge(false, pgSocketEntry{uid: 4242, perm: 0o755, kind: true, defaultACL: true}); err != nil {
		t.Fatalf("a socket marked with a default ACL: %v", err)
	}
	// a gateway that runs as root holds root apart: the connector then owns
	// the socket
	asRoot := &pgSocketPolicy{connector: 4242, heldApart: map[int]string{0: "the gateway's own user"}}
	if err := asRoot.judge(false, pgSocketEntry{uid: 0, perm: 0o755, kind: true}); err == nil || !strings.Contains(err.Error(), "the gateway's own user") {
		t.Fatalf("a socket owned by root, the gateway's own user: %v", err)
	}
	if err := policy.peer(4242, 4242); err != nil {
		t.Fatalf("a peer that is the socket's owner: %v", err)
	}
	for _, tc := range []struct {
		peer, owner int
		says        string
	}{
		{0, 4242, "not as the socket's owner"},
		{4242, 0, "not as the socket's owner"},
		{4343, 4343, "neither root nor storage.connectorUser"},
		{65601, 65601, "platform a's user"},
	} {
		if err := policy.peer(tc.peer, tc.owner); err == nil || !strings.Contains(err.Error(), tc.says) {
			t.Fatalf("peer %d, owner %d: %v", tc.peer, tc.owner, err)
		}
	}
}

// A login without a password is a login the server admits with no exchange
// at all: one that asks for a password is refused, and one over TCP is
// refused even where a string got that far.
func TestALoginWithoutAPasswordTakesNoExchangeAndNoTCP(t *testing.T) {
	_, d := newPgFake(t, func(f *pgFakeConn) {
		f.auth(10, append([]byte("SCRAM-SHA-256"), 0, 0))
	})
	d.password = ""
	if _, err := pgConnect(d, time.Now().Add(20*time.Second)); err == nil || !strings.Contains(err.Error(), "gives no password") {
		t.Fatalf("a server that asks for a password of a login without one: %v", err)
	}
	_, d = newPgFake(t, func(f *pgFakeConn) {
		f.auth(0, nil)
		f.ready()
	})
	d.password = ""
	if _, err := pgConnect(d, time.Now().Add(20*time.Second)); err == nil || !strings.Contains(err.Error(), "other than through the socket form") {
		t.Fatalf("a TCP login admitted without a password: %v", err)
	}
}

// storeConnectorLines names the connector's uid, except to a public report.
func TestThePostureNamesTheStoreConnectorUID(t *testing.T) {
	if lines := storeConnectorLines(postureInput{}); len(lines) != 0 {
		t.Fatalf("no connectorUser gave %v", lines)
	}
	lines := storeConnectorLines(postureInput{storeConnector: 4242, storeGroup: 5000})
	if len(lines) != 1 || lines[0].name != protectionStoreConnector {
		t.Fatalf("lines %v", lines)
	}
	if pgSocketPeerChecked && (lines[0].state != postureEnforced || !strings.Contains(lines[0].reason, "uid 4242") || !strings.Contains(lines[0].reason, "gid 5000")) {
		t.Fatalf("the line does not name the connector's uid: %v", lines[0])
	}
	if public := storeConnectorLines(postureInput{storeConnector: 4242, storeGroup: 5000, public: true}); strings.Contains(public[0].reason, "4242") || strings.Contains(public[0].reason, "5000") {
		t.Fatalf("a public report names the uid: %v", public[0])
	}
}

// The socket may give write to its group only where that group is the
// gateway's own and no platform's user, grant user or the MCP server's user
// is a member of it, primary or supplementary; the directory gives none.
func TestTheStoreSocketsGroupWriteIsTheGatewaysGroupWithNoPlatformMember(t *testing.T) {
	groups := map[string][]int{"engine-1": {65601}, "grantee": {65602, 7000}, "engine-mcp": {65533}}
	real := pgUserGroups
	t.Cleanup(func() { pgUserGroups = real })
	pgUserGroups = func(name string) ([]int, error) {
		gids, ok := groups[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		return gids, nil
	}
	policy := &pgSocketPolicy{connector: 4242, heldApart: map[int]string{}, group: 5000, members: []pgSocketMember{
		{"engine-1", "platform a's user"}, {"grantee", "platform a's grant user"}, {"engine-mcp", "the MCP server's user"}}}
	socket := pgSocketEntry{uid: 4242, gid: 5000, perm: 0o770, kind: true}
	if err := policy.judge(false, socket); err != nil {
		t.Fatalf("a socket 0770 in the gateway's own group with no platform member: %v", err)
	}
	for _, tc := range []struct {
		dir   bool
		entry pgSocketEntry
		set   func()
		says  string
	}{
		{false, pgSocketEntry{uid: 4242, gid: 5001, perm: 0o770, kind: true}, nil, "which is not the gateway's own group"},
		{false, pgSocketEntry{uid: 4242, gid: 5000, perm: 0o772, kind: true}, nil, "written by others"},
		{true, pgSocketEntry{uid: 4242, gid: 5000, perm: 0o770, kind: true}, nil, "or a directory by its group"},
		{false, socket, func() { groups["engine-1"] = []int{65601, 5000} }, "of which platform a's user is a member"},
		{false, socket, func() { groups["grantee"] = []int{5000} }, "of which platform a's grant user is a member"},
		{false, socket, func() { groups["engine-mcp"] = []int{65533, 5000} }, "of which the MCP server's user is a member"},
		{false, socket, func() { delete(groups, "grantee") }, "could not be read"},
	} {
		saved := map[string][]int{}
		for k, v := range groups {
			saved[k] = v
		}
		if tc.set != nil {
			tc.set()
		}
		if err := policy.judge(tc.dir, tc.entry); err == nil || !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "nothing was sent") {
			t.Fatalf("%+v: %v", tc.entry, err)
		}
		groups = saved
	}
}
