package main

// gateway verify-capture (#691) on the PostgreSQL kind: the registry's keys
// are read from the kind's rows in read-only transactions, holding no lease
// and no lock, and nothing is written. The test skips without a server.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pgSentConn keeps what the client sends on a connection.
type pgSentConn struct {
	net.Conn
	mu   *sync.Mutex
	sent *bytes.Buffer
}

func (c *pgSentConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.sent.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// pgSentRecorder replaces pgDial for the test: every connection the client
// opens over TCP is kept, and what it sends read back as statements.
type pgSentRecorder struct {
	mu    sync.Mutex
	conns []*bytes.Buffer
}

func recordPgSent(t *testing.T) *pgSentRecorder {
	t.Helper()
	r := &pgSentRecorder{}
	dial := pgDial
	t.Cleanup(func() { pgDial = dial })
	pgDial = func(address string, deadline time.Time) (net.Conn, error) {
		raw, err := dial(address, deadline)
		if err != nil {
			return nil, err
		}
		sent := &bytes.Buffer{}
		r.mu.Lock()
		r.conns = append(r.conns, sent)
		r.mu.Unlock()
		return &pgSentConn{Conn: raw, mu: &r.mu, sent: sent}, nil
	}
	return r
}

// take answers the number of connections opened since the last take, and
// the text of every statement they sent, simple or parsed, in order.
func (r *pgSentRecorder) take(t *testing.T) (int, []string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	var statements []string
	for _, sent := range r.conns {
		data := sent.Bytes()
		// the startup message has no type byte
		if len(data) < 4 {
			t.Fatalf("a connection sent %d bytes", len(data))
		}
		data = data[binary.BigEndian.Uint32(data):]
		for len(data) >= 5 {
			kind, length := data[0], int(binary.BigEndian.Uint32(data[1:5]))
			if length < 4 || 1+length > len(data) {
				t.Fatalf("a frontend message of length %d in %d bytes", length, len(data))
			}
			body := data[5 : 1+length]
			switch kind {
			case 'Q':
				statements = append(statements, string(bytes.TrimSuffix(body, []byte{0})))
			case 'P':
				// the statement's name, then its text
				_, rest, _ := bytes.Cut(body, []byte{0})
				text, _, _ := bytes.Cut(rest, []byte{0})
				statements = append(statements, string(text))
			}
			data = data[1+length:]
		}
		if len(data) != 0 {
			t.Fatalf("%d bytes after the last whole frontend message", len(data))
		}
	}
	n := len(r.conns)
	r.conns = nil
	return n, statements
}

// pgTableRows is each table's row count and the digest of its rows' text,
// read by the run-time role with no scope set, in the rows of no scope --
// every row the test writes is of no scope -- and in scope-a's. The mark of
// the recorded references (schema version 19) is the owner's alone, which
// the run-time role cannot read: an instance and a verify neither read nor
// write it.
func pgTableRows(t *testing.T, db *pgTestDB) map[string]string {
	t.Helper()
	c := db.runtimeConn(t)
	defer c.close()
	held := map[string]string{}
	for _, scope := range []string{"", pgRowScope(""), pgRowScope("scope-a")} {
		pgInScopeOn(t, c, scope, func() {
			for _, table := range pgTables {
				if _, granted := pgPrivileges[table]; !granted {
					continue
				}
				rows, err := c.exec(`SELECT count(*)::text || ' ' || coalesce(md5(string_agg(t::text, E'\n' ORDER BY t::text)), '') FROM gateway.` + table + ` t`)
				if err != nil {
					t.Fatalf("%s: %v", table, err)
				}
				held[scope+" "+table] = string(rows.rows[0][0])
			}
		})
	}
	return held
}

// On the PostgreSQL kind the capture gateway connect retained, under the
// gateway's key, verifies against the registry's rows; a statement another
// key signed is refused. Neither run writes a row: every table's rows are
// the same after it, every transaction it opens is BEGIN ... READ ONLY, and
// it sends no write, no lock and no lease's statement. A pair whose digest
// is not the pinned one, and a run given --registry, open no connection.
func TestAPostgresVerifyCaptureReadsTheKindAndWritesNothing(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	config, cfg := pgExportConfig(t, db, "gateway:test")
	dir := filepath.Dir(config)
	binding := "postgres@" + digestOf(currentPolicyBinding)
	snapshot := []byte(strings.Replace(goodSnapshot, testSnapshotBinding, binding, 1))
	p, err := retainConnectedCapture(cfg, "", snapshot, "live")
	if err != nil {
		t.Fatal(err)
	}
	kind := db.open(t, nil)
	// the gateway's first start makes the registry, and holds the capture
	// at it
	if _, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, "")); err != nil {
		t.Fatal(err)
	}
	statement, err := kind.artifacts().getBlob(p.statement)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kind.registry().readLog(0)
	if err != nil {
		t.Fatal(err)
	}
	kind.close()

	catalog := filepath.Join(dir, "catalog")
	if err := os.MkdirAll(catalog, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(catalog, "postgres.json"), []byte(currentPolicyBinding), 0o600); err != nil {
		t.Fatal(err)
	}
	credentials := escapePath(filepath.Join(dir, "credentials"))
	platform := `"tickets":{"binding":"` + binding + `","credentials":{"history":{"file":"` + credentials + `"},"live":{"file":"` + credentials + `"}},"user":"engine-warehouse",` +
		`"operationDescriptors":{"live":"` + p.snapshot + `"},"descriptorStatements":{"live":"` + p.statement + `"}}`
	if err := os.WriteFile(config, []byte(strings.Replace(readFile(t, config), `"platforms":{}`, `"platforms":{`+platform+`}`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	snapshotFile, statementFile, registryFile := write("snapshot.json", snapshot), write("statement.json", statement), write("registry", registry)
	f := &captureFixture{binding: binding, snapshot: snapshot}
	forged := f.handStatement(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, seedBytes)), map[string]string{"endpoint": ""})
	forgedConfig := filepath.Join(dir, "forged.json")
	if err := os.WriteFile(forgedConfig, []byte(strings.Replace(readFile(t, config), p.statement, digestOf(string(forged)), 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	read := db.runtime.socketDir == "" && !db.runtime.tls
	if !read {
		t.Log("the connection is TLS or a Unix socket: the statements sent are not read, the rows still are")
	}
	sent := recordPgSent(t)
	for _, c := range []struct {
		name        string
		args        []string
		code        int
		out         string
		connections int // -1: the store's, one or more
	}{
		{"the retained pair", []string{"--config", config, "--source", "tickets/live", "--snapshot", snapshotFile, "--statement", statementFile},
			0, "verified: source tickets/live, snapshot " + p.snapshot + ", statement " + p.statement + "\n", -1},
		{"a statement another key signed", []string{"--config", forgedConfig, "--source", "tickets/live", "--snapshot", snapshotFile, "--statement", write("forged-statement.json", forged)},
			1, "gateway verify-capture: refused, statement-signature (descriptor-provenance-mismatch): source tickets/live: ", -1},
		{"a snapshot not pinned", []string{"--config", config, "--source", "tickets/live", "--snapshot", write("other.json", append([]byte(nil), goodSnapshot...)), "--statement", statementFile},
			1, "gateway verify-capture: refused, snapshot-not-pinned (descriptor-provenance-mismatch): source tickets/live: ", 0},
		{"the exported registry", []string{"--config", config, "--source", "tickets/live", "--snapshot", snapshotFile, "--statement", statementFile, "--registry", registryFile},
			0, "verified: source tickets/live, snapshot " + p.snapshot + ", statement " + p.statement + "\n", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := pgTableRows(t, db)
			if strings.HasPrefix(before[pgRowScope("")+" blobs"], "0 ") || strings.HasPrefix(before[" logs"], "0 ") {
				t.Fatalf("the rows read hold no capture or no registry: the test reads nothing (%v)", before)
			}
			sent.take(t)
			code, stdout, stderr := runVerifyCapture(t, c.args...)
			connections, statements := sent.take(t)
			if code != c.code || (code == 0 && (stdout != c.out || stderr != "")) || (code != 0 && (stdout != "" || !strings.HasPrefix(stderr, c.out))) {
				t.Fatalf("%d %q %q", code, stdout, stderr)
			}
			if after := pgTableRows(t, db); !mapsEqual(before, after) {
				t.Fatalf("verify-capture changed the kind's rows:\nbefore %v\nafter  %v", before, after)
			}
			if c.connections == 0 && connections != 0 {
				t.Fatalf("%d connection(s) opened: %q", connections, statements)
			}
			if c.connections != 0 && read {
				pgHeldReadOnly(t, connections, statements)
			}
		})
	}
}

// pgHeldReadOnly holds the statements a run sent to read-only transactions:
// each one a SELECT inside BEGIN ... READ ONLY and its COMMIT or ROLLBACK,
// none of them outside one, none taking a row's lock (refused in a read-only
// transaction) or an advisory lock (not refused there), and at least one
// transaction sent, so the test reads something.
func pgHeldReadOnly(t *testing.T, connections int, statements []string) {
	t.Helper()
	in, begun := false, 0
	for _, s := range statements {
		upper := strings.ToUpper(strings.TrimSpace(s))
		switch {
		case strings.HasPrefix(upper, "BEGIN") || strings.HasPrefix(upper, "START TRANSACTION"):
			if in || !strings.Contains(upper, " READ ONLY") || strings.Contains(upper, "READ WRITE") {
				t.Fatalf("a transaction not read-only: %q", s)
			}
			in = true
			begun++
		case upper == "COMMIT" || upper == "ROLLBACK":
			if !in {
				t.Fatalf("%q outside a transaction", s)
			}
			in = false
		case !strings.HasPrefix(upper, "SELECT"):
			t.Fatalf("a statement that is no SELECT: %q", s)
		case !in:
			t.Fatalf("a SELECT outside a read-only transaction: %q", s)
		case strings.Contains(upper, "PG_ADVISORY") || strings.Contains(upper, "FOR UPDATE") || strings.Contains(upper, "FOR SHARE") ||
			strings.Contains(upper, "FOR NO KEY UPDATE") || strings.Contains(upper, "FOR KEY SHARE"):
			t.Fatalf("a lock taken: %q", s)
		}
	}
	if in || connections == 0 || begun == 0 {
		t.Fatalf("%d connection(s), %d transaction(s), one left open %v: %q", connections, begun, in, statements)
	}
}
