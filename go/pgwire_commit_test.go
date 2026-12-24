package main

// A commit the server answers with a notice is uncertain (#802): held
// against a server in the test, which answers each statement as scripted,
// and, where a test server with a synchronous standby that never answers
// is named, against PostgreSQL itself.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// pgNotice is a NoticeResponse's body of the fields given, each a field's
// code and its text.
func pgNotice(fields ...string) []byte {
	var body []byte
	for _, field := range fields {
		body = append(append(body, field...), 0)
	}
	return append(body, 0)
}

// The cancelled wait for a synchronous standby, as PostgreSQL 16 words it,
// with a marker in its message and detail that no error may quote.
var pgSyncRepCancelled = pgNotice("SWARNING", "VWARNING", "C01000",
	"Mcanceling wait for synchronous replication due to user request marker-of-the-server",
	"DThe transaction has already committed locally, but might not have been replicated to the standby. marker-of-the-server")

// pgStatementFake is a server in the test that logs in and then answers
// each statement the client syncs: answer writes what follows the parse
// and bind completions, and answers false to end the connection there.
func pgStatementFake(t *testing.T, answer func(f *pgFakeConn, query string) bool) (*pgFake, pgDSN) {
	t.Helper()
	return newPgFake(t, func(f *pgFakeConn) {
		if !(scramServer{password: "pw-of-the-test", iterations: 4096}).run(f) {
			return
		}
		f.auth(0, nil)
		f.ready()
		query := ""
		for {
			kind, body, err := f.receive()
			if err != nil {
				return
			}
			switch kind {
			case 'P':
				// the statement's name, then its text
				_, rest, _ := bytes.Cut(body, []byte{0})
				text, _, _ := bytes.Cut(rest, []byte{0})
				query = string(text)
			case 'S':
				f.send('1', nil)
				f.send('2', nil)
				if !answer(f, query) {
					return
				}
			case 'X':
				return
			}
		}
	})
}

func (f *pgFakeConn) complete(tag string, status byte) {
	f.send('C', append([]byte(tag), 0))
	f.send('Z', []byte{status})
}

// pgTextRow is a DataRow of one column holding text.
func pgTextRow(text string) []byte {
	body := binary.BigEndian.AppendUint16(nil, 1)
	body = binary.BigEndian.AppendUint32(body, uint32(len(text)))
	return append(body, text...)
}

// A transaction of the kind, on a server that answers its statements and
// says, where a case asks, something more: a notice at its commit, of any
// weight, makes the commit uncertain (pgCommitUnknown), as a connection
// lost there does, and the connection is not used again; a notice at a
// statement before the commit changes nothing. Every session asks the
// server for its warnings, at its start and in every transaction.
func TestACommitAnsweredWithANoticeIsUncertain(t *testing.T) {
	cases := []struct {
		name string
		// atInsert and atCommit are notices sent before the statement's
		// completion
		atInsert, atCommit []byte
		// endAtCommit ends the connection after atCommit, with no
		// completion: the session ended by an administrator
		endAtCommit bool
		uncertain   bool
		code        string
	}{
		{name: "a commit answered COMMIT alone"},
		{name: "a warning at a statement before the commit", atInsert: pgNotice("SWARNING", "VWARNING", "C01000", "Ma warning of the statement")},
		{name: "the wait for the synchronous standby cancelled", atCommit: pgSyncRepCancelled, uncertain: true, code: "01000"},
		{name: "a notice of less weight than a warning at the commit", atCommit: pgNotice("SNOTICE", "VNOTICE", "C00000", "Ma notice of the commit"), uncertain: true, code: "00000"},
		{name: "no transaction in progress at the commit", atCommit: pgNotice("SWARNING", "VWARNING", "C25P01", "Mthere is no transaction in progress"), uncertain: true, code: "25P01"},
		{name: "a notice with no severity the protocol words, and no SQLSTATE", atCommit: pgNotice("Ssomething", "Msaid at the commit"), uncertain: true},
		{name: "the session ended in the wait for the standby", endAtCommit: true, uncertain: true,
			atCommit: pgNotice("SWARNING", "VWARNING", "C57P01", "Mcanceling the wait for synchronous replication and terminating connection due to administrator command")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings := ""
			fake, dsn := pgStatementFake(t, func(f *pgFakeConn, query string) bool {
				switch {
				case strings.HasPrefix(query, "BEGIN"):
					f.complete("BEGIN", 'T')
				case strings.Contains(query, "current_setting('server_version_num')"):
					f.send('D', pgTextRow("160015"))
					f.complete("SELECT 1", 'T')
				case strings.Contains(query, "set_config('gateway.scope'"):
					settings = query
					f.complete("SELECT 1", 'T')
				case strings.HasPrefix(query, "INSERT"):
					if tc.atInsert != nil {
						f.send('N', tc.atInsert)
					}
					f.complete("INSERT 0 1", 'T')
				case query == "COMMIT":
					if tc.atCommit != nil {
						f.send('N', tc.atCommit)
					}
					if tc.endAtCommit {
						return false
					}
					f.complete("COMMIT", 'I')
				case query == "ROLLBACK":
					f.complete("ROLLBACK", 'I')
				default:
					f.send('E', pgNotice("SERROR", "VERROR", "C42601", "Ma statement the test does not answer"))
					f.send('Z', []byte{'T'})
				}
				return true
			})
			c, err := pgConnect(dsn, time.Now().Add(20*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			defer c.close()
			k := &pgKind{row: "none", operation: 5 * time.Second, idle: pgIdleInTransaction}
			err = k.transactOn(c, time.Now().Add(10*time.Second), pgWriteCommitted, func(tx pgTx) error {
				_, err := tx.exec(`INSERT INTO gateway.blobs (scope, name, data) VALUES ($1, $2, $3)`, "none", "a-name", []byte("bytes"))
				return err
			})
			var unknown pgCommitUnknown
			var transport *pgTransportError
			switch {
			case !tc.uncertain && err != nil:
				t.Fatalf("a commit answered COMMIT failed: %v", err)
			case !tc.uncertain && c.broken:
				t.Fatal("the connection of a commit answered COMMIT is not used again")
			case !tc.uncertain:
			case !errors.As(err, &unknown) || !errors.As(err, &transport):
				t.Fatalf("the commit is not uncertain, as one whose connection was lost at the commit is: %v", err)
			case !c.broken:
				t.Fatal("the connection of an uncertain commit is used again")
			case strings.Contains(err.Error(), "marker") || strings.Contains(err.Error(), "canceling"):
				t.Fatalf("the error quotes the server's message: %v", err)
			case tc.code != "" && !tc.endAtCommit && !strings.Contains(err.Error(), "SQLSTATE "+tc.code):
				t.Fatalf("the error does not name the notice's SQLSTATE %s: %v", tc.code, err)
			}
			c.close()
			<-fake.done
			if !strings.Contains(settings, "set_config('client_min_messages', 'warning', true)") {
				t.Fatalf("the transaction's settings do not ask for the server's warnings: %s", settings)
			}
			if !bytes.Contains(fake.clientSent(), []byte("\x00client_min_messages\x00warning\x00")) {
				t.Fatal("the session's start does not ask for the server's warnings")
			}
		})
	}
}

// The rule is the client's, at every COMMIT it sends, the store commands'
// and the migration's too, which read a failure of their COMMIT as not
// knowing whether it was made: a COMMIT answered with a warning fails as a
// connection lost there does, its severity and SQLSTATE named and its
// message quoted nowhere; a notice at any other statement is passed over.
func TestACommitStatementAnsweredWithAWarningFailsAsAConnectionLostThere(t *testing.T) {
	_, dsn := pgStatementFake(t, func(f *pgFakeConn, query string) bool {
		f.send('N', pgSyncRepCancelled)
		switch query {
		case "COMMIT":
			f.complete("COMMIT", 'I')
		default:
			f.send('D', pgTextRow("1"))
			f.complete("SELECT 1", 'I')
		}
		return true
	})
	c, err := pgConnect(dsn, time.Now().Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	rows, err := c.exec(`SELECT 1`)
	if err != nil || len(rows.rows) != 1 || c.broken {
		t.Fatalf("a statement answered with a warning: %v, %d rows, broken %v", err, len(rows.rows), c.broken)
	}
	_, err = c.exec("COMMIT")
	var noticed *pgCommitNoticed
	var transport *pgTransportError
	if !errors.As(err, &noticed) || !errors.As(err, &transport) || !c.broken {
		t.Fatalf("a COMMIT answered with a warning: %v, broken %v", err, c.broken)
	}
	if want := "the database answered the commit with a warning (SQLSTATE 01000), which is no acknowledgment: whether the transaction committed, and is durable, is not known"; err.Error() != want {
		t.Fatalf("the failure reads %q", err)
	}
	if _, err := c.exec(`SELECT 1`); !errors.As(err, &transport) {
		t.Fatalf("the connection was used again: %v", err)
	}
}

// Every commit the gateway sends is the one statement the client reads for
// a notice (pgCommit), spelled as it is: a commit by another spelling --
// END, COMMIT AND CHAIN, a lower-case commit -- would be acknowledged on
// a warning. No schema file the migration runs as a script commits.
func TestEveryCommitTheGatewaySendsIsReadForANotice(t *testing.T) {
	if pgCommit != "COMMIT" {
		t.Fatalf("the commit the client reads for a notice is %q", pgCommit)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile("\\.(exec|script)\\(\\s*(`[^`]*`|\"(?:[^\"\\\\\\n]|\\\\.)*\")")
	control := regexp.MustCompile(`(?i)^\s*(commit|end|abort|prepare\s+transaction)\b`)
	commits := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range call.FindAllStringSubmatch(string(data), -1) {
			text := m[2][1 : len(m[2])-1]
			if !control.MatchString(text) {
				continue
			}
			if m[1] != "exec" || text != pgCommit {
				t.Errorf("%s ends a transaction by %s(%s), which the client does not read for a notice", name, m[1], m[2])
				continue
			}
			commits++
		}
		commits += strings.Count(string(data), ".exec(pgCommit)")
	}
	if commits == 0 {
		t.Fatal("no commit was found: the scan reads nothing")
	}
	sqlCommit := regexp.MustCompile(`(?im)\b(commit|rollback|abort)\b|^\s*end\s*(work|transaction)?\s*;`)
	for name, text := range pgSQLText(t) {
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		if found := sqlCommit.FindString(pgSQLCode(text)); found != "" {
			t.Errorf("%s ends a transaction (%q) inside the migration's", name, found)
		}
	}
}

// pgStalledStandbyVariable names a test server whose
// synchronous_standby_names names a standby that never connects, and a
// login that may signal its own sessions and alter its own role's
// settings. No CI job sets it. To reproduce by hand, on a server of the
// test's own (PostgreSQL 16, say, in a container), as its superuser:
//
//	ALTER SYSTEM SET synchronous_standby_names = 'nonexistent';
//	SELECT pg_reload_conf();
//
// then run this test with the variable set to that server's connection
// string. It makes the table public.commit_warning_probe there, and sets
// and resets its login's client_min_messages. It also records whether the statement_timeout a transaction set
// ended the commit's wait (PostgreSQL 16 does not: the server stops the
// statement's timer before it commits).
const pgStalledStandbyVariable = "GATEWAY_TEST_STALLED_STANDBY_DSN"

// Against PostgreSQL itself: a commit whose wait for its synchronous
// standby is cancelled (pg_cancel_backend) is answered COMMIT with a
// warning, and read as uncertain, though the transaction committed locally;
// a role that sets client_min_messages to error does not hide the warning;
// and a session ended in the wait (pg_terminate_backend) is uncertain too.
func TestACommitWhoseStandbyWaitWasCancelledIsUncertainOnAServer(t *testing.T) {
	text := os.Getenv(pgStalledStandbyVariable)
	if text == "" {
		t.Skip(pgStalledStandbyVariable + " names no server with a stalled synchronous standby")
	}
	dsn, err := parsePgDSN(text)
	if err != nil {
		t.Fatal(err)
	}
	connect := func() *pgConn {
		c, err := pgConnect(dsn, time.Now().Add(20*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.close)
		c.conn.SetDeadline(time.Now().Add(2 * time.Minute))
		return c
	}
	must := func(c *pgConn, query string, args ...any) pgRows {
		t.Helper()
		rows, err := c.exec(query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return rows
	}
	// the test's own statements commit without waiting for the standby
	admin := connect()
	must(admin, `SELECT pg_catalog.set_config('synchronous_commit', 'local', false)`)
	if names := must(admin, `SELECT pg_catalog.current_setting('synchronous_standby_names')`); string(names.rows[0][0]) == "" {
		t.Fatal("the server names no synchronous standby")
	}
	must(admin, `CREATE TABLE IF NOT EXISTS public.commit_warning_probe (n int8 NOT NULL)`)
	must(admin, `ALTER ROLE CURRENT_USER SET client_min_messages = error`)
	t.Cleanup(func() { admin.exec(`ALTER ROLE CURRENT_USER RESET client_min_messages`) })

	waitIn := func(pid int64) {
		t.Helper()
		for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(50 * time.Millisecond) {
			rows := must(admin, `SELECT COALESCE(wait_event, '') FROM pg_catalog.pg_stat_activity WHERE pid = $1::int8::int4`, pid)
			if len(rows.rows) == 1 && string(rows.rows[0][0]) == "SyncRep" {
				return
			}
		}
		t.Fatal("the commit never waited for the synchronous standby")
	}
	commitThen := func(signal string) (*pgConn, int64, error) {
		t.Helper()
		c := connect()
		if level := must(c, `SELECT pg_catalog.current_setting('client_min_messages')`); string(level.rows[0][0]) != "warning" {
			t.Fatalf("the session's client_min_messages is %s, over the session's start", level.rows[0][0])
		}
		pid, _ := pgInt8(must(c, `SELECT pg_catalog.pg_backend_pid()::int8`).rows[0][0])
		n := time.Now().UnixNano()
		must(c, "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE")
		must(c, `SELECT pg_catalog.set_config('statement_timeout', '500', true), pg_catalog.set_config('synchronous_commit', 'on', true)`)
		must(c, `INSERT INTO public.commit_warning_probe (n) VALUES ($1)`, n)
		answered := make(chan error, 1)
		go func() {
			_, err := c.exec(pgCommit)
			answered <- err
		}()
		waitIn(pid)
		time.Sleep(1500 * time.Millisecond)
		select {
		case err := <-answered:
			t.Logf("the commit's wait ended before the %s, 1.5 s past a statement_timeout of 500 ms: %v", signal, err)
			return c, n, err
		default:
			t.Logf("a statement_timeout of 500 ms did not end the commit's wait for the standby within 1.5 s")
		}
		must(admin, `SELECT pg_catalog.`+signal+`($1::int8::int4)`, pid)
		select {
		case err := <-answered:
			return c, n, err
		case <-time.After(30 * time.Second):
			t.Fatalf("the commit was not answered after %s", signal)
		}
		return nil, 0, nil
	}
	committed := func(n int64) bool {
		rows := must(admin, `SELECT count(*) FROM public.commit_warning_probe WHERE n = $1`, n)
		count, _ := pgInt8(rows.rows[0][0])
		return count == 1
	}

	c, n, err := commitThen("pg_cancel_backend")
	var noticed *pgCommitNoticed
	var transport *pgTransportError
	if !errors.As(err, &noticed) || !errors.As(err, &transport) || !c.broken || noticed.code != "01000" || noticed.severity != "warning" {
		t.Fatalf("a commit whose wait for the standby was cancelled: %v (broken %v)", err, c.broken)
	}
	if !committed(n) {
		t.Fatal("the cancelled commit did not commit locally: the case is not the one the test holds")
	}

	c, n, err = commitThen("pg_terminate_backend")
	if !errors.As(err, &transport) || !c.broken {
		t.Fatalf("a commit whose session was ended in its wait for the standby: %v", err)
	}
	if !committed(n) {
		t.Fatal("the commit whose session was ended did not commit locally")
	}
}
