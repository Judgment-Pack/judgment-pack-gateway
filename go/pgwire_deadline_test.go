package main

// A deadline that passes while a statement runs is worded as a deadline,
// apart from a connection that failed (#827), and is taken as before: the
// connection is not used again, and the statement's outcome is not known.

import (
	"bufio"
	"errors"
	"net"
	"testing"
	"time"
)

// On a connection that has logged in, a read or a write that meets its
// deadline is the statement's deadline, which still unwraps to the
// connection's failure; before the login, the same is the connection's.
func TestADeadlineWhileAStatementRanIsWordedAsADeadline(t *testing.T) {
	for _, loggedIn := range []bool{true, false} {
		for _, way := range []string{"receive", "flush"} {
			client, server := net.Pipe()
			c := &pgConn{conn: client, r: bufio.NewReader(client), loggedIn: loggedIn}
			if err := client.SetDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			var err error
			if way == "receive" {
				_, _, err = c.receive()
			} else {
				c.out = append(c.out, 'S', 0, 0, 0, 4)
				err = c.flush()
			}
			client.Close()
			server.Close()
			want := "the database connection failed: the operation's deadline passed"
			if loggedIn {
				want = pgStatementDeadline
			}
			if err == nil || err.Error() != want {
				t.Fatalf("logged in %v, %s past its deadline: %v, want %q", loggedIn, way, err, want)
			}
			var transport *pgTransportError
			if !errors.As(err, &transport) || !isTransportFailure(err) || !c.broken {
				t.Fatalf("logged in %v, %s past its deadline: %v is not the connection's failure (broken %v)", loggedIn, way, err, c.broken)
			}
			if !pgTransient(err) {
				t.Fatalf("logged in %v, %s past its deadline: %v is not taken as before", loggedIn, way, err)
			}
		}
	}
	if got := pgStatementDeadline; got != "the operation's deadline passed while a statement ran (storage.operationSeconds, or the command's --timeout)" {
		t.Fatalf("the sentence: %q", got)
	}
}

// A connection pgConnect opened to the server has logged in: a statement
// that runs past the connection's deadline is the statement's deadline, and
// the connection is not used again. Skips without a server.
func TestAPostgresAStatementPastItsDeadlineIsWordedAsADeadline(t *testing.T) {
	db := newPgTestDB(t)
	c, err := pgConnect(db.runtime, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.conn.SetDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, err = c.exec(`SELECT pg_catalog.pg_sleep(2)`)
	if err == nil || err.Error() != pgStatementDeadline {
		t.Fatalf("a statement past its deadline: %v, want %q", err, pgStatementDeadline)
	}
	if !isTransportFailure(err) || !c.broken {
		t.Fatalf("a statement past its deadline: %v, broken %v; want the connection's failure, not used again", err, c.broken)
	}
	if _, err := c.exec(`SELECT 1`); err == nil {
		t.Fatal("the connection was used again after its deadline passed")
	}
}
