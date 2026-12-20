package main

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// poolFake is a PostgreSQL server in the test that takes any number of
// connections, logs each in, and answers the statements the kind sends one
// by one, so that a test can end a connection from the server's side, as a
// proxy or the server does to one that sat idle.
type poolFake struct {
	mu          sync.Mutex
	conns       []net.Conn
	begins      map[int]int
	closedAt    func(conn int, query string) bool
	deadOnLogin func(conn int) bool
}

func newPoolFake(t *testing.T) (*poolFake, pgDSN) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &poolFake{begins: map[int]int{}}
	var served sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			n := len(f.conns)
			f.mu.Unlock()
			served.Add(1)
			go func() {
				defer served.Done()
				defer c.Close()
				f.serve(n, c)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		f.mu.Lock()
		for _, c := range f.conns {
			c.Close()
		}
		f.mu.Unlock()
		served.Wait()
	})
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return f, pgDSN{host: "127.0.0.1", port: port, user: "u", password: "pw-of-the-test", database: "d", connectTimeout: 10 * time.Second}
}

func (f *poolFake) serve(n int, c net.Conn) {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	conn := &pgFakeConn{c: c, r: bufio.NewReader(c)}
	var length [4]byte
	if _, err := conn.r.Read(length[:]); err != nil {
		return
	}
	if _, err := conn.r.Discard(int(uint32(length[0])<<24|uint32(length[1])<<16|uint32(length[2])<<8|uint32(length[3])) - 4); err != nil {
		return
	}
	if !(scramServer{password: "pw-of-the-test", iterations: 4096}).run(conn) {
		return
	}
	conn.auth(0, nil)
	conn.send('S', []byte("server_version_num\x00160015\x00"))
	conn.ready()
	f.mu.Lock()
	dead := f.deadOnLogin != nil && f.deadOnLogin(n)
	f.mu.Unlock()
	if dead {
		return
	}
	status, query := byte('I'), ""
	for {
		kind, body, err := conn.receive()
		if err != nil {
			return
		}
		switch kind {
		case 'P':
			_, rest, _ := bytes.Cut(body, []byte{0})
			query, _, _ = strings.Cut(string(rest), "\x00")
		case 'S':
			f.mu.Lock()
			if strings.HasPrefix(query, "BEGIN") {
				f.begins[n]++
			}
			gone := f.closedAt != nil && f.closedAt(n, query)
			f.mu.Unlock()
			if gone {
				return
			}
			tag := "SELECT 1"
			switch {
			case strings.HasPrefix(query, "BEGIN"):
				tag, status = "BEGIN", 'T'
			case query == "COMMIT":
				tag, status = "COMMIT", 'I'
			case query == "ROLLBACK":
				tag, status = "ROLLBACK", 'I'
			}
			conn.send('1', nil)
			conn.send('2', nil)
			if strings.Contains(query, "server_version_num") {
				conn.send('D', append([]byte{0, 1, 0, 0, 0, 6}, "160015"...))
			}
			conn.send('C', []byte(tag+"\x00"))
			conn.send('Z', []byte{status})
		case 'X':
			return
		}
	}
}

func (f *poolFake) accepted() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.conns)
}

func (f *poolFake) beginsOn(n int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.begins[n]
}

// end closes connection n from the server's side, as a proxy ends one that
// sat idle: the client is told nothing until it sends.
func (f *poolFake) end(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.conns[n-1].Close()
}

func poolKind(dsn pgDSN, clock func() time.Time) *pgKind {
	pool := newPgPool(dsn, 1)
	pool.now = clock
	return &pgKind{pool: pool, row: pgNoScope, operation: 10 * time.Second, clock: clock, idle: pgIdleInTransaction}
}

func readOne(k *pgKind) error {
	return k.transact(pgRead, func(tx pgTx) error {
		_, err := tx.exec("SELECT 1")
		return err
	})
}

// An idle connection the other side ended is told nothing until the kind
// sends BEGIN on it. That one failed statement, before anything else was
// sent, is tried once on a connection opened for the operation, and the
// operation succeeds: it was not the caller's, and nothing was begun.
func TestAnIdleConnectionTheOtherSideEndedIsReplacedOnceAtBegin(t *testing.T) {
	f, dsn := newPoolFake(t)
	k := poolKind(dsn, time.Now)
	t.Cleanup(k.close)
	if err := readOne(k); err != nil {
		t.Fatalf("the first operation: %v", err)
	}
	f.end(1)
	if err := readOne(k); err != nil {
		t.Fatalf("an operation on an idle connection the server ended: %v", err)
	}
	if got := f.accepted(); got != 2 {
		t.Fatalf("%d connections were opened, want 2: the one retry on a fresh one", got)
	}
	if f.beginsOn(2) != 1 {
		t.Fatalf("the operation began %d times on the fresh connection", f.beginsOn(2))
	}
}

// The retry is one: where the connection opened for it fails at BEGIN too,
// the failure is returned and no third connection is tried.
func TestTheRetryAtBeginIsOneRetryOnly(t *testing.T) {
	f, dsn := newPoolFake(t)
	k := poolKind(dsn, time.Now)
	t.Cleanup(k.close)
	if err := readOne(k); err != nil {
		t.Fatalf("the first operation: %v", err)
	}
	f.mu.Lock()
	f.closedAt = func(_ int, query string) bool { return strings.HasPrefix(query, "BEGIN") }
	f.mu.Unlock()
	f.end(1)
	err := readOne(k)
	if !isTransportFailure(err) {
		t.Fatalf("an operation whose connections both fail at BEGIN: %v", err)
	}
	if got := f.accepted(); got != 2 {
		t.Fatalf("%d connections were opened, want 2: the retry is one", got)
	}
}

// A connection the pool opened for the operation is not replaced: its
// failure at BEGIN is the answer, with no second connection.
func TestAFreshConnectionIsNotRetriedAtBegin(t *testing.T) {
	f, dsn := newPoolFake(t)
	f.closedAt = func(_ int, query string) bool { return strings.HasPrefix(query, "BEGIN") }
	k := poolKind(dsn, time.Now)
	t.Cleanup(k.close)
	err := readOne(k)
	if !isTransportFailure(err) {
		t.Fatalf("an operation on a fresh connection that fails at BEGIN: %v", err)
	}
	if got := f.accepted(); got != 1 {
		t.Fatalf("%d connections were opened, want 1", got)
	}
}

// A statement after BEGIN that fails as the connection's failure is not
// tried again, on a connection that was idle or not: what the transaction
// had done is not known to be undone.
func TestAFailureAfterBeginIsNotRetried(t *testing.T) {
	f, dsn := newPoolFake(t)
	k := poolKind(dsn, time.Now)
	t.Cleanup(k.close)
	if err := readOne(k); err != nil {
		t.Fatalf("the first operation: %v", err)
	}
	f.mu.Lock()
	f.closedAt = func(_ int, query string) bool { return query == "SELECT 1" }
	f.mu.Unlock()
	var ran int
	err := k.transact(pgRead, func(tx pgTx) error {
		ran++
		_, err := tx.exec("SELECT 1")
		return err
	})
	if !isTransportFailure(err) {
		t.Fatalf("an operation whose statement after BEGIN fails: %v", err)
	}
	if ran != 1 || f.beginsOn(1) != 2 || f.accepted() != 1 {
		t.Fatalf("the operation ran %d times, began %d times on the connection, on %d connections: want 1, 2, 1", ran, f.beginsOn(1), f.accepted())
	}
	var unknown pgCommitUnknown
	if errors.As(err, &unknown) {
		t.Fatalf("a failed statement is not a commit of unknown outcome: %v", err)
	}
}

// A connection that sat idle longer than the bound is closed at checkout
// and the operation is served on a new one; within the bound the same
// connection is handed out again.
func TestAConnectionIdlePastTheBoundIsNotHandedOut(t *testing.T) {
	for _, tc := range []struct {
		name     string
		idle     time.Duration
		accepted int
	}{
		{"within the bound", pgIdleBound - time.Second, 1},
		{"past the bound", pgIdleBound + time.Second, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, dsn := newPoolFake(t)
			now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
			var mu sync.Mutex
			clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
			k := poolKind(dsn, clock)
			t.Cleanup(k.close)
			if err := readOne(k); err != nil {
				t.Fatalf("the first operation: %v", err)
			}
			mu.Lock()
			now = now.Add(tc.idle)
			mu.Unlock()
			if err := readOne(k); err != nil {
				t.Fatalf("the second operation: %v", err)
			}
			if got := f.accepted(); got != tc.accepted {
				t.Fatalf("%d connections were opened, want %d", got, tc.accepted)
			}
			// the one closed at checkout is closed, not kept idle
			k.pool.mu.Lock()
			idle := len(k.pool.idle)
			k.pool.mu.Unlock()
			if idle != 1 {
				t.Fatalf("%d connections idle after the operation, want 1", idle)
			}
		})
	}
}
