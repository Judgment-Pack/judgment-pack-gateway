//go:build linux

package main

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pgSocketFixture is a connector's directory and socket that this test
// owns, at 0755 each, whose listener admits every login without a password
// exchange. Its directory is short: a socket's address holds 107 bytes.
func pgSocketFixture(t *testing.T) (dir string, d pgDSN) {
	t.Helper()
	base := os.TempDir()
	if len(base) > 40 {
		base = "/tmp"
	}
	parent, err := os.MkdirTemp(base, "pgs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(parent) })
	dir = filepath.Join(parent, "c")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", pgSocketPath(dir, "5432"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pgSocketPath(dir, "5432"), 0o755); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(20 * time.Second))
				f := &pgFakeConn{c: c, r: bufio.NewReader(c)}
				var length [4]byte
				if _, err := io.ReadFull(f.r, length[:]); err != nil {
					return
				}
				if _, err := io.ReadFull(f.r, make([]byte, binary.BigEndian.Uint32(length[:])-4)); err != nil {
					return
				}
				f.auth(0, nil)
				f.ready()
				io.Copy(io.Discard, f.r)
			}(c)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})
	d = pgDSN{socketDir: dir, port: "5432", user: "u", database: "d", connectTimeout: 10 * time.Second,
		socket: &pgSocketPolicy{connector: os.Getuid(), heldApart: map[int]string{}}}
	return dir, d
}

func pgSocketConnect(t *testing.T, d pgDSN) error {
	t.Helper()
	c, err := pgConnect(d, time.Now().Add(20*time.Second))
	if err == nil {
		c.conn.Close()
	}
	return err
}

func refusedSaying(t *testing.T, err error, says, dir string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), says) {
		t.Fatalf("not refused with %q: %v", says, err)
	}
	if strings.Contains(err.Error(), dir) {
		t.Fatalf("the refusal names the socket's path: %v", err)
	}
}

// The socket form, end to end on a socket this test owns: admitted, then
// refused by each check at the next connect, the checks being made again
// each time.
func TestTheStoreSocketIsHeldToItsOwnerAtEachConnect(t *testing.T) {
	dir, d := pgSocketFixture(t)
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("a login without a password through a socket its connector owns: %v", err)
	}

	// no group or other write, on the directory and on the socket
	for _, path := range []string{dir, pgSocketPath(dir, "5432")} {
		for _, mode := range []os.FileMode{0o775, 0o757} {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			refusedSaying(t, pgSocketConnect(t, d), "written by its group or by others", dir)
			if err := os.Chmod(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}

	// an owner held apart: a platform's user, or the gateway's own
	held := d
	held.socket = &pgSocketPolicy{connector: os.Getuid(), heldApart: map[int]string{os.Getuid(): "the gateway's own user"}}
	refusedSaying(t, pgSocketConnect(t, held), "the gateway's own user", dir)

	// an owner that is neither root nor connectorUser
	if os.Getuid() != 0 {
		other := d
		other.socket = &pgSocketPolicy{connector: os.Getuid() + 1, heldApart: map[int]string{}}
		refusedSaying(t, pgSocketConnect(t, other), "neither root nor storage.connectorUser", dir)
	}

	// no policy given: refused, never admitted on the file checks' absence
	none := d
	none.socket = nil
	refusedSaying(t, pgSocketConnect(t, none), "given no owner", dir)

	// a symbolic link in the directory's place, swapped in after a connect
	// that was admitted
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatal(err)
	}
	real := dir + "-real"
	if err := os.Rename(dir, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, dir); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, pgSocketConnect(t, d), "the socket's directory is a symbolic link", dir)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(real, dir); err != nil {
		t.Fatal(err)
	}

	// a symbolic link in the socket's place
	linked := filepath.Join(filepath.Dir(dir), "l")
	if err := os.Mkdir(linked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(linked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pgSocketPath(dir, "5432"), pgSocketPath(linked, "5432")); err != nil {
		t.Fatal(err)
	}
	viaLink := d
	viaLink.socketDir = linked
	refusedSaying(t, pgSocketConnect(t, viaLink), "the socket is a symbolic link", linked)

	// a file in the socket's place
	plain := filepath.Join(filepath.Dir(dir), "p")
	if err := os.Mkdir(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pgSocketPath(plain, "5432"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	viaFile := d
	viaFile.socketDir = plain
	refusedSaying(t, pgSocketConnect(t, viaFile), "the socket is not a socket", plain)

	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("the socket restored: %v", err)
	}
}

// The peer's uid as SO_PEERCRED reports it, on a listener this test owns:
// its own uid, admitted; and a listener reported as running as another uid
// than the socket's owner, root or a uid that is not the connector's,
// refused.
func TestTheStoreSocketsPeerRunsAsItsOwner(t *testing.T) {
	dir, d := pgSocketFixture(t)
	conn, err := net.Dial("unix", pgSocketPath(dir, "5432"))
	if err != nil {
		t.Fatal(err)
	}
	uid, err := pgSocketPeerUID(conn.(*net.UnixConn))
	conn.Close()
	if err != nil || uid != os.Getuid() {
		t.Fatalf("SO_PEERCRED reported uid %d, %v; this test runs as %d", uid, err, os.Getuid())
	}
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("a peer that runs as the socket's owner: %v", err)
	}
	real := pgSocketPeerUID
	t.Cleanup(func() { pgSocketPeerUID = real })
	for _, tc := range []struct {
		peer int
		says string
	}{
		{0, "not as the socket's owner"},
		{os.Getuid() + 1, "neither root nor storage.connectorUser"},
	} {
		if tc.peer == os.Getuid() {
			continue
		}
		pgSocketPeerUID = func(*net.UnixConn) (int, error) { return tc.peer, nil }
		refusedSaying(t, pgSocketConnect(t, d), tc.says, dir)
	}
	pgSocketPeerUID = func(*net.UnixConn) (int, error) { return 0, os.ErrPermission }
	refusedSaying(t, pgSocketConnect(t, d), "could not be read", dir)
}
