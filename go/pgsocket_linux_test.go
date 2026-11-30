//go:build linux

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
		socket: &pgSocketPolicy{connector: os.Getuid(), heldApart: map[int]string{}, group: os.Getegid()}}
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

	// no other write on either, and no group write on the directory
	socket := pgSocketPath(dir, "5432")
	for _, path := range []string{dir, socket} {
		for _, mode := range []os.FileMode{0o757, 0o752} {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			refusedSaying(t, pgSocketConnect(t, d), "written by others", dir)
			if err := os.Chmod(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	refusedSaying(t, pgSocketConnect(t, d), "or a directory by its group", dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	// group write on the socket: admitted in the gateway's own group with
	// no platform user a member; refused with one a member, or in another
	// group
	if err := os.Chmod(socket, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("a socket 0770 in the gateway's own group, no platform user a member: %v", err)
	}
	realGroups := pgUserGroups
	t.Cleanup(func() { pgUserGroups = realGroups })
	member := d
	member.socket = &pgSocketPolicy{connector: os.Getuid(), heldApart: map[int]string{}, group: os.Getegid(), members: []pgSocketMember{{"engine-test-1", "platform a's user"}}}
	pgUserGroups = func(string) ([]int, error) { return []int{65601, os.Getegid()}, nil }
	refusedSaying(t, pgSocketConnect(t, member), "of which platform a's user is a member", dir)
	pgUserGroups = func(string) ([]int, error) { return []int{65601}, nil }
	if err := pgSocketConnect(t, member); err != nil {
		t.Fatalf("a socket 0770 whose group has no platform member: %v", err)
	}
	pgUserGroups = realGroups
	another := d
	another.socket = &pgSocketPolicy{connector: os.Getuid(), heldApart: map[int]string{}, group: os.Getegid() + 1}
	refusedSaying(t, pgSocketConnect(t, another), "not the gateway's own group", dir)
	if err := os.Chmod(socket, 0o755); err != nil {
		t.Fatal(err)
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

// posixACL is a system.posix_acl_access value: the owner, a named user
// 65601 who may write, the owning group, the mask and others, each read
// and execute but the owner's and the named user's.
func posixACL() []byte {
	var b []byte
	le32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	entry := func(tag, perm uint16, id uint32) {
		b = binary.LittleEndian.AppendUint16(b, tag)
		b = binary.LittleEndian.AppendUint16(b, perm)
		le32(id)
	}
	le32(2)
	entry(0x01, 7, 0xffffffff)
	entry(0x02, 6, 65601)
	entry(0x04, 5, 0xffffffff)
	entry(0x10, 5, 0xffffffff)
	entry(0x20, 5, 0xffffffff)
	return b
}

// A socket or a directory carrying a POSIX access ACL, and a directory
// carrying a default one, is refused at the connect: the ACL's named
// entries are bounded by the mask its group bits show, so its mode would
// not say who else may write it. An ACL that cannot be read refuses too;
// ENODATA and ENOTSUP are no ACL.
func TestTheStoreSocketCarryingAPOSIXACLIsRefused(t *testing.T) {
	dir, d := pgSocketFixture(t)
	socket := pgSocketPath(dir, "5432")
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("no ACL on either: %v", err)
	}
	real := pgSocketXattr
	t.Cleanup(func() { pgSocketXattr = real })
	for _, tc := range []struct {
		path, name, says string
		err              error
	}{
		{socket, "system.posix_acl_access", "the socket carries a POSIX ACL", nil},
		{dir, "system.posix_acl_access", "the socket's directory carries a POSIX ACL", nil},
		{dir, "system.posix_acl_default", "the socket's directory carries a POSIX ACL", nil},
		{socket, "system.posix_acl_access", "the socket's ACL could not be read", syscall.EACCES},
	} {
		pgSocketXattr = func(path, name string) (bool, error) {
			if path == tc.path && name == tc.name {
				return tc.err == nil, tc.err
			}
			return false, nil
		}
		refusedSaying(t, pgSocketConnect(t, d), tc.says, dir)
	}
	// a socket's default ACL is never asked for: a socket carries none
	pgSocketXattr = func(path, name string) (bool, error) {
		return path == socket && name == "system.posix_acl_default", nil
	}
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("a socket's default ACL was judged: %v", err)
	}
	pgSocketXattr = real

	// a real ACL, where this filesystem keeps one
	if err := syscall.Setxattr(dir, "system.posix_acl_access", posixACL(), 0); err != nil {
		if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EPERM) {
			t.Logf("this filesystem keeps no ACL (%v): the getxattr names are not tried on a real one", err)
			return
		}
		t.Fatal(err)
	}
	refusedSaying(t, pgSocketConnect(t, d), "the socket's directory carries a POSIX ACL", dir)
	if err := syscall.Removexattr(dir, "system.posix_acl_access"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("the ACL removed: %v", err)
	}
}
