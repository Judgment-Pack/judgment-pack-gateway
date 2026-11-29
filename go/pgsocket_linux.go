//go:build linux

package main

import (
	"net"
	"os"
	"syscall"
	"time"
)

// pgSocketPeerChecked is true where the kernel reports the uid of the
// process listening on a connected Unix socket, which the socket form needs.
const pgSocketPeerChecked = true

// pgSocketPeerUID is the uid of the process that listens on the connected
// socket, as SO_PEERCRED reports it; a test replaces it.
var pgSocketPeerUID = func(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return int(cred.Uid), nil
}

// pgSocketEntryOf is what lstat(2) reports of path, judged as a directory
// (dir true) or as a socket.
func pgSocketEntryOf(path string, dir bool) (pgSocketEntry, error) {
	what := "the socket"
	if dir {
		what = "the socket's directory"
	}
	info, err := os.Lstat(path)
	if err != nil {
		return pgSocketEntry{}, &pgTransportError{what + " could not be read; nothing was sent"}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return pgSocketEntry{}, &pgTransportError{what + "'s owner could not be determined; nothing was sent"}
	}
	kind := info.Mode().Type() == os.ModeSocket
	if dir {
		kind = info.IsDir()
	}
	return pgSocketEntry{uid: int(st.Uid), gid: int(st.Gid), perm: info.Mode().Perm(), link: info.Mode()&os.ModeSymlink != 0, kind: kind}, nil
}

// pgJudgeSocket holds the socket's directory and the socket the connection
// string's socket form names, each by lstat(2), to policy: the checks a
// connect makes before its dial, and a platform re-read makes of the users
// it adds. It answers the socket as lstat reported it.
func pgJudgeSocket(d pgDSN, policy *pgSocketPolicy) (pgSocketEntry, error) {
	dir, err := pgSocketEntryOf(d.socketDir, true)
	if err != nil {
		return pgSocketEntry{}, err
	}
	if err := policy.judge(true, dir); err != nil {
		return pgSocketEntry{}, err
	}
	sock, err := pgSocketEntryOf(pgSocketPath(d.socketDir, d.port), false)
	if err != nil {
		return pgSocketEntry{}, err
	}
	if err := policy.judge(false, sock); err != nil {
		return pgSocketEntry{}, err
	}
	return sock, nil
}

// pgDialSocket connects to the socket the connection string's socket form
// names, held to its policy at each connect: the directory and the socket by
// lstat(2) before the dial, and the listening process by SO_PEERCRED after
// it. A stat of the connected descriptor reports the client's own end, not
// the socket the path names, so it says nothing of the owner; the peer's
// credential is what ties the connection to the owner the checks admitted,
// whatever was put at the path between the lstat and the connect.
func pgDialSocket(d pgDSN, deadline time.Time) (net.Conn, error) {
	if d.socket == nil {
		return nil, &pgTransportError{"the socket form of the connection string was given no owner to hold the socket to; nothing was sent"}
	}
	sock, err := pgJudgeSocket(d, d.socket)
	if err != nil {
		return nil, err
	}
	path := pgSocketPath(d.socketDir, d.port)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("unix", path)
	if err != nil {
		return nil, pgTransport(err)
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, &pgTransportError{"the socket's connection is not a Unix socket's; nothing was sent"}
	}
	uid, err := pgSocketPeerUID(unixConn)
	if err != nil {
		conn.Close()
		return nil, &pgTransportError{"the uid of the process listening on the socket could not be read; nothing was sent"}
	}
	if err := d.socket.peer(uid, sock.uid); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
