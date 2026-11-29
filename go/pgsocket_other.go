//go:build !linux

package main

import (
	"net"
	"time"
)

// pgSocketPeerChecked is false here: this platform's standard library reads
// no peer credential of a Unix socket, so the socket form is refused at
// each connect rather than admitted on its file checks alone.
const pgSocketPeerChecked = false

// pgJudgeSocket refuses the socket form here, as pgDialSocket does.
func pgJudgeSocket(pgDSN, *pgSocketPolicy) (pgSocketEntry, error) {
	return pgSocketEntry{}, &pgTransportError{"the socket form of the connection string is admitted on Linux alone, where the kernel reports the uid of the process listening on the socket; nothing was sent"}
}

// pgDialSocket refuses the socket form on a platform where the uid of the
// process listening on the socket cannot be read.
func pgDialSocket(pgDSN, time.Time) (net.Conn, error) {
	return nil, &pgTransportError{"the socket form of the connection string is admitted on Linux alone, where the kernel reports the uid of the process listening on the socket; nothing was sent"}
}
