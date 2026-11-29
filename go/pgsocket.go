package main

// The socket form of the store's connection string (engineVersion 53,
// docs/adr/0031-a-second-storage-kind-on-postgresql.md, amended for #646):
// postgresql://user@/database?host=/abs/dir&sslmode=disable reaches the
// database through the Unix-domain socket <dir>/.s.PGSQL.<port> of a
// connector that adds the login's credential itself and carries TLS to the
// database. A login there may give no password: nothing then proves the
// server is the gateway's by a SCRAM exchange, and what stands in for that
// proof is who owns the socket, which the gateway checks at each connect
// (pgDialSocket):
//
//   - neither the socket's directory nor the socket is a symbolic link, and
//     each is what it is named as, a directory and a socket;
//   - each is owned by root or by storage.connectorUser, a uid;
//   - neither is owned by a uid held apart: a platform's user or grant user,
//     the MCP server's user, or the gateway's own;
//   - neither may be written by its group or by others;
//   - the process listening on the socket, as the kernel reports it of the
//     connected socket (SO_PEERCRED), runs as the socket's owner.
//
// The same checks hold a login over the socket that gives a password: SCRAM
// proves the server holds the password's verifier, but over a socket without
// TLS a process that bound the socket could pass the exchange through to the
// server and then read and change every statement after it.

import (
	"fmt"
	"os"
	"path"
	"strings"
)

// storeSocketLoginVersion is the engine configuration version from which the
// store's connection string may take the socket form, with or without a
// password, and storage may name connectorUser.
const storeSocketLoginVersion = "53"

// pgSocketMaxDir bounds the socket's directory: with "/.s.PGSQL." and a
// five-digit port, the socket's path fits the 107 bytes a Unix socket's
// address holds on Linux.
const pgSocketMaxDir = 92

// pgSocketDirForm reports a host= value the socket form takes: an absolute,
// clean directory path within the bound.
func pgSocketDirForm(dir string) bool {
	return strings.HasPrefix(dir, "/") && path.Clean(dir) == dir && len(dir) <= pgSocketMaxDir && !strings.ContainsRune(dir, 0)
}

// pgSocketPath is the socket's path in its directory, the name PostgreSQL's
// clients and servers give it.
func pgSocketPath(dir, port string) string {
	return path.Join(dir, ".s.PGSQL."+port)
}

// pgSocketPolicy is who may own the store's socket and its directory.
type pgSocketPolicy struct {
	// connector is storage.connectorUser, the connector's uid, or 0 where
	// the configuration names none: root alone owns the socket then.
	connector int
	// heldApart are the uids no owner may be, each with who runs as it.
	heldApart map[int]string
}

// pgSocketEntry is what lstat(2) reports of the socket or its directory.
type pgSocketEntry struct {
	uid  int
	perm os.FileMode
	link bool
	// kind is true for a directory where the directory is judged, and for
	// a socket where the socket is
	kind bool
}

// owner refuses a uid that may not own the socket, its directory, or the
// process that listens on it. None of the sentences names the path, which
// the connection string gives.
func (p *pgSocketPolicy) owner(what string, uid int) error {
	if who, held := p.heldApart[uid]; held {
		return &pgTransportError{fmt.Sprintf("%s is owned by uid %d, %s, which the store's socket is held apart from; nothing was sent", what, uid, who)}
	}
	if uid != 0 && uid != p.connector {
		return &pgTransportError{fmt.Sprintf("%s is owned by uid %d, neither root nor storage.connectorUser; nothing was sent", what, uid)}
	}
	return nil
}

// judge holds the socket's directory (dir true) or the socket to the checks.
func (p *pgSocketPolicy) judge(dir bool, e pgSocketEntry) error {
	what, kind := "the socket", "a socket"
	if dir {
		what, kind = "the socket's directory", "a directory"
	}
	if e.link {
		return &pgTransportError{what + " is a symbolic link, which whoever owns it could retarget; nothing was sent"}
	}
	if !e.kind {
		return &pgTransportError{what + " is not " + kind + "; nothing was sent"}
	}
	if err := p.owner(what, e.uid); err != nil {
		return err
	}
	if e.perm&0o022 != 0 {
		return &pgTransportError{fmt.Sprintf("%s may be written by its group or by others (mode %04o); nothing was sent", what, e.perm)}
	}
	return nil
}

// peer holds the process that listens on the socket, by the uid the kernel
// reports of the connected socket, to the socket's owner.
func (p *pgSocketPolicy) peer(uid, socketOwner int) error {
	if err := p.owner("the process listening on the socket", uid); err != nil {
		return err
	}
	if uid != socketOwner {
		return &pgTransportError{fmt.Sprintf("the process listening on the socket runs as uid %d, not as the socket's owner, uid %d; nothing was sent", uid, socketOwner)}
	}
	return nil
}
