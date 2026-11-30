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
//   - neither may be written by others, nor the directory by its group;
//   - neither carries a POSIX access ACL, nor the directory a default ACL:
//     an ACL's named entries are bounded by the mask the group bits then
//     show, so the mode alone would not say who else may write either;
//   - the socket may be written by its group only where that group is the
//     gateway's own (its effective gid) and no platform's user, grant user
//     or the MCP server's user is a member of it, by its primary group or a
//     supplementary one, as the group database answers at the connect: on
//     Linux connecting to a socket takes write on it, so a member of a group
//     the socket gives write to could log in to the database without a
//     password, as the connector's credential;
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
	"os/user"
	"path"
	"strconv"
	"strings"
	"sync"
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
	// own are uids no owner may be whatever the platforms, each with who
	// runs as it: the gateway's own.
	own map[int]string
	// group is the gateway's own group, its effective gid: the one group
	// the socket may give write to.
	group int

	// mu holds heldApart and members, which a platform re-read replaces
	// (holdPlatforms) while a connect judges the socket by them
	mu sync.RWMutex
	// heldApart are the uids no owner may be, each with who runs as it:
	// every platform's user and grant user, and the MCP server's.
	heldApart map[int]string
	// members are the accounts none of which may be a member of that group
	// where the socket gives it write: every platform's user and grant
	// user, and the MCP server's.
	members []pgSocketMember
}

// storeSocketHeldApart is who of platforms, and the MCP server's user, no
// owner of the store's socket may be, by uid, and who may be no member of a
// group the socket gives write to, by name: each platform's user and grant
// user, and the MCP server's.
func storeSocketHeldApart(platforms []platformConfig) (map[int]string, []pgSocketMember) {
	held := map[int]string{frontendUID: "the MCP server's user"}
	members := []pgSocketMember{{frontendUser, "the MCP server's user"}}
	for _, p := range platforms {
		held[p.uid] = fmt.Sprintf("platform %s's user", p.name)
		members = append(members, pgSocketMember{p.user, held[p.uid]})
		if p.grant != nil {
			held[p.grant.uid] = fmt.Sprintf("platform %s's grant user", p.name)
			members = append(members, pgSocketMember{p.grant.user, held[p.grant.uid]})
		}
	}
	return held, members
}

// holdPlatforms holds the socket apart from platforms' users and grant
// users, and the MCP server's, in place of those it held: a platform
// re-read's set in force, with the platforms whose teardown has not ended
// (ADR-0064 §5, §6). A removed platform's users drop out once they are in
// neither.
func (p *pgSocketPolicy) holdPlatforms(platforms []platformConfig) {
	held, members := storeSocketHeldApart(platforms)
	p.mu.Lock()
	p.heldApart, p.members = held, members
	p.mu.Unlock()
}

// holding is a policy of p's connector, group and own uids that holds the
// socket apart from platforms' users and grant users alone: what a re-read
// judges the socket by for the platforms it adds, as a connect judges it
// for the start's.
func (p *pgSocketPolicy) holding(platforms []platformConfig) *pgSocketPolicy {
	held, members := storeSocketHeldApart(platforms)
	return &pgSocketPolicy{connector: p.connector, own: p.own, group: p.group, heldApart: held, members: members}
}

// pgSocketMember is an account, by name, with who runs as it.
type pgSocketMember struct{ name, who string }

// pgUserGroups is every group a user is a member of, its primary group and
// its supplementary ones, as the group database answers; a test replaces
// it.
var pgUserGroups = func(name string) ([]int, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	ids, err := account.GroupIds()
	if err != nil {
		return nil, err
	}
	var gids []int
	for _, id := range append(ids, account.Gid) {
		gid, err := strconv.Atoi(id)
		if err != nil {
			return nil, fmt.Errorf("gid %q is not a number", id)
		}
		gids = append(gids, gid)
	}
	return gids, nil
}

// pgSocketEntry is what lstat(2) reports of the socket or its directory.
type pgSocketEntry struct {
	uid  int
	gid  int
	perm os.FileMode
	link bool
	// kind is true for a directory where the directory is judged, and for
	// a socket where the socket is
	kind bool
	// acl is whether the entry carries a POSIX access ACL
	// (system.posix_acl_access), and defaultACL a default one
	// (system.posix_acl_default), which a directory alone may carry
	acl, defaultACL bool
}

// owner refuses a uid that may not own the socket, its directory, or the
// process that listens on it. None of the sentences names the path, which
// the connection string gives.
func (p *pgSocketPolicy) owner(what string, uid int) error {
	p.mu.RLock()
	who, held := p.heldApart[uid]
	p.mu.RUnlock()
	if own, isOwn := p.own[uid]; isOwn {
		who, held = own, true
	}
	if held {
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
	if e.acl || (dir && e.defaultACL) {
		return &pgTransportError{what + " carries a POSIX ACL, whose named entries its mode does not show, so who else may write it is not known; nothing was sent"}
	}
	if e.perm&0o002 != 0 || (dir && e.perm&0o020 != 0) {
		return &pgTransportError{fmt.Sprintf("%s may be written by others, or a directory by its group (mode %04o); nothing was sent", what, e.perm)}
	}
	if e.perm&0o020 != 0 {
		return p.writingGroup(e.gid)
	}
	return nil
}

// writingGroup holds the group a socket gives write to: the gateway's own,
// with none of the accounts held apart among its members.
func (p *pgSocketPolicy) writingGroup(gid int) error {
	if gid != p.group {
		return &pgTransportError{fmt.Sprintf("the socket may be written by its group, gid %d, which is not the gateway's own group, gid %d; nothing was sent", gid, p.group)}
	}
	// a re-read replaces members whole and never changes one in place
	p.mu.RLock()
	members := p.members
	p.mu.RUnlock()
	for _, m := range members {
		gids, err := pgUserGroups(m.name)
		if err != nil {
			return &pgTransportError{fmt.Sprintf("the groups of %s could not be read, so the socket's group, which may write it, is not known to leave it out; nothing was sent", m.who)}
		}
		for _, member := range gids {
			if member == gid {
				return &pgTransportError{fmt.Sprintf("the socket may be written by its group, gid %d, of which %s is a member, who could log in to the database through it; nothing was sent", gid, m.who)}
			}
		}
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
