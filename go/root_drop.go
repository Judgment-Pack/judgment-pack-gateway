package main

// A signer started as root drops to the engine user its configuration names
// (engineVersion 53, docs/adr/0065-a-signer-started-as-root-drops-to-the-engine-user-on-every-thread.md):
// before the start reads anything but the configuration, on every thread,
// it keeps its capabilities across the switch, switches to the user and its
// groups, cuts its sets to CAP_SETUID, CAP_SETGID and CAP_KILL, and locks
// its securebits. Then it reads its own status back, thread by thread, and
// refuses to start unless every set and every id is exactly what was asked;
// the non-root checks (engineRefusals, capabilityRefusal) then run on the
// result unchanged. The system calls are root_drop_linux.go's; what is
// verified, and the lines that report it, are here.

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// dropRootVersion is the engine configuration version from which
// engineUser is read (ADR-0065).
const dropRootVersion = "53"

// keptCapabilities are the three capabilities a dropped signer keeps: the
// ones it switches each source to its platform's user with and ends a
// source's group with, as the non-root layout holds them.
const keptCapabilities uint64 = 1<<capSetuid | 1<<capSetgid | 1<<capKill

// The securebits (linux/securebits.h) a dropped signer holds: no uid 0 is
// given capabilities by an exec, no change of uid adjusts the capability
// sets, and the keep-capabilities flag is off; each of the three locked,
// so that nothing the process does later can change them.
const (
	secbitNoroot              = 1 << 0
	secbitNorootLocked        = 1 << 1
	secbitNoSetuidFixup       = 1 << 2
	secbitNoSetuidFixupLocked = 1 << 3
	secbitKeepCaps            = 1 << 4
	secbitKeepCapsLocked      = 1 << 5
	droppedSecurebits         = secbitNoroot | secbitNorootLocked | secbitNoSetuidFixup | secbitNoSetuidFixupLocked | secbitKeepCapsLocked
)

// parseEngineUser is the engineUser member: a user name, from
// dropRootVersion, never root's, and never beside rootSigner, which
// accepts the root the member drops from; "" where it is absent.
func parseEngineUser(obj *vObject, version string, rootSigner bool) (string, error) {
	if _, present := obj.get("engineUser"); !present {
		return "", nil
	}
	if !versionAtLeast(version, dropRootVersion) {
		return "", fmt.Errorf("engineUser is a version-%s member; engineVersion %s has no engineUser", dropRootVersion, version)
	}
	name, err := requireString(obj, "engineUser")
	if err != nil || name == "" || strings.ContainsAny(name, ":/\x00 \t\n\r") {
		return "", errors.New("engineUser is the name of a user of this host: a non-empty string with no space, colon, slash or NUL")
	}
	if name == "root" {
		return "", errors.New("engineUser names root, which the signer drops from; it names the signer's own user")
	}
	if rootSigner {
		return "", errors.New(`engineUser and rootSigner together: with engineUser a signer started as root drops it, so there is no root signer to accept; remove rootSigner`)
	}
	return name, nil
}

// rootDropTarget is the engine user as the host's account files name it:
// its uid, its primary group, and every group it is in, sorted, each
// once, the primary among them.
type rootDropTarget struct {
	name     string
	uid, gid int
	groups   []int
}

// rootDropTargetRefusal is why a resolved engine user is not one a signer
// may drop to, or nil: root's uid or group, which reads what root's group
// may, or the MCP server's user, whose process could then reach the seed.
// A platform's user is refused after the drop, by engineRefusals, as the
// signer's own.
func rootDropTargetRefusal(t rootDropTarget) error {
	switch {
	case t.uid == 0:
		return fmt.Errorf("user %s has uid 0, which is root", t.name)
	case t.gid == 0:
		return fmt.Errorf("user %s has group 0, which is root's", t.name)
	case slices.Contains(t.groups, 0):
		return fmt.Errorf("user %s is in group 0, which is root's", t.name)
	case t.uid == frontendUID || t.name == frontendUser:
		return fmt.Errorf("user %s is the MCP server's (%s)", t.name, frontendUser)
	case !slices.Contains(t.groups, t.gid):
		return fmt.Errorf("user %s: its groups do not include its primary group", t.name)
	}
	return nil
}

// rootDropped is a drop made and verified at this start: the user, and the
// number of threads whose status was read back.
type rootDropped struct {
	target  rootDropTarget
	threads int
}

// threadStatus is what the kernel reports of one thread in its status
// file that the drop is verified by.
type threadStatus struct {
	capEff, capPrm, capInh, capAmb, capBnd uint64
	uid, gid                               [4]int // real, effective, saved, filesystem
	groups                                 []int
}

// threadStatusFields are the fields parseThreadStatus requires, each once.
var threadStatusFields = []string{"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"}

// parseThreadStatus reads the fields the drop is verified by from a status
// file the kernel wrote: each of threadStatusFields exactly once, the
// capability sets as sixteen hexadecimal digits, Uid and Gid as four
// decimal ids, Groups as zero or more. Anything else in one of those
// fields is refused, never read as empty.
func parseThreadStatus(text string) (threadStatus, error) {
	var st threadStatus
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		field, value, ok := strings.Cut(line, ":")
		if !ok || !slices.Contains(threadStatusFields, field) {
			continue
		}
		if seen[field] {
			return threadStatus{}, fmt.Errorf("status names %s twice", field)
		}
		seen[field] = true
		words := strings.Fields(value)
		switch field {
		case "Uid", "Gid":
			if len(words) != 4 {
				return threadStatus{}, fmt.Errorf("status %s has %d ids, not four", field, len(words))
			}
			ids := &st.uid
			if field == "Gid" {
				ids = &st.gid
			}
			for i, w := range words {
				id, err := statusID(w)
				if err != nil {
					return threadStatus{}, fmt.Errorf("status %s: %v", field, err)
				}
				ids[i] = id
			}
		case "Groups":
			for _, w := range words {
				id, err := statusID(w)
				if err != nil {
					return threadStatus{}, fmt.Errorf("status Groups: %v", err)
				}
				st.groups = append(st.groups, id)
			}
		default:
			if len(words) != 1 || len(words[0]) != 16 {
				return threadStatus{}, fmt.Errorf("status %s is not sixteen hexadecimal digits", field)
			}
			set, err := strconv.ParseUint(words[0], 16, 64)
			if err != nil {
				return threadStatus{}, fmt.Errorf("status %s is not sixteen hexadecimal digits", field)
			}
			*map[string]*uint64{"CapInh": &st.capInh, "CapPrm": &st.capPrm, "CapEff": &st.capEff, "CapBnd": &st.capBnd, "CapAmb": &st.capAmb}[field] = set
		}
	}
	for _, field := range threadStatusFields {
		if !seen[field] {
			return threadStatus{}, fmt.Errorf("status names no %s", field)
		}
	}
	return st, nil
}

// statusID is one decimal id of a status file: digits alone.
func statusID(word string) (int, error) {
	id, err := strconv.ParseUint(word, 10, 32)
	if err != nil || strings.TrimLeft(word, "0123456789") != "" {
		return 0, fmt.Errorf("%q is not an id", word)
	}
	return int(id), nil
}

// droppedRefusal is why one thread's status is not the drop asked for, or
// nil: every uid the engine user's, every gid its group's, its groups
// exactly the user's, effective, permitted and bounding sets exactly the
// three, and nothing inheritable or ambient.
func droppedRefusal(st threadStatus, t rootDropTarget) error {
	for _, id := range st.uid {
		if id != t.uid {
			return fmt.Errorf("Uid reads %v, not %d four times", st.uid, t.uid)
		}
	}
	for _, id := range st.gid {
		if id != t.gid {
			return fmt.Errorf("Gid reads %v, not %d four times", st.gid, t.gid)
		}
	}
	groups := slices.Clone(st.groups)
	slices.Sort(groups)
	if groups = slices.Compact(groups); !slices.Equal(groups, t.groups) || len(groups) != len(st.groups) {
		return fmt.Errorf("Groups reads %v, not %v", st.groups, t.groups)
	}
	sets := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"CapEff", st.capEff, keptCapabilities}, {"CapPrm", st.capPrm, keptCapabilities},
		{"CapInh", st.capInh, 0}, {"CapAmb", st.capAmb, 0}, {"CapBnd", st.capBnd, keptCapabilities},
	}
	for _, s := range sets {
		if s.got != s.want {
			return fmt.Errorf("%s reads %016x, not %016x", s.name, s.got, s.want)
		}
	}
	return nil
}

// securebitsRefusal is why the securebits read back are not the ones a
// dropped signer holds, or nil.
func securebitsRefusal(bits uintptr) error {
	if bits != droppedSecurebits {
		return fmt.Errorf("securebits read %#x, not %#x (noroot, no-setuid-fixup and keep-caps off, each locked)", bits, droppedSecurebits)
	}
	return nil
}

// verifyThreadStatuses holds every thread's status to the drop: at least
// one, and each exactly as asked.
func verifyThreadStatuses(statuses []string, t rootDropTarget) error {
	if len(statuses) == 0 {
		return errors.New("no thread's status could be read")
	}
	for _, text := range statuses {
		st, err := parseThreadStatus(text)
		if err != nil {
			return err
		}
		if err := droppedRefusal(st, t); err != nil {
			return err
		}
	}
	return nil
}

// startLine is the one line the start says of the drop.
func (d *rootDropped) startLine() string {
	return fmt.Sprintf("engineUser: dropped root to %s (uid %d, gid %d, groups %s) on all %d threads, holding CAP_SETUID, CAP_SETGID and CAP_KILL alone with the bounding set the same, nothing inheritable or ambient, securebits noroot, no-setuid-fixup and keep-caps off, each locked; a signer holding CAP_SETUID can still switch to any user",
		d.target.name, d.target.uid, d.target.gid, joinIDs(d.target.groups), d.threads)
}

func joinIDs(ids []int) string {
	words := make([]string, len(ids))
	for i, id := range ids {
		words[i] = strconv.Itoa(id)
	}
	return strings.Join(words, ",")
}

// protectionRootDrop is the posture line a signer that dropped root at its
// start adds (ADR-0065); one that did not reports no such line.
const protectionRootDrop = "signer-root-drop"

// startRootDrop is the drop this process made at its start, set once
// before any goroutine of the gateway's runs and read by /posture; nil
// where none was made.
var startRootDrop *rootDropped

// rootDropLines is the signer-root-drop line: enforced where the drop was
// made and verified, naming no account, which a public report never does.
func rootDropLines(d *rootDropped) []postureLine {
	if d == nil {
		return nil
	}
	return []postureLine{{protectionRootDrop, postureEnforced, "the signer started as root and dropped to the configured engine user on every thread, holding CAP_SETUID, CAP_SETGID and CAP_KILL alone, its bounding set the same, nothing inheritable or ambient, and its securebits locked so that no switch to uid 0 regains a capability; a signer holding CAP_SETUID can still switch to any user"}}
}

// rootDropAtStart is the first step of serve --config and posture --config
// (ADR-0065). The configuration file is read and parsed, as root, for its
// engineUser alone; nothing else is read before the drop. With no
// engineUser it does nothing. Started as another user than root, the
// process must already be the engine user, and nothing is switched. Started
// as root, it drops to the engine user on every thread and reads every
// thread's status back, refusing unless each is exactly as asked. The
// caller reads the configuration again, as the dropped user, and holds
// that reading to name the same engineUser. Any refusal leaves the process
// to exit with nothing written.
func rootDropAtStart(path string, euid int, account func(string) (int, string, error)) (*rootDropped, string, error) {
	data, err := readBounded(path, maxEngineConfigBytes)
	if err != nil {
		return nil, "", fmt.Errorf("engine configuration: %v", err)
	}
	cfg, err := parseEngineConfig(data)
	if err != nil {
		return nil, "", err
	}
	if cfg.engineUser == "" {
		return nil, "", nil
	}
	if euid != 0 {
		uid, _, err := account(cfg.engineUser)
		if err != nil {
			return nil, "", fmt.Errorf("engineUser: %v", err)
		}
		if uid != euid {
			return nil, "", fmt.Errorf("engineUser names %s (uid %d), and the signer was started as uid %d: it drops to the engine user from root alone, and started as another user it switches to none", cfg.engineUser, uid, euid)
		}
		return nil, cfg.engineUser, nil
	}
	target, err := resolveRootDropTarget(cfg.engineUser)
	if err != nil {
		return nil, "", fmt.Errorf("engineUser: %v", err)
	}
	if err := dropRootTo(target); err != nil {
		return nil, "", fmt.Errorf("engineUser: dropping root to %s: %v; the engine does not start", target.name, err)
	}
	threads, err := verifyRootDropped(target)
	if err != nil {
		return nil, "", fmt.Errorf("engineUser: dropping root to %s: %v; the engine does not start", target.name, err)
	}
	return &rootDropped{target: target, threads: threads}, cfg.engineUser, nil
}

// sameEngineUser holds the configuration read after the drop to the one
// read before it: a file replaced between the two reads is refused.
func sameEngineUser(before, after string) error {
	if before != after {
		return fmt.Errorf("engine configuration: engineUser read %q before the drop and %q after it; the file changed between the two reads", before, after)
	}
	return nil
}
