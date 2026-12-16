package main

// The caller identity key file re-read (ADR-0064, "Amendment (2026-11-29):
// the caller identity key file"): from engine version 53, each re-read,
// SIGHUP's or the watcher's, reads the key file identity.keys names as well
// as the configuration file. A key file that changed alone is read under
// the start's own checks and replaces the key set in force in one step,
// after its operator-journal entry is durable; a key file that changed
// beside the configuration file or the signing key refuses the re-read.

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

// identityKeysRereadKind is the operator journal's body of an identity key
// re-read, a body of its own beside platformRereadKind: its added and
// removed are key ids, and one body keeps one shape for a verifier.
const identityKeysRereadKind = "identity-keys-reread"

// The fixed sentences a refused identity key re-read gives as its reason,
// beside the platform re-read's reasonOneChange and reasonJournal.
const (
	reasonKeysUnread     = "the caller identity key file could not be read or does not load"
	reasonKeysUntrusted  = "the caller identity key file, or the way to it, could be written by a user other than root and the signer"
	reasonKeysEntryBound = "the entry would pass 4096 bytes: add or remove fewer keys per re-read"
)

// identityRereadReasons are the reasons an identity-keys-reread body may
// give.
var identityRereadReasons = map[string]bool{reasonKeysUnread: true, reasonKeysUntrusted: true, reasonOneChange: true, reasonJournal: true, reasonKeysEntryBound: true}

// keyFileRead is the key file as one re-read read it: its bytes and their
// SHA-256, or why it could not be read; untrusted is why holdKeyFile
// refused it, its bytes then read for their digest alone.
type keyFileRead struct {
	data      []byte
	digest    string
	err       error
	untrusted error
	// resolved is the path the hold resolved the way to, "" where it
	// refused it
	resolved string
}

// readKeyFile reads the key file as the start reads it (loadIdentity): a
// regular file, at most maxKeySetBytes.
func readKeyFile(path string) keyFileRead {
	data, err := readBounded(path, maxKeySetBytes)
	if err != nil {
		return keyFileRead{err: err}
	}
	return keyFileRead{data: data, digest: rereadDigest(data)}
}

// holdKeyFile holds the caller identity key file to the trusted-file rule,
// at start and at each re-read from version 53 (ADR-0064's amendment, F):
// its way as the seed's is held (trustedFile: each directory root's or the
// signer's and written by its owner alone or sticky, each link root's or
// the signer's), and the file the way arrives at owned by root or the
// signer and written by its owner alone, so no other user can put a key
// in it. It returns the path the way resolved to. A file not there is left
// to the read (readKeyFileHeld), which refuses it as one that cannot be
// read, and holds the file it opens, by its descriptor, to the same owner
// and mode: a file put at the path after this look is judged too.
func holdKeyFile(path string, host engineHost) (string, error) {
	resolved, err := trustedFile(path, host.euid, linkOwners{other: host.euid}, host)
	if err != nil {
		return "", err
	}
	owner, err := host.fileOwner(resolved)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return resolved, nil
	case err != nil:
		return "", fmt.Errorf("%s: %v", resolved, err)
	}
	if err := keyFileOwnerRefusal(resolved, owner.uid, owner.mode, host.euid); err != nil {
		return "", err
	}
	return resolved, nil
}

// keyFileOwnerRefusal is why a key file of owner uid and mode may not be
// read as the caller identity key file of a gateway running as euid, or
// nil: owned by root or euid and written by its owner alone.
func keyFileOwnerRefusal(path string, uid int, mode os.FileMode, euid int) error {
	switch {
	case uid != 0 && uid != euid:
		return fmt.Errorf("%s is owned by uid %d, neither root nor uid %d, so its owner could put a key in it", path, uid, euid)
	case mode&0o022 != 0:
		return fmt.Errorf("%s is writable beyond its owner (mode %04o), so another user could put a key in it; run: chmod go-w %s", path, mode.Perm(), path)
	}
	return nil
}

// readKeyFileHeld reads the key file at path through one descriptor, a
// regular file of at most maxKeySetBytes, and holds the file it opened to
// keyFileOwnerRefusal by that descriptor (keyFileOwnerOf), so the file read
// is the file judged: untrusted is why it is refused, its bytes read even
// then, for the digest a refusal's entry names alone.
func readKeyFileHeld(path string, euid int) (data []byte, untrusted, err error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	untrusted = keyFileOwnerOf(path, info, euid)
	data, err = readBoundedFrom(file, path, maxKeySetBytes)
	if err != nil {
		return nil, nil, err
	}
	return data, untrusted, nil
}

// readHeldKeyFile is the key file as a re-read reads it: held first, as
// the start held it, then the file the way resolved to read. A file the
// rule refuses is read for its digest alone, so the refusal's entry names
// the bytes it refused; nothing in it is loaded.
func (r *platformReread) readHeldKeyFile() keyFileRead {
	return r.readHeldKeyFileAt(r.keysPath)
}

// readHeldKeyFileAt is readHeldKeyFile of the key file at path: the
// caller identity's, or the front's (front_keys_reread.go).
func (r *platformReread) readHeldKeyFileAt(path string) keyFileRead {
	resolved, err := holdKeyFile(path, r.keysHost)
	if err != nil {
		k := readKeyFile(path)
		k.data, k.untrusted = nil, err
		return k
	}
	data, untrusted, err := readKeyFileHeld(resolved, r.keysHost.euid)
	if err != nil {
		return keyFileRead{err: err, resolved: resolved}
	}
	k := keyFileRead{data: data, digest: rereadDigest(data), resolved: resolved}
	if untrusted != nil {
		k.data, k.untrusted = nil, untrusted
	}
	return k
}

// keySetDiff is the key ids of next not in old (added) and of old not in
// next (removed), each in byte order. A key id in both whose key or
// algorithm differs is in both: its old key removed, its new one added.
func keySetDiff(old, next map[string]publicKey) (added, removed []string) {
	for kid, key := range next {
		was, held := old[kid]
		if !held || !sameKey(was, key) {
			added = append(added, kid)
		}
	}
	for kid, key := range old {
		now, kept := next[kid]
		if !kept || !sameKey(key, now) {
			removed = append(removed, kid)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

// sameKey is whether two keys verify alike: one algorithm and one public
// key.
func sameKey(a, b publicKey) bool {
	k, comparable := a.key.(interface{ Equal(crypto.PublicKey) bool })
	return a.alg == b.alg && comparable && k.Equal(b.key)
}

// identityRereadBody is the operator journal's body of an identity key
// re-read: its outcome, the key ids added and removed, the SHA-256 of the
// key file read, and on a refusal its reason. It holds no key.
func identityRereadBody(outcome string, added, removed []string, digest, reason string) *vObject {
	list := func(ids []string) vArray {
		out := vArray{}
		for _, id := range ids {
			out = append(out, vString(id))
		}
		return out
	}
	body := newObject()
	body.set("kind", vString(identityKeysRereadKind))
	body.set("outcome", vString(outcome))
	body.set("added", list(added))
	body.set("removed", list(removed))
	body.set("keyFile", vString(digest))
	if reason != "" {
		body.set("reason", vString(reason))
	}
	return body
}

// rereadKeyIDs is whether v is an identity-keys-reread body's added or
// removed: an array of key ids, each a string of at least one byte, in
// byte order with no id twice. An id may be in both arrays, where its key
// was replaced.
func rereadKeyIDs(v value) bool {
	items, isArray := v.(vArray)
	if !isArray {
		return false
	}
	previous := ""
	for i, item := range items {
		id, isString := item.(vString)
		if !isString || id == "" || i > 0 && string(id) <= previous {
			return false
		}
		previous = string(id)
	}
	return true
}

// identityChange is whether a re-read's key file changed from the one in
// force: false where the re-read reads none (k nil: no identity read from
// a file) or the file is the one in force, and a refusal where it could not
// be read, whatever else changed: the re-read cannot tell whether it did.
func (r *platformReread) identityChange(k *keyFileRead) (changed bool, refusal *rereadRefusal) {
	switch {
	case k == nil:
		return false, nil
	case k.untrusted != nil:
		// journaled where the file could be read for its digest
		return false, &rereadRefusal{keys: true, reason: reasonKeysUntrusted, detail: fmt.Sprintf("identity.keys: %v", k.untrusted), digest: k.digest}
	case k.err != nil:
		// no digest: the refusal is said and on /posture, and not journaled
		return false, &rereadRefusal{keys: true, reason: reasonKeysUnread, detail: fmt.Sprintf("identity.keys: %v", k.err)}
	}
	return k.digest != r.keysDigest, nil
}

// applyKeys is an identity key re-read: the key file changed alone. The
// file is read as the start reads it (parseKeySet: each key's form, a set
// of no key refused), the entry appended durably, then the key set in
// force replaced in one step. A call verified before the swap keeps the
// caller it proved; one verified after it is verified against the new set
// alone.
func (r *platformReread) applyKeys(g *gatewayService, k keyFileRead, said io.Writer) *rereadRefusal {
	keys, err := parseKeySet(k.data)
	if err != nil {
		return &rereadRefusal{keys: true, reason: reasonKeysUnread, detail: fmt.Sprintf("identity.keys: %v", err), digest: k.digest}
	}
	added, removed := keySetDiff(g.identity.keySet().keys, keys)
	// the journal's entry, durably, before the swap
	if err := g.appendRereadEntry(identityRereadBody(rereadApplied, added, removed, k.digest, "")); err != nil {
		reason := reasonJournal
		if errors.Is(err, errJournalPastBound) {
			reason = reasonKeysEntryBound
		}
		return &rereadRefusal{keys: true, reason: reason, detail: err.Error(), digest: k.digest, journalAttempted: true}
	}
	// the swap: one pointer, so a verification reads the old set or the
	// new one, whole
	g.identity.keysNow.Store(&keySet{keys: keys, digest: k.digest})
	g.httpWorkers.retire()
	r.keysDigest, r.keysCount = k.digest, len(keys)
	r.setView(rereadView{outcome: rereadApplied, at: r.stamp()})
	fmt.Fprintf(said, "reread: applied: caller identity keys: %d added, %d removed; the key file in force has SHA-256 %s and holds %d keys\n",
		len(added), len(removed), k.digest, len(keys))
	return nil
}

// configurationChanged is whether a member of the configuration file other
// than the signing key's differs from the configuration in force: the
// change a platform re-read makes.
func configurationChanged(in, doc *vObject) bool {
	members := map[string]bool{}
	for _, name := range in.names {
		members[name] = true
	}
	for _, name := range doc.names {
		members[name] = true
	}
	for name := range members {
		if !slices.Contains(signingMembers, name) && memberDiffers(in, doc, name) {
			return true
		}
	}
	return false
}
