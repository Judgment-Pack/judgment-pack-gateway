package main

// The front's key file re-read (ADR-0075 §6): with mcp.signer, each of the
// signer's re-reads, SIGHUP's or the watcher's, reads the key file
// mcp.signer.frontIdentity.keys names, as it reads identity.keys
// (identity_reread.go), under the same hold and the same rule. A front key
// file that changed alone replaces the front's key set in force in one
// step, after its operator-journal entry, a front-keys-reread body, is
// durable. One that does not load or fails the trusted-file rule refuses
// the re-read, journaled where it read, and the key set in force stays.
// Where the two key files are one file, one change makes two entries, one
// of each body.

import (
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

// frontKeysRereadKind is the operator journal's body of a re-read of the
// front's key file: the shape of identityKeysRereadKind, its added and
// removed key ids of the front's key set.
const frontKeysRereadKind = "front-keys-reread"

// The fixed sentences a refused front key re-read gives as its reason,
// beside reasonOneChange, reasonJournal and reasonKeysEntryBound.
const (
	reasonFrontKeysUnread    = "the MCP front's identity key file could not be read or does not load"
	reasonFrontKeysUntrusted = "the MCP front's identity key file, or the way to it, could be written by a user other than root and the signer"
)

// frontKeysRereadReasons are the reasons a front-keys-reread body may give.
var frontKeysRereadReasons = map[string]bool{reasonFrontKeysUnread: true, reasonFrontKeysUntrusted: true, reasonOneChange: true, reasonJournal: true, reasonKeysEntryBound: true}

// frontKeysRereadBody is the operator journal's body of a front key
// re-read: identityRereadBody's members under its own kind. It holds no
// key.
func frontKeysRereadBody(outcome string, added, removed []string, digest, reason string) *vObject {
	body := identityRereadBody(outcome, added, removed, digest, reason)
	body.set("kind", vString(frontKeysRereadKind))
	return body
}

// installFrontKeys gives the re-read the front's key file the start read,
// and the front's verifier the cell a re-read swaps its key set through;
// nothing without mcp.signer.
func (r *platformReread) installFrontKeys(id *identityConfig) {
	if id == nil || id.front == nil || id.front.verifier.keysPath == "" {
		return
	}
	v := &id.front.verifier
	v.keysNow = new(atomic.Pointer[keySet])
	r.frontKeys = v
	r.frontKeysPath, r.frontKeysDigest, r.seenFrontKeys = v.keysPath, v.keysDigest, v.keysDigest
}

// readFrontKeyFile is the front's key file as a re-read reads it: the
// caller identity key file's read where the two are one file, the way
// either names it, so one change is one read; otherwise read as that one
// is, held first and then read through one descriptor.
func (r *platformReread) readFrontKeyFile(identity *keyFileRead) (k keyFileRead, shared bool) {
	k = r.readHeldKeyFileAt(r.frontKeysPath)
	if identity != nil && (r.frontKeysPath == r.keysPath || k.resolved != "" && k.resolved == identity.resolved) {
		return *identity, true
	}
	return k, false
}

// frontKeysChange is whether a re-read's front key file changed from the
// one in force: false where the re-read reads none (k nil: no mcp.signer)
// or the file is the one in force, and a refusal where it could not be
// read, whatever else changed.
func (r *platformReread) frontKeysChange(k *keyFileRead) (changed bool, refusal *rereadRefusal) {
	switch {
	case k == nil:
		return false, nil
	case k.untrusted != nil:
		return false, &rereadRefusal{frontKeys: true, reason: reasonFrontKeysUntrusted, detail: fmt.Sprintf("mcp.signer.frontIdentity.keys: %v", k.untrusted), digest: k.digest}
	case k.err != nil:
		return false, &rereadRefusal{frontKeys: true, reason: reasonFrontKeysUnread, detail: fmt.Sprintf("mcp.signer.frontIdentity.keys: %v", k.err)}
	}
	return k.digest != r.frontKeysDigest, nil
}

// applyFrontKeys is a front key re-read, as applyKeys is the caller
// identity's: the file read as the start reads it, the entry appended
// durably, then the front's key set in force replaced in one step. A
// forward admitted before the swap completes; one checked after it is
// checked against the new set alone, and a removed key's tokens are refused
// from the swap on.
func (r *platformReread) applyFrontKeys(g *gatewayService, k keyFileRead, said io.Writer) *rereadRefusal {
	keys, err := parseKeySet(k.data)
	if err != nil {
		return &rereadRefusal{frontKeys: true, reason: reasonFrontKeysUnread, detail: fmt.Sprintf("mcp.signer.frontIdentity.keys: %v", err), digest: k.digest}
	}
	added, removed := keySetDiff(r.frontKeys.keySet().keys, keys)
	if err := g.appendRereadEntry(frontKeysRereadBody(rereadApplied, added, removed, k.digest, "")); err != nil {
		reason := reasonJournal
		if errors.Is(err, errJournalPastBound) {
			reason = reasonKeysEntryBound
		}
		return &rereadRefusal{frontKeys: true, reason: reason, detail: err.Error(), digest: k.digest, journalAttempted: true}
	}
	r.frontKeys.keysNow.Store(&keySet{keys: keys, digest: k.digest})
	r.frontKeysDigest = k.digest
	r.setView(rereadView{outcome: rereadApplied, at: r.stamp()})
	fmt.Fprintf(said, "reread: applied: the MCP front's identity keys: %d added, %d removed; its key file in force has SHA-256 %s and holds %d keys\n",
		len(added), len(removed), k.digest, len(keys))
	return nil
}

// keyFilesChange is a re-read's key files, the caller identity's and the
// front's, judged together: which changed, or the refusal of the re-read.
// A file that cannot be read refuses it, journaled as its own body's, and
// both where the two are one file; a key file changed beside the
// configuration file, or each file of two changed, is more than one change.
func (r *platformReread) keyFilesChange(identity, front *keyFileRead, shared, configurationChanged bool) (identityChanged, frontChanged bool, refusal *rereadRefusal) {
	identityChanged, refusal = r.identityChange(identity)
	if refusal != nil {
		refusal.frontKeys = shared
		return false, false, refusal
	}
	frontChanged, refusal = r.frontKeysChange(front)
	if refusal != nil {
		return false, false, refusal
	}
	switch {
	case (identityChanged || frontChanged) && configurationChanged:
		what, digest := "the caller identity key file", ""
		if identityChanged {
			digest = identity.digest
		} else {
			what, digest = "the MCP front's identity key file", front.digest
		}
		// the entry of each body whose file changed, where the two are one
		// file; the caller identity's alone where they are two
		return false, false, &rereadRefusal{keys: identityChanged, frontKeys: frontChanged && (shared || !identityChanged), reason: reasonOneChange, digest: digest,
			detail: what + " changed beside the configuration file; change one, re-read, then the other"}
	case identityChanged && frontChanged && !shared:
		return false, false, &rereadRefusal{frontKeys: true, reason: reasonOneChange, digest: front.digest,
			detail: "the caller identity key file and the MCP front's identity key file both changed; change one, re-read, then the other"}
	}
	return identityChanged, frontChanged, nil
}

// frontKeysReasonOf is a refused caller identity key re-read's reason as
// the front-keys-reread entry of the same file gives it.
func frontKeysReasonOf(reason string) string {
	switch reason {
	case reasonKeysUnread:
		return reasonFrontKeysUnread
	case reasonKeysUntrusted:
		return reasonFrontKeysUntrusted
	}
	return reason
}
