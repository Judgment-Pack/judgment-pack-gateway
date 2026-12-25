package main

// The start check of an approval-record directory, in place of the listing
// each request read (ADR-0063, amendment of 2026-12-25; gateway #626).
// From engine configuration version 71 the start probes each
// approval-record directory, the gateway's and each scope's: it makes one
// empty scratch file in it, looks for that file under two other spellings
// of its name, one in another case and one in another Unicode
// normalization, and removes it. A directory where either spelling finds
// the file folds names, and the start is refused. A request then looks a
// record up by its name alone, with no listing, so its cost does not grow
// with the records of a kind. Before it trusts a look, it holds the
// directory and the kind's directory to the filesystem the start probed
// (their device), and it looks for the kind's directory and the record
// under their names with the case of each letter swapped: one found as the
// same file is a directory that folds case. That look serves a name of
// ASCII characters alone; a name with any other character is found in its
// directory's listing, as below version 71. A directory that fails either
// is refused with its own sentence, approvalUnprobed; the look by name is
// never trusted there. Where the start cannot make its file (the gateway's
// user may not write the directory, among other causes), the directory
// keeps the listing, as below version 71, and the start says so. Below
// version 71 nothing here runs, and every request lists as before.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"unicode"
)

// approvalLookupVersion is the engine configuration version from which the
// start probes each approval-record directory and a request looks a record
// up by its name (ADR-0063, amendment of 2026-12-25).
const approvalLookupVersion = "71"

// approvalLookup is what the start's probe found of one approval-record
// directory. nil, as below approvalLookupVersion, is a directory each
// request lists.
type approvalLookup struct {
	// device is the filesystem the directory was on when it was probed: a
	// request finds the directory, and each kind's directory in it, there
	device uint64
	// lists is whether each request lists the directory and the kind's
	// directory, as below approvalLookupVersion: the probe could not make
	// its file, so how the directory looks names up is not known
	lists bool
}

// approvalProbePrefix begins the name of the probe's scratch file. The rest
// is 32 random hexadecimal characters and "-é" (U+00E9), so that the name
// has letters to change the case of and a character with another
// normalization. The leading dot keeps it apart from a kind's name.
const approvalProbePrefix = ".gateway-name-probe-"

// approvalUnprobed is the refusal of a citation in a directory that is not
// as the start probed it. It names no directory and no path, as
// approvalUnresolved names none.
const approvalUnprobed = "the approval-record directory is not as this gateway found it at its start: it, or a kind's directory in it, is on another filesystem or looks a name up by another case of it, so no citation is resolved in it; nothing is sent"

// approvalProbeFolds, where a test sets it, answers in place of the probe's
// looks at its file's other spellings: whether the directory found one.
var approvalProbeFolds func(dir string) bool

// approvalDeviceOf, where a test sets it, answers in place of the device
// the probe or a request finds an approval-record directory, or a kind's
// directory, on.
var approvalDeviceOf func(path string) (uint64, error)

// approvalDeviceAt is the device of the filesystem path, looked at as info,
// is on.
func approvalDeviceAt(path string, info os.FileInfo) (uint64, error) {
	if approvalDeviceOf != nil {
		return approvalDeviceOf(path)
	}
	return approvalDevice(info)
}

// approvalListed, where a test sets it, is called each time a request
// lists a level of an approval-record directory.
var approvalListed func(level string)

// probeApprovalDirectories probes every approval-record directory the
// configuration names, each once, from approvalLookupVersion. It answers
// the lookups the requests use, and a statement for each directory that
// keeps the listing. A directory that folds names refuses the start.
func probeApprovalDirectories(cfg *engineConfig) (map[string]*approvalLookup, []string, error) {
	if !versionAtLeast(cfg.version, approvalLookupVersion) {
		return nil, nil, nil
	}
	lookups := map[string]*approvalLookup{}
	var statements []string
	probe := func(dir, member string) error {
		if dir == "" || lookups[dir] != nil {
			return nil
		}
		lookup, statement, err := probeApprovalRecords(dir)
		if err != nil {
			return fmt.Errorf("%s: %v", member, err)
		}
		lookups[dir] = lookup
		if statement != "" {
			statements = append(statements, member+": "+statement)
		}
		return nil
	}
	if err := probe(cfg.approvalRecords, "approvalRecords"); err != nil {
		return nil, nil, err
	}
	for _, p := range cfg.platforms {
		if err := probe(p.approvalRecords, "platform "+p.name+": approvalRecords"); err != nil {
			return nil, nil, err
		}
	}
	return lookups, statements, nil
}

// probeApprovalRecords is the start's probe of one approval-record
// directory. The directory is opened as an os.Root, as a request opens it,
// and its device read. One empty file is made in it, exclusively, under
// approvalProbePrefix; it is looked for under its name with its ASCII
// letters in upper case and under its name with "é" decomposed (e and
// U+0301); and it is removed. A look that finds it, or that does not
// answer that nothing is there, refuses the start. Then each kind's
// directory there now must be on the directory's device. Where the file
// cannot be made, each kind's directory there now is looked for under its
// name in upper case, and one found as the same directory refuses the
// start too; otherwise the directory keeps the listing, and the statement
// says so.
func probeApprovalRecords(dir string) (lookup *approvalLookup, statement string, err error) {
	seen, err := os.Lstat(dir)
	if err != nil || !seen.IsDir() {
		return nil, "", fmt.Errorf("%s is not a directory", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(seen, opened) {
		return nil, "", fmt.Errorf("%s was replaced while it was probed", dir)
	}
	device, err := approvalDeviceAt(dir, opened)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %v", dir, err)
	}
	folds, unmade, err := approvalProbeFile(root, dir)
	switch {
	case err != nil:
		return nil, "", err
	case folds:
		return nil, "", fmt.Errorf("%s looks a name up by another case or another normalization of it; from engine version %s a record is looked up by its name, which must match byte for byte, so name a directory on a filesystem that does not fold names, or stay below version %s", dir, approvalLookupVersion, approvalLookupVersion)
	case unmade != nil:
		if approvalKindsFold(root) {
			return nil, "", fmt.Errorf("%s looks a kind's directory up by another case of its name; from engine version %s a record is looked up by its name, which must match byte for byte, so name a directory on a filesystem that does not fold names, or stay below version %s", dir, approvalLookupVersion, approvalLookupVersion)
		}
		return &approvalLookup{device: device, lists: true}, fmt.Sprintf("the start could not make its probe file in %s (%v), so how the directory looks names up is not known; each request lists it and the kind's directory, as below engine version %s", dir, unmade, approvalLookupVersion), nil
	}
	for _, kind := range []string{approvalSingle, approvalStanding} {
		info, err := root.Lstat(kind)
		if err != nil || !info.IsDir() {
			continue
		}
		at := dir + string(os.PathSeparator) + kind
		if d, err := approvalDeviceAt(at, info); err != nil || d != device {
			return nil, "", fmt.Errorf("%s is on another filesystem than %s, as a mount point is; the start probes the directory's filesystem alone, so keep each kind's directory on it", at, dir)
		}
	}
	return &approvalLookup{device: device}, "", nil
}

// approvalProbeFile makes the probe's scratch file in root, looks for it
// under its two other spellings and removes it. folds is whether a look
// found it. unmade is why the file could not be made, where it could not;
// nothing was then looked for. err is a look that did not answer, or a
// file that could not be removed; either refuses the start, and the second
// names the file.
func approvalProbeFile(root *os.Root, dir string) (folds bool, unmade error, err error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false, nil, err
	}
	name := approvalProbePrefix + hex.EncodeToString(nonce[:]) + "-é"
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err, nil
	}
	f.Close()
	var looked error
	if approvalProbeFolds != nil {
		folds = approvalProbeFolds(dir)
	} else {
		for _, other := range []string{asciiUpper(name), strings.Replace(name, "é", "é", 1)} {
			switch _, err := root.Lstat(other); {
			case err == nil:
				folds = true
			case !errors.Is(err, fs.ErrNotExist):
				looked = fmt.Errorf("%s: the probe's look at another spelling of its file did not answer: %v", dir, err)
			}
		}
	}
	if err := root.Remove(name); err != nil {
		return false, nil, fmt.Errorf("%s: the probe's file %s could not be removed: %v; remove it", dir, name, err)
	}
	return folds, nil, looked
}

// approvalKindsFold is whether root, whose probe could not make its file,
// finds a kind's directory under its name in upper case: a look that
// writes nothing, and that finds a directory folding case where a kind's
// directory is in it.
func approvalKindsFold(root *os.Root) bool {
	for _, kind := range []string{approvalSingle, approvalStanding} {
		info, err := root.Lstat(kind)
		if err != nil {
			continue
		}
		if other, err := root.Lstat(asciiUpper(kind)); err == nil && os.SameFile(info, other) {
			return true
		}
	}
	return false
}

// asciiUpper is s with its ASCII letters in upper case and every other
// character as it is.
func asciiUpper(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, s)
}

// swappedCase is s with the case of each letter swapped, upper to lower and
// lower to upper, and every character without a case as it is.
func swappedCase(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsUpper(r):
			return unicode.ToLower(r)
		case unicode.IsLower(r):
			return unicode.ToUpper(r)
		}
		return r
	}, s)
}

// onProbedDevice is whether level of the request's root, looked at as
// info, is on the filesystem the start probed. A request asks it of the
// directory and of each kind's directory it resolves in, once each.
func (r *approvalRoot) onProbedDevice(level string, info os.FileInfo) bool {
	if held, asked := r.probed[level]; asked {
		return held
	}
	path := r.dir
	if level != "." {
		path += string(os.PathSeparator) + level
	}
	device, err := approvalDeviceAt(path, info)
	held := err == nil && device == r.lookup.device
	r.probed[level] = held
	return held
}

// foldsCase is whether the root finds the level dirname/segment, looked at
// as info, under segment with the case of each letter swapped, as the same
// file: a directory that folds case. A look that does not answer that
// nothing is there counts as one that folds. named asks it of a segment of
// ASCII characters alone, whose case folding is the swap of each letter's
// case. A segment with no letter to swap (digits alone) cannot be confused
// by case, and is not looked at again.
func (r *approvalRoot) foldsCase(dirname, segment string, info os.FileInfo) bool {
	other := swappedCase(segment)
	if other == segment {
		return false
	}
	if dirname != "." {
		other = dirname + "/" + other
	}
	found, err := r.root.Lstat(other)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	return os.SameFile(info, found)
}

// named is whether the level dirname/segment, looked at as info under that
// name, can be taken for the one the citation names byte for byte. Below
// approvalLookupVersion, or where the start's probe could not make its
// file, dirname lists segment exactly. Otherwise a kind's directory is on
// the filesystem the start probed, and a segment of ASCII characters alone
// is not found under its name with the case swapped; a level that fails
// sets unprobed, and the citation is refused with approvalUnprobed. A
// segment with any other character is held to dirname's listing, as below
// approvalLookupVersion: a filesystem that folds case folds such a name in
// full (ß as ss), which no swap of one letter's case shows.
func (r *approvalRoot) named(dirname, segment string, info os.FileInfo) bool {
	if r.lookup == nil {
		return r.listed(dirname, segment)
	}
	if dirname == "." && !r.onProbedDevice(segment, info) {
		r.unprobed = true
		return false
	}
	if !asciiOnly(segment) {
		return r.listed(dirname, segment)
	}
	if r.foldsCase(dirname, segment, info) {
		r.unprobed = true
		return false
	}
	return true
}

// asciiOnly is whether every character of s is ASCII.
func asciiOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
