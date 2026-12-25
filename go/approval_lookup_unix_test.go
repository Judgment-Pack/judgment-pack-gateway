//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The start's probe of approval-record directories and the look by name
// that follows it (ADR-0063, amendment of 2026-12-25; gateway #626).

// dirNamesOf is the names dir holds, sorted.
func dirNamesOf(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// deviceOfPath is the device the file at path is on.
func deviceOfPath(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(info.Sys().(*syscall.Stat_t).Dev)
}

// probedHarness is approvalSetup's harness with the gateway's and the
// scope's directories probed as a start at version 71 probes them, or
// skipped where this file system folds names, since the start then refuses.
func probedHarness(t *testing.T) *approvalHarness {
	t.Helper()
	h := approvalSetup(t)
	for _, dir := range []string{h.gateway, h.scoped} {
		lookup, statement, err := probeApprovalRecords(dir)
		if err != nil && strings.Contains(err.Error(), "looks a name up by another case") {
			t.Skipf("this file system folds names: %v", err)
		}
		if err != nil || statement != "" || lookup == nil || lookup.lists {
			t.Fatalf("the probe of %s: %v %q %+v", dir, err, statement, lookup)
		}
		if dir == h.gateway {
			h.g.approvalLookup = lookup
		} else {
			spec := h.g.sources["tickets-b/write"]
			spec.approvalLookup = lookup
			h.g.sources["tickets-b/write"] = spec
		}
	}
	return h
}

// unprobedBody is the one answer of a citation in a directory that is not
// as the start probed it.
var unprobedBody = func() []byte {
	data, _ := json.Marshal(map[string]any{"error": approvalUnprobed, "refusedAt": "approvals"})
	return data
}()

// At version 71 the start probes the gateway's directory and each scope's,
// once each, and leaves nothing in them; the lookup holds the directory's
// device. At 70 nothing is probed, nothing is written, and no lookup is
// made, so every request lists as before. A probe that finds its file
// under another spelling refuses the start, naming the member, and leaves
// nothing behind either.
func TestTheStartProbesEachApprovalDirectoryFrom71(t *testing.T) {
	base := t.TempDir()
	gateway, scoped := filepath.Join(base, "approvals"), filepath.Join(base, "approvals-b")
	for _, dir := range []string{gateway, filepath.Join(gateway, approvalSingle), scoped} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfgAt := func(version string) *engineConfig {
		return &engineConfig{version: version, approvalRecords: gateway, platforms: []platformConfig{
			{name: "tickets-b", write: true, scope: callerScopeB, approvalRecords: scoped},
			{name: "tickets-b2", write: true, scope: callerScopeB, approvalRecords: scoped},
		}}
	}
	asked := 0
	approvalProbeFolds = func(string) bool { asked++; return false }
	lookups, statements, err := probeApprovalDirectories(cfgAt(removalKeyVersion))
	approvalProbeFolds = nil
	if err != nil || lookups != nil || statements != nil || asked != 0 {
		t.Fatalf("at 70: %v %v %v, probed %d", lookups, statements, err, asked)
	}
	if got := dirNamesOf(t, gateway); !slices.Equal(got, []string{approvalSingle}) {
		t.Fatalf("at 70 the gateway's directory holds %v", got)
	}
	approvalProbeFolds = func(string) bool { asked++; return false }
	lookups, statements, err = probeApprovalDirectories(cfgAt(approvalLookupVersion))
	approvalProbeFolds = nil
	if err != nil || statements != nil || len(lookups) != 2 || asked != 2 {
		t.Fatalf("at 71: %v %v %v, probed %d", lookups, statements, err, asked)
	}
	for _, dir := range []string{gateway, scoped} {
		if l := lookups[dir]; l == nil || l.lists || l.device != deviceOfPath(t, dir) {
			t.Fatalf("the lookup of %s: %+v", dir, l)
		}
	}
	if got := dirNamesOf(t, gateway); !slices.Equal(got, []string{approvalSingle}) {
		t.Fatalf("the probe left %v in the gateway's directory", got)
	}
	if got := dirNamesOf(t, scoped); len(got) != 0 {
		t.Fatalf("the probe left %v in the scope's directory", got)
	}
	// the probe's own looks, where this file system does not fold names
	if _, _, err := probeApprovalRecords(gateway); err == nil {
		if got := dirNamesOf(t, gateway); !slices.Equal(got, []string{approvalSingle}) {
			t.Fatalf("the probe's own looks left %v", got)
		}
	}
	approvalProbeFolds = func(dir string) bool { return dir == scoped }
	_, _, err = probeApprovalDirectories(cfgAt(approvalLookupVersion))
	approvalProbeFolds = nil
	if err == nil || !strings.HasPrefix(err.Error(), "platform tickets-b: approvalRecords: "+scoped+" looks a name up by another case or another normalization of it") {
		t.Fatalf("a scope's directory that folds names: %v", err)
	}
	if got := dirNamesOf(t, scoped); len(got) != 0 {
		t.Fatalf("the refused probe left %v", got)
	}
	approvalProbeFolds = func(dir string) bool { return dir == gateway }
	_, _, err = probeApprovalDirectories(cfgAt(approvalLookupVersion))
	approvalProbeFolds = nil
	if err == nil || !strings.HasPrefix(err.Error(), "approvalRecords: "+gateway+" looks a name up by another case") {
		t.Fatalf("the gateway's directory that folds names: %v", err)
	}
}

// A kind's directory that is a mount point, on another filesystem than the
// directory's, refuses the start's probe: the probe holds the directory's
// filesystem alone. The mount is stood in for by the device the probe is
// answered; a request finding one later is refused with its own sentence
// (TestALookupOnAnotherDeviceIsRefusedByName). approvalDevice itself tells
// two filesystems apart where the host has a second one.
func TestAKindDirectoryOnAnotherFilesystemRefusesTheProbe(t *testing.T) {
	dir := t.TempDir()
	kind := filepath.Join(dir, approvalStanding)
	if err := os.Mkdir(kind, 0o700); err != nil {
		t.Fatal(err)
	}
	device := deviceOfPath(t, dir)
	// the looks answered as on a filesystem that does not fold names, so
	// the kind's device is what the probe meets
	approvalProbeFolds = func(string) bool { return false }
	approvalDeviceOf = func(path string) (uint64, error) {
		if path == kind {
			return device + 1, nil
		}
		return device, nil
	}
	_, _, err := probeApprovalRecords(dir)
	approvalDeviceOf, approvalProbeFolds = nil, nil
	if err == nil || err.Error() != kind+" is on another filesystem than "+dir+", as a mount point is; the start probes the directory's filesystem alone, so keep each kind's directory on it" {
		t.Fatalf("a kind's directory on another filesystem: %v", err)
	}
	if got := dirNamesOf(t, dir); !slices.Equal(got, []string{approvalStanding}) {
		t.Fatalf("the refused probe left %v", got)
	}
	if lookup, _, err := probeApprovalRecords(dir); err == nil && lookup.device != device {
		t.Fatalf("one filesystem: %+v", lookup)
	}
	other := "/dev"
	if _, err := os.Lstat(other); err != nil || deviceOfPath(t, other) == device {
		t.Skip("no second filesystem to compare with")
	}
	info, _ := os.Lstat(other)
	seen, _ := os.Lstat(dir)
	a, errA := approvalDevice(info)
	b, errB := approvalDevice(seen)
	if errA != nil || errB != nil || a == b {
		t.Fatalf("approvalDevice: %d %v, %d %v", a, errA, b, errB)
	}
}

// From version 71 a request looks a record up by its name and lists no
// level: with the levels counted, citations of both kinds in the gateway's
// directory and one in a scope's resolve, and none is listed. The same
// citation below 71 (no lookup) lists the directory and the kind's
// directory, once each.
func TestAProbedDirectoryIsLookedUpByNameWithNoListing(t *testing.T) {
	h := probedHarness(t)
	listed := map[string]int{}
	approvalListed = func(level string) { listed[level]++ }
	t.Cleanup(func() { approvalListed = nil })
	one := putRecord(t, h.gateway, approvalSingle, "change-1", []byte("approved"))
	two := putRecord(t, h.gateway, approvalStanding, "change-2", []byte("standing"))
	if code, data := rawAct(t, h, h.unscoped(strings.Repeat("1", 64), one+","+two), h.tokenA); code != http.StatusOK || receiptAction(t, data)["approvalsResolved"] != true {
		t.Fatalf("by name: %d %s", code, data)
	}
	scoped := putRecord(t, h.scoped, approvalSingle, "change-b", []byte("b"))
	if code, data := rawAct(t, h, h.scopedBody(strings.Repeat("2", 64), scoped), h.tokenB); code != http.StatusOK || receiptAction(t, data)["approvalsResolved"] != true {
		t.Fatalf("a scope's, by name: %d %s", code, data)
	}
	if len(listed) != 0 {
		t.Fatalf("a probed directory was listed: %v", listed)
	}
	h.g.approvalLookup = nil
	if code, data := rawAct(t, h, h.unscoped(strings.Repeat("3", 64), one), h.tokenA); code != http.StatusOK || len(listed) != 2 || listed["."] != 1 || listed[approvalSingle] != 1 {
		t.Fatalf("below 71: %d %s, listed %v", code, data, listed)
	}
}

// A directory where the start cannot make its probe file -- one the
// gateway's user may read and not write -- keeps the listing, and the
// start says so: each request lists it as below version 71, so a name is
// still held byte for byte.
func TestADirectoryTheProbeCannotWriteKeepsTheListing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory whatever its mode")
	}
	h := approvalSetup(t)
	cite := putRecord(t, h.gateway, approvalSingle, "change-1", []byte("approved"))
	if err := os.Chmod(h.gateway, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(h.gateway, 0o700) })
	lookups, statements, err := probeApprovalDirectories(&engineConfig{version: approvalLookupVersion, approvalRecords: h.gateway})
	if err != nil && strings.Contains(err.Error(), "looks a kind's directory up") {
		t.Skipf("this file system folds case: %v", err)
	}
	if err != nil || len(statements) != 1 || !strings.HasPrefix(statements[0], "approvalRecords: the start could not make its probe file in "+h.gateway+" (") || !strings.HasSuffix(statements[0], "each request lists it and the kind's directory, as below engine version 71") {
		t.Fatalf("a directory the probe cannot write: %v %q", err, statements)
	}
	if l := lookups[h.gateway]; l == nil || !l.lists {
		t.Fatalf("its lookup: %+v", l)
	}
	if got := dirNamesOf(t, h.gateway); !slices.Equal(got, []string{approvalSingle, approvalStanding}) {
		t.Fatalf("the probe left %v", got)
	}
	h.g.approvalLookup = lookups[h.gateway]
	listed := 0
	approvalListed = func(string) { listed++ }
	t.Cleanup(func() { approvalListed = nil })
	if code, data := rawAct(t, h, h.unscoped(strings.Repeat("1", 64), cite), h.tokenA); code != http.StatusOK || listed != 2 {
		t.Fatalf("listed: %d %s, %d levels", code, data, listed)
	}
}

// A request finds the directory, and each kind's directory in it, on the
// filesystem the start probed, or refuses the citation with
// approvalUnprobed, byte for byte, and sends nothing: the look by name is
// never trusted there, and nothing falls back to it. The same directory
// back on its device resolves again. Below 71 the device is not asked.
func TestALookupOnAnotherDeviceIsRefusedByName(t *testing.T) {
	h := probedHarness(t)
	cite := putRecord(t, h.gateway, approvalSingle, "change-1", []byte("approved"))
	device := h.g.approvalLookup.device
	for i, moved := range []string{h.gateway, filepath.Join(h.gateway, approvalSingle)} {
		asked := map[string]int{}
		approvalDeviceOf = func(path string) (uint64, error) {
			asked[path]++
			if path == moved {
				return device + 1, nil
			}
			return device, nil
		}
		code, data := rawAct(t, h, h.unscoped(strings.Repeat(string(rune('1'+i)), 64), cite), h.tokenA)
		approvalDeviceOf = nil
		if code != http.StatusBadRequest || !bytes.Equal(bytes.TrimSpace(data), unprobedBody) || asked[moved] != 1 {
			t.Fatalf("%s on another device: %d %s, asked %v", moved, code, data, asked)
		}
		if n := actionKeysSent(h.root, strings.Repeat(string(rune('1'+i)), 64)); n != 0 {
			t.Fatalf("%s on another device: the target received %d writes", moved, n)
		}
	}
	if code, data := rawAct(t, h, h.unscoped(strings.Repeat("5", 64), cite), h.tokenA); code != http.StatusOK {
		t.Fatalf("back on its device: %d %s", code, data)
	}
	approvalDeviceOf = func(string) (uint64, error) { return device + 1, nil }
	t.Cleanup(func() { approvalDeviceOf = nil })
	h.g.approvalLookup = nil
	if code, data := rawAct(t, h, h.unscoped(strings.Repeat("6", 64), cite), h.tokenA); code != http.StatusOK {
		t.Fatalf("below 71 the device is not asked: %d %s", code, data)
	}
}

// A name that differs from the record's only in case is never resolved by
// it. On this case-sensitive file system the look by the other case finds
// nothing; a second name of the record's file in the other case (a hard
// link) is what a directory that folds case shows a look, and a citation
// by either name is then refused with approvalUnprobed. Two files whose
// names differ in case each resolve by their own name and digest.
func TestANameDifferingOnlyInCaseIsNeverMatched(t *testing.T) {
	h := probedHarness(t)
	lower := putRecord(t, h.gateway, approvalSingle, "change-a", []byte("lower"))
	upper := strings.Replace(lower, `"change-a"`, `"CHANGE-A"`, 1)
	if _, err := os.Lstat(filepath.Join(h.gateway, approvalSingle, "CHANGE-A")); err == nil {
		t.Skip("this file system folds case, and the start refuses it")
	}
	if code, data := rawAct(t, h, h.unscoped(strings.Repeat("1", 64), upper), h.tokenA); code != http.StatusBadRequest || !bytes.Equal(bytes.TrimSpace(data), unresolvedBody) {
		t.Fatalf("the other case, nothing there: %d %s", code, data)
	}
	if code, data := rawAct(t, h, h.unscoped(strings.Repeat("2", 64), lower), h.tokenA); code != http.StatusOK {
		t.Fatalf("its own name: %d %s", code, data)
	}
	other := putRecord(t, h.gateway, approvalSingle, "CHANGE-A", []byte("upper"))
	for i, c := range []string{lower, other} {
		if code, data := rawAct(t, h, h.unscoped(strings.Repeat(string(rune('3'+i)), 64), c), h.tokenA); code != http.StatusOK {
			t.Fatalf("two files differing in case, %s: %d %s", c, code, data)
		}
	}
	if err := os.Remove(filepath.Join(h.gateway, approvalSingle, "CHANGE-A")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(h.gateway, approvalSingle, "change-a"), filepath.Join(h.gateway, approvalSingle, "CHANGE-A")); err != nil {
		t.Fatal(err)
	}
	for i, c := range []string{upper, lower} {
		if code, data := rawAct(t, h, h.unscoped(strings.Repeat(string(rune('5'+i)), 64), c), h.tokenA); code != http.StatusBadRequest || !bytes.Equal(bytes.TrimSpace(data), unprobedBody) {
			t.Fatalf("a directory that folds case, %s: %d %s", c, code, data)
		}
	}
	for i := range 2 {
		if n := actionKeysSent(h.root, strings.Repeat(string(rune('5'+i)), 64)); n != 0 {
			t.Fatalf("a refused citation: the target received %d writes", n)
		}
	}
}

// A name with a character outside ASCII is held to its directory's listing
// at version 71, as below it: a directory that folds case folds such a name
// in full (ß as ss, İ as i and U+0307), which no swap of one letter's case
// shows. A second name of the record's file under the cited spelling (a
// hard link) is what a look in such a directory finds; it is removed when
// the kind's directory is listed, so the listing names the record as such
// a directory stores it. The citation is then unresolved, the kind's
// directory listed once, and nothing sent. A record stored under its own
// such name resolves through the listing.
func TestANonASCIINameIsHeldToTheListingFrom71(t *testing.T) {
	h := probedHarness(t)
	kindDir := filepath.Join(h.gateway, approvalSingle)
	var cited string
	listed := map[string]int{}
	approvalListed = func(level string) {
		listed[level]++
		if level == approvalSingle && cited != "" {
			if err := os.Remove(filepath.Join(kindDir, cited)); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { approvalListed = nil })
	for i, pair := range [][2]string{{"change-ß", "change-ss"}, {"change-İ", "change-i\u0307"}} {
		cited = pair[0]
		clear(listed)
		stored := putRecord(t, h.gateway, approvalSingle, pair[1], []byte("folded"))
		if err := os.Link(filepath.Join(kindDir, pair[1]), filepath.Join(kindDir, cited)); err != nil {
			t.Fatal(err)
		}
		citation := strings.Replace(stored, `"`+pair[1]+`"`, `"`+cited+`"`, 1)
		key := strings.Repeat(string(rune('1'+i)), 64)
		if code, data := rawAct(t, h, h.unscoped(key, citation), h.tokenA); code != http.StatusBadRequest || !bytes.Equal(bytes.TrimSpace(data), unresolvedBody) {
			t.Fatalf("%s, stored as %q: %d %s", cited, pair[1], code, data)
		}
		if len(listed) != 1 || listed[approvalSingle] != 1 {
			t.Fatalf("%s: not held to the listing: %v", cited, listed)
		}
		if n := actionKeysSent(h.root, key); n != 0 {
			t.Fatalf("%s: the target received %d writes", cited, n)
		}
	}
	cited = ""
	clear(listed)
	own := putRecord(t, h.gateway, approvalSingle, "change-ß", []byte("its own name"))
	if code, data := rawAct(t, h, h.unscoped(strings.Repeat("3", 64), own), h.tokenA); code != http.StatusOK || receiptAction(t, data)["approvalsResolved"] != true {
		t.Fatalf("its own name: %d %s", code, data)
	}
	if len(listed) != 1 || listed[approvalSingle] != 1 {
		t.Fatalf("its own name: not held to the listing: %v", listed)
	}
}

// A name of ASCII characters alone is looked up by name at version 71 and
// lists no level: digits alone, which no case swap changes and nothing
// folds, and a name with letters, which the swapped-case look holds.
func TestAnASCIINameIsLookedUpByNameFrom71(t *testing.T) {
	h := probedHarness(t)
	listed := map[string]int{}
	approvalListed = func(level string) { listed[level]++ }
	t.Cleanup(func() { approvalListed = nil })
	for i, id := range []string{"12345", "change-1"} {
		cite := putRecord(t, h.gateway, approvalSingle, id, []byte(id))
		if code, data := rawAct(t, h, h.unscoped(strings.Repeat(string(rune('1'+i)), 64), cite), h.tokenA); code != http.StatusOK || receiptAction(t, data)["approvalsResolved"] != true {
			t.Fatalf("%s: %d %s", id, code, data)
		}
		if len(listed) != 0 {
			t.Fatalf("%s: listed %v", id, listed)
		}
	}
}

// swappedCase swaps each letter's case, ASCII and other, and leaves the
// rest; asciiUpper raises ASCII letters alone.
func TestTheProbeSpellingsChangeWhatTheyName(t *testing.T) {
	if got := swappedCase("Change-1_éÉſ"); got != "cHANGE-1_ÉéS" {
		t.Fatalf("swappedCase: %q", got)
	}
	if got := asciiUpper("abc-é-1"); got != "ABC-é-1" {
		t.Fatalf("asciiUpper: %q", got)
	}
	if swappedCase("1234-_.") != "1234-_." {
		t.Fatal("a segment with no letter changed")
	}
}

// The start's lookups reach the requests: the gateway's directory's into
// the serve options, a scoped write's into its source, each by the
// directory's path; below 71 the start makes none, so none is carried.
func TestTheProbedLookupsAreCarriedToTheRequests(t *testing.T) {
	gateway, scoped := &approvalLookup{device: 7}, &approvalLookup{device: 7, lists: true}
	cfg := engineConfig{version: approvalLookupVersion, approvalRecords: "/approvals", approvalLookups: map[string]*approvalLookup{"/approvals": gateway, "/approvals-b": scoped}}
	if opts := engineServeOptions(cfg, nil, nil); opts.approvalLookup != gateway {
		t.Fatalf("the gateway's lookup: %+v", opts.approvalLookup)
	}
	cfg.approvalLookups = nil
	if opts := engineServeOptions(cfg, nil, nil); opts.approvalLookup != nil {
		t.Fatalf("no probe, a lookup: %+v", opts.approvalLookup)
	}
}
