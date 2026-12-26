package main

// gateway export --check over an export holding leftOpen (docs/adr/0098,
// §4 and §11): the list is held to its form, and to the export's files by
// their bytes; the edits §11 says nothing in the export finds pass, and no
// edit changes a verifier's verdict. A reader of the release before refuses
// the member (§3).

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// refile lists the file rel of an export's manifest at data's digest and
// size, as the export writes an entry, in the order of the paths.
func refile(m *vObject, rel string, data []byte) {
	v, _ := m.get("files")
	files := v.(vArray)
	sum := sha256.Sum256(data)
	entry := newObject()
	entry.set("digest", vString("sha256:"+hex.EncodeToString(sum[:])))
	entry.set("path", vString(rel))
	entry.set("size", vInt(len(data)))
	kept := vArray{entry}
	for _, f := range files {
		if p, _ := memberString(f.(*vObject), "path"); p != rel {
			kept = append(kept, f)
		}
	}
	sort.Slice(kept, func(i, j int) bool {
		a, _ := memberString(kept[i].(*vObject), "path")
		b, _ := memberString(kept[j].(*vObject), "path")
		return a < b
	})
	m.set("files", kept)
}

// editedExport is a copy of the export out, its manifest edited by edit,
// which may also change the copy's files in dir.
func editedExport(t *testing.T, out string, edit func(m *vObject, dir string)) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "edited")
	if err := os.CopyFS(dir, os.DirFS(out)); err != nil {
		t.Fatal(err)
	}
	m := manifestObject(t, out)
	edit(m, dir)
	if err := os.WriteFile(filepath.Join(dir, exportManifestName), append(canon(m), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// leftOpenItems is the manifest's leftOpen.
func leftOpenItems(m *vObject) vArray {
	v, _ := m.get("leftOpen")
	return v.(vArray)
}

// itemAs is a copy of item naming session.
func itemAs(item value, session string) *vObject {
	o := newObject()
	for name, v := range item.(*vObject).byName {
		o.set(name, v)
	}
	o.set("sessionId", vString(session))
	return o
}

// 13. export --check refuses a leftOpen or a leftOpenOfNoScope not of the
// record's form; finds left-open-held and left-open-named; and passes each
// edit of the second table of §11 that nothing in the export finds, the
// verdict of each edited export unchanged.
func TestExportCheckHoldsTheSessionsLeftOpen(t *testing.T) {
	g, _ := scopeStore(t)
	out, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := manifestLeftOpen(t, out), "["+leftOpenItem(t, g, "a2", 1)+"]"; got != want {
		t.Fatalf("leftOpen: %s, want %s; the test tests nothing", got, want)
	}
	_, verdict := scopeExportVerdict(t, out, g.authority, testScope)

	for _, c := range []struct {
		what string
		edit func(m *vObject)
		want string
	}{
		{"out of order", func(m *vObject) {
			items := leftOpenItems(m)
			m.set("leftOpen", vArray{itemAs(items[0], "zz"), items[0]})
		}, "manifest: leftOpen is not in order, or names"},
		{"a session twice", func(m *vObject) {
			items := leftOpenItems(m)
			m.set("leftOpen", vArray{items[0], items[0]})
		}, "manifest: leftOpen is not in order, or names"},
		{"a session sessions names", func(m *vObject) {
			items := leftOpenItems(m)
			m.set("leftOpen", vArray{itemAs(items[0], "a1"), items[0]})
		}, `manifest: leftOpen names "a1", which sessions names`},
		{"an item of another member", func(m *vObject) {
			item := itemAs(leftOpenItems(m)[0], "a2")
			item.set("note", vString("x"))
			m.set("leftOpen", vArray{item})
		}, "manifest: an item of leftOpen is not {count, firstServedAt, headSignature, lastServedAt, sessionId}"},
		{"an item without its head", func(m *vObject) {
			item := itemAs(leftOpenItems(m)[0], "a2")
			dropMember(item, "headSignature")
			m.set("leftOpen", vArray{item})
		}, "manifest: an item of leftOpen is not {count, firstServedAt, headSignature, lastServedAt, sessionId}"},
		{"a count of 0", func(m *vObject) {
			item := itemAs(leftOpenItems(m)[0], "a2")
			item.set("count", vInt(0))
			m.set("leftOpen", vArray{item})
		}, "manifest: an item of leftOpen is not of its form"},
		{"a head of another form", func(m *vObject) {
			item := itemAs(leftOpenItems(m)[0], "a2")
			item.set("headSignature", vString(strings.Repeat("AB", 64)))
			m.set("leftOpen", vArray{item})
		}, "manifest: an item of leftOpen is not of its form"},
		{"an id that is no session's", func(m *vObject) {
			m.set("leftOpen", vArray{itemAs(leftOpenItems(m)[0], "../a2")})
		}, "manifest: an item of leftOpen is not of its form"},
		{"a list that is no array", func(m *vObject) {
			m.set("leftOpen", leftOpenItems(m)[0])
		}, "manifest: leftOpen is not an array"},
		{"no scope", func(m *vObject) { dropMember(m, "scope") }, "manifest: leftOpen stands without scope"},
		{"a count of no scope of 0", func(m *vObject) { m.set("leftOpenOfNoScope", vInt(0)) }, "manifest: leftOpenOfNoScope is not an integer of at least 1"},
		{"a count of no scope of another form", func(m *vObject) { m.set("leftOpenOfNoScope", vString("1")) }, "manifest: leftOpenOfNoScope is not an integer of at least 1"},
		{"a count of no scope without leftOpen", func(m *vObject) {
			m.set("leftOpenOfNoScope", vInt(1))
			dropMember(m, "leftOpen")
		}, "manifest: leftOpenOfNoScope stands without leftOpen"},
	} {
		dir := editedExport(t, out, func(m *vObject, _ string) { c.edit(m) })
		if report, err := checkExportAs(dir, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v %v, want %q", c.what, report, err, c.want)
		}
	}

	// the files held to the list by their bytes
	for _, c := range []struct {
		what string
		edit func(m *vObject, dir string)
		want string
	}{
		{"a directory of the session", func(_ *vObject, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "store", "receipts", "a2"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, `{"findings":[{"path":"store/receipts/a2","status":"left-open-held"},{"path":"store/receipts/a2","status":"unlisted"}],"ok":false,"scopeExport":{"leftOpen":1,"scope":` + jsonText(t, testScope) + `}}`},
		{"a registry line naming it", func(m *vObject, dir string) {
			at := filepath.Join(dir, "registry")
			data := []byte(readFile(t, at) + `{"kind":"note","sessionId":"a2"}` + "\n")
			if err := os.WriteFile(at, data, 0o600); err != nil {
				t.Fatal(err)
			}
			refile(m, "registry", data)
		}, `{"findings":[{"path":"registry","status":"left-open-named"}],"ok":false,"scopeExport":{"leftOpen":1,"scope":` + jsonText(t, testScope) + `}}`},
		{"a removal line naming it", func(m *vObject, dir string) {
			data := []byte(artifactRemovalLine(t, "a2") + "\n")
			if err := os.WriteFile(filepath.Join(dir, "store", removalsFile), data, 0o600); err != nil {
				t.Fatal(err)
			}
			refile(m, "store/"+removalsFile, data)
		}, `{"findings":[{"path":"store/` + removalsFile + `","status":"left-open-named"}],"ok":false,"scopeExport":{"leftOpen":1,"scope":` + jsonText(t, testScope) + `}}`},
	} {
		dir := editedExport(t, out, c.edit)
		report, err := checkExportAs(dir, true)
		if err != nil || string(canon(report)) != c.want {
			t.Errorf("%s: %v %v, want %s", c.what, report, err, c.want)
		}
	}

	// what nothing in the export finds: check passes, and the verdict is
	// the same
	for _, c := range []struct {
		what string
		edit func(m *vObject)
		left string
	}{
		{"an entry deleted", func(m *vObject) { m.set("leftOpen", vArray{}) }, `"leftOpen":0,`},
		{"both members deleted", func(m *vObject) { dropMember(m, "leftOpen"); dropMember(m, "leftOpenOfNoScope") }, ""},
		{"its count, head and times changed", func(m *vObject) {
			item := itemAs(leftOpenItems(m)[0], "a2")
			item.set("count", vInt(7))
			item.set("headSignature", vString(strings.Repeat("cd", 64)))
			item.set("firstServedAt", vString("2026-01-01T00:00:00Z"))
			item.set("lastServedAt", vString("2026-01-02T00:00:00Z"))
			m.set("leftOpen", vArray{item})
		}, `"leftOpen":1,`},
		{"an entry naming nothing added", func(m *vObject) {
			items := leftOpenItems(m)
			m.set("leftOpen", vArray{items[0], itemAs(items[0], "zz-none")})
		}, `"leftOpen":2,`},
		{"a count of no scope added", func(m *vObject) { m.set("leftOpenOfNoScope", vInt(3)) }, `"leftOpen":1,"leftOpenOfNoScope":3,`},
	} {
		dir := editedExport(t, out, func(m *vObject, _ string) { c.edit(m) })
		report, err := checkExportAs(dir, true)
		if want := `{"findings":[],"ok":true,"scopeExport":{` + c.left + `"scope":` + jsonText(t, testScope) + `}}`; err != nil || string(canon(report)) != want {
			t.Errorf("%s: %v %v, want %s", c.what, report, err, want)
		}
		if _, got := scopeExportVerdict(t, dir, g.authority, testScope); got != verdict {
			t.Errorf("%s: the verdict changed:\n%s\nwant:\n%s", c.what, got, verdict)
		}
	}
}

// 14. The manifest's members of the release before leftOpen, as that
// release reads them: it refuses a manifest holding leftOpen as a member it
// does not know, and reads one made without the option. This release's
// members are those and the two the record adds, neither required.
func TestAnEarlierExportCheckRefusesTheSessionsLeftOpen(t *testing.T) {
	previous := map[string]bool{
		"authority": true, "decisionRecords": true, "descriptors": true, "exportVersion": true,
		"files": true, "keyId": true, "registry": true, "sessions": true, "firstKeyId": false,
		"scope": false,
	}
	now := maps.Clone(exportManifestMembers)
	if required, ok := now["leftOpen"]; !ok || required {
		t.Fatalf("leftOpen is not a member this release reads, or is required")
	}
	if required, ok := now["leftOpenOfNoScope"]; !ok || required {
		t.Fatalf("leftOpenOfNoScope is not a member this release reads, or is required")
	}
	delete(now, "leftOpen")
	delete(now, "leftOpenOfNoScope")
	if !reflect.DeepEqual(now, previous) {
		t.Fatalf("this release's members, less the two, are %v, want %v", now, previous)
	}
	g, _ := scopeStore(t)
	out, _, err := exportOf(t, sealedOnlyInputs(g, testScope, true))
	if err != nil {
		t.Fatal(err)
	}
	if err := exactlyMembers(manifestObject(t, out), previous, "manifest"); err == nil || err.Error() != `manifest: unknown member "leftOpen"` {
		t.Fatalf("the earlier release's reading of a manifest holding leftOpen: %v", err)
	}
	plain, _, err := exportOf(t, sealedOnlyInputs(g, testScope, false))
	if err != nil {
		t.Fatal(err)
	}
	if err := exactlyMembers(manifestObject(t, plain), previous, "manifest"); err != nil {
		t.Fatalf("the earlier release's reading of a manifest made without the option: %v", err)
	}
}
