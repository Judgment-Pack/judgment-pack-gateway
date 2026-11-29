package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// droppedStatus is a thread's status file as the kernel writes it after a
// drop to uid and gid 65532 with no other group, written by hand: the
// three capabilities are bits 5, 6 and 7, 0xe0.
const droppedStatus = "Name:\tgateway\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t7\nPid:\t7\nPPid:\t0\n" +
	"Uid:\t65532\t65532\t65532\t65532\nGid:\t65532\t65532\t65532\t65532\nFDSize:\t64\nGroups:\t65532 \n" +
	"NStgid:\t7\nCapInh:\t0000000000000000\nCapPrm:\t00000000000000e0\nCapEff:\t00000000000000e0\n" +
	"CapBnd:\t00000000000000e0\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\n"

var droppedTarget = rootDropTarget{name: "engine", uid: 65532, gid: 65532, groups: []int{65532}}

// withLine is droppedStatus with one field's line replaced, or removed
// where line is "".
func withLine(t *testing.T, field, line string) string {
	t.Helper()
	re := regexp.MustCompile("(?m)^" + field + ":[^\n]*\n")
	if !re.MatchString(droppedStatus) {
		t.Fatalf("no %s line", field)
	}
	if line != "" {
		line += "\n"
	}
	return re.ReplaceAllLiteralString(droppedStatus, line)
}

func TestThreadStatusParsed(t *testing.T) {
	st, err := parseThreadStatus(droppedStatus)
	if err != nil {
		t.Fatal(err)
	}
	if st.capEff != 0xe0 || st.capPrm != 0xe0 || st.capBnd != 0xe0 || st.capInh != 0 || st.capAmb != 0 ||
		st.uid != [4]int{65532, 65532, 65532, 65532} || st.gid != [4]int{65532, 65532, 65532, 65532} || len(st.groups) != 1 || st.groups[0] != 65532 {
		t.Fatalf("parsed %+v", st)
	}
	if err := droppedRefusal(st, droppedTarget); err != nil {
		t.Fatalf("the status the drop asks for was refused: %v", err)
	}
	none, err := parseThreadStatus(withLine(t, "Groups", "Groups:\t"))
	if err != nil || len(none.groups) != 0 {
		t.Fatalf("an empty Groups line: %+v, %v", none, err)
	}
}

// Each field missing, twice, or malformed is refused, never read as empty.
func TestThreadStatusMalformedRefused(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"empty", "", "status names no Uid"},
		{"duplicate CapEff", droppedStatus + "CapEff:\t00000000000000e0\n", "status names CapEff twice"},
		{"Uid three ids", withLine(t, "Uid", "Uid:\t65532\t65532\t65532"), "status Uid has 3 ids, not four"},
		{"Gid signed id", withLine(t, "Gid", "Gid:\t65532\t-1\t65532\t65532"), `status Gid: "-1" is not an id`},
		{"Groups word", withLine(t, "Groups", "Groups:\t65532 wheel"), `status Groups: "wheel" is not an id`},
		{"CapPrm short", withLine(t, "CapPrm", "CapPrm:\te0"), "status CapPrm is not sixteen hexadecimal digits"},
		{"CapBnd not hex", withLine(t, "CapBnd", "CapBnd:\t00000000000000eg"), "status CapBnd is not sixteen hexadecimal digits"},
		{"CapAmb oversized", withLine(t, "CapAmb", "CapAmb:\t00000000000000000"), "status CapAmb is not sixteen hexadecimal digits"},
	}
	for _, field := range threadStatusFields {
		cases = append(cases, struct{ name, text, want string }{"no " + field, withLine(t, field, ""), "status names no " + field})
	}
	for _, c := range cases {
		if _, err := parseThreadStatus(c.text); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

// One refusal for each verification condition, one thing wrong in each.
func TestDroppedStatusRefusedForEachCondition(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"Uid real root", withLine(t, "Uid", "Uid:\t0\t65532\t65532\t65532"), "Uid reads [0 65532 65532 65532], not 65532 four times"},
		{"Uid saved root", withLine(t, "Uid", "Uid:\t65532\t65532\t0\t65532"), "Uid reads [65532 65532 0 65532], not 65532 four times"},
		{"Gid filesystem root", withLine(t, "Gid", "Gid:\t65532\t65532\t65532\t0"), "Gid reads [65532 65532 65532 0], not 65532 four times"},
		{"Groups root's kept", withLine(t, "Groups", "Groups:\t0 65532"), "Groups reads [0 65532], not [65532]"},
		{"Groups none", withLine(t, "Groups", "Groups:\t"), "Groups reads [], not [65532]"},
		{"Groups twice", withLine(t, "Groups", "Groups:\t65532 65532"), "Groups reads [65532 65532], not [65532]"},
		{"CapEff CAP_SETPCAP", withLine(t, "CapEff", "CapEff:\t00000000000001e0"), "CapEff reads 00000000000001e0, not 00000000000000e0"},
		{"CapEff empty", withLine(t, "CapEff", "CapEff:\t0000000000000000"), "CapEff reads 0000000000000000, not 00000000000000e0"},
		{"CapPrm root's", withLine(t, "CapPrm", "CapPrm:\t000001ffffffffff"), "CapPrm reads 000001ffffffffff, not 00000000000000e0"},
		{"CapInh CAP_KILL", withLine(t, "CapInh", "CapInh:\t0000000000000020"), "CapInh reads 0000000000000020, not 0000000000000000"},
		{"CapAmb CAP_SETUID", withLine(t, "CapAmb", "CapAmb:\t0000000000000080"), "CapAmb reads 0000000000000080, not 0000000000000000"},
		{"CapBnd root's", withLine(t, "CapBnd", "CapBnd:\t000001ffffffffff"), "CapBnd reads 000001ffffffffff, not 00000000000000e0"},
		{"CapBnd without CAP_KILL", withLine(t, "CapBnd", "CapBnd:\t00000000000000c0"), "CapBnd reads 00000000000000c0, not 00000000000000e0"},
	}
	for _, c := range cases {
		st, err := parseThreadStatus(c.text)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := droppedRefusal(st, droppedTarget); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// a user in a second group holds that group, and no other
	two := rootDropTarget{name: "engine", uid: 65532, gid: 65532, groups: []int{65532, 65540}}
	st, _ := parseThreadStatus(withLine(t, "Groups", "Groups:\t65540 65532"))
	if err := droppedRefusal(st, two); err != nil {
		t.Errorf("the user's two groups, in the kernel's order: %v", err)
	}
	if err := droppedRefusal(st, droppedTarget); err == nil {
		t.Error("a group the user is not in was not refused")
	}
}

// Every thread is held, not the first alone.
func TestEveryThreadHeld(t *testing.T) {
	if err := verifyThreadStatuses(nil, droppedTarget); err == nil {
		t.Error("no status at all was not refused")
	}
	if err := verifyThreadStatuses([]string{droppedStatus, droppedStatus}, droppedTarget); err != nil {
		t.Errorf("two dropped threads: %v", err)
	}
	stray := withLine(t, "CapEff", "CapEff:\t000001ffffffffff")
	if err := verifyThreadStatuses([]string{droppedStatus, droppedStatus, stray}, droppedTarget); err == nil || !strings.Contains(err.Error(), "CapEff reads 000001ffffffffff") {
		t.Errorf("a third thread left with root's sets: %v", err)
	}
	if err := verifyThreadStatuses([]string{droppedStatus, "Name:\tgateway\n"}, droppedTarget); err == nil {
		t.Error("a thread whose status names no field was not refused")
	}
}

func TestSecurebitsHeldExactly(t *testing.T) {
	if err := securebitsRefusal(0x2f); err != nil {
		t.Fatalf("noroot, no-setuid-fixup and keep-caps off, each locked (0x2f): %v", err)
	}
	for bit := uintptr(0); bit < 8; bit++ {
		if err := securebitsRefusal(0x2f ^ 1<<bit); err == nil {
			t.Errorf("securebits with bit %d flipped were not refused", bit)
		}
	}
}

func TestRootDropTargetRefused(t *testing.T) {
	cases := []struct {
		target rootDropTarget
		want   string
	}{
		{rootDropTarget{name: "toor", uid: 0, gid: 65532, groups: []int{65532}}, "has uid 0"},
		{rootDropTarget{name: "engine", uid: 65532, gid: 0, groups: []int{0}}, "has group 0"},
		{rootDropTarget{name: "engine", uid: 65532, gid: 65532, groups: []int{0, 65532}}, "is in group 0"},
		{rootDropTarget{name: "engine-mcp", uid: 65533, gid: 65533, groups: []int{65533}}, "is the MCP server's"},
		{rootDropTarget{name: "other", uid: frontendUID, gid: 65540, groups: []int{65540}}, "is the MCP server's"},
		{rootDropTarget{name: "engine", uid: 65532, gid: 65532, groups: []int{65540}}, "do not include its primary group"},
	}
	for _, c := range cases {
		if err := rootDropTargetRefusal(c.target); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.target, err, c.want)
		}
	}
	if err := rootDropTargetRefusal(droppedTarget); err != nil {
		t.Errorf("the image's engine user: %v", err)
	}
}

func TestEngineUserMember(t *testing.T) {
	member := func(text, version string, rootSigner bool) (string, error) {
		v, err := parseJSON([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return parseEngineUser(v.(*vObject), version, rootSigner)
	}
	if name, err := member(`{}`, dropRootVersion, false); name != "" || err != nil {
		t.Errorf("absent: %q, %v", name, err)
	}
	if name, err := member(`{"engineUser":"engine"}`, dropRootVersion, false); name != "engine" || err != nil {
		t.Errorf("engine at version %s: %q, %v", dropRootVersion, name, err)
	}
	cases := []struct {
		text, version string
		rootSigner    bool
		want          string
	}{
		{`{"engineUser":"engine"}`, "52", false, "engineUser is a version-53 member; engineVersion 52 has no engineUser"},
		{`{"engineUser":"root"}`, dropRootVersion, false, "engineUser names root"},
		{`{"engineUser":"engine"}`, dropRootVersion, true, "engineUser and rootSigner together"},
		{`{"engineUser":""}`, dropRootVersion, false, "engineUser is the name of a user"},
		{`{"engineUser":65532}`, dropRootVersion, false, "engineUser is the name of a user"},
		{`{"engineUser":"en gine"}`, dropRootVersion, false, "engineUser is the name of a user"},
		{`{"engineUser":"../engine"}`, dropRootVersion, false, "engineUser is the name of a user"},
		{`{"engineUser":"engine:x"}`, dropRootVersion, false, "engineUser is the name of a user"},
	}
	for _, c := range cases {
		if _, err := member(c.text, c.version, c.rootSigner); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s at %s (rootSigner %v): %v, want %q", c.text, c.version, c.rootSigner, err, c.want)
		}
	}
	// the configuration admits the member by name, and holds it to its version
	cfg := strings.Replace(engineJSON(t, t.TempDir(), `,"engineUser":"engine"`, ""), `"engineVersion":"1"`, `"engineVersion":"52"`, 1)
	if _, err := parseEngineConfig([]byte(cfg)); err == nil || !strings.Contains(err.Error(), "engineUser is a version-53 member") {
		t.Errorf("engineUser at version 52: %v", err)
	}
}

// The start's step where no root is dropped: without the member nothing
// happens; started as another user than root, the process must be the
// engine user already.
func TestRootDropAtStartWithoutRoot(t *testing.T) {
	write := func(extra string) string {
		path := filepath.Join(t.TempDir(), "engine.json")
		cfg := strings.Replace(engineJSON(t, t.TempDir(), extra, ""), `"engineVersion":"1"`, `"engineVersion":"`+dropRootVersion+`"`, 1)
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	account := func(name string) (int, string, error) {
		if name == "engine" {
			return 65532, "/home/engine", nil
		}
		return 0, "", errors.New("no such user")
	}
	if d, name, err := rootDropAtStart(write(""), 1000, account); d != nil || name != "" || err != nil {
		t.Errorf("no member: %v, %q, %v", d, name, err)
	}
	named := write(`,"engineUser":"engine"`)
	if d, name, err := rootDropAtStart(named, 65532, account); d != nil || name != "engine" || err != nil {
		t.Errorf("started as the engine user: %v, %q, %v", d, name, err)
	}
	if _, _, err := rootDropAtStart(named, 1000, account); err == nil || !strings.Contains(err.Error(), "the signer was started as uid 1000") {
		t.Errorf("started as another user: %v", err)
	}
	if _, _, err := rootDropAtStart(write(`,"engineUser":"absent"`), 1000, account); err == nil || !strings.Contains(err.Error(), "engineUser: no such user") {
		t.Errorf("a user the host does not have: %v", err)
	}
	if _, _, err := rootDropAtStart(filepath.Join(t.TempDir(), "none.json"), 0, account); err == nil {
		t.Error("a configuration that cannot be read was not refused")
	}
	if err := sameEngineUser("engine", "engine-1"); err == nil {
		t.Error("a configuration naming another engineUser after the drop was not refused")
	}
}

func TestRootDropPostureLine(t *testing.T) {
	if lines := rootDropLines(nil); lines != nil {
		t.Errorf("no drop: %v", lines)
	}
	lines := rootDropLines(&rootDropped{target: rootDropTarget{name: "drop-test", uid: 65532, gid: 65532, groups: []int{65532}}, threads: 5})
	if len(lines) != 1 || lines[0].name != protectionRootDrop || lines[0].state != postureEnforced || strings.Contains(lines[0].reason, "65532") || strings.Contains(lines[0].reason, "drop-test") {
		t.Errorf("drop: %+v", lines)
	}
	line := (&rootDropped{target: droppedTarget, threads: 5}).startLine()
	if !strings.HasPrefix(line, "engineUser: dropped root to engine (uid 65532, gid 65532, groups 65532) on all 5 threads") {
		t.Errorf("start line: %s", line)
	}
}

// The drop's system calls are made on every thread by Go only without cgo
// (syscall.AllThreadsSyscall answers ENOTSUP otherwise): the gateway is
// built with CGO_ENABLED=0 by the image and by the release, and this holds
// both to it.
func TestGatewayBuiltWithoutCgo(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(data), "\r\n", "\n") // a Windows checkout may carry CRLF
	}
	if !regexp.MustCompile(`(?m)^ENV CGO_ENABLED=0 `).MatchString(read("Dockerfile")) {
		t.Error("the Dockerfile's build stage does not set CGO_ENABLED=0")
	}
	release := read(".goreleaser.yml")
	gateway := regexp.MustCompile(`(?s)- id: gateway\n.*?\n  - id: `).FindString(release)
	if gateway == "" || !strings.Contains(gateway, "      - CGO_ENABLED=0\n") {
		t.Errorf(".goreleaser.yml's gateway build does not set CGO_ENABLED=0: %q", gateway)
	}
}
