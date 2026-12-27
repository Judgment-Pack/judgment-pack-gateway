package main

import (
	"errors"
	"regexp"
	"strings"
	"testing"
)

// limitsRecordOf is the record of a limits member, as text, over the
// scope keys given.
func limitsRecordOf(t *testing.T, text string, keys ...string) (string, map[string]string) {
	t.Helper()
	served := map[string]bool{}
	for _, k := range keys {
		served[k] = true
	}
	c, err := parseLimitsConfig(mustParseJSON(t, text), served, true)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return sharedLimitsRecord(c, served)
}

// The record of how an instance counts the limits (ADR-0100 §1): each
// member the shared count reads of a scope changes its values digest, and
// what it does not read, or how the file spells it, does not.
func TestTheLimitsRecordChangesWithEachMemberTheSharedCountReads(t *testing.T) {
	check := regexp.MustCompile(`^(off|1( [0-9a-f]{32}:[0-9a-f]{32})*)$`) // migration 0024's
	base := `{"shared":true,"default":{"requestsPerMinute":600,"burst":10,"inFlight":8,"perCaller":{"requestsPerMinute":60,"burst":2,"inFlight":1}}}`
	want, names := limitsRecordOf(t, base, "east-ledger", "unscoped")
	if !check.MatchString(want) || len(strings.Split(want, " ")) != 3 || names[sharedLimitsKeyDigest("east-ledger")] != "east-ledger" {
		t.Fatalf("the record %q names %v", want, names)
	}
	for _, other := range []string{
		strings.Replace(base, `"requestsPerMinute":600`, `"requestsPerMinute":601`, 1),
		strings.Replace(base, `"burst":10`, `"burst":11`, 1),
		strings.Replace(base, `"inFlight":8`, `"inFlight":9`, 1),
		strings.Replace(base, `"perCaller":{"requestsPerMinute":60`, `"perCaller":{"requestsPerMinute":61`, 1),
		strings.Replace(base, `"burst":2`, `"burst":3`, 1),
		strings.Replace(base, `"inFlight":1}`, `"inFlight":2}`, 1),
		strings.Replace(base, `,"perCaller":{"requestsPerMinute":60,"burst":2,"inFlight":1}`, ``, 1),
		strings.Replace(base, `"inFlight":8,`, ``, 1),
		// a scope's own entry, which replaces the default whole
		`{"shared":true,"default":{"requestsPerMinute":600,"burst":10,"inFlight":8,"perCaller":{"requestsPerMinute":60,"burst":2,"inFlight":1}},"scopes":{"east-ledger":{"requestsPerMinute":600,"burst":10,"inFlight":8}}}`,
		// a scope served unlimited is recorded, as unlimited
		`{"shared":true,"scopes":{"unscoped":{"requestsPerMinute":600,"burst":10,"inFlight":8,"perCaller":{"requestsPerMinute":60,"burst":2,"inFlight":1}}}}`,
	} {
		if got, _ := limitsRecordOf(t, other, "east-ledger", "unscoped"); got == want || !check.MatchString(got) {
			t.Errorf("%s records %q, as the base does", other, got)
		}
	}
	for _, same := range []string{
		// each instance's own, which the shared count does not read
		strings.Replace(base, `{"shared":true,`, `{"shared":true,"beforeScope":{"inFlight":7},"total":{"inFlight":5},`, 1),
		// another order of the members
		`{"default":{"perCaller":{"inFlight":1,"burst":2,"requestsPerMinute":60},"inFlight":8,"burst":10,"requestsPerMinute":600},"shared":true}`,
		// a scope's entry that is the default
		strings.Replace(base, `}}}`, `}},"scopes":{"east-ledger":{"requestsPerMinute":600,"burst":10,"inFlight":8,"perCaller":{"requestsPerMinute":60,"burst":2,"inFlight":1}}}}`, 1),
	} {
		if got, _ := limitsRecordOf(t, same, "east-ledger", "unscoped"); got != want {
			t.Errorf("%s records %q, and the base %q", same, got, want)
		}
	}
	// another scope served is another entry; one entry each scope
	if got, _ := limitsRecordOf(t, base, "east-ledger"); got == want || len(strings.Split(got, " ")) != 2 {
		t.Errorf("one scope served records %q", got)
	}
	for _, off := range []string{`{"shared":false,"default":{"inFlight":8}}`, `{"default":{"inFlight":8}}`} {
		if got, _ := limitsRecordOf(t, off, "east-ledger"); got != sharedLimitsOff {
			t.Errorf("%s records %q", off, got)
		}
	}
	if got, _ := sharedLimitsRecord(nil, map[string]bool{"east-ledger": true}); got != sharedLimitsOff {
		t.Errorf("no limits member records %q", got)
	}
	// the form names the record: another form, or a word out of it, does
	// not read
	for _, bad := range []string{"", "2", "on", "1 " + strings.Repeat("a", 32), "1 " + strings.Repeat("A", 32) + ":" + strings.Repeat("a", 32),
		"1 " + strings.Repeat("a", 32) + ":" + strings.Repeat("b", 32) + " " + strings.Repeat("a", 32) + ":" + strings.Repeat("c", 32)} {
		if _, ok := readSharedLimits(bad); ok {
			t.Errorf("%q reads as a record", bad)
		}
	}
}

// A start is compared on how each live instance counts the limits
// (ADR-0100 §2): refused beside the other limits.shared, either way round,
// beside other values for a scope both serve, and beside a row that records
// none, whatever this instance records; admitted beside its own record, and
// beside one that serves another scope by other values. The refusal names
// the instance and the scope, and no value.
func TestAnInstanceIsAdmittedBesideRowsThatCountTheLimitsAsItDoes(t *testing.T) {
	shared := `{"shared":true,"default":{"requestsPerMinute":600,"burst":10,"inFlight":8}}`
	other := `{"shared":true,"default":{"requestsPerMinute":1200,"burst":10,"inFlight":8}}`
	on, onNames := limitsRecordOf(t, shared, "east-ledger", "west-ledger")
	otherWest, _ := limitsRecordOf(t, other, "west-ledger")
	otherNorth, _ := limitsRecordOf(t, other, "north-ledger")
	sameWest, _ := limitsRecordOf(t, shared, "west-ledger")
	holder := "instance-" + strings.Repeat("1", 32)
	row := func(record string) []pgLeaseRow {
		return []pgLeaseRow{{holder: holder, several: true, live: true, keyHistory: "1", engineVersion: engineVersion, sharedLimits: record}}
	}
	as := func(record string, names map[string]string) pgInstance {
		return pgInstance{several: true, keyHistory: "1", engineVersion: engineVersion, sharedLimits: record, sharedScopeNames: names}
	}
	for _, c := range []struct {
		name, row, mine string
		names           map[string]string
		says            string
	}{
		{"off beside off", sharedLimitsOff, sharedLimitsOff, nil, ""},
		{"one record", on, on, onNames, ""},
		{"a row serving one of the scopes alike", sameWest, on, onNames, ""},
		{"a row serving another scope by other values", otherNorth, on, onNames, ""},
		{"shared beside off", sharedLimitsOff, on, onNames, "counts each limit alone, and this instance counts the request limits together (limits.shared)"},
		{"off beside shared", on, sharedLimitsOff, nil, "counts the request limits together (limits.shared), and this instance counts each limit alone"},
		{"other values for a scope both serve", otherWest, on, onNames, `counting the requests of scope "west-ledger" together by other limit values`},
		{"a row recording none, beside shared", "", on, onNames, "records no reading of how it counts the request limits"},
		{"a row recording none, beside off", "", sharedLimitsOff, nil, "records no reading of how it counts the request limits"},
		{"a row of another form", "2", sharedLimitsOff, nil, "records no reading of how it counts the request limits"},
	} {
		err := admitBeside(as(c.mine, c.names), row(c.row))
		switch {
		case c.says == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.says != "" && (!errors.Is(err, errInstanceMismatch) || !strings.Contains(fmtErr(err), c.says) ||
			!strings.Contains(fmtErr(err), holder) || !strings.Contains(fmtErr(err), "stop every instance")):
			t.Errorf("%s: %v", c.name, err)
		case err != nil && (strings.Contains(err.Error(), "600") || strings.Contains(err.Error(), "1200") || namesADigest(err.Error(), c.row, c.mine)):
			t.Errorf("%s: the refusal names a value or a digest: %v", c.name, err)
		}
	}
}

// namesADigest is whether text holds a digest of one of the records.
func namesADigest(text string, records ...string) bool {
	for _, r := range records {
		for _, w := range strings.FieldsFunc(r, func(c rune) bool { return c == ' ' || c == ':' }) {
			if len(w) == sharedLimitsDigestHex && strings.Contains(text, w) {
				return true
			}
		}
	}
	return false
}

func fmtErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// The record a re-read under limits.shared writes (ADR-0100 §3): what the
// row lists and what the file serves, each scope by its one values digest;
// a scope listed by other values is refused.
func TestARereadsLimitsRecordIsWhatTheRowListsAndWhatItAdds(t *testing.T) {
	shared := `{"shared":true,"default":{"requestsPerMinute":600,"burst":10,"inFlight":8}}`
	in, inNames := limitsRecordOf(t, shared, "east-ledger", "west-ledger")
	next, nextNames := limitsRecordOf(t, shared, "west-ledger", "north-ledger")
	both, _ := limitsRecordOf(t, shared, "east-ledger", "west-ledger", "north-ledger")
	names := map[string]string{}
	for k, v := range inNames {
		names[k] = v
	}
	for k, v := range nextNames {
		names[k] = v
	}
	if got, err := sharedLimitsUnion(in, next, names); err != nil || got != both {
		t.Fatalf("the union %q, %v; want %q", got, err, both)
	}
	otherNorth, _ := limitsRecordOf(t, `{"shared":true,"default":{"requestsPerMinute":600,"burst":11,"inFlight":8}}`, "east-ledger")
	if _, err := sharedLimitsUnion(in, otherNorth, names); !errors.Is(err, errSharedLimitsUnion) || !strings.Contains(err.Error(), `"east-ledger"`) {
		t.Fatalf("a scope listed by other values: %v", err)
	}
	if _, err := sharedLimitsUnion(sharedLimitsOff, next, names); err == nil {
		t.Fatal("a union with off is made")
	}
}
