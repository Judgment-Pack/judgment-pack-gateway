package main

import (
	"strings"
	"testing"
)

// A key holding a control character is refused before it is said back: a
// refusal is one line of standard error, and a line break in the key would
// make a second (ADR-0097 §9). A key without one passes.
func TestAbandonRefusesAKeyHoldingAControlCharacter(t *testing.T) {
	for _, key := range []string{"k\n", "k\rretain: removed", "k\x00", "k\x1b[2K", "k\x7f"} {
		if why := abandonFlagsRefusal("scope-a", key, "operator-1"); !strings.Contains(why, "control character") {
			t.Errorf("key %q: %q, want the control-character refusal", key, why)
		}
	}
	if why := abandonFlagsRefusal("scope-a", "order 17 / é", "operator-1"); why != "" {
		t.Errorf("a key of printable text: %q, want no refusal", why)
	}
}
