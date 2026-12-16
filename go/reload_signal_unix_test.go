//go:build unix

package main

import (
	"context"
	"testing"
	"time"
)

// Exercise the same retained target through both triggers, including atomic
// rename. Wait for the view rather than assuming that sending SIGHUP applied it.
func TestReloadAdmissionTriggers(t *testing.T) {
	for _, version := range []string{"63", "64"} {
		t.Run(version, func(t *testing.T) { checkReloadTriggers(t, version) })
	}
}

func checkReloadTriggers(t *testing.T, version string) {
	f, records := scopedRereadFixture(t)
	text := func(dir string) string {
		f.entries["records"] = records(callerScopeB + "=" + dir)
		if dir == "" {
			f.entries["records"] = records()
		}
		return f.text(t, version, rereadCallers(), "", "records")
	}
	h := f.rig(t, version, text(dirA))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.r.install(ctx, h.g, h.said, func(err error) { t.Error(err) })
	steps := []string{dirB, dirC}
	if version == "64" {
		steps = []string{"", dirB}
	}
	for i, dir := range steps {
		next := text(dir)
		h.write(next)
		if i == 0 {
			hangupSelf(t)
		}
		until := time.Now().Add(12 * time.Second)
		for h.r.view.Load().digest != rereadDigest([]byte(next)) {
			if time.Now().After(until) {
				t.Fatalf("trigger %d failed: %s", i, h.said.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}
