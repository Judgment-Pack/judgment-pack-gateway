package main

import (
	"strings"
	"testing"
)

func TestEmptyScopesRequireExplicitVersionAndValidBinding(t *testing.T) {
	f := newScopedFixture(t)
	text := f.text(t, "64", scopedStep, scopes())
	cfg, sources, err := load(t, text)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.platforms[0]
	if p.scopes == nil || len(sources) != 0 {
		t.Fatal("empty scoped platform became executable")
	}
	if len(platformScopeKeys(p)) != 0 {
		t.Fatal("empty platform created a limit key")
	}
	if keys := platformScopeKeys(platformConfig{}); len(keys) != 1 || keys[0] != limitScopeKey("") {
		t.Fatal("plain platform lost its limit key")
	}
	if multiScopeMatch(p, binding{}) == nil {
		t.Fatal("empty platform skipped binding checks")
	}
	if _, err := servedPlatforms(engineConfig{platforms: cfg.platforms, mcp: &mcpConfig{}}); err == nil {
		t.Fatal("unscoped MCP forwarding allowed")
	}
	for name, bad := range map[string]string{
		"older engine": f.text(t, "63", scopedStep, scopes()),
		"missing":      strings.Replace(text, `,"scopes":{}`, "", 1),
		"null":         strings.Replace(text, `"scopes":{}`, `"scopes":null`, 1),
		"list":         strings.Replace(text, `"scopes":{}`, `"scopes":[]`, 1),
		"pin":          strings.Replace(text, f.ref, "records@"+strings.Repeat("0", 64), 1),
		"bad endpoint": strings.Replace(text, "login.example.test", "bad host", 1),
		"undeclared":   strings.Replace(text, "{directory}", "{other}", 1),
		"unpaired":     f.text(t, "64", scopedStep, `,"scopes":{}`),
		"conflict":     f.text(t, "64", scopedStep, `,"scope":"other"`+scopes()),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := load(t, bad); err == nil {
				t.Fatal("invalid empty configuration accepted")
			}
		})
	}
}

func TestBareSourceIsNotAScopedPlatform(t *testing.T) {
	sources := map[string]sourceSpec{"ops#other/live": {}}
	if sourceNamed(sources, "ops") || !sourceNamed(sources, "ops#other/live") {
		t.Fatal("bare platform matched another source's prefix")
	}
}

func TestEmptyScopedSandboxPreservesSelectors(t *testing.T) {
	f := newScopedFixture(t)
	cfg, _, err := load(t, f.text(t, "64", scopedStep, scopes()))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cfg.sandbox = &engineSandbox{workspaces: map[string]string{"records/live": root}}
	if err := validateEngineSandbox(cfg, cfg.bindings); err != nil {
		t.Fatal(err)
	}
	cfg.sandbox.workspaces["other/live"] = root
	if err := validateEngineSandbox(cfg, cfg.bindings); err == nil {
		t.Fatal("unrelated selector admitted")
	}
	delete(cfg.sandbox.workspaces, "other/live")
	cfg.platforms[0].environment = []string{"LD_PRELOAD=fixture"}
	if err := validateEngineSandbox(cfg, cfg.bindings); err == nil {
		t.Fatal("idle platform bypassed sandbox environment checks")
	}
}
