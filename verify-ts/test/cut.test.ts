// A verdict by scope (SPEC.md §4, "A verdict by scope") through main.ts:
// --scope <identifier> first or not at all, never with a decision-records
// directory, and the verdict it writes is the cut's, its cut member last.
import * as assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";

import { NoVerdict, removalLineBound } from "../src/inputs.ts";
import { verifyStore } from "../src/verify.ts";
import { corpus, materialize, publicKey, readStoreVector } from "./support.ts";

const main = path.join(import.meta.dirname, "..", "src", "main.ts");

test("main.ts verify takes --scope first or not at all, and the verdict it writes is the cut's", () => {
  const v = readStoreVector(path.join(corpus, "v3", "stores", "v3-cut-two-scopes.json"));
  const { root, registry } = materialize(v);
  const run = (...args: string[]) => spawnSync(process.execPath, [main, "verify", ...args], { input: publicKey });
  const cut = run("--scope", "scope-a", root, registry, v.authority);
  assert.equal(cut.status, 0, cut.stderr.toString());
  assert.equal(
    cut.stdout.toString(),
    '{"ok":true,"findings":[{"sessionId":"s1","callIndex":0,"status":"ok"},{"sessionId":"s1","callIndex":1,"status":"ok"}],"cut":{"scope":"scope-a","sessions":["s1"],"unattributed":[]}}\n',
  );
  // the whole store's verdict gives no cut
  const whole = run(root, registry, v.authority);
  assert.equal(whole.status, 0, whole.stderr.toString());
  assert.ok(!whole.stdout.toString().includes('"cut"'), whole.stdout.toString());
  const usage =
    "usage: main.ts canon | main.ts verify [--public-key-alg ES256] [--scope <identifier>] [--scope-export] [--ordinary-seals-only] [--artifacts <dir>] <store-root> <registry-path> <authority> [<decision-records-dir>] | main.ts verify-key-history [--public-key <key> [--public-key-alg ES256]] [--require-version 2] <file|-> | main.ts witness --trail <hex> --witness-key <file>... [--witness <file>]... [--witness-head <file>]\n";
  const notFirst = "verify: --scope goes first, before every other option; a directory so named is given as ./--scope\n";
  for (const [name, args, said] of [
    ["after the store root", [root, "--scope", "scope-a", registry, v.authority], notFirst],
    ["after --ordinary-seals-only", ["--ordinary-seals-only", "--scope", "scope-a", root, registry, v.authority], notFirst],
    ["first and again", ["--scope", "scope-a", "--scope", "scope-a", root, registry, v.authority], notFirst],
    ["with a decision-records directory", ["--scope", "scope-a", root, registry, v.authority, root], "verify: a verdict by scope reads no decision records\n"],
    ["naming no scope identifier", ["--scope", "", root, registry, v.authority], "verify: --scope names a scope identifier\n"],
    ["naming nothing", ["--scope"], "verify: --scope names a scope identifier\n"],
  ] as [string, string[], string][]) {
    const r = run(...args);
    assert.equal(r.status, 64, name);
    assert.equal(r.stdout.toString(), "", name);
    assert.equal(r.stderr.toString(), said + usage, name);
  }
});

// A session that holds nothing (SPEC.md §4, "A verdict by scope"; §5a):
// the verdict by scope passes it over and counts it in its cut, written
// last there, while the whole store's verdict finds it as before. A line of
// the removal file names a session whatever its length, one past the bound
// a record loads within among them, as the reference reads the file.
test("main.ts verify passes over a session that holds nothing, and counts it in the cut", () => {
  const v = readStoreVector(path.join(corpus, "v3", "stores", "v3-cut-sessions-holding-nothing.json"));
  const { root, registry } = materialize(v);
  const run = (...args: string[]) => spawnSync(process.execPath, [main, "verify", ...args], { input: publicKey });
  const cut = run("--scope", "scope-a", root, registry, v.authority);
  assert.equal(cut.status, 0, cut.stderr.toString());
  assert.equal(
    cut.stdout.toString(),
    '{"ok":true,"findings":[{"sessionId":"s1","callIndex":0,"status":"ok"},{"sessionId":"s1","callIndex":1,"status":"ok"}],"cut":{"scope":"scope-a","sessions":["s1"],"unattributed":[],"passedOverUnnamed":2}}\n',
  );
  const whole = run(root, registry, v.authority);
  assert.equal(whole.status, 0, whole.stderr.toString());
  assert.ok(whole.stdout.toString().startsWith('{"ok":false,'), whole.stdout.toString());
  for (const session of ["s4", "s5"]) {
    assert.ok(whole.stdout.toString().includes(`{"sessionId":"${session}","status":"unregistered-session"}`), whole.stdout.toString());
  }
  assert.ok(!whole.stdout.toString().includes("passedOver"), whole.stdout.toString());

  fs.writeFileSync(path.join(root, "artifact-removals.jsonl"), `{"kind":"artifact-removal","note":"${"x".repeat(removalLineBound)}","sessionId":"s4"}\n`);
  const named = verifyStore(root, registry, v.authority, undefined, publicKey, { scope: "scope-a" });
  assert.deepEqual(named.cut, { scope: "scope-a", sessions: ["s1"], unattributed: ["s4"], passedOverUnnamed: 1 });
  assert.equal(named.ok, false);
});

// An export by scope (SPEC.md §5a) through main.ts: --scope-export after
// --scope and before every other option, never with --require-journal
// operator or a decision-records directory; the verdict says the operator
// journal was not checked, in its scopeExport member, last, and on
// standard error; without the option the same store is journal-missing.
test("main.ts verify takes --scope-export after --scope, and the verdict says the operator journal was not checked", () => {
  const v = readStoreVector(path.join(corpus, "v3", "stores", "v3-scope-export-session-retained.json"));
  const { root, registry } = materialize(v);
  const run = (...args: string[]) => spawnSync(process.execPath, [main, "verify", ...args], { input: publicKey });
  const read = run("--scope-export", root, registry, v.authority);
  assert.equal(read.status, 0, read.stderr.toString());
  assert.ok(read.stdout.toString().startsWith('{"ok":true,'), read.stdout.toString());
  assert.ok(read.stdout.toString().endsWith(',"scopeExport":{"operatorJournal":"not-checked"}}\n'), read.stdout.toString());
  assert.equal(
    read.stderr.toString(),
    "verify: scope export: operator journal not checked; a run's place in the force of the statement naming its key is not checked (SPEC.md §5a)\n",
  );
  const cut = run("--scope", "scope-a", "--scope-export", root, registry, v.authority);
  assert.equal(cut.status, 0, cut.stderr.toString());
  assert.ok(cut.stdout.toString().endsWith('"cut":{"scope":"scope-a","sessions":["s1"],"unattributed":[]},"scopeExport":{"operatorJournal":"not-checked"}}\n'), cut.stdout.toString());
  // --scope alone never switches the journal off
  for (const args of [[root, registry, v.authority], ["--scope", "scope-a", root, registry, v.authority]]) {
    const plain = run(...args);
    assert.equal(plain.status, 0, plain.stderr.toString());
    assert.ok(plain.stdout.toString().includes('{"status":"journal-missing","journal":"operator"}'), plain.stdout.toString());
    assert.ok(!plain.stdout.toString().includes("scopeExport"), plain.stdout.toString());
    assert.equal(plain.stderr.toString(), "");
  }
  const usage =
    "usage: main.ts canon | main.ts verify [--public-key-alg ES256] [--scope <identifier>] [--scope-export] [--ordinary-seals-only] [--artifacts <dir>] <store-root> <registry-path> <authority> [<decision-records-dir>] | main.ts verify-key-history [--public-key <key> [--public-key-alg ES256]] [--require-version 2] <file|-> | main.ts witness --trail <hex> --witness-key <file>... [--witness <file>]... [--witness-head <file>]\n";
  const misplaced = "verify: --scope-export goes after --scope, before every other option; a directory so named is given as ./--scope-export\n";
  for (const [name, args, said] of [
    ["after --ordinary-seals-only", ["--ordinary-seals-only", "--scope-export", root, registry, v.authority], misplaced],
    ["after the store root", [root, "--scope-export", registry, v.authority], misplaced],
    ["twice", ["--scope-export", "--scope-export", root, registry, v.authority], misplaced],
    ["before --scope", ["--scope-export", "--scope", "scope-a", root, registry, v.authority], "verify: --scope goes first, before every other option; a directory so named is given as ./--scope\n"],
    ["with a decision-records directory", ["--scope-export", root, registry, v.authority, root], "verify: --scope-export reads an export by scope, which holds no action receipt; it takes no decision records\n"],
  ] as [string, string[], string][]) {
    const r = run(...args);
    assert.equal(r.status, 64, name);
    assert.equal(r.stdout.toString(), "", name);
    assert.equal(r.stderr.toString(), said + usage, name);
  }
  // with --require-journal operator, the projection meets it (ADR-0096)
  const p = readStoreVector(path.join(corpus, "v3", "stores", "v3-scope-export-projection-holds.json"));
  const held = materialize(p);
  const required = run("--scope-export", "--require-journal", "operator", held.root, held.registry, p.authority);
  assert.equal(required.status, 0, required.stderr.toString());
  assert.ok(required.stdout.toString().includes('"observation":"journal-projected"'), required.stdout.toString());
});

// The API refuses what the command line refuses: an export by scope holds
// no action receipt to read. A requirement of the operator journal is met
// by its projection (ADR-0096), and an export holding none reads as before.
test("verifyStore gives no verdict read as an export by scope with decision records, and reads one requiring the operator journal", () => {
  const v = readStoreVector(path.join(corpus, "v3", "stores", "v3-scope-export-session-retained.json"));
  const { root, registry } = materialize(v);
  assert.throws(() => verifyStore(root, registry, v.authority, root, publicKey, { scopeExport: true }), NoVerdict);
  const required = verifyStore(root, registry, v.authority, undefined, publicKey, { scopeExport: true, requireJournal: ["operator"] });
  assert.deepEqual(required.scopeExport, { operatorJournal: "not-checked" });
  assert.deepEqual(verifyStore(root, registry, v.authority, undefined, publicKey, { scopeExport: true }).scopeExport, { operatorJournal: "not-checked" });
  assert.equal(verifyStore(root, registry, v.authority, undefined, publicKey, { scope: "scope-a" }).scopeExport, undefined);
});
