// The key admissions file (SPEC.md §3g; ADR-0068) is charged to the budget
// as every other file verification reads: held whole while it is read, it
// is charged before it is read, and a file past the budget is no verdict.

import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";

import { limits, verifyStore } from "../src/verify.ts";
import { authority, newStore, publicKey } from "./support.ts";

const budget = 16 << 10;

function withBudget<T>(run: () => T): T {
  const saved = limits.retainedBytes;
  limits.retainedBytes = budget;
  try {
    return run();
  } finally {
    limits.retainedBytes = saved;
  }
}

test("the key admissions file is charged before it is read: past the budget there is no verdict", () => {
  const store = newStore();
  fs.writeFileSync(store.registry, "");
  const file = path.join(store.root, "key-admissions.jsonl");
  fs.writeFileSync(file, "{}\n".repeat(1 << 10));
  withBudget(() => verifyStore(store.root, store.registry, authority, undefined, publicKey));
  fs.writeFileSync(file, "{}\n".repeat(budget));
  assert.throws(
    () => withBudget(() => verifyStore(store.root, store.registry, authority, undefined, publicKey)),
    new RegExp(`: the key admissions: more than the ${budget} bytes this verifier keeps$`),
  );
});
