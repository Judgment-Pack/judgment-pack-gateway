import * as assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";
import { canonical } from "../src/canon.ts";
import { parse } from "../src/json.ts";
import { verifyStore } from "../src/verify.ts";
import { acquisitionV3, authority, newStore, publicKey, put, sealLine, signed, verdictText } from "./support.ts";

test("one batch receipt binds both reads and their mixed results", () => {
  const vector: { arguments: unknown; result: unknown; changes: [string, string, string][] } =
    JSON.parse(fs.readFileSync(new URL("../../testdata/http-batch/receipt.json", import.meta.url), "utf8"));
  const encode = (v: unknown) => Buffer.from(canonical(parse(Buffer.from(JSON.stringify(v)))!)!);
  const payload = encode(vector.result);
  const args = encode(vector.arguments).toString();
  const commit = (input: string) => "sha256:" + createHash("sha256").update(Buffer.alloc(32)).update("args:").update(input).digest("hex");
  const digest = createHash("sha256").update(payload).digest("hex");
  const base = acquisitionV3();
  const receipt = signed({
    ...base, argumentsCommitment: commit(args), resultDigest: "sha256:" + digest,
    acquisition: { ...(base.acquisition as object), shape: "http" },
  });
  const store = newStore();
  put(store, "s1", "0.json", JSON.stringify(receipt));
  fs.writeFileSync(store.registry, sealLine("s1", 1) + "\n");
  const file = path.join(store.root, "artifacts", digest);
  const verdict = () => JSON.parse(verdictText(verifyStore(store.root, store.registry, authority, undefined, publicKey)));
  fs.writeFileSync(file, payload);
  assert.equal(verdict().ok, true);
  for (const [name, from, to] of vector.changes) {
    fs.writeFileSync(file, payload.toString().replace(from, to));
    assert.equal(verdict().findings[0].status, "artifact-mismatch", name);
  }
  for (const name of ["users", "groups"]) {
    assert.notEqual(commit(args.replace(name, "devices")), receipt.argumentsCommitment);
  }
});
