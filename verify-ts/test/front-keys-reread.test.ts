// The operator journal's front-keys-reread body (gateway ADR-0075 section 6):
// the corpus vector's entry loads as written, and loads no longer where its
// body breaks the form (an entry that does not load is journal-entry-forged),
// each edit signed again by the test key so that the body alone is what the
// verifier judges.

import * as assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";

import { verifyStore } from "../src/verify.ts";
import { corpus, materialize, publicKey, readStoreVector, verdictText } from "./support.ts";

const testKey = crypto.createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(fs.readFileSync(path.join(corpus, "TEST-SEED"), "utf8").trim(), "hex")]),
  format: "der",
  type: "pkcs8",
});

// sorted is the canonical form of a value of strings, integers, arrays and
// objects of ASCII names: members in code-point order, no whitespace.
function sorted(v: unknown): string {
  if (Array.isArray(v)) {
    return "[" + v.map(sorted).join(",") + "]";
  }
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + sorted(o[k])).join(",") + "}";
  }
  return JSON.stringify(v);
}

type Body = Record<string, unknown>;

// verdictWith is the verdict of the vector with its front-keys-reread
// entry's body edited by edit and the entry signed again.
function verdictWith(edit: (body: Body) => void): Record<string, unknown> {
  const v = readStoreVector(path.join(corpus, "v3", "stores", "v3-journal-front-keys-reread.json"));
  const lines = v.files["journals/operator.jsonl"]!.split("\n");
  const at = lines.findIndex((l) => l.includes('"kind":"front-keys-reread"'));
  assert.ok(at >= 0 && at === lines.filter((l) => l !== "").length - 1, "the re-read is the journal's last entry");
  const entry = JSON.parse(lines[at]!) as Record<string, unknown>;
  delete entry["signature"];
  edit(entry["body"] as Body);
  entry["signature"] = crypto.sign(null, Buffer.from("judgment-pack-gateway/journal-entry/1:" + sorted(entry), "utf8"), testKey).toString("hex");
  lines[at] = sorted(entry);
  v.files["journals/operator.jsonl"] = lines.join("\n");
  const { root, registry, decisionRecords } = materialize(v);
  return JSON.parse(verdictText(verifyStore(root, registry, v.authority, decisionRecords, publicKey, { requireJournal: v.requireJournal })));
}

test("a front-keys-reread entry loads where its body holds the form, and not where it breaks it", () => {
  const v = readStoreVector(path.join(corpus, "v3", "stores", "v3-journal-front-keys-reread.json"));
  const same = (o: Record<string, unknown>) => ({ ...o, observations: (o["observations"] as unknown[]).map(sorted).sort() });
  assert.deepEqual(same(verdictWith(() => {})), same(JSON.parse(JSON.stringify(v.expected))), "the entry signed again as written");
  const refused = (b: Body) => {
    b["outcome"] = "refused";
    b["added"] = [];
    b["removed"] = [];
  };
  const loads: [string, (b: Body) => void][] = [
    ["a refusal for a file that does not load", (b) => (refused(b), (b["reason"] = "the MCP front's identity key file could not be read or does not load"))],
    ["a refusal for a file that fails the rule", (b) => (refused(b), (b["reason"] = "the MCP front's identity key file, or the way to it, could be written by a user other than root and the signer"))],
    ["a refusal of one change", (b) => (refused(b), (b["reason"] = "one change per re-read"))],
    ["nothing added", (b) => (b["added"] = [])],
  ];
  for (const [name, edit] of loads) {
    assert.equal(verdictWith(edit)["ok"], true, name);
  }
  const breaks: [string, (b: Body) => void][] = [
    ["a reason on an applied re-read", (b) => (b["reason"] = "one change per re-read")],
    ["no reason on a refusal", refused],
    ["the caller identity key file's reason", (b) => (refused(b), (b["reason"] = "the caller identity key file could not be read or does not load"))],
    ["no keyFile", (b) => delete b["keyFile"]],
    ["a keyFile not of a digest's form", (b) => (b["keyFile"] = "A".repeat(64))],
    ["a key id twice", (b) => (b["added"] = ["corpus-f2", "corpus-f2"])],
    ["key ids out of order", (b) => (b["added"] = ["corpus-f3", "corpus-f2"])],
    ["a member past the kind's", (b) => (b["platforms"] = [])],
  ];
  for (const [name, edit] of breaks) {
    const verdict = verdictWith(edit);
    assert.equal(verdict["ok"], false, name);
    assert.ok((verdict["findings"] as Record<string, unknown>[]).some((f) => f["status"] === "journal-entry-forged" && f["journal"] === "operator" && f["ordinal"] === 1), `${name}: ${JSON.stringify(verdict["findings"])}`);
  }
});
