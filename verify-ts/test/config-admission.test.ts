import * as assert from "node:assert/strict";
import { createHash, createHmac, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { canonical } from "../src/canon.ts";
import { checkConfigAdmissionOpening } from "../src/config-admission.ts";
import { parse } from "../src/json.ts";
import type { ObjectValue } from "../src/json.ts";
import { structureV3 } from "../src/structure.ts";
import { acquisitionV3, actionV3, publicKey, resultDigest, signed } from "./support.ts";

const vector = JSON.parse(readFileSync(new URL("../../testdata/config-admission/proof.json", import.meta.url), "utf8"));
const read = (v: unknown): ObjectValue => parse(Buffer.from(JSON.stringify(v))) as ObjectValue;
const admission = { admissionVersion: "1", configCommitment: vector.commitment };
const core = () => ({ ...acquisitionV3(), ...vector.identity, admission });
const receipt = () => read(signed(core()));

test("configuration admission fixed vector and exact byte digest agree", () => {
  assert.equal(checkConfigAdmissionOpening(receipt(), read(vector.opening)), true);
  assert.equal("sha256:" + createHash("sha256").update(vector.config).digest("hex"), vector.opening.configDigest);
  assert.notEqual("sha256:" + createHash("sha256").update(vector.config.trim()).digest("hex"), vector.opening.configDigest);
  const salt = createHmac("sha256", Buffer.from(vector.opening.generation, "hex")).update("judgment-pack-gateway/config-admission-salt/1:").update(canonical(read(vector.identity))!).digest("hex");
  assert.equal(salt, vector.salt);
});

test("both readers reject every malformed admission vector", () => {
  assert.equal(structureV3(receipt()), true);
  assert.equal(structureV3(read(signed(acquisitionV3()))), true);
  for (const row of vector.admissionCases) {
    const r = read(signed({ ...core(), admission: row.value }));
    assert.equal(structureV3(r), false, row.name);
    assert.equal(checkConfigAdmissionOpening(r, read(vector.opening)), false, row.name);
  }
  const cites = [{ sessionId: "read", callIndex: 0, signature: "ab".repeat(64) }];
  assert.equal(structureV3(read(signed({ ...actionV3(0, null, cites, resultDigest), admission }))), false);
});

test("every private opening field and every receipt identity field is bound", () => {
  for (const row of vector.openingChanges) {
    assert.equal(checkConfigAdmissionOpening(receipt(), read({ ...vector.opening, [row.member]: row.value })), false, row.name);
  }
  for (const field of ["admissionVersion", "configDigest", "generation"]) {
    const changed = { ...vector.opening };
    delete changed[field];
    assert.equal(checkConfigAdmissionOpening(receipt(), read(changed)), false, field);
  }
  for (const [field, value] of Object.entries({ authority: "gateway:other", sessionId: "other", callIndex: 1 })) {
    assert.equal(checkConfigAdmissionOpening(read(signed({ ...core(), [field]: value })), read(vector.opening)), false, field);
  }
  assert.equal(checkConfigAdmissionOpening(read(signed(acquisitionV3())), read(vector.opening)), false);
});

test("adding, removing or mutating admission invalidates a signature", () => {
  const { signature, ...r } = signed(core());
  const key = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), publicKey]), format: "der", type: "spki" });
  const holds = (v: unknown) => verify(null, Buffer.concat([Buffer.from("judgment-pack-gateway/receipt/3:"), canonical(read(v))!]), key, Buffer.from(signature as string, "hex"));
  assert.equal(holds(r), true);
  const { admission: _, ...legacy } = r;
  assert.equal(holds(legacy), false);
  assert.equal(holds({ ...r, admission: { ...admission, configCommitment: "sha256:" + "0".repeat(64) } }), false);
  const legacySigned = signed(legacy);
  const { signature: legacySignature, ...legacyCore } = legacySigned;
  assert.equal(verify(null, Buffer.concat([Buffer.from("judgment-pack-gateway/receipt/3:"), canonical(read({ ...legacyCore, admission }))!]), key, Buffer.from(legacySignature as string, "hex")), false);
});
