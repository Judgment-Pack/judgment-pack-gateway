// SPEC.md §1.2a: the private opening of an admitted configuration. This
// check supplements receipt signature verification; it does not replace it.
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { canonical } from "./canon.ts";
import { member } from "./json.ts";
import type { ObjectValue, Value } from "./json.ts";
import { isConfigAdmission, structureV3 } from "./structure.ts";

const context = "judgment-pack-gateway/config-admission/1:";
const saltContext = "judgment-pack-gateway/config-admission-salt/1:";
const digestForm = /^sha256:[0-9a-f]{64}$/;
const generationForm = /^[0-9a-f]{64}$/;

function exact(v: Value | undefined, names: string[]): v is ObjectValue {
  return v?.type === "object" && v.members.length === names.length && names.every(n => v.members.filter(m => m.name === n).length === 1);
}

// The caller first verifies the receipt's signature under the trusted key
// and, when needed, its session chain with verifyStore. This function only
// checks that the supplied private opening matches the signed commitment.
export function checkConfigAdmissionOpening(receipt: ObjectValue, opening: Value): boolean {
  const receiptVersion = member(receipt, "receiptVersion");
  const kind = member(receipt, "kind");
  const admission = member(receipt, "admission");
  if (receiptVersion?.type !== "string" || receiptVersion.value !== "3" || kind?.type !== "string" || kind.value !== "acquisition" || !structureV3(receipt) || !isConfigAdmission(admission)) return false;
  if (!exact(opening, ["admissionVersion", "configDigest", "generation"])) return false;
  const version = member(opening, "admissionVersion");
  const digest = member(opening, "configDigest");
  const generation = member(opening, "generation");
  if (version?.type !== "string" || version.value !== "1" || digest?.type !== "string" || !digestForm.test(digest.value) || generation?.type !== "string" || !generationForm.test(generation.value)) return false;
  const identity: ObjectValue = { type: "object", members: ["authority", "sessionId", "callIndex"].map(name => ({ name, value: member(receipt, name)! })) };
  const identityBytes = canonical(identity);
  const openingBytes = canonical(opening);
  if (identityBytes === null || openingBytes === null) return false;
  const salt = createHmac("sha256", Buffer.from(generation.value, "hex")).update(saltContext).update(identityBytes).digest();
  const want = "sha256:" + createHash("sha256").update(salt).update(context).update(openingBytes).digest("hex");
  const got = member(admission as ObjectValue, "configCommitment")!;
  return got.type === "string" && timingSafeEqual(Buffer.from(got.value), Buffer.from(want));
}
