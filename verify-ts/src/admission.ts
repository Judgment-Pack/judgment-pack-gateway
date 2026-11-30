// The key admission (SPEC.md §3g; ADR-0068): the statement by which a key
// the walk reached admits a short-lived key, for a window, to sign receipts.
// A receipt whose keyId names no key the walk reached passes order 3 only
// through an admission that loads and covers its servedAt, and its key then
// stands at the place of the key that admitted it. An admitted key verifies
// receipts and nothing else.

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import { canonical } from "./canon.ts";
import { hasDuplicate, member, parse } from "./json.ts";
import type { ObjectValue, Value } from "./json.ts";
import { recordAlg, verifyByAlg } from "./alg.ts";
import type { Alg } from "./alg.ts";
import { Budget, NoVerdict, entryCost } from "./inputs.ts";
import { keySound, reached } from "./rotation.ts";
import type { ReachedKey } from "./rotation.ts";

const prefix = "judgment-pack-gateway/key-admission/1:";
export const admissionsFile = "key-admissions.jsonl";
const ceiling = 3600n;
const required = ["admissionVersion", "kind", "keyId", "admittedKey", "admittedKeyId", "instance", "notBefore", "notAfter", "windowBound", "signature"];
const hexOf = (n: number) => new RegExp(`^[0-9a-f]{${n}}$`);
const hex32 = hexOf(32);
const hex128 = hexOf(128);

// An admission that loads: the admitted key, its window in milliseconds
// since the epoch, and the place of the key that admitted it.
export type Admission = { readonly key: ReachedKey; readonly notBefore: number; readonly notAfter: number; readonly keyPos: number };

// Admissions is the store's admissions that load, by admitted key id, and
// the key ids two of them name with different keys, which admit nothing.
export type Admissions = { readonly byKey: Map<string, Admission[]>; readonly conflicted: Set<string> };

export const noAdmissions: Admissions = { byKey: new Map(), conflicted: new Set() };

// stampOf is YYYY-MM-DDThh:mm:ssZ read as an instant the calendar holds,
// in milliseconds; anything else is null.
export function stampOf(s: string): number | null {
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/.exec(s);
  if (m === null) {
    return null;
  }
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const t = new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(h, mi, se, 0);
  const holds =
    t.getUTCFullYear() === y && t.getUTCMonth() === mo - 1 && t.getUTCDate() === d &&
    t.getUTCHours() === h && t.getUTCMinutes() === mi && t.getUTCSeconds() === se;
  return holds ? t.getTime() : null;
}

function str(v: Value | undefined): string | undefined {
  return v !== undefined && v.type === "string" ? v.value : undefined;
}

// admissionOf is the statement of one line, where it loads under keys (§3g,
// "When it loads"); null where it does not.
export function admissionOf(line: Uint8Array, keys: readonly ReachedKey[]): (Admission & { readonly keyId: string }) | null {
  let v: Value | null;
  try {
    v = parse(line);
  } catch {
    return null;
  }
  if (v === null || v.type !== "object" || hasDuplicate(v)) {
    return null;
  }
  const o: ObjectValue = v;
  const names = o.members.map((m) => m.name);
  if (names.some((n) => n !== "alg" && !required.includes(n)) || required.some((n) => !names.includes(n))) {
    return null;
  }
  if (str(member(o, "admissionVersion")) !== "1" || str(member(o, "kind")) !== "key-admission") {
    return null;
  }
  const keyId = str(member(o, "keyId"));
  const alg: Alg | null = recordAlg(o, "alg");
  if (keyId === undefined || !hex32.test(keyId) || alg === null) {
    return null;
  }
  // 2. the admitting key is a key the walk reached, 3. of the statement's alg
  const keyPos = keys.findIndex((k) => k.keyId === keyId);
  if (keyPos < 0 || keys[keyPos]!.alg !== alg) {
    return null;
  }
  const admittedHex = str(member(o, "admittedKey"));
  if (admittedHex === undefined || !hexOf(alg === "ES256" ? 66 : 64).test(admittedHex)) {
    return null;
  }
  const admittedRaw = Buffer.from(admittedHex, "hex");
  if (!keySound(alg, admittedRaw)) {
    return null;
  }
  const admittedKeyId = str(member(o, "admittedKeyId"));
  const instance = str(member(o, "instance"));
  if (admittedKeyId === undefined || !hex32.test(admittedKeyId) || instance === undefined || !hex32.test(instance)) {
    return null;
  }
  const notBefore = stampOf(str(member(o, "notBefore")) ?? "");
  const notAfter = stampOf(str(member(o, "notAfter")) ?? "");
  if (notBefore === null || notAfter === null || notBefore >= notAfter) {
    return null;
  }
  const bound = member(o, "windowBound");
  if (bound === undefined || bound.type !== "number" || bound.integer === null || !bound.integral || bound.integer < 1n || bound.integer > ceiling) {
    return null;
  }
  const signature = str(member(o, "signature"));
  if (signature === undefined || !hex128.test(signature)) {
    return null;
  }
  // 4. signed by that key, over the statement's own prefix
  const body = canonical({ type: "object", members: o.members.filter((m) => m.name !== "signature") });
  if (body === null || !verifyByAlg(alg, keys[keyPos]!, Buffer.concat([Buffer.from(prefix, "utf8"), body]), signature)) {
    return null;
  }
  // 5. the admitted key id is the admitted key's
  if (admittedKeyId !== crypto.createHash("sha256").update(admittedRaw).digest("hex").slice(0, 32)) {
    return null;
  }
  // 6. the window is no longer than its bound
  if (BigInt(notAfter - notBefore) > bound.integer * 1000n) {
    return null;
  }
  return { keyId: admittedKeyId, key: reached(admittedRaw, alg), notBefore, notAfter, keyPos };
}

// loadAdmissions is <root>/key-admissions.jsonl's admissions that load under
// keys; a file not there, not a regular file, or unreadable admits nothing.
// What it keeps is charged to budget as the other files read are: the file
// itself while it is held whole, before it is read (and what it grew by
// since), given back once its lines are read; and each admission that
// loads, as it is kept. A file past the budget is no verdict.
export function loadAdmissions(root: string, keys: readonly ReachedKey[], budget: Budget): Admissions {
  const what = "the key admissions";
  const p = path.join(root, admissionsFile);
  let data: Buffer;
  let held = 0;
  try {
    const info = fs.lstatSync(p);
    if (!info.isFile()) {
      return noAdmissions;
    }
    budget.charge(info.size, what);
    held = info.size;
    data = fs.readFileSync(p);
    if (data.length > held) {
      budget.charge(data.length - held, what);
      held = data.length;
    }
  } catch (e) {
    if (e instanceof NoVerdict) {
      throw e;
    }
    budget.refund(held);
    return noAdmissions;
  }
  const byKey = new Map<string, Admission[]>();
  const conflicted = new Set<string>();
  let start = 0;
  while (start <= data.length) {
    let end = data.indexOf(0x0a, start);
    if (end < 0) {
      end = data.length;
    }
    if (end > start) {
      const a = admissionOf(data.subarray(start, end), keys);
      if (a !== null) {
        budget.charge(entryCost + 2 * a.keyId.length + 64, what);
        const named = byKey.get(a.keyId) ?? [];
        if (named.some((h) => !Buffer.from(h.key.raw).equals(Buffer.from(a.key.raw)))) {
          conflicted.add(a.keyId);
        }
        named.push(a);
        byKey.set(a.keyId, named);
      }
    }
    start = end + 1;
  }
  budget.refund(held);
  return { byKey, conflicted };
}

// covering is the admission that admits keyId at servedAt, if one does
// (§3g, "What it admits"): notBefore <= servedAt < notAfter.
export function covering(admissions: Admissions, keyId: string | undefined, servedAt: string | undefined): Admission | null {
  if (keyId === undefined || servedAt === undefined || admissions.conflicted.has(keyId)) {
    return null;
  }
  const at = stampOf(servedAt);
  if (at === null) {
    return null;
  }
  return (admissions.byKey.get(keyId) ?? []).find((a) => at >= a.notBefore && at < a.notAfter) ?? null;
}
