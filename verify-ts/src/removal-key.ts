// The removal key (SPEC.md §3i; ADR-0092): a line of kind removal-key in the
// registry, signed by the key in force, names a key that signs
// session-removal records alone, the keys that acknowledge and permit, and
// a window. This module reads the statements, the acknowledgment and the
// permit a record under a removal key carries, and the records themselves;
// the verdict reads them against the seals and the operator journal.

import * as crypto from "node:crypto";

import { recordAlg, verifyByAlg } from "./alg.ts";
import type { Alg } from "./alg.ts";
import { canonical } from "./canon.ts";
import { hasDuplicate, member, parse } from "./json.ts";
import type { ObjectValue, Value } from "./json.ts";
import { keySound, reached } from "./rotation.ts";
import type { ReachedKey } from "./rotation.ts";
import { isScopeIdentifier } from "./structure.ts";

export const removalKeyKind = "removal-key";
const removalKeyPrefix = "judgment-pack-gateway/removal-key/1:";
const ackPrefix = "judgment-pack-gateway/retention-ack/1:";
const permitPrefix = "judgment-pack-gateway/retention-permit/1:";
const sessionRemovalPrefix = "judgment-pack-gateway/session-removal/1:";
const maxStatement = 2n ** 53n - 1n;
const maxWindow = 36500n;
const maxAcknowledging = 4;
// the bound of a removal file's line, its 0x0A not counted (§1.3a)
const removalLineBound = 4096;

export type RemovalStatus =
  | "removal-key-forged"
  | "removal-key-order"
  | "removal-key-refused"
  | "retention-seal-time-malformed"
  | "retention-permit-missing"
  | "retention-permit-forged"
  | "retention-permit-early"
  | "sealed-session-missing";

const statementMembers = ["kind", "removalKeyVersion", "statement", "statedAt", "removalKey", "removalAlg", "acknowledgedBy", "window", "keyId", "alg", "signature"];
const ackMembers = ["kind", "sessionId", "sealSignature", "finalCount", "acknowledgedAt", "keyId", "signature"];
const permitMembers = ["kind", "sessionId", "sealSignature", "finalCount", "permittedAt", "keyId", "signature"];
const sessionRemovalMembers = ["finalCount", "keyId", "kind", "removedAt", "removedBy", "scope", "sealSignature", "sessionId", "signature"];

const hexOf = (n: number) => new RegExp(`^[0-9a-f]{${n}}$`);
const hex32 = hexOf(32);
const hex64 = hexOf(64);
const hex66 = hexOf(66);
const hex128 = hexOf(128);

function str(v: Value | undefined): string | undefined {
  return v?.type === "string" ? v.value : undefined;
}

function integer(v: Value | undefined): bigint | null {
  return v?.type === "number" && v.integral && v.integer !== null ? v.integer : null;
}

function isSessionID(s: string): boolean {
  return /^[A-Za-z0-9._-]{1,128}$/.test(s) && s !== "." && s !== "..";
}

// signingInput is the prefix, then the canonical form of v without its
// signature.
function signingInput(prefix: string, v: ObjectValue): Uint8Array | null {
  const body = canonical({ type: "object", members: v.members.filter((m) => m.name !== "signature") });
  return body === null ? null : Buffer.concat([Buffer.from(prefix, "utf8"), body]);
}

function verifiesUnder(key: ReachedKey, alg: Alg, prefix: string, v: ObjectValue, signatureHex: string): boolean {
  const input = signingInput(prefix, v);
  return input !== null && verifyByAlg(alg, key, input, signatureHex);
}

// exactly is whether v holds names alone, each at most once (a name it
// lacks is held to its own rule).
function within(v: ObjectValue, names: readonly string[]): boolean {
  return v.members.every((m) => names.includes(m.name));
}

// --- the one grammar of the three times (ADR-0092 point 3a) ------------------

// removalInstant reads a time as exactly YYYY-MM-DDThh:mm:ssZ, naming an
// instant the calendar holds (no 60th second, no 30 February), as its Unix
// seconds; null for any other. The count of days is the civil calendar's,
// worked by hand, so that no general parser takes an offset or a fraction.
export function removalInstant(s: string): number | null {
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/.exec(s);
  if (m === null) {
    return null;
  }
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (mo < 1 || mo > 12 || d < 1 || d > days[mo - 1]! || h > 23 || mi > 59 || se > 59) {
    return null;
  }
  // days from 1970-01-01 to the date (the civil calendar's count)
  const yy = mo <= 2 ? y - 1 : y;
  const era = Math.floor(yy / 400);
  const yoe = yy - era * 400;
  const mp = (mo + 9) % 12;
  const doy = Math.floor((153 * mp + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  const day = era * 146097 + doe - 719468;
  return day * 86400 + h * 3600 + mi * 60 + se;
}

// windowMet is the reader's rule, in integer seconds: permittedAt is no
// earlier than window days after the later of the seal's time and the
// acknowledgment's.
export function windowMet(sealedAt: number, acknowledgedAt: number, permittedAt: number, window: bigint): boolean {
  return BigInt(permittedAt) >= BigInt(Math.max(sealedAt, acknowledgedAt)) + 86400n * window;
}

// --- the statement -------------------------------------------------------------

// A statement that loaded: its ordinal, its place in the registry, the
// place among the keys reached of the key in force there, which signed it;
// its removal key, null for a withdrawal, its acknowledging keys in its
// order, and its window.
export type RemovalStatement = {
  readonly ordinal: bigint;
  readonly line: number;
  readonly signerPos: number;
  readonly key: ReachedKey | null;
  readonly keyId: string;
  readonly ackKeys: readonly ReachedKey[];
  readonly window: bigint;
};

// acknowledgingKey is one entry of an acknowledgedBy list: 64 lowercase
// hexadecimal characters of an Ed25519 key, or exactly {"alg": "ES256",
// "key": <66 lowercase hexadecimal characters>}, each holding its key rule.
export function acknowledgingKey(v: Value): ReachedKey | null {
  if (v.type === "string") {
    if (!hex64.test(v.value)) {
      return null;
    }
    const raw = Buffer.from(v.value, "hex");
    return keySound("", raw) ? reached(raw, "") : null;
  }
  if (v.type !== "object" || hasDuplicate(v) || v.members.length !== 2) {
    return null;
  }
  const key = str(member(v, "key"));
  if (str(member(v, "alg")) !== "ES256" || key === undefined || !hex66.test(key)) {
    return null;
  }
  const raw = Buffer.from(key, "hex");
  return keySound("ES256", raw) ? reached(raw, "ES256") : null;
}

// removalKeyLine is a registry line, read, where it is one JSON object in
// the canonical domain (§1.1: no float or exponent, no integer past
// ±(2^53-1), no name given twice) of kind removal-key, and null for any
// other: such a line is read as a statement and as nothing else, never as
// a seal. A line the strict parser does not read is not a statement.
export function removalKeyLine(v: Value | null): ObjectValue | null {
  return v !== null && v.type === "object" && !hasDuplicate(v) && canonical(v) !== null && str(member(v, "kind")) === removalKeyKind
    ? v
    : null;
}

// RemovalKeyLines is what the walk keeps of the registry's lines of kind
// removal-key: the place of each, loaded or not, and its object; the
// statements that loaded; and the first that did not, the finding.
export class RemovalKeyLines {
  readonly places: number[] = [];
  readonly objects: ObjectValue[] = [];
  statements: RemovalStatement[] = [];
  // lineCount is the registry's count of lines, as the walk counts them:
  // where the last statement's force ends.
  lineCount = 0;
  finding: { readonly status: RemovalStatus; readonly statement: bigint } | null = null;

  // read takes a line of kind removal-key where it stands, at place at,
  // under the keys the walk reached so far, the last in force: it loads or
  // is the finding. No line of its kind after a finding loads.
  read(v: ObjectValue, line: Uint8Array, at: number, keys: readonly ReachedKey[]): void {
    this.places.push(at);
    this.objects.push(v);
    if (this.finding !== null) {
      return;
    }
    const ordinal = BigInt(this.statements.length + 1);
    const st = statementOf(v, line, at, keys, ordinal);
    if (typeof st === "string") {
      this.finding = { status: st, statement: ordinal };
      return;
    }
    this.statements.push(st);
  }

  // statedKey is whether a statement that loaded names keyId, as its
  // removal key or among its acknowledging keys: a key no rotation may name
  // (§3b check 4).
  statedKey(keyId: string): boolean {
    return this.statements.some((st) => names(st, keyId));
  }

  // forceEnd is where st's force ends: the next line of kind removal-key,
  // loaded or not, or the registry's end.
  forceEnd(st: RemovalStatement): number {
    return this.places.find((p) => p > st.line) ?? this.lineCount;
  }

  // refuseAdmitted is the statements' last check (§3i, §3g): the first that
  // names a key an admission that loaded admits is the finding, in place of
  // any later one, and no statement after it loads.
  refuseAdmitted(admits: (keyId: string) => boolean): void {
    const i = this.statements.findIndex((st) => (st.keyId !== "" && admits(st.keyId)) || st.ackKeys.some((k) => admits(k.keyId)));
    if (i >= 0) {
      this.finding = { status: "removal-key-refused", statement: this.statements[i]!.ordinal };
      this.statements = this.statements.slice(0, i);
    }
  }

  // keysStatedBySigned is the id of every key a line of kind removal-key
  // names, as removalKey or in acknowledgedBy, where the line's signature
  // verifies under a key the walk reached, loaded or not: an admission of
  // one of them admits nothing (§3g).
  keysStatedBySigned(keys: readonly ReachedKey[]): Set<string> {
    const out = new Set<string>();
    for (const v of this.objects) {
      const keyId = str(member(v, "keyId"));
      const signature = str(member(v, "signature"));
      const alg = recordAlg(v, "alg");
      const signer = keys.find((k) => k.keyId === keyId);
      if (signer === undefined || alg === null || signature === undefined || !hex128.test(signature) || !verifiesUnder(signer, alg, removalKeyPrefix, v, signature)) {
        continue;
      }
      const removalAlg: Alg = str(member(v, "removalAlg")) === "ES256" ? "ES256" : "";
      const removalKey = str(member(v, "removalKey"));
      if (removalKey !== undefined && (removalAlg === "ES256" ? hex66 : hex64).test(removalKey)) {
        out.add(reached(Buffer.from(removalKey, "hex"), removalAlg).keyId);
      }
      const listed = member(v, "acknowledgedBy");
      for (const each of listed?.type === "array" ? listed.items : []) {
        if (each.type === "string" && hex64.test(each.value)) {
          out.add(reached(Buffer.from(each.value, "hex"), "").keyId);
        } else if (each.type === "object") {
          const key = str(member(each, "key"));
          if (key !== undefined && hex66.test(key)) {
            out.add(reached(Buffer.from(key, "hex"), "ES256").keyId);
          }
        }
      }
    }
    return out;
  }
}

function names(st: RemovalStatement, keyId: string): boolean {
  return (st.keyId !== "" && st.keyId === keyId) || st.ackKeys.some((k) => k.keyId === keyId);
}

// statementOf holds a line of kind removal-key to its loading (§3i):
// exactly its members, each of its form, the line its canonical form;
// signed by the key in force at its place; its ordinal the next; and naming
// no key the walk reached, and no key both as its removal key and as
// acknowledging. It is the statement, or the finding's status.
function statementOf(v: ObjectValue, line: Uint8Array, at: number, keys: readonly ReachedKey[], ordinal: bigint): RemovalStatement | RemovalStatus {
  const forged = "removal-key-forged";
  const whole = canonical(v);
  if (whole === null || !Buffer.from(whole).equals(Buffer.from(line)) || !within(v, statementMembers)) {
    return forged;
  }
  const n = integer(member(v, "statement"));
  const statedAt = str(member(v, "statedAt"));
  const keyId = str(member(v, "keyId"));
  const signature = str(member(v, "signature"));
  const alg = recordAlg(v, "alg");
  if (
    str(member(v, "removalKeyVersion")) !== "1" ||
    n === null ||
    n < 1n ||
    n > maxStatement ||
    statedAt === undefined ||
    removalInstant(statedAt) === null ||
    keyId === undefined ||
    !hex32.test(keyId) ||
    signature === undefined ||
    !hex128.test(signature) ||
    alg === null
  ) {
    return forged;
  }
  let key: ReachedKey | null = null;
  const ackKeys: ReachedKey[] = [];
  let window = 0n;
  const stating = ["removalKey", "removalAlg", "acknowledgedBy", "window"].some((name) => member(v, name) !== undefined);
  if (stating) {
    let removalAlg: Alg = "";
    if (member(v, "removalAlg") !== undefined) {
      if (str(member(v, "removalAlg")) !== "ES256") {
        return forged;
      }
      removalAlg = "ES256";
    }
    const keyHex = str(member(v, "removalKey"));
    const w = integer(member(v, "window"));
    const listed = member(v, "acknowledgedBy");
    if (
      keyHex === undefined ||
      !(removalAlg === "ES256" ? hex66 : hex64).test(keyHex) ||
      !keySound(removalAlg, Buffer.from(keyHex, "hex")) ||
      w === null ||
      w < 1n ||
      w > maxWindow ||
      listed?.type !== "array" ||
      listed.items.length < 1 ||
      listed.items.length > maxAcknowledging
    ) {
      return forged;
    }
    key = reached(Buffer.from(keyHex, "hex"), removalAlg);
    window = w;
    for (const each of listed.items) {
      const ack = acknowledgingKey(each);
      if (ack === null || ackKeys.some((k) => k.keyId === ack.keyId)) {
        return forged;
      }
      ackKeys.push(ack);
    }
  }
  const current = keys[keys.length - 1]!;
  if (keyId !== current.keyId || alg !== current.alg || !verifiesUnder(current, alg, removalKeyPrefix, v, signature)) {
    return forged;
  }
  if (n !== ordinal) {
    return "removal-key-order";
  }
  const st: RemovalStatement = { ordinal: n, line: at, signerPos: keys.length - 1, key, keyId: key?.keyId ?? "", ackKeys, window };
  if (st.keyId !== "" && (keys.some((k) => k.keyId === st.keyId) || ackKeys.some((k) => k.keyId === st.keyId))) {
    return "removal-key-refused";
  }
  if (ackKeys.some((a) => keys.some((k) => k.keyId === a.keyId))) {
    return "removal-key-refused";
  }
  return st;
}

// --- the acknowledgment and the permit a record carries ------------------------

// keyFor is the listed key under the id a line names, if one is.
export type KeyFor = (keyId: string) => ReachedKey | undefined;

export function statementKeys(st: RemovalStatement): KeyFor {
  return (keyId) => st.ackKeys.find((k) => k.keyId === keyId);
}

type Carried = { readonly sessionId: string; readonly sealSignature: string; readonly finalCount: bigint; readonly at: number };

// carriedLineOf holds an acknowledgment or a permit, as one JSON object, to
// its form and to the key keyFor gives under its keyId: exactly its
// members, alg beside them under a P-256 key, each of its form, its time by
// the one grammar, its signature verifying over its own prefix. It is the
// line, or the sentence that says why not.
function carriedLineOf(v: ObjectValue, permit: boolean, keyFor: KeyFor, listName: string): Carried | string {
  const what = permit ? "a permit's" : "an acknowledgment's";
  const members = [...(permit ? permitMembers : ackMembers), ...(member(v, "alg") !== undefined ? ["alg"] : [])];
  if (hasDuplicate(v) || v.members.length !== members.length || !within(v, members)) {
    return `does not hold exactly ${what} members`;
  }
  const kind = str(member(v, "kind"));
  const sessionId = str(member(v, "sessionId"));
  const sealSignature = str(member(v, "sealSignature"));
  const time = str(member(v, permit ? "permittedAt" : "acknowledgedAt"));
  const keyId = str(member(v, "keyId"));
  const signature = str(member(v, "signature"));
  const count = integer(member(v, "finalCount"));
  const alg = recordAlg(v, "alg");
  const at = time === undefined ? null : removalInstant(time);
  if (
    kind !== (permit ? "retention-permit" : "retention-ack") ||
    alg === null ||
    sessionId === undefined ||
    !isSessionID(sessionId) ||
    sealSignature === undefined ||
    !hex128.test(sealSignature) ||
    at === null ||
    keyId === undefined ||
    !hex32.test(keyId) ||
    signature === undefined ||
    !hex128.test(signature) ||
    count === null ||
    count < 0n
  ) {
    return `is not of ${what} form`;
  }
  const key = keyFor(keyId);
  if (key === undefined) {
    return `names a key that ${listName} does not list`;
  }
  if (!verifiesUnder(key, alg, permit ? permitPrefix : ackPrefix, v, signature)) {
    return `does not verify under ${listName}, key ${keyId}`;
  }
  return { sessionId, sealSignature, finalCount: count, at };
}

// What the reader's rule reads of a seal: its session, its signature and
// count, and its time as it stands.
export type SealRead = { readonly sessionId: string; readonly signature: string; readonly finalCount: bigint; readonly sealedAt: string };

// judgeCarried holds the acknowledgment and the permit a record under a
// removal key carries to the seal and to σ's acknowledging keys and window,
// in the order of the findings: the acknowledgment, which holds nothing
// where it fails; the seal's time; the permit, missing, forged or early.
// It is null where both hold, or the session's finding with the sentence.
export function judgeCarried(s: SealRead, ack: Value | undefined, permit: Value | undefined, keyFor: KeyFor, window: bigint, listName: string): { readonly status: RemovalStatus; readonly why: string } | null {
  const missing = "sealed-session-missing";
  if (ack === undefined || ack.type !== "object") {
    return { status: missing, why: "the record carries no acknowledgment" };
  }
  const a = carriedLineOf(ack, false, keyFor, listName);
  if (typeof a === "string") {
    return { status: missing, why: "acknowledgment " + a };
  }
  if (a.sessionId !== s.sessionId || a.sealSignature !== s.signature || a.finalCount !== s.finalCount) {
    return { status: missing, why: "acknowledgment names another session, seal or count" };
  }
  const sealedAt = removalInstant(s.sealedAt);
  if (sealedAt === null) {
    return { status: "retention-seal-time-malformed", why: "the seal's sealedAt is not a time of the form YYYY-MM-DDThh:mm:ssZ" };
  }
  if (a.at < sealedAt) {
    return { status: missing, why: "acknowledgment is stamped before the seal" };
  }
  if (permit === undefined || permit.type !== "object") {
    return { status: "retention-permit-missing", why: "the record carries no permit" };
  }
  const p = carriedLineOf(permit, true, keyFor, listName);
  if (typeof p === "string") {
    return { status: "retention-permit-forged", why: "permit " + p };
  }
  if (p.sessionId !== s.sessionId || p.sealSignature !== s.signature || p.finalCount !== s.finalCount) {
    return { status: "retention-permit-forged", why: "permit names another session, seal or count" };
  }
  if (!windowMet(sealedAt, a.at, p.at, window)) {
    return { status: "retention-permit-early", why: `permit is earlier than ${window} days after the later of the seal's time and the acknowledgment's` };
  }
  return null;
}

// --- records under a removal key ---------------------------------------------

// A line of the removal file of kind session-removal whose keyId is the id
// of a key a loaded statement names and whose signature verifies under that
// key: a record under a removal key, which step 4 reads whether or not it
// holds. from and end are its place in the removal file, its 0x0A within.
export type KeyedRecord = { readonly v: ObjectValue; readonly sessionId: string; readonly keyId: string; readonly from: number; readonly end: number };

// statedRemovalKeys are the removal keys the loaded statements name, by id.
export function statedRemovalKeys(statements: readonly RemovalStatement[]): Map<string, ReachedKey> {
  const out = new Map<string, ReachedKey>();
  for (const st of statements) {
    if (st.key !== null) {
      out.set(st.keyId, st.key);
    }
  }
  return out;
}

// signedByStatedKey is the id of the stated key v's keyId names where v's
// signature verifies under it, by the algorithm its alg names, over prefix.
export function signedByStatedKey(v: ObjectValue, prefix: string, stated: ReadonlyMap<string, ReachedKey>): string | null {
  const keyId = str(member(v, "keyId"));
  const signature = str(member(v, "signature"));
  const key = keyId === undefined ? undefined : stated.get(keyId);
  const alg = recordAlg(v, "alg");
  if (key === undefined || alg === null || key.alg !== alg || signature === undefined || !hex128.test(signature)) {
    return null;
  }
  return verifiesUnder(key, alg, prefix, v, signature) ? keyId! : null;
}

function lineObject(line: Uint8Array): ObjectValue | null {
  let v: Value | null;
  try {
    v = parse(line);
  } catch {
    return null;
  }
  return v !== null && v.type === "object" && !hasDuplicate(v) ? v : null;
}

// keyedRecordsOf are the records under a removal key the removal file
// holds, by session, each in the file's order: every line ended by 0x0A and
// within the line bound, of kind session-removal, its signature verifying
// under a stated key.
export function keyedRecordsOf(removal: Buffer, statements: readonly RemovalStatement[]): Map<string, KeyedRecord[]> {
  const out = new Map<string, KeyedRecord[]>();
  const stated = statedRemovalKeys(statements);
  if (stated.size === 0) {
    return out;
  }
  let at = 0;
  for (let i = removal.indexOf(0x0a, at); i >= 0; i = removal.indexOf(0x0a, at)) {
    const line = removal.subarray(at, i);
    const from = at;
    at = i + 1;
    if (line.length > removalLineBound) {
      continue;
    }
    const v = lineObject(line);
    const sessionId = v === null ? undefined : str(member(v, "sessionId"));
    if (v === null || str(member(v, "kind")) !== "session-removal" || sessionId === undefined) {
      continue;
    }
    const keyId = signedByStatedKey(v, sessionRemovalPrefix, stated);
    if (keyId === null) {
      continue;
    }
    const named = out.get(sessionId) ?? [];
    named.push({ v, sessionId, keyId, from, end: at });
    out.set(sessionId, named);
  }
  return out;
}

// A record under a removal key of its form: its session-removal members,
// each of its form, beside its acknowledgment, an object, and its permit,
// an object where present.
export type KeyedForm = {
  readonly sessionId: string;
  readonly sealSignature: string;
  readonly finalCount: bigint;
  readonly scope: string;
  readonly scopeSalt: string | undefined;
  readonly keyId: string;
  readonly ack: ObjectValue;
  readonly permit: ObjectValue | undefined;
};

export function keyedRecordForm(v: ObjectValue, isRemovalTime: (s: string) => boolean): KeyedForm | null {
  const saltMember = member(v, "scopeSalt");
  const scopeSalt = str(saltMember);
  if (saltMember !== undefined && (scopeSalt === undefined || !hex64.test(scopeSalt))) {
    return null;
  }
  const allowed = [...sessionRemovalMembers, ...(scopeSalt !== undefined ? ["scopeSalt"] : []), ...(member(v, "alg") !== undefined ? ["alg"] : []), "acknowledgment", "permit"];
  if (!within(v, allowed)) {
    return null;
  }
  const ack = member(v, "acknowledgment");
  const permit = member(v, "permit");
  if (ack?.type !== "object" || (permit !== undefined && permit.type !== "object")) {
    return null;
  }
  const sessionId = str(member(v, "sessionId"));
  const sealSignature = str(member(v, "sealSignature"));
  const scope = str(member(v, "scope"));
  const removedAt = str(member(v, "removedAt"));
  const removedBy = str(member(v, "removedBy"));
  const keyId = str(member(v, "keyId"));
  const count = integer(member(v, "finalCount"));
  if (
    str(member(v, "kind")) !== "session-removal" ||
    sessionId === undefined ||
    !isSessionID(sessionId) ||
    sealSignature === undefined ||
    !hex128.test(sealSignature) ||
    count === null ||
    scope === undefined ||
    !isScopeIdentifier(scope) ||
    removedAt === undefined ||
    !isRemovalTime(removedAt) ||
    removedBy === undefined ||
    !isScopeIdentifier(removedBy) ||
    keyId === undefined ||
    !hex32.test(keyId)
  ) {
    return null;
  }
  return { sessionId, sealSignature, finalCount: count, scope, scopeSalt, keyId, ack, permit: permit?.type === "object" ? permit : undefined };
}

// rangeOfKeyedRecords is whether a retain entry's removal range under a
// removal key holds session-removal records signed by its key and nothing
// else, each ended by 0x0A, and no more of them than its sessions.
export function rangeOfKeyedRecords(span: Buffer, key: ReachedKey, sessions: number): boolean {
  if (span.length > 0 && span[span.length - 1] !== 0x0a) {
    return false;
  }
  const only = new Map([[key.keyId, key]]);
  let records = 0;
  let at = 0;
  for (let i = span.indexOf(0x0a, at); i >= 0; i = span.indexOf(0x0a, at)) {
    const v = lineObject(span.subarray(at, i));
    at = i + 1;
    if (v === null || str(member(v, "kind")) !== "session-removal" || signedByStatedKey(v, sessionRemovalPrefix, only) === null) {
      return false;
    }
    records++;
  }
  return sessions >= records;
}

// lineDigest is the SHA-256 of bytes, in lowercase hexadecimal.
export function lineDigest(bytes: Uint8Array): string {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}
