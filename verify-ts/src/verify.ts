// Registry-anchored verification of a store (SPEC.md §1.4, §4): each
// receipt by the ladder, each session's sequence and chain, each session
// against its seal, a version 3 action's citations and decision record, a
// decision record's own citations, and what an action claims of the
// runtime evaluation record it names.

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import { canonical } from "./canon.ts";
import { continuationOf, isContinuation } from "./continuation.ts";
import { citations } from "./citations.ts";
import type { Citation } from "./citations.ts";
import {
  Budget,
  NoVerdict,
  checkSpellings,
  code,
  digestArtifact,
  digestSupplied,
  documentBound,
  eachDecisionRecord,
  eachEntry,
  eachRemovalLine,
  eachRemovalPiece,
  endsWith,
  entryCost,
  eachRegistryLine,
  locateDecisionRecords,
  locateRegistry,
  nameOf,
  nothingAt,
  readDocument,
  refuseUnsupportedPlatform,
  suppliedDirectory,
} from "./inputs.ts";
import { TooLarge, count, hasDuplicate, integerDigits, maxValues, member, parse } from "./json.ts";
import type { NumberValue, ObjectValue, Value } from "./json.ts";
import { p256KeySound, recordAlg, verifyByAlg } from "./alg.ts";
import type { Alg, Pin } from "./alg.ts";
import { handoverLineOf, isHandoverKind, judgeHandovers } from "./handover.ts";
import type { HandoverLine } from "./handover.ts";
import { RegistryWalk, rotationKind } from "./rotation.ts";
import type { ReachedKey, RotationStatus } from "./rotation.ts";
import { isScopeIdentifier, structureV2, structureV3 } from "./structure.ts";
import { descriptorStatus } from "./descriptors.ts";
import { covering, loadAdmissions, noAdmissions } from "./admission.ts";
import type { Admissions } from "./admission.ts";
import { RemovalKeyLines, removalKeyLine, judgeCarried, keyedRecordForm, keyedRecordsOf, rangeOfKeyedRecords, removalKeyKind, statementKeys } from "./removal-key.ts";
import type { KeyedRecord, RemovalStatement, RemovalStatus } from "./removal-key.ts";

export type Status =
  | "ok"
  | "malformed"
  | "unsupported-version"
  | "key-mismatch"
  | "signature-mismatch"
  | "misfiled"
  | "authority-mismatch"
  | "artifact-missing"
  | "artifact-mismatch"
  | "descriptor-provenance-missing"
  | "descriptor-provenance-mismatch";

// A finding, its members in the order written. A bigint is written as the
// integer it is.
export type Finding = ReadonlyArray<readonly [string, string | number | bigint | null]>;

// A verdict's findings are made again each time they are read, from what
// verification kept, so none is held for the verdict to be written; so are
// its observations (§4, "Observations"), which are no part of ok.
// Its witnesses are the distinct witnesses named by the receipts that
// passed the ladder (§4, ADR-0014), no part of ok either.
// Its rotations are those the walk of the registry followed from the key
// pinned (§3b), null when it followed none, no part of ok either.
export type Verdict = {
  readonly ok: boolean;
  readonly findings: Iterable<Finding>;
  readonly observations: Iterable<Finding>;
  readonly witnesses: Iterable<Witness>;
  readonly rotations: { readonly count: number; readonly keyId: string } | null;
  // A verdict by scope's cut (§4, "A verdict by scope"): the scope
  // identifier, the sessions of it, and those it could attribute to none,
  // each sorted; absent from a verdict of the whole store.
  readonly cut?: Cut;
  // A verdict read as an export by scope (§5a, "An export by scope"):
  // whether the store's operator journal was there to be checked; absent
  // from a verdict read without the option.
  readonly scopeExport?: ScopeExport;
};

// What a verdict read as an export by scope says of the operator journal:
// "checked" where the store holds it, judged as in any store, and
// "not-checked" where it holds none.
export type ScopeExport = { readonly operatorJournal: "checked" | "not-checked" };

// A cut by one scope identifier, as a verdict reports it: passedOverUnnamed
// counts the sessions it passed over since they hold nothing, and is absent
// where there are none (§4, "A verdict by scope").
export type Cut = { readonly scope: string; readonly sessions: readonly string[]; readonly unattributed: readonly string[]; readonly passedOverUnnamed?: number };

// A witness a receipt names: the trail it is named for, where it serves,
// and its key's identifier.
export type Witness = { readonly trail: string; readonly origin: string; readonly keyId: string };

// A receipt file as the ladder judged it, kept as no more than the rest of
// verification reads of it, each kept string its own and none long, so no
// receipt's size stays in memory past its turn.
type Delivery = { key: string; contract: string; outcome: string; identity: string; source: string; shape: string };
type Reconciliation = Delivery & { action: Citation };
type Judged = {
  readonly delivery?: Delivery;
  readonly reconciliation?: Reconciliation;
  readonly file: string;
  readonly status: Status;
  // Past order 1: the receipt's index, for its finding.
  readonly callIndex?: bigint;
  // For a receipt that passed with no bytes re-digested: what the artifact
  // step says of it (§1.3a), artifact-not-retained or artifact-removed.
  readonly observation?: string;
  // For a receipt past the signed orders (§1.4, orders 1 to 6): its
  // top-level scope, absent for none, which a seal naming a scope is held
  // to where the receipt passed (ADR-0036), and its scopeSalt, which one of
  // version 3 is taken over (ADR-0042); and signed, which a verdict by scope
  // attributes the session by (§4, "A verdict by scope").
  readonly signed?: true;
  readonly scope?: string;
  readonly scopeSalt?: string;
  // For a receipt that passed: what the chain walk reads of it, its key's
  // place among the keys the registry's walk reached among it (§3b).
  readonly chain?: { readonly version: string; readonly signature: string; readonly prev: Prev; readonly keyPos: number };
  // For a version 3 action that passed: the record it names, and its
  // bytes' SHA-256, by which its citations are read again once the
  // enumeration is whole; and what §4 step 8 compares with the record, the
  // pack it names and its citations as a set (citesKey).
  // exact is decision.recordBytes "exact": the record is found by a line's
  // exact bytes (§4 step 6).
  // witnessTrail is the trail an action's witness member names, which
  // the record found is held to (§4 step 8).
  readonly action?: {
    // approvals: action.approvals, for §4's approval-cited-again
    readonly approvals?: ReadonlyArray<{ readonly kind: string; readonly id: string; readonly digest: string }>;
    readonly recordDigest: string;
    readonly bytes: string;
    readonly packDigest: string;
    readonly citesKey: string;
    readonly exact: boolean;
    readonly witnessTrail?: string;
  };
  // For a version 3 receipt that passed and names a witness: the witness.
  readonly witness?: Witness;
};

// Claims is what §4 step 8 reads of a record an action names, when it is a
// runtime evaluation record: the pack digest it states, and its citations
// as a set -- null when its cites is not of the shape, which matches no set.
// Its trail is the record's trail member, null when it has none that is a
// string.
type Claims = { readonly packDigest: string; readonly citesKey: string | null; readonly trail: string | null };

// citesKey names a set of citations: the SHA-256 of each distinct one's
// three members, a line each, the lines sorted. No member holds a line
// break, so two sets have one key only when they are one set.
function citesKey(cites: Citation[]): string {
  const lines = [...new Set(cites.map((c) => `${c.sessionId}\n${c.callIndex}\n${c.signature}`))].sort();
  return sha256Hex(Buffer.from(lines.join("\n"), "utf8"));
}

// Prev is a prevSignature as the chain walk compares it: null, a string
// short enough to be a signature, or neither.
type Prev = { readonly kind: "null" } | { readonly kind: "string"; readonly value: string } | { readonly kind: "other" };

// own is a copy of a string held by nothing else: a string read out of a
// document can otherwise keep the whole document's text alive. The copy is
// made through a buffer, at the cost of its bytes whatever its length --
// Latin-1 when every code unit fits, so a one-byte string stays one, and
// UTF-16 otherwise, which keeps every code unit as it is.
function own(s: string): string {
  return /^[\u0000-\u00ff]*$/.test(s) ? Buffer.from(s, "latin1").toString("latin1") : Buffer.from(s, "utf16le").toString("utf16le");
}

// size is what a kept string is charged: two bytes a character, the most
// one takes.
function size(s: string): number {
  return 2 * s.length;
}

// limits.retainedBytes is what verification may keep, 256 MiB, charged to
// a Budget as it is kept: a store needing more is no verdict, refused as
// the charge that passes it is made. Only a test lowers it.
export const limits = { retainedBytes: 256 << 20 };

// sessionCost is what a session is charged beside its name: what is kept
// for it, empty or not -- its list of receipt files, its receipts as
// judged, its index of stems, and its entry in the map of each.
export const sessionCost = 4 * entryCost;

// receiptCost is what a receipt file is charged beside its name. What is
// kept of a receipt but its name is bounded: a status and an index; for
// one that passed, its version, its signature and a previous one of at
// most 128 characters; for an action, the record it names, its bytes'
// digest, the pack it names and the key of its citations; in the index,
// its signature when of a citation's form -- 655 characters at most,
// beside a few objects and their entries in maps and sets. A receipt file is charged all of it when it is met, and its name
// twice, in its session's list and as its stem, so a store is refused for
// its size before any receipt is read.
const receiptCost = 8 * entryCost;

const receiptPrefix: Record<string, string> = {
  "2": "judgment-pack-gateway/receipt/2:",
  "3": "judgment-pack-gateway/receipt/3:",
};
const sealPrefix = "judgment-pack-gateway/seal/2:";
// §3c: a seal made after an interruption, its own kind and its own domain.
const interruptionKind = "seal-after-interruption";
const interruptionPrefix = "judgment-pack-gateway/seal-after-interruption/1:";
const interruptionMembers = ["finalCount", "headSignature", "keyId", "kind", "sealedAt", "sealedVia", "sessionId", "signature"];
// A seal of version 2 (§3, "A seal of version 2"; ADR-0036): the seal of a
// session of a scope identifier, naming it under the signature by its
// digest in the session, never by the identifier, of either kind.
// sealVersion selects the form, and each is signed under a prefix of its
// own, so no form is read as another.
const scopedSealPrefix = "judgment-pack-gateway/seal-version/2:";
const interruptionPrefix2 = "judgment-pack-gateway/seal-after-interruption/2:";
const sealScopeDigestPrefix = "judgment-pack-gateway/seal-scope/1:";
const scopedSealMembers = ["finalCount", "keyId", "scopeDigest", "sealVersion", "sealedAt", "sessionId", "signature"];
const digestForm = /^sha256:[0-9a-f]{64}$/;
// A seal of version 3 (§3, "A seal of version 3"; ADR-0042): version 2's
// form, of either kind, whose scopeDigest is taken over the session's scope
// salt beside the identifier and the session's id. The salt is in every
// receipt of the session (scopeSalt) and in no registry line, so the registry
// alone tests no guessed identifier against the seal.
const saltedSealPrefix = "judgment-pack-gateway/seal-version/3:";
const interruptionPrefix3 = "judgment-pack-gateway/seal-after-interruption/3:";
const sealScopeSaltedDigestPrefix = "judgment-pack-gateway/seal-scope/2:";
const scopeSaltForm = /^[0-9a-f]{64}$/;

// saltedScopeDigest is what a seal of version 3 names a session's scope by:
// "sha256:" and the lowercase hex of SHA-256 over the prefix and the
// canonical form of {"salt", "scope", "sessionId"}.
function saltedScopeDigest(sessionId: string, scope: string, salt: string): string {
  const named: ObjectValue = {
    type: "object",
    members: [
      { name: "salt", value: { type: "string", value: salt } },
      { name: "scope", value: { type: "string", value: scope } },
      { name: "sessionId", value: { type: "string", value: sessionId } },
    ],
  };
  const body = canonical(named);
  if (body === null) {
    return "";
  }
  return "sha256:" + sha256Hex(Buffer.concat([Buffer.from(sealScopeSaltedDigestPrefix, "utf8"), body]));
}

// namesScope is whether a seal names the scope identifier scope, carried with
// the scope salt salt (undefined for none): a seal of version 3 by the digest
// over the salt, which must be there and of its form; one of version 2 by
// the digest in the session, whatever salt is carried; a seal of a form that
// names no scope names none.
function namesScope(seal: Seal, sessionId: string, scope: string, salt: string | undefined): boolean {
  if (seal.scopeDigest === undefined) {
    return false;
  }
  if (seal.salted === true) {
    return salt !== undefined && scopeSaltForm.test(salt) && saltedScopeDigest(sessionId, scope, salt) === seal.scopeDigest;
  }
  return sealScopeDigest(sessionId, scope) === seal.scopeDigest;
}

// sealScopeDigest is what a seal of version 2 names a session's scope by:
// "sha256:" and the lowercase hex of SHA-256 over the prefix and the
// canonical form of {"scope", "sessionId"} (§3, "A seal of version 2").
function sealScopeDigest(sessionId: string, scope: string): string {
  const named: ObjectValue = {
    type: "object",
    members: [
      { name: "scope", value: { type: "string", value: scope } },
      { name: "sessionId", value: { type: "string", value: sessionId } },
    ],
  };
  const body = canonical(named);
  if (body === null) {
    return "";
  }
  return "sha256:" + sha256Hex(Buffer.concat([Buffer.from(sealScopeDigestPrefix, "utf8"), body]));
}

// A key id: SHA-256 of the 32 raw bytes of the public key, in hex, its
// first 32 characters.
export function keyIdOf(publicKey: Uint8Array): string {
  return crypto.createHash("sha256").update(publicKey).digest("hex").slice(0, 32);
}

// signed is whether the signature verifies by alg under the key, which must
// be of alg, over the prefix and the canonical form of the value: an
// Ed25519 one in hex of either case, an ES256 one in 128 lowercase
// hexadecimal characters, low-S (verifyByAlg).
function signed(key: ReachedKey, alg: Alg, prefix: string, v: Value, signatureHex: string): boolean {
  const body = canonical(v);
  if (body === null) {
    return false;
  }
  return verifyByAlg(alg, key, Buffer.concat([Buffer.from(prefix, "utf8"), body]), signatureHex);
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

// testHooks lets a test look at memory between one document and the
// next; nothing sets it but a test.
export const testHooks: { sample?: (where: string) => void } = {};

// parseOr is the document parsed, and a document past maxValues is
// answered by tooLarge: a receipt is no verdict; a registry line or a
// decision record that opens an object could be a seal or a record that
// cites, and is no verdict, and one that does not is not read.
function parseOr(bytes: Uint8Array, tooLarge: () => Value | null): Value | null {
  try {
    return parse(bytes);
  } catch (e) {
    if (e instanceof TooLarge) {
      return tooLarge();
    }
    throw e;
  }
}

function opensObject(bytes: Uint8Array): boolean {
  const at = bytes.findIndex((b) => b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d);
  return at !== -1 && bytes[at] === 0x7b;
}

// sessionNamed is the session a line of the registry or of the removal file
// names, read: its sessionId, where the line is one JSON object in the
// canonical domain (§1.1: no float or exponent, no integer past
// ±(2^53-1), no name given twice) whose sessionId is a string, whether or
// not it loads as anything; undefined for any other line (the reference's
// sessionIDOfLine). A session such a line names holds something (§5a).
function sessionNamed(v: Value | null): string | undefined {
  if (v === null || v.type !== "object") {
    return undefined;
  }
  const id = str(member(v, "sessionId"));
  return id !== undefined && id !== "" && !hasDuplicate(v) && canonical(v) !== null ? id : undefined;
}

function str(v: Value | undefined): string | undefined {
  return v?.type === "string" ? v.value : undefined;
}

// under is a path below root as its spelling says, never normalized: a
// ".." in root steps back from where the platform finds root's last
// component, as it would for any path, not from the component as written.
function under(root: string, ...names: string[]): string {
  return [root, ...names].join(path.sep);
}

// sessionFiles is the store's sessions -- each directory under receipts/,
// not a link to one -- and each one's .json entries that are not
// directories, each charged to the budget as it is met. A store root or
// receipts directory not there holds no session; one there that cannot be
// read as a directory is no verdict. The sessions, and each one's files,
// are in the order of their names' bytes, as the reference reader lists
// them (go/verify.go; corpus/README.md, "Findings order is not
// normative"), never in the order a listing returns them, which no
// filesystem fixes: everything read from the list then sees one order.
function sessionFiles(root: string, budget: Budget): Map<string, string[]> {
  return byName(listedSessionFiles(root, budget));
}

function byName(sessions: Map<string, string[]>): Map<string, string[]> {
  const order = (a: string, b: string): number => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
  return new Map([...sessions].sort(([a], [b]) => order(a, b)).map(([session, files]) => [session, files.sort(order)]));
}

function listedSessionFiles(root: string, budget: Budget): Map<string, string[]> {
  const sessions = new Map<string, string[]>();
  const receipts = under(root, "receipts");
  // Names are read as the bytes they are: a name that is not UTF-8 is no
  // verdict (nameOf), rather than decoded into one that could be taken for
  // another entry's.
  const eachSession = (name: Buffer, entry: fs.Dirent) => {
    if (!entry.isDirectory()) {
      return;
    }
    const session = nameOf(name, "a session directory");
    budget.charge(sessionCost + size(session), "the store's sessions");
    const files: string[] = [];
    sessions.set(session, files);
    const what = `session ${JSON.stringify(session)}`;
    try {
      eachEntry(under(receipts, session), what, (n, e) => {
        if (endsWith(n, ".json") && !e.isDirectory()) {
          const file = nameOf(n, `in ${what}, a receipt file`);
          budget.charge(receiptCost + 2 * size(file), "the store's receipt files");
          files.push(file);
        }
      });
    } catch (e) {
      throw e instanceof NoVerdict ? e : new NoVerdict(`${what} cannot be read: ${code(e) ?? e}`);
    }
  };
  try {
    eachEntry(receipts, "the receipts directory", eachSession);
  } catch (e) {
    if (e instanceof NoVerdict) {
      throw e;
    }
    if (code(e) === "ENOENT") {
      return sessions;
    }
    throw new NoVerdict(`the receipts directory ${JSON.stringify(receipts)} cannot be read: ${code(e) ?? e}`);
  }
  return sessions;
}

// citedSignature is what §4 steps 5 and 7 read of a cited file: its one
// top-level signature member, when the file is one JSON object giving that
// name once and the member is a string. Nothing else in it matters.
function citedSignature(v: Value | null): string | undefined {
  const signature = v?.type === "object" && count(v, "signature") === 1 ? str(member(v, "signature")) : undefined;
  // Only a version 3 signature's form can match a citation's; nothing
  // longer is kept.
  return signature !== undefined && /^[0-9a-f]{128}$/.test(signature) ? own(signature) : undefined;
}

// A removal record that loaded (§1.3a): of its form, under a key the walk
// reached, its signature verifying; kept by the receipt signature it names.
type Removal = { readonly sessionId: string; readonly callIndex: bigint; readonly resultDigest: string; readonly keyPos: number };
const removalPrefix = "judgment-pack-gateway/artifact-removal/1:";
const removalMembers = ["callIndex", "keyId", "kind", "receiptSignature", "removedAt", "removedBy", "resultDigest", "sessionId", "signature"];

// What the artifact step reads beside the store's own bytes (§1.3a): the
// removal records that loaded, and the directory of bytes a reader
// supplied, undefined when none was.
type Retention = { readonly removals: ReadonlyMap<string, readonly Removal[]>; readonly supplied: string | undefined };

// A session-removal record that loaded (§1.3a, "A removed session"): it
// names a sealed session by its id, its seal's signature and its seal's
// count; kept by the session it names.
// scope is the scope identifier the record names, which a seal of version 2
// or 3 is held to (§1.3a, "A removed session"), and scopeSalt the scope salt
// a record of a session sealed with a seal of version 3 carries.
type SessionRemoval = { readonly sealSignature: string; readonly finalCount: bigint; readonly scope: string; readonly scopeSalt?: string; readonly keyPos: number };
const sessionRemovalPrefix = "judgment-pack-gateway/session-removal/1:";
const sessionRemovalMembers = ["finalCount", "keyId", "kind", "removedAt", "removedBy", "scope", "sealSignature", "sessionId", "signature"];
const sessionRemovalSaltedMembers = [...sessionRemovalMembers, "scopeSalt"];

// removalOf is a line of the removal file, read, as a record when it holds
// exactly its nine members, no name twice, each of its form, its key id
// names a key the walk reached and its signature verifies under that key,
// over the prefix and the canonical form of everything but the signature;
// any other line is no record.
function removalOf(v: Value | null, keys: readonly ReachedKey[]): (Removal & { readonly receiptSignature: string }) | null {
  if (v === null || v.type !== "object" || hasDuplicate(v)) {
    return null;
  }
  // alg among them on a record a P-256 key signs (ADR-0053 §2)
  const names = member(v, "alg") !== undefined ? [...removalMembers, "alg"] : removalMembers;
  const alg = recordAlg(v, "alg");
  if (alg === null || v.members.length !== names.length || !v.members.every((m) => names.includes(m.name))) {
    return null;
  }
  const of = (name: string, form: RegExp): string | undefined => {
    const s = str(member(v, name));
    return s !== undefined && form.test(s) ? s : undefined;
  };
  const kind = of("kind", /^artifact-removal$/);
  const sessionId = of("sessionId", /^[A-Za-z0-9._-]{1,128}$/);
  const callIndex = member(v, "callIndex");
  const receiptSignature = of("receiptSignature", /^[0-9a-f]{128}$/);
  const resultDigest = of("resultDigest", /^sha256:[0-9a-f]{64}$/);
  const removedAt = str(member(v, "removedAt"));
  const removedBy = str(member(v, "removedBy"));
  const keyId = of("keyId", /^[0-9a-f]{32}$/);
  const signature = of("signature", /^[0-9a-f]{128}$/);
  if (
    kind === undefined ||
    sessionId === undefined ||
    sessionId === "." ||
    sessionId === ".." ||
    callIndex?.type !== "number" ||
    callIndex.integer === null ||
    callIndex.integer < 0n ||
    callIndex.integer > 2n ** 53n - 1n ||
    receiptSignature === undefined ||
    resultDigest === undefined ||
    removedAt === undefined ||
    !isRemovalTime(removedAt) ||
    removedBy === undefined ||
    !isScopeIdentifier(removedBy) ||
    keyId === undefined ||
    signature === undefined
  ) {
    return null;
  }
  const keyPos = keys.findIndex((k) => k.keyId === keyId);
  if (keyPos < 0 || keys[keyPos]!.alg !== alg) {
    return null;
  }
  const payload: ObjectValue = { type: "object", members: v.members.filter((m) => m.name !== "signature") };
  if (!signed(keys[keyPos]!, alg, removalPrefix, payload, signature)) {
    return null;
  }
  return { sessionId: own(sessionId), callIndex: callIndex.integer, resultDigest: own(resultDigest), keyPos, receiptSignature: own(receiptSignature) };
}

// sessionRemovalOf is a line of the removal file, read, as a
// session-removal record when it holds exactly its nine members, no name
// twice, each of its form, its key id names a key the walk reached and its
// signature verifies under that key, over its own prefix and the canonical
// form of everything but the signature; any other line is no such record.
function sessionRemovalOf(v: Value | null, keys: readonly ReachedKey[]): (SessionRemoval & { readonly sessionId: string }) | null {
  if (v === null || v.type !== "object" || hasDuplicate(v)) {
    return null;
  }
  // the nine members, or the ten of a record of a session sealed with a
  // seal of version 3, its scope salt among them (ADR-0042)
  const salted = member(v, "scopeSalt") !== undefined;
  const members = [...(salted ? sessionRemovalSaltedMembers : sessionRemovalMembers), ...(member(v, "alg") !== undefined ? ["alg"] : [])];
  const alg = recordAlg(v, "alg");
  if (alg === null || v.members.length !== members.length || !v.members.every((m) => members.includes(m.name))) {
    return null;
  }
  const of = (name: string, form: RegExp): string | undefined => {
    const s = str(member(v, name));
    return s !== undefined && form.test(s) ? s : undefined;
  };
  const scopeSalt = salted ? of("scopeSalt", scopeSaltForm) : undefined;
  if (salted && scopeSalt === undefined) {
    return null;
  }
  const kind = of("kind", /^session-removal$/);
  const sessionId = of("sessionId", /^[A-Za-z0-9._-]{1,128}$/);
  const finalCount = member(v, "finalCount");
  const sealSignature = of("sealSignature", /^[0-9a-f]{128}$/);
  const scope = str(member(v, "scope"));
  const removedAt = str(member(v, "removedAt"));
  const removedBy = str(member(v, "removedBy"));
  const keyId = of("keyId", /^[0-9a-f]{32}$/);
  const signature = of("signature", /^[0-9a-f]{128}$/);
  if (
    kind === undefined ||
    sessionId === undefined ||
    sessionId === "." ||
    sessionId === ".." ||
    finalCount?.type !== "number" ||
    finalCount.integer === null ||
    sealSignature === undefined ||
    scope === undefined ||
    !isScopeIdentifier(scope) ||
    removedAt === undefined ||
    !isRemovalTime(removedAt) ||
    removedBy === undefined ||
    !isScopeIdentifier(removedBy) ||
    keyId === undefined ||
    signature === undefined
  ) {
    return null;
  }
  const keyPos = keys.findIndex((k) => k.keyId === keyId);
  if (keyPos < 0) {
    return null;
  }
  const payload: ObjectValue = { type: "object", members: v.members.filter((m) => m.name !== "signature") };
  if (keys[keyPos]!.alg !== alg || !signed(keys[keyPos]!, alg, sessionRemovalPrefix, payload, signature)) {
    return null;
  }
  return { sessionId: own(sessionId), sealSignature: own(sealSignature), finalCount: finalCount.integer, scope: own(scope), ...(scopeSalt !== undefined && { scopeSalt: own(scopeSalt) }), keyPos };
}

// loadRemovals is the store's removal records (§1.3a, "Loading"; §4.1),
// read a line at a time (eachRemovalLine): nothing at the path loads none,
// and nor does anything there that is not a regular file, which is not
// read; a regular file that cannot be read is no verdict. A record that
// names the receipt by the same session, index and digest as one kept
// replaces it only where its key was reached later, which is all the
// artifact step reads of either; so what is kept, and charged, grows with
// the receipts the records name, not with the lines that repeat them.
function loadRemovals(root: string, keys: readonly ReachedKey[], budget: Budget): { removals: Map<string, Removal[]>; sessions: Map<string, SessionRemoval[]> } {
  const removals = new Map<string, Removal[]>();
  const sessions = new Map<string, SessionRemoval[]>();
  eachRemovalLine(under(root, "artifact-removals.jsonl"), (line) => {
    const parsed = parseOr(line, () => null);
    // A session-removal record is kept once for the seal it names, as an
    // artifact-removal is for its receipt; a scope-removal record is read
    // by no step of §4 and is not kept.
    const removed = sessionRemovalOf(parsed, keys);
    if (removed !== null) {
      const named = sessions.get(removed.sessionId);
      const at = named?.findIndex((k) => k.sealSignature === removed.sealSignature && k.finalCount === removed.finalCount && k.scope === removed.scope) ?? -1;
      if (at >= 0) {
        if (removed.keyPos > named![at]!.keyPos) {
          named![at] = removed;
        }
        return;
      }
      budget.charge(entryCost + size(removed.sessionId) + size(removed.sealSignature) + size(removed.scope), "the removal records");
      if (named === undefined) {
        sessions.set(removed.sessionId, [removed]);
      } else {
        named.push(removed);
      }
      return;
    }
    const rec = removalOf(parsed, keys);
    if (rec === null) {
      return;
    }
    const named = removals.get(rec.receiptSignature);
    const at = named?.findIndex((k) => k.sessionId === rec.sessionId && k.callIndex === rec.callIndex && k.resultDigest === rec.resultDigest) ?? -1;
    if (at >= 0) {
      if (rec.keyPos > named![at]!.keyPos) {
        named![at] = rec;
      }
      return;
    }
    budget.charge(entryCost + size(rec.receiptSignature) + size(rec.sessionId) + size(rec.resultDigest), "the removal records");
    if (named === undefined) {
      removals.set(rec.receiptSignature, [rec]);
    } else {
      named.push(rec);
    }
  });
  return { removals, sessions };
}

// isRemovalTime is a removedAt of its form that names an instant (§1.3a):
// a date the calendar holds, and an hour, minute and second of a day.
function isRemovalTime(s: string): boolean {
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/.exec(s);
  if (m === null) {
    return false;
  }
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  // setUTCFullYear, not Date.UTC, which reads a year below 100 as 19xx
  const t = new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(h, mi, se, 0);
  return (
    t.getUTCFullYear() === y && t.getUTCMonth() === mo - 1 && t.getUTCDate() === d &&
    t.getUTCHours() === h && t.getUTCMinutes() === mi && t.getUTCSeconds() === se
  );
}

// judge is the ladder of §1.4 for one receipt: at most one status, the
// first failure in order.
function judge(parsed: Value | null, bytesDigest: string, root: string, session: string, file: string, keys: readonly ReachedKey[], authority: string, retention: Retention, admissions: Admissions = noAdmissions): Judged {
  // 1. malformed: unparseable, a name twice, or a structural violation of
  // the receipt's version.
  if (parsed === null || parsed.type !== "object" || hasDuplicate(parsed)) {
    return { file, status: "malformed" };
  }
  const receipt = parsed;
  const version = str(member(receipt, "receiptVersion"));
  if (!(version === "3" ? structureV3(receipt) : structureV2(receipt))) {
    return { file, status: "malformed" };
  }
  // alg (ADR-0053 §1): a version 3 receipt a P-256 key signs carries
  // "ES256" and no other value; a version 2 receipt, Ed25519 alone,
  // carries none, of any value, and is never verified as ES256.
  const alg = version === "3" ? recordAlg(receipt, "alg") : "";
  if (alg === null || (version === "2" && member(receipt, "alg") !== undefined)) {
    return { file, status: "malformed" };
  }
  // An index whose value is not read -- more than integerDigits digits --
  // cannot verify (the canonical domain ends at sixteen), and is no
  // verdict rather than a finding of unbounded size.
  const index = member(receipt, "callIndex") as NumberValue;
  if (index.integer === null) {
    throw new NoVerdict(`receipt ${session}/${file} has a callIndex of more than ${integerDigits} digits`);
  }
  const callIndex = index.integer;
  const signature = str(member(receipt, "signature"))!;
  const judged = (status: Status): Judged => ({ file, status, callIndex });
  // 2. unsupported-version
  if (version !== "2" && version !== "3") {
    return judged("unsupported-version");
  }
  // 3. key-mismatch: the key id of no key the registry's walk reached
  // (§3b), the key pinned first.
  const receiptKeyId = str(member(receipt, "keyId"));
  let keyPos = keys.findIndex((k) => k.keyId === receiptKeyId);
  let receiptKey: ReachedKey | undefined = keys[keyPos];
  if (keyPos < 0) {
    // §3g: a key an admission that loads admits at the receipt's
    // servedAt, standing at the place of the key that admitted it.
    const admitted = covering(admissions, receiptKeyId, str(member(receipt, "servedAt")));
    if (admitted !== null) {
      keyPos = admitted.keyPos;
      receiptKey = admitted.key;
    }
  }
  // The key the key id names verifies a receipt of its own algorithm
  // alone: alg names it, and a key of the other algorithm is the key
  // failure, with no signature tried.
  if (keyPos < 0 || receiptKey === undefined || receiptKey.alg !== alg) {
    return judged("key-mismatch");
  }
  // 4. signature-mismatch: over everything but the receipt's own
  // top-level signature, under its version's prefix, under the key its
  // key id names.
  const unsigned: ObjectValue = { type: "object", members: receipt.members.filter((m) => m.name !== "signature") };
  if (!signed(receiptKey, alg, receiptPrefix[version]!, unsigned, signature)) {
    return judged("signature-mismatch");
  }
  // 5. misfiled: the file's stem is its callIndex, and the directory its
  // sessionId.
  if (file.slice(0, -".json".length) !== callIndex.toString() || str(member(receipt, "sessionId")) !== session) {
    return judged("misfiled");
  }
  // 6. authority-mismatch
  if (str(member(receipt, "authority")) !== authority) {
    return judged("authority-mismatch");
  }
  // Past the signed orders, what the receipt carries is the gateway's, its
  // scope and scope salt among them, whatever the steps after find.
  const scope = str(member(receipt, "scope"));
  const scopeSalt = str(member(receipt, "scopeSalt"));
  const carried = {
    signed: true as const,
    ...(scope !== undefined && { scope: own(scope) }),
    ...(scopeSalt !== undefined && { scopeSalt: own(scopeSalt) }),
  };
  const judgedSigned = (status: Status): Judged => ({ file, status, callIndex, ...carried });
  // 7. artifact-missing, and 8. artifact-mismatch: the artifact at the
  // result digest's hex, re-digested; where nothing at all is there, a
  // receipt that says its call kept no payload, or that a removal record
  // names, passes order 7, and bytes a reader supplied for it are
  // re-digested in its stead (§1.3a).
  const hex = str(member(receipt, "resultDigest"))!.slice("sha256:".length);
  const at = under(root, "artifacts", hex);
  const digest = digestArtifact(at);
  let observation: string | undefined;
  if (digest === null) {
    if (!nothingAt(at)) {
      return judgedSigned("artifact-missing");
    }
    if (version === "3" && member(receipt, "artifact") !== undefined) {
      observation = "artifact-not-retained";
    } else if (
      (retention.removals.get(signature) ?? []).some(
        (r) => r.sessionId === session && r.callIndex === callIndex && r.resultDigest === str(member(receipt, "resultDigest")) && r.keyPos >= keyPos,
      )
    ) {
      observation = "artifact-removed";
    } else {
      return judgedSigned("artifact-missing");
    }
    if (retention.supplied !== undefined) {
      const supplied = digestSupplied(under(retention.supplied, hex));
      if (supplied !== null) {
        if (supplied !== hex) {
          return judgedSigned("artifact-mismatch");
        }
        observation = undefined;
      }
    }
  } else if (digest !== hex) {
    return judgedSigned("artifact-mismatch");
  }
  if (version === "3") {
    const status = descriptorStatus(root,receipt,keys.slice(0,keyPos+1));
    if (status !== "ok") return judgedSigned(status);
  }
  const prevValue = member(receipt, "prevSignature");
  const prev: Prev =
    prevValue?.type === "null"
      ? { kind: "null" }
      : prevValue?.type === "string" && prevValue.value.length <= 128
        ? { kind: "string", value: own(prevValue.value) }
        : { kind: "other" };
  const named = version === "3" ? member(receipt, "witness") : undefined;
  const witness: Witness | undefined =
    named?.type === "object"
      ? { trail: own(str(member(named, "trail"))!), origin: own(str(member(named, "origin"))!), keyId: own(str(member(named, "keyId"))!) }
      : undefined;
  let action: Judged["action"];
  if (version === "3" && str(member(receipt, "kind")) === "action") {
    const act = member(receipt, "action") as ObjectValue;
    const decision = member(act, "decision") as ObjectValue;
    action = {
      recordDigest: own(str(member(decision, "recordDigest"))!),
      bytes: bytesDigest,
      packDigest: own(str(member(decision, "packDigest"))!),
      citesKey: citesKey(citations(member(act, "cites")!)!),
      exact: member(decision, "recordBytes") !== undefined,
      ...(member(act, "approvals")?.type === "array" && {
        approvals: (member(act, "approvals") as { readonly items: Value[] }).items.map((e) => ({
          kind: own(str(member(e as ObjectValue, "kind"))!),
          id: own(str(member(e as ObjectValue, "id"))!),
          digest: own(str(member(e as ObjectValue, "digest"))!),
        })),
      }),
      ...(witness && { witnessTrail: witness.trail }),
    };
  }
  // Keep only bounded correlation fields, never whole receipt objects.
  const identity = (v: Value | undefined): string => {
    if (v?.type !== "object") return "";
    return sha256Hex(canonical({type:"array",items:[member(v,"issuer")!,member(v,"subject")!]})!);
  };
  const detail = member(receipt,action ? "action" : "acquisition");
  const d = detail?.type === "object" ? member(detail,action ? "delivery" : "reconciliation") : undefined;
  let delivery: Delivery | undefined;
  let reconciliation: Reconciliation | undefined;
  if (version === "3" && d?.type === "object" && detail?.type === "object") {
    const fields: Delivery = {key:own(str(member(d,"key"))!),contract:own(str(member(d,"contract"))!),outcome:own(str(member(d,"outcome"))!),identity:identity(action ? member(detail,"requester") : member(receipt,"caller")),source:own(str(member(receipt,"source")) ?? ""),shape:action ? "" : own(str(member(detail,"shape")) ?? "")};
    if (action) delivery=fields;
    else {
      const c=citations({type:"array",items:[member(d,"action")!]})![0]!;
      reconciliation={...fields,action:{sessionId:own(c.sessionId),callIndex:own(c.callIndex),signature:own(c.signature)}};
    }
  }
  return {
    file,
    status: "ok",
    callIndex,
    ...(observation !== undefined && { observation }),
    ...carried,
    chain: { version: own(version), signature: own(signature), prev, keyPos },
    ...(action && { action }),
    ...(delivery && {delivery}),
    ...(reconciliation && {reconciliation}),
    ...(witness && { witness }),
  };
}

// A seal that loaded. head is, for a seal made after an interruption
// (§3c), the signature of the last receipt it seals; undefined for one of
// §3's form.
// signature is the seal's signature, its bytes in lowercase hex, and keyPos
// the place among the keys the walk reached of the key it loaded under:
// what a session-removal record names it by (§1.3a).
// scopeDigest is the digest of the scope identifier a seal of version 2
// names (sealScopeDigest), or one of version 3 over the session's scope salt
// (saltedScopeDigest, salted true); undefined for a seal of a form that
// names none.
// sealedAt is the seal's time as it stands, and line its place in the
// registry, as the walk counts lines: what a record under a removal key is
// held to (§3i).
type Seal = { readonly sessionId: string; readonly finalCount: bigint; readonly head?: string; readonly signature: string; readonly keyPos: number; readonly scopeDigest?: string; readonly salted?: boolean; readonly sealedAt?: string; readonly line?: number };

// sealOf is a registry line, read, as a seal, when it is one whose key id
// is the current key's at its line (§3b, §4 step 2) and whose signature
// verifies under that key; any other line is no seal and is dropped.
function sealOf(seal: Value | null, current: ReachedKey, keyPos: number): Seal | null {
  if (seal === null || seal.type !== "object" || hasDuplicate(seal)) {
    return null;
  }
  const sessionId = member(seal, "sessionId");
  const finalCount = member(seal, "finalCount");
  const sealedAt = member(seal, "sealedAt");
  const sealKeyId = member(seal, "keyId");
  const signature = str(member(seal, "signature"));
  if (
    sessionId?.type !== "string" ||
    finalCount?.type !== "number" ||
    finalCount.integer === null ||
    sealedAt?.type !== "string" ||
    sealKeyId?.type !== "string" ||
    signature === undefined
  ) {
    return null;
  }
  // alg (ADR-0053 §1): absent, Ed25519, whose signature's hex stays
  // lenient of case; "ES256", whose signature is 128 lowercase hexadecimal
  // characters (verifyByAlg), and whose signing input names five members,
  // alg among them; any other value loads nothing
  const alg = recordAlg(seal, "alg");
  if (alg === null || sealKeyId.value !== current.keyId || alg !== current.alg) {
    return null;
  }
  const payload: ObjectValue = {
    type: "object",
    members: [
      ...(alg === "ES256" ? [{ name: "alg", value: member(seal, "alg")! }] : []),
      { name: "sessionId", value: sessionId },
      { name: "finalCount", value: finalCount },
      { name: "sealedAt", value: sealedAt },
      { name: "keyId", value: sealKeyId },
    ],
  };
  if (!signed(current, alg, sealPrefix, payload, signature)) {
    return null;
  }
  return { sessionId: own(sessionId.value), finalCount: finalCount.integer, signature: signature.toLowerCase(), keyPos, sealedAt: own(sealedAt.value) };
}

// isVersioned is whether a registry line is to be read as a seal of the
// version it names, and as nothing else: one JSON object holding sealVersion
// and no kind (ADR-0036).
function isVersioned(v: Value | null): v is ObjectValue {
  return v !== null && v.type === "object" && member(v, "sealVersion") !== undefined && member(v, "kind") === undefined;
}

// scopedSealOf is such a line, read, as a seal of version 2 or 3 when it holds its
// form -- exactly its members, no name given twice, each of its form -- its
// key id is the current key's at its line and its signature verifies under
// that key, over the prefix and the canonical form of everything but the
// signature; any other such line is no seal.
function scopedSealOf(v: ObjectValue, current: ReachedKey, keyPos: number): Seal | null {
  // alg among them on a seal a P-256 key signs (ADR-0053 §2)
  const alg = recordAlg(v, "alg");
  const allowed = member(v, "alg") !== undefined ? [...scopedSealMembers, "alg"] : scopedSealMembers;
  if (alg === null || hasDuplicate(v) || !v.members.every((m) => allowed.includes(m.name))) {
    return null;
  }
  const of = (name: string, form: RegExp): string | undefined => {
    const s = str(member(v, name));
    return s !== undefined && form.test(s) ? s : undefined;
  };
  const sessionId = of("sessionId", /^[A-Za-z0-9._-]{1,128}$/);
  const finalCount = member(v, "finalCount");
  const sealKeyId = of("keyId", /^[0-9a-f]{32}$/);
  const sealedAt = of("sealedAt", /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/);
  const signature = of("signature", /^[0-9a-f]{128}$/);
  const scopeDigest = of("scopeDigest", digestForm);
  const version = str(member(v, "sealVersion"));
  if (
    (version !== "2" && version !== "3") ||
    sessionId === undefined ||
    sessionId === "." ||
    sessionId === ".." ||
    finalCount?.type !== "number" ||
    finalCount.integer === null ||
    finalCount.integer < 0n ||
    sealKeyId === undefined ||
    sealedAt === undefined ||
    signature === undefined ||
    scopeDigest === undefined
  ) {
    return null;
  }
  if (sealKeyId !== current.keyId || alg !== current.alg) {
    return null;
  }
  const payload: ObjectValue = { type: "object", members: v.members.filter((m) => m.name !== "signature") };
  if (!signed(current, alg, version === "3" ? saltedSealPrefix : scopedSealPrefix, payload, signature)) {
    return null;
  }
  return { sessionId: own(sessionId), finalCount: finalCount.integer, signature: own(signature), keyPos, scopeDigest: own(scopeDigest), ...(version === "3" && { salted: true }), sealedAt: own(sealedAt) };
}

// isInterruption is whether a registry line is to be read as a seal made
// after an interruption (§3c), and as nothing else: one JSON object whose
// kind is that seal's.
function isInterruption(v: Value | null): v is ObjectValue {
  return v !== null && v.type === "object" && str(member(v, "kind")) === interruptionKind;
}

// interruptionSealOf is such a line, read, as a seal when it holds its form
// -- exactly its members, no name given twice, each of its form, and a count
// §1.1's domain holds, which the signature's canonical form asks -- its key
// id is the current key's at its line and its signature verifies under that
// key, over the prefix and the canonical form of everything but the
// signature; any other such line is no seal of either kind.
function interruptionSealOf(v: ObjectValue, current: ReachedKey, keyPos: number): Seal | null {
  // one of version 2 or 3 holds sealVersion "2" or "3" and a scopeDigest
  // beside its own members, and is signed under a prefix of its own
  // (ADR-0036, ADR-0042)
  const versioned = member(v, "sealVersion") !== undefined;
  // and alg on a seal a P-256 key signs (ADR-0053 §2)
  const alg = recordAlg(v, "alg");
  const allowed = [...(versioned ? [...interruptionMembers, "scopeDigest", "sealVersion"] : interruptionMembers), ...(member(v, "alg") !== undefined ? ["alg"] : [])];
  if (alg === null || hasDuplicate(v) || !v.members.every((m) => allowed.includes(m.name))) {
    return null;
  }
  const scopeDigest = versioned ? str(member(v, "scopeDigest")) : undefined;
  const version = versioned ? str(member(v, "sealVersion")) : undefined;
  if (versioned && ((version !== "2" && version !== "3") || scopeDigest === undefined || !digestForm.test(scopeDigest))) {
    return null;
  }
  const of = (name: string, form: RegExp): string | undefined => {
    const s = str(member(v, name));
    return s !== undefined && form.test(s) ? s : undefined;
  };
  const sessionId = of("sessionId", /^[A-Za-z0-9._-]{1,128}$/);
  const finalCount = member(v, "finalCount");
  const head = of("headSignature", /^[0-9a-f]{128}$/);
  const sealKeyId = of("keyId", /^[0-9a-f]{32}$/);
  const sealedAt = of("sealedAt", /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/);
  const sealedVia = of("sealedVia", /^(?:command|start)$/);
  const signature = of("signature", /^[0-9a-f]{128}$/);
  if (
    sessionId === undefined ||
    sessionId === "." ||
    sessionId === ".." ||
    finalCount?.type !== "number" ||
    finalCount.integer === null ||
    finalCount.integer < 1n ||
    head === undefined ||
    sealKeyId === undefined ||
    sealedAt === undefined ||
    sealedVia === undefined ||
    signature === undefined
  ) {
    return null;
  }
  if (sealKeyId !== current.keyId || alg !== current.alg) {
    return null;
  }
  const payload: ObjectValue = { type: "object", members: v.members.filter((m) => m.name !== "signature") };
  if (!signed(current, alg, version === "3" ? interruptionPrefix3 : versioned ? interruptionPrefix2 : interruptionPrefix, payload, signature)) {
    return null;
  }
  return { sessionId: own(sessionId), finalCount: finalCount.integer, head: own(head), signature: own(signature), keyPos, ...(scopeDigest !== undefined && { scopeDigest: own(scopeDigest) }), ...(version === "3" && { salted: true }), sealedAt: own(sealedAt) };
}

// A session's receipt files as a verdict by scope reads them (§4, "A
// verdict by scope"): the scope and scope salt of each past the signed
// orders, once each pair; whether one of them holds no scope; whether every
// file is past them, at the places 0 to count-1; and the signature the file
// at count-1 gives, undefined for none.
type Holding = {
  readonly scopes: ReadonlyArray<{ readonly scope: string; readonly salt: string | undefined }>;
  readonly noScope: boolean;
  readonly signedAll: boolean;
  readonly count: bigint;
  readonly last: string | undefined;
};

function holdingOf(judged: readonly Judged[], stems: ReadonlyMap<string, string | undefined> | undefined): Holding {
  const scopes = new Map<string, { readonly scope: string; readonly salt: string | undefined }>();
  const indexes = new Set<bigint>();
  let noScope = false;
  let signedAll = true;
  for (const j of judged) {
    if (j.signed !== true) {
      signedAll = false;
      continue;
    }
    indexes.add(j.callIndex!);
    if (j.scope === undefined) {
      noScope = true;
    } else {
      scopes.set(JSON.stringify([j.scope, j.scopeSalt ?? ""]), { scope: j.scope, salt: j.scopeSalt });
    }
  }
  const count = BigInt(judged.length);
  for (let i = 0n; i < count && signedAll; i++) {
    signedAll = indexes.has(i);
  }
  return { scopes: [...scopes.values()], noScope, signedAll, count, last: count > 0n ? stems?.get(String(count - 1n)) : undefined };
}

type Attribution = "of-another" | "of-the-scope" | "unattributed";

// attribute is the attribution of the session sessionId to scope (§4, "A
// verdict by scope"): seal its first seal that loaded, undefined for none;
// holding its receipts', undefined for a sealed session the store does not
// hold; removal the session-removal record naming a sealed session.
//
// Held in the store, a session is of the scope where a receipt past the
// signed orders carries it, whatever its seal says. Otherwise a seal of
// version 2 attributes it by the scope its digest names; one of version 3 to
// another where a receipt's scope and salt are its digest's, and to none
// where none is; a seal naming no scope to another where every receipt it
// counts is held and past the signed orders, its head the last for one after
// an interruption, and to none otherwise; and with no seal, it is of another
// where a receipt is past the signed orders and each that is carries another
// scope with a scope salt, and of none otherwise.
// A sealed session the store does not hold is of the scope a record naming
// it states, of the scope a seal of version 2 names, and otherwise of none.
function attribute(scope: string, sessionId: string, seal: Seal | undefined, holding: Holding | undefined, removal: SessionRemoval | undefined, keyedScope?: string): Attribution {
  if (holding === undefined) {
    if (removal !== undefined) {
      return removal.scope === scope ? "of-the-scope" : "of-another";
    }
    // a record under a removal key whose scope digests to the seal's (§3i)
    if (keyedScope !== undefined) {
      return keyedScope === scope ? "of-the-scope" : "of-another";
    }
    if (seal !== undefined && seal.scopeDigest !== undefined && seal.salted !== true) {
      return namesScope(seal, sessionId, scope, undefined) ? "of-the-scope" : "of-another";
    }
    return "unattributed";
  }
  if (holding.scopes.some((h) => h.scope === scope)) {
    return "of-the-scope";
  }
  if (seal !== undefined && seal.scopeDigest !== undefined && seal.salted !== true) {
    return namesScope(seal, sessionId, scope, undefined) ? "of-the-scope" : "of-another";
  }
  if (seal !== undefined && seal.scopeDigest !== undefined) {
    return holding.scopes.some((h) => namesScope(seal, sessionId, h.scope, h.salt)) ? "of-another" : "unattributed";
  }
  if (seal !== undefined) {
    return holding.signedAll && holding.count === seal.finalCount && (seal.head === undefined || holding.last === seal.head) ? "of-another" : "unattributed";
  }
  if (holding.scopes.length === 0 || holding.noScope || holding.scopes.some((h) => h.salt === undefined)) {
    return "unattributed";
  }
  return "of-another";
}

// verifyStore is the verdict of §4 over the store at root, against the
// registry at registryPath, under the public key. With ordinarySealsOnly,
// a session a seal made after an interruption anchors is a finding, not an
// observation (§4 step 3). With scope, it is a verdict by scope (§4, "A
// verdict by scope"), which reads no decision records.
export function verifyStore(
  root: string,
  registryPath: string,
  authority: string,
  decisionRecordsPath: string | undefined,
  publicKey: Uint8Array | Pin,
  options: { readonly ordinarySealsOnly?: boolean; readonly artifacts?: string; readonly scope?: string; readonly previous?: string; readonly requireJournal?: readonly string[]; readonly scopeExport?: boolean } = {},
): Verdict {
  const ordinarySealsOnly = options.ordinarySealsOnly === true;
  // A verdict by scope names a scope identifier of its form, and reads no
  // decision record: an action receipt carries no scope, and a session of a
  // scope identifier is refused one.
  if (options.scope !== undefined && !isScopeIdentifier(options.scope)) {
    throw new NoVerdict("the scope is not a scope identifier");
  }
  if (options.scope !== undefined && decisionRecordsPath !== undefined) {
    throw new NoVerdict("a verdict by scope reads no decision records");
  }
  // An export by scope holds no action receipt and no operator journal
  // (§5a): read as one, the store takes no decision records; the operator
  // journal's projection meets a requirement of the journal (ADR-0096).
  const scopeExport = options.scopeExport === true;
  if (scopeExport && decisionRecordsPath !== undefined) {
    throw new NoVerdict("an export by scope reads no decision records: it holds no action receipt");
  }
  refuseUnsupportedPlatform();
  // The key pinned, with its algorithm (ADR-0053 §11): 32 raw bytes of an
  // Ed25519 key, or {alg: "ES256", key} with the 66 lowercase hexadecimal
  // characters of a P-256 point that holds the key rule.
  let pinned: { readonly raw: Uint8Array; readonly alg: Alg };
  if (publicKey instanceof Uint8Array) {
    if (publicKey.length !== 32) {
      throw new NoVerdict(`the public key is ${publicKey.length} bytes, not 32`);
    }
    pinned = { raw: publicKey, alg: "" };
  } else {
    if (publicKey.alg !== "ES256" || !/^[0-9a-f]{66}$/.test(publicKey.key) || !p256KeySound(Buffer.from(publicKey.key, "hex"))) {
      throw new NoVerdict('the pin is {alg: "ES256", key: <the 66 lowercase hexadecimal characters of a P-256 compressed point>}');
    }
    pinned = { raw: Buffer.from(publicKey.key, "hex"), alg: "ES256" };
  }
  // A spelling §4.1 refuses is refused before anything is read, and each
  // anchor is judged absent or present before the store is read.
  checkSpellings(registryPath, decisionRecordsPath);
  if (options.artifacts !== undefined) {
    suppliedDirectory(options.artifacts);
  }
  const registry = locateRegistry(registryPath);
  const records = locateDecisionRecords(decisionRecordsPath);

  // What verification keeps, charged as it is kept.
  const budget = new Budget(limits.retainedBytes);

  // Each receipt, read once: judged, and indexed by stem for the
  // citations of §4 steps 5 and 7. Every receipt file is met, and charged
  // for what is kept of it, before any is read.
  const sessions = new Map<string, Judged[]>();
  const signatures = new Map<string, Map<string, string | undefined>>();
  const store = sessionFiles(root, budget);
  // A verdict by scope passes over a session that holds nothing (§4, "A
  // verdict by scope"; §5a): listed with no receipt file, closed by no seal
  // the walk loads, and named by no line of the registry or of the removal
  // file. These are the sessions listed empty, until a line names one.
  const listedEmpty = new Set<string>();
  if (options.scope !== undefined) {
    for (const [session, files] of store) {
      if (files.length === 0) {
        listedEmpty.add(session);
      }
    }
  }

  // §4 step 2, walked from the key pinned (§3b) before any receipt is
  // judged, since a receipt may be under any key the walk reached: each
  // rotation followed, and the first loadable seal of each session under
  // the key current at its line. A line past the bound that opens an
  // object could be a seal or a rotation statement, so it is no verdict;
  // any other line past it is not one JSON object, and neither.
  const seals = new Map<string, Seal>();
  // §3c: the sessions for which more than one seal loads, one of them at
  // least a seal made after an interruption; the first still anchors.
  const conflicted = new Set<string>();
  // §3h: the hand-over records and take-up lines that load, in the
  // registry's order, and the place of each session's first loaded seal,
  // which the order of its lines is read against.
  const handovers: HandoverLine[] = [];
  const firstSealAt = new Map<string, number>();
  const walk = new RegistryWalk(pinned.raw, pinned.alg, (k) => budget.charge(entryCost + size(k.keyId) + 64, "the keys the registry's rotations reached"));
  // §3i: the registry's lines of kind removal-key, each read as a statement
  // and as nothing else; a rotation to a key one names is refused.
  const statements = new RemovalKeyLines();
  walk.stated = statements;
  // §3d: the store continuation, which loads only as the registry's first
  // line, and is never a seal or a rotation statement.
  let lineAt = -1;
  let continuation: { readonly keyId: string; readonly lines: bigint; readonly digest: string } | null = null;
  let continuationFinding: string | null = null;
  eachRegistryLine(registry, (line) => {
    lineAt++;
    if (line.bytes === null) {
      if (line.opensObject) {
        throw new NoVerdict(`a registry line of more than ${documentBound} bytes cannot be read for a seal`);
      }
      walk.take(null);
      return;
    }
    const bytes = line.bytes;
    const read = parseOr(bytes, () => {
      if (opensObject(bytes)) {
        throw new NoVerdict(`a registry line of more than ${maxValues} values cannot be read for a seal`);
      }
      return null;
    });
    // every line naming a session, whatever it loads as, or none
    if (listedEmpty.size > 0) {
      const named = sessionNamed(read);
      if (named !== undefined) {
        listedEmpty.delete(named);
      }
    }
    if (isContinuation(read)) {
      // the line after a key-rotation that is no continuation of it
      walk.take(null);
      if (lineAt > 0) {
        continuationFinding ??= "continuation-misplaced";
      } else {
        continuation = continuationOf(read!, walk.current());
        if (continuation === null) {
          continuationFinding = "continuation-forged";
        }
      }
      return;
    }
    const statement = removalKeyLine(read);
    if (statement !== null) {
      // §3i: a line of kind removal-key is a statement and nothing else,
      // never a seal; the line after a key-rotation that is no
      // continuation of it
      walk.take(null);
      statements.read(statement, bytes, lineAt, walk.keys);
      return;
    }
    if (walk.take(read)) {
      return;
    }
    const current = walk.current();
    const at = walk.keys.length - 1;
    // §3h: a hand-over record or a take-up line is read as that line and
    // as nothing else, never as a seal
    if (isHandoverKind(read)) {
      const h = handoverLineOf(read, bytes, current, lineAt);
      if (h !== null) {
        budget.charge(entryCost + size(h.sessionId) + size(h.head) + 3 * size(h.holderDigest), "the registry's hand-over lines");
        handovers.push(h);
      }
      return;
    }
    const seal = isInterruption(read)
      ? interruptionSealOf(read, current, at)
      : isVersioned(read)
        ? scopedSealOf(read, current, at)
        : sealOf(read, current, at);
    if (seal === null) {
      return;
    }
    const first = seals.get(seal.sessionId);
    if (first === undefined) {
      budget.charge(entryCost + size(seal.sessionId) + size(seal.signature) + (seal.head === undefined ? 0 : size(seal.head)) + (seal.scopeDigest === undefined ? 0 : size(seal.scopeDigest)), "the registry's seals");
      seals.set(seal.sessionId, { ...seal, line: lineAt });
      firstSealAt.set(seal.sessionId, lineAt);
    } else if ((first.head !== undefined || seal.head !== undefined) && !conflicted.has(seal.sessionId)) {
      budget.charge(entryCost, "the registry's seals");
      conflicted.add(seal.sessionId);
    }
  });
  walk.end();
  statements.lineCount = lineAt + 1;
  // §3d: under --previous, the link to the registry before this one.
  let linkFinding: string | null = null;
  if (options.previous !== undefined) {
    let before: Buffer;
    try {
      before = fs.readFileSync(options.previous);
    } catch (e) {
      throw new NoVerdict(`the previous registry cannot be read: ${options.previous}`);
    }
    const link = registryLink(before);
    const c = continuation as { readonly keyId: string; readonly lines: bigint; readonly digest: string } | null;
    if (c === null) {
      linkFinding = continuationFinding === null ? "continuation-missing" : null;
    } else if (c.lines !== link.lines) {
      linkFinding = "continuation-count-mismatch";
    } else if (c.digest !== link.digest) {
      linkFinding = "continuation-digest-mismatch";
    } else if (lastKeyOf(options.previous, pinned) !== c.keyId) {
      linkFinding = "continuation-key-mismatch";
    }
  }
  testHooks.sample?.("registry");
  const keys = walk.keys;
  // §1.3a: the removal records, under the keys the walk reached.
  const loaded = loadRemovals(root, keys, budget);
  // §3g: the key admissions, under the keys the walk reached.
  const admissions = loadAdmissions(root, keys, budget);
  // §3i, §3g: no statement of a removal key names a key an admission that
  // loads admits; and no admission of a key a line of kind removal-key
  // names under a reached key's signature admits anything.
  statements.refuseAdmitted((keyId) => (admissions.byKey.get(keyId)?.length ?? 0) > 0);
  const stated = statements.keysStatedBySigned(keys);
  const receiptAdmissions: Admissions = stated.size === 0 ? admissions : { byKey: new Map([...admissions.byKey].filter(([keyId]) => !stated.has(keyId))), conflicted: admissions.conflicted };
  // §4 step 9: the store's journals (ADR-0056 §6), and --require-journal.
  // A verdict by scope reads its scope's refusal journal alone (ADR-0059 §8).
  const onlyJournal = options.scope === undefined ? undefined : refusalJournalName(options.scope);
  const journals = judgeJournals(root, registryPath, keys, continuation !== null, options.requireJournal ?? [], statements, scopeExport, options.scope, onlyJournal);
  const retention: Retention = { removals: loaded.removals, supplied: options.artifacts };
  // §4 step 4: a sealed session a session-removal record names, by its id,
  // its seal's signature and count, under the seal's key or one the walk
  // reached after it, and, for a seal of version 2 or 3, by the scope it
  // names: the record's scope digested in the session -- over the record's
  // scope salt, for version 3 -- is the seal's scopeDigest.
  const removalOf = (sessionId: string): SessionRemoval | undefined => {
    const seal = seals.get(sessionId)!;
    return (loaded.sessions.get(sessionId) ?? []).find(
      (r) =>
        r.sealSignature === seal.signature &&
        r.finalCount === seal.finalCount &&
        r.keyPos >= seal.keyPos &&
        (seal.scopeDigest === undefined || namesScope(seal, sessionId, r.scope, r.scopeSalt)),
    );
  };
  const removedSession = (sessionId: string): boolean => removalOf(sessionId) !== undefined;
  // §3i: the records under a removal key, read against the operator journal
  // step 9 judged, the statements and the registry's line places.
  const keyed = statements.statements.length === 0 ? null : new KeyedReading(statements, journals.registry, keyedRecordsOf(journals.removal, statements.statements), journals.operator);
  // §4 step 4 for a sealed session the store does not hold: the observation
  // where it is excused, or its finding. Where a record under a removal key
  // names it, every such record is held, the first that fails naming the
  // finding though another holds; otherwise a session-removal record under
  // the signing key excuses it.
  const absentSession = (sessionId: string): readonly ["observation" | "status", string] => {
    const seal = seals.get(sessionId)!;
    if (keyed !== null && keyed.names(sessionId)) {
      const status = keyed.judgeSession(sessionId, seal);
      return status === null ? ["observation", "session-retained"] : ["status", status];
    }
    return removedSession(sessionId) ? ["observation", "session-removed"] : ["status", "sealed-session-missing"];
  };
  const excused = (sessionId: string): boolean => absentSession(sessionId)[0] === "observation";

  for (const [session, files] of store) {
    const judged: Judged[] = [];
    const stems = new Map<string, string | undefined>();
    for (const file of files) {
      const bytes = readDocument(under(root, "receipts", session, file), "the receipt");
      const parsed = parseOr(bytes, () => {
        throw new NoVerdict(`receipt ${session}/${file} holds more than ${maxValues} values`);
      });
      stems.set(file.slice(0, -".json".length), citedSignature(parsed));
      const j = judge(parsed, sha256Hex(bytes), root, session, file, keys, authority, retention, receiptAdmissions);
      // A witness named is kept beside the bound receiptCost covers: its
      // origin may be 2048 characters.
      if (j.witness !== undefined) {
        budget.charge(entryCost + size(j.witness.origin) + size(j.witness.trail) + size(j.witness.keyId), "the witnesses the receipts name");
      }
      if (j.delivery || j.reconciliation) budget.charge(2048,"action correlation fields");
      judged.push(j);
      testHooks.sample?.("receipt");
    }
    sessions.set(session, judged);
    signatures.set(session, stems);
  }
  // A verdict by scope attributes every session the store holds, and every
  // sealed one it does not, before anything is reported: it reports those of
  // the scope and those it could attribute to none (kept), and is ok only
  // where it attributed every one. A session that holds nothing is of no
  // scope: passed over, its findings not reported, and counted.
  let cut: Cut | undefined;
  const kept = new Set<string>();
  if (options.scope !== undefined) {
    const scope = options.scope;
    for (const session of listedEmpty) {
      if (seals.has(session)) {
        listedEmpty.delete(session);
      }
    }
    if (listedEmpty.size > 0) {
      eachRemovalPiece(under(root, "artifact-removals.jsonl"), (line) => {
        const bytes = line.bytes;
        if (bytes === null) {
          if (line.opensObject) {
            throw new NoVerdict(`a removal line of more than ${documentBound} bytes cannot be read for the session it names`);
          }
          return;
        }
        const named = sessionNamed(
          parseOr(bytes, () => {
            if (opensObject(bytes)) {
              throw new NoVerdict(`a removal line of more than ${maxValues} values cannot be read for the session it names`);
            }
            return null;
          }),
        );
        if (named !== undefined) {
          listedEmpty.delete(named);
        }
      });
    }
    const of: string[] = [];
    const none: string[] = [];
    const take = (sessionId: string, a: Attribution): void => {
      if (a === "of-another") {
        return;
      }
      (a === "of-the-scope" ? of : none).push(sessionId);
      kept.add(sessionId);
    };
    for (const [session, judged] of sessions) {
      if (!listedEmpty.has(session)) {
        take(session, attribute(scope, session, seals.get(session), holdingOf(judged, signatures.get(session)), undefined));
      }
    }
    for (const [sessionId, seal] of seals) {
      if (!sessions.has(sessionId)) {
        take(sessionId, attribute(scope, sessionId, seal, undefined, removalOf(sessionId), keyed?.scopeOf(sessionId, seal)));
      }
    }
    const order = (a: string, b: string): number => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
    cut = { scope, sessions: of.sort(order), unattributed: none.sort(order), ...(listedEmpty.size > 0 && { passedOverUnnamed: listedEmpty.size }) };
  }
  // keeps is whether a verdict reports a finding or an observation: every
  // one of a verdict of the whole store; of a verdict by scope, one naming a
  // session it keeps, and one naming none.
  const keeps = (f: Finding): boolean => {
    if (cut === undefined) {
      return true;
    }
    // A refusal journal holds one scope's entries: its finding or
    // observation stands in that scope's verdict alone (ADR-0059 §8).
    const journal = f.find(([name]) => name === "journal");
    if (journal !== undefined && typeof journal[1] === "string" && isRefusalJournalName(journal[1])) {
      return journal[1] === refusalJournalName(cut.scope);
    }
    const named = f.find(([name]) => name === "sessionId");
    return named === undefined || kept.has(named[1] as string);
  };
  const reconciliationTargets = new Map<string,Judged>();
  for (const [session,judged] of sessions) for (const j of judged) if (j.delivery) reconciliationTargets.set(session+"\0"+j.file,j);
  const reconciliationUnresolved = new Set<Judged>();
  // §1.2b: what the store establishes of each uncertain action, beside ok. A
  // mismatched read-back outranks a committed one, which outranks none.
  const deliveryRank = ["action-uncertain","action-committed","action-mismatch"];
  const deliveryState = new Map<Judged,string>();
  for (const target of reconciliationTargets.values()) if (target.delivery?.outcome === "uncertain") deliveryState.set(target,"action-uncertain");
  const raise = (target: Judged, to: string): void => {
    const from = deliveryState.get(target);
    if (from !== undefined && deliveryRank.indexOf(to) > deliveryRank.indexOf(from)) deliveryState.set(target,to);
  };
  for (const judged of sessions.values()) for (const j of judged) {
    const r=j.reconciliation; if (!r) continue;
    const target=reconciliationTargets.get(r.action.sessionId+"\0"+r.action.callIndex+".json");
    const d=target?.delivery;
    // The read-back is the action's platform's live operation, over MCP.
    const live = d !== undefined && d.source.endsWith("/write") && d.source.length > "/write".length ? d.source.slice(0,-"/write".length)+"/live" : undefined;
    const matched = !(!d || target?.chain?.signature !== r.action.signature || d.key !== r.key || d.contract !== r.contract || d.outcome !== "uncertain" || d.identity !== r.identity || r.identity === "" || live === undefined || r.source !== live || r.shape !== "mcp" || target?.scope !== j.scope);
    if (!matched) reconciliationUnresolved.add(j);
    if (target !== undefined) raise(target, !matched ? "action-mismatch" : r.outcome === "committed" ? "action-committed" : "action-uncertain");
  }
  const resolves = (c: Citation): boolean => signatures.get(c.sessionId)?.get(c.callIndex) === c.signature;
  // headOf is the signature the receipt file at a seal's last index gives,
  // as a citation reads it (§3c).
  const headOf = (session: string, seal: Seal): string | undefined => signatures.get(session)?.get(String(seal.finalCount - 1n));

  // §4 step 5, now that the enumeration is whole: each action that passed
  // is read again for its citations, and must be the bytes it was.
  const unresolved = new Set<Judged>();
  for (const [session, judged] of sessions) {
    for (const j of judged) {
      if (j.action === undefined) {
        continue;
      }
      const bytes = readDocument(under(root, "receipts", session, j.file), "the receipt");
      if (sha256Hex(bytes) !== j.action.bytes) {
        throw new NoVerdict(`receipt ${session}/${j.file} changed while it was verified`);
      }
      const receipt = parse(bytes) as ObjectValue;
      if (!citations(member(member(receipt, "action") as ObjectValue, "cites")!)!.every(resolves)) {
        unresolved.add(j);
      }
    }
  }

  // §4 step 6's candidates, matched against the records the actions that
  // passed name, and step 7's findings, from one walk: each record named
  // is marked once a candidate is found to be it.
  // Each under the reading its receipt names: step 6's, or, for a receipt
  // whose decision.recordBytes is "exact", a line's exact bytes.
  const named = new Map<string, boolean>();
  const namedExact = new Map<string, boolean>();
  for (const judged of sessions.values()) {
    for (const j of judged) {
      if (j.action !== undefined) {
        (j.action.exact ? namedExact : named).set(j.action.recordDigest, false);
      }
    }
  }
  const recordFindings = new RecordFindings(budget);
  // §4 step 8's reading of each record named and found: a record, read,
  // that is a runtime evaluation record has its claims kept; a record found
  // and not kept here is not compared.
  const claims = new Map<string, Claims>();
  const claimsExact = new Map<string, Claims>();
  eachDecisionRecord(records, budget, (candidate) => {
    testHooks.sample?.("candidate");
    const digest = "sha256:" + candidate.digest;
    const exactDigest = "sha256:" + (candidate.exact?.digest ?? candidate.digest);
    // A step 6 candidate is one that is not empty under its reading; a
    // line of a carriage return alone is a candidate under the exact
    // reading only.
    const stepSix = candidate.bytes === null || candidate.bytes.length > 0 || candidate.exact === undefined;
    if (stepSix && named.has(digest)) {
      named.set(digest, true);
    }
    if (namedExact.has(exactDigest)) {
      namedExact.set(exactDigest, true);
    }
    if (candidate.bytes === null) {
      // Past the bound: a candidate that does not open an object is not
      // one JSON object, and one that does cannot be read for its cites.
      // A .jsonl file whole comes here too, and is read for nothing.
      if (candidate.opensObject) {
        throw new NoVerdict(`a decision record of more than ${documentBound} bytes cannot be read for its citations`);
      }
      return;
    }
    if (!stepSix) {
      // a carriage return alone: no record, and nothing for step 7
      return;
    }
    const bytes = candidate.bytes;
    const record = parseOr(bytes, () => {
      if (opensObject(bytes)) {
        throw new NoVerdict(`a decision record of more than ${maxValues} values cannot be read for its citations`);
      }
      return null;
    });
    const status = recordCitations(record, resolves);
    if (status !== null) {
      recordFindings.add(candidate.digest, status);
    }
    // The claims of a record named and found, under each reading: under
    // the exact one the record's bytes are the line's and its carriage
    // return, which is whitespace to JSON, so they are read the same.
    for (const [key, wanted, kept] of [
      [digest, named, claims],
      [exactDigest, namedExact, claimsExact],
    ] as const) {
      if (wanted.has(key) && !kept.has(key)) {
        const read = recordClaims(record);
        if (read !== null) {
          budget.charge(entryCost + size(key) + size(read.packDigest) + size(read.citesKey ?? "") + size(read.trail ?? ""), "the claims of the decision records named");
          kept.set(key, read);
        }
      }
    }
  });
  testHooks.sample?.("decision records");

  // §3h: each session's hand-over records and take-up lines, held to the
  // store and to their order, judged once.
  const scopeOk = (sessionId: string): Judged[] => (sessions.get(sessionId) ?? []).filter((j) => j.status === "ok");
  const handoverJudgment = judgeHandovers(
    handovers,
    {
      held: (sessionId) => sessions.has(sessionId),
      count: (sessionId) => BigInt(sessions.get(sessionId)?.length ?? 0),
      signature: (sessionId, stem) => signatures.get(sessionId)?.get(stem),
      // a record names its session's scope over the salt, as a seal of
      // version 3 does, and names none of a session of no scope
      offScope: (sessionId, scopeDigest) =>
        scopeOk(sessionId).some((j) => j.scope === undefined || !namesScope({ sessionId, finalCount: 0n, signature: "", keyPos: 0, scopeDigest, salted: true }, sessionId, j.scope, j.scopeSalt)),
      scoped: (sessionId) => scopeOk(sessionId).some((j) => j.scope !== undefined),
      removed: (sessionId) => seals.has(sessionId) && excused(sessionId),
      firstSeal: (sessionId) => {
        const seal = seals.get(sessionId);
        return seal === undefined ? undefined : { at: firstSealAt.get(sessionId)!, interrupted: seal.head !== undefined };
      },
    },
    ordinarySealsOnly,
  );

  // The findings, made from what was kept, each time they are read.
  function* everyFinding(): Generator<Finding> {
    yield* journals.findings;
    for (const [session, judged] of sessions) {
      for (const j of judged) {
        if (j.status === "malformed") {
          yield [
            ["sessionId", session],
            ["file", j.file],
            ["status", "malformed"],
          ];
        } else {
          yield [
            ["sessionId", session],
            ["callIndex", j.callIndex!],
            ["status", j.status],
          ];
        }
      }
      // The sequence and the chain, over the receipts that passed.
      const broken = sessionBreak(judged);
      if (broken !== null) {
        yield [
          ["sessionId", session],
          ["callIndex", null],
          ["status", broken],
        ];
      }
      // §4 step 3: the session's count is its .json files, whether or not
      // each verified.
      const seal = seals.get(session);
      const have = BigInt(judged.length);
      if (seal === undefined) {
        yield [
          ["sessionId", session],
          ["status", "unregistered-session"],
        ];
      } else if (have !== seal.finalCount) {
        yield [
          ["sessionId", session],
          ["status", have < seal.finalCount ? "tail-rollback" : "count-exceeds-seal"],
          ["have", have],
          ["sealed", seal.finalCount],
        ];
      } else if (seal.head !== undefined && headOf(session, seal) !== seal.head) {
        // §3c: the receipt file at the last index it seals gives another
        // signature than the one it names.
        yield [
          ["sessionId", session],
          ["status", "seal-head-mismatch"],
        ];
      } else if (seal.head !== undefined && ordinarySealsOnly) {
        yield [
          ["sessionId", session],
          ["status", "sealed-after-interruption"],
        ];
      }
      // ADR-0036: a seal naming a scope identifier says every receipt it
      // counts is of that scope -- for a seal of version 3, under the salt
      // it is taken over (ADR-0042); an accepted receipt of another, or of
      // none, is found once, beside whatever else the session finds.
      if (seal?.scopeDigest !== undefined && judged.some((j) => j.status === "ok" && (j.scope === undefined || !namesScope(seal, session, j.scope, j.scopeSalt)))) {
        yield [
          ["sessionId", session],
          ["status", "seal-scope-mismatch"],
        ];
      }
      for (const j of judged) if (reconciliationUnresolved.has(j)) yield [["sessionId",session],["callIndex",j.callIndex!],["status","action-reconciliation-unresolved"]];
      // §4 steps 5 and 6, for each version 3 action receipt that passed.
      for (const j of judged) {
        if (j.action === undefined) {
          continue;
        }
        if (unresolved.has(j)) {
          yield [
            ["sessionId", session],
            ["callIndex", j.callIndex!],
            ["status", "citation-unresolved"],
          ];
        }
        const [found, compared] = j.action.exact ? [namedExact, claimsExact] : [named, claims];
        if (found.get(j.action.recordDigest) !== true) {
          yield [
            ["sessionId", session],
            ["callIndex", j.callIndex!],
            ["status", "decision-record-mismatch"],
          ];
          continue;
        }
        // §4 step 8: the record found, when it is a runtime evaluation
        // record, bears out the pack and the citations the action claims.
        const c = compared.get(j.action.recordDigest);
        if (c === undefined) {
          continue;
        }
        if (c.packDigest !== j.action.packDigest) {
          yield [
            ["sessionId", session],
            ["callIndex", j.callIndex!],
            ["status", "decision-pack-mismatch"],
          ];
        }
        if (c.citesKey !== j.action.citesKey) {
          yield [
            ["sessionId", session],
            ["callIndex", j.callIndex!],
            ["status", "decision-cites-mismatch"],
          ];
        }
        // ADR-0014: a witness named on an action is named for the trail of
        // the record it was minted on.
        if (j.action.witnessTrail !== undefined && c.trail !== j.action.witnessTrail) {
          yield [
            ["sessionId", session],
            ["callIndex", j.callIndex!],
            ["status", "decision-trail-mismatch"],
          ];
        }
      }
    }
    // §4 step 4: each sealed session the store does not hold, unless a
    // session-removal record names it, which is observed instead.
    for (const sessionId of seals.keys()) {
      if (!sessions.has(sessionId)) {
        const [what, status] = absentSession(sessionId);
        if (what === "status") {
          yield [
            ["sessionId", sessionId],
            ["status", status],
          ];
        }
      }
    }
    // §3c: two answers to how a session closed, found once, whether or
    // not the store holds it.
    for (const sessionId of seals.keys()) {
      if (conflicted.has(sessionId)) {
        yield [
          ["sessionId", sessionId],
          ["status", "seal-conflict"],
        ];
      }
    }
    // §3h: the session's hand-over findings, each once, and under
    // --ordinary-seals-only the finding handed-over.
    for (const [sessionId, status] of handoverJudgment.findings) {
      yield [
        ["sessionId", sessionId],
        ["status", status],
      ];
    }
    yield* recordFindings.findings();
    // §3b: the walk's finding, naming the rotation it could not take.
    if (walk.finding !== null) {
      const status: RotationStatus = walk.finding.status;
      yield [
        ["status", status],
        ["rotation", walk.finding.rotation],
      ];
    }
    // §3i: a line of kind removal-key that does not load, at most one,
    // naming the statement it would be.
    if (statements.finding !== null) {
      yield [
        ["status", statements.finding.status],
        ["statement", statements.finding.statement],
      ];
    }
    // §3d: a store continuation that does not load where it stands, and
    // under --previous a link that does not hold.
    if (continuationFinding !== null) {
      yield [["status", continuationFinding]];
    }
    if (linkFinding !== null) {
      yield [["status", linkFinding]];
    }
  }
  // The observations, in the order the reference reports them: §1.2b's of
  // each uncertain action; §4 step 3's of each open session; and §4 step
  // 8's of each action whose record was found and is not a runtime
  // evaluation record, which is not compared.
  function* everyObservation(): Generator<Finding> {
    yield* journals.observations;
    // §3i: each statement of a removal key that loads; a withdrawal names
    // no key and no window
    for (const st of statements.statements) {
      yield st.key === null
        ? [
            ["observation", "removal-key"],
            ["statement", st.ordinal],
          ]
        : [
            ["observation", "removal-key"],
            ["statement", st.ordinal],
            ["keyId", st.keyId],
            ["window", st.window],
          ];
    }
    // §3d's, of a registry whose first line is a store continuation that
    // loads.
    const c = continuation as { readonly keyId: string; readonly lines: bigint; readonly digest: string } | null;
    if (c !== null) {
      yield [["observation", "continues-from"], ["previousLines", c.lines], ["previousDigest", c.digest]];
    }
    // §1.3a's, of each receipt that passed with no bytes re-digested.
    for (const [session, judged] of sessions) {
      for (const j of judged) {
        if (j.status === "ok" && j.observation !== undefined) yield [["sessionId", session],["callIndex", j.callIndex!],["observation", j.observation]];
      }
    }
    for (const [session, judged] of sessions) {
      for (const j of judged) {
        const delivery = deliveryState.get(j);
        if (delivery !== undefined) yield [["sessionId", session],["callIndex", j.callIndex!],["observation", delivery]];
      }
    }
    // §4's approval-cited-again: an action that passed and cites a single
    // record whose id and digest another action of the store also cites.
    const citing = new Map<string, number>();
    for (const judged of sessions.values()) for (const j of judged) if (j.status === "ok") for (const a of j.action?.approvals ?? []) citing.set(a.id + "\0" + a.digest, (citing.get(a.id + "\0" + a.digest) ?? 0) + 1);
    for (const [session, judged] of sessions) {
      for (const j of judged) {
        if (j.status === "ok" && (j.action?.approvals ?? []).some((a) => a.kind === "single" && (citing.get(a.id + "\0" + a.digest) ?? 0) > 1)) yield [["sessionId", session],["callIndex", j.callIndex!],["observation", "approval-cited-again"]];
      }
    }
    // §4 step 3's observation: a session no seal closes, holding receipts
    // every one of which passed, in sequence and chained, is open, on its
    // last receipt; its unregistered-session finding stands beside it.
    // A session a seal made after an interruption anchors, whose count
    // and last receipt hold it, is observed sealed so on that receipt
    // (§3c), unless the verdict takes only ordinary seals, where it is a
    // finding instead.
    for (const [session, judged] of sessions) {
      const seal = seals.get(session);
      if (seal === undefined && judged.length > 0 && judged.every((j) => j.status === "ok") && sessionBreak(judged) === null) {
        yield [
          ["sessionId", session],
          ["callIndex", BigInt(judged.length) - 1n],
          ["observation", "session-open"],
        ];
      } else if (seal?.head !== undefined && !ordinarySealsOnly && BigInt(judged.length) === seal.finalCount && headOf(session, seal) === seal.head) {
        yield [
          ["sessionId", session],
          ["callIndex", seal.finalCount - 1n],
          ["observation", "sealed-after-interruption"],
        ];
      }
    }
    // §3h's: a session handed over, or taken up after it was left open,
    // whose lines hold, on the receipt at each record's or such take-up
    // line's count - 1.
    for (const [sessionId, callIndex, observation] of handoverJudgment.observations) {
      yield [
        ["sessionId", sessionId],
        ["callIndex", callIndex],
        ["observation", observation],
      ];
    }
    // §4 step 4's: a sealed session the store does not hold that a
    // session-removal record names, of the session and not of a receipt.
    for (const sessionId of seals.keys()) {
      if (!sessions.has(sessionId)) {
        const [what, observation] = absentSession(sessionId);
        if (what === "observation") {
          yield [
            ["sessionId", sessionId],
            ["observation", observation],
          ];
        }
      }
    }
    for (const [session, judged] of sessions) {
      for (const j of judged) {
        if (j.action === undefined) {
          continue;
        }
        const [found, compared] = j.action.exact ? [namedExact, claimsExact] : [named, claims];
        if (found.get(j.action.recordDigest) === true && !compared.has(j.action.recordDigest)) {
          yield [
            ["sessionId", session],
            ["callIndex", j.callIndex!],
            ["observation", "decision-record-not-compared"],
          ];
        }
      }
    }
  }
  function* findings(): Generator<Finding> {
    for (const f of everyFinding()) {
      if (keeps(f)) {
        yield f;
      }
    }
  }
  function* observations(): Generator<Finding> {
    for (const o of everyObservation()) {
      if (keeps(o)) {
        yield o;
      }
    }
  }
  // The witnesses the receipts that passed name, each once (ADR-0014); of
  // a verdict by scope, those of the sessions it keeps.
  function* witnesses(): Generator<Witness> {
    const seen = new Set<string>();
    for (const [session, judged] of sessions) {
      if (cut !== undefined && !kept.has(session)) {
        continue;
      }
      for (const j of judged) {
        if (j.witness === undefined) {
          continue;
        }
        const key = `${j.witness.trail}\n${j.witness.origin}\n${j.witness.keyId}`;
        if (!seen.has(key)) {
          seen.add(key);
          yield j.witness;
        }
      }
    }
  }
  // The verdict is ok when every finding's status is; an observation is no
  // part of it, and neither is a witness named.
  let ok = cut === undefined || cut.unattributed.length === 0;
  for (const f of findings()) {
    ok &&= f.some(([name, value]) => name === "status" && value === "ok");
  }
  return {
    ok,
    ...(cut !== undefined && { cut }),
    ...(scopeExport && { scopeExport: { operatorJournal: journals.operatorHeld ? "checked" : "not-checked" } as const }),
    findings: { [Symbol.iterator]: findings },
    observations: { [Symbol.iterator]: observations },
    witnesses: { [Symbol.iterator]: witnesses },
    rotations: walk.followed() > 0 ? { count: walk.followed(), keyId: walk.current().keyId } : null,
  };
}

// sessionBreak is what the sequence and the chain of a session's receipts
// that passed say of it (§1.4): sequence-broken when their indices are
// not 0 to n-1, chain-broken at the first receipt that does not link to the
// one before it, is of another version than the first, or is under a key
// the walk of the registry reached before the key of the one before it
// (§3b); null when they hold.
function sessionBreak(judged: readonly Judged[]): "sequence-broken" | "chain-broken" | null {
  const passing = judged.filter((j) => j.status === "ok").sort((a, b) => (a.callIndex! < b.callIndex! ? -1 : 1));
  if (passing.some((j, i) => j.callIndex !== BigInt(i))) {
    return "sequence-broken";
  }
  const head = passing[0]?.chain!.version;
  for (let i = 0; i < passing.length; i++) {
    const { version, prev, keyPos } = passing[i]!.chain!;
    const expected = i === 0 ? null : passing[i - 1]!.chain!.signature;
    const linked = expected === null ? prev.kind === "null" : prev.kind === "string" && prev.value === expected;
    // A session runs forward through a rotation and never back (§3b).
    const back = i > 0 && keyPos < passing[i - 1]!.chain!.keyPos;
    if (!linked || version !== head || back) {
      return "chain-broken";
    }
  }
  return null;
}

// recordClaims is §4 step 8's reading of a record: its claims when it is a
// runtime evaluation record -- one JSON object, no name given twice at any
// depth and no surrogate alone in any string, whose recordVersion is "1",
// whose kind is "evaluation" and whose pack's digest is a digest -- and
// null when it is not one. A number of any form is admitted, as the
// runtime writes its facts.
function recordClaims(record: Value | null): Claims | null {
  if (record === null || record.type !== "object" || hasDuplicate(record) || hasLoneSurrogate(record)) {
    return null;
  }
  const pack = member(record, "pack");
  const packDigest = pack?.type === "object" ? str(member(pack, "digest")) : undefined;
  if (str(member(record, "recordVersion")) !== "1" || str(member(record, "kind")) !== "evaluation" || packDigest === undefined || !/^sha256:[0-9a-f]{64}$/.test(packDigest)) {
    return null;
  }
  const cites = member(record, "cites");
  let key: string | null = citesKey([]);
  if (cites !== undefined) {
    const cited = canonical(cites) !== null ? citations(cites) : null;
    key = cited === null ? null : citesKey(cited);
  }
  const trail = str(member(record, "trail"));
  return { packDigest: own(packDigest), citesKey: key, trail: trail === undefined || trail.length > 64 ? null : own(trail) };
}

// hasLoneSurrogate is whether any string in the value, a member's name
// included, holds a surrogate that is not one of a pair.
function hasLoneSurrogate(v: Value): boolean {
  const work: Value[] = [v];
  for (let w = work.pop(); w !== undefined; w = work.pop()) {
    if (w.type === "string" && !w.value.isWellFormed()) {
      return true;
    }
    if (w.type === "array") {
      // one at a time: an array's items spread as arguments would pass the
      // engine's limit on arguments for a wide array
      for (const item of w.items) {
        work.push(item);
      }
    } else if (w.type === "object") {
      for (const m of w.members) {
        if (!m.name.isWellFormed()) {
          return true;
        }
        work.push(m.value);
      }
    }
  }
  return false;
}

// RecordFindings is §4 step 7's findings, kept as 33 bytes each -- a
// record's digest and its status -- in a buffer charged to the budget as
// it grows.
class RecordFindings {
  private buffer = Buffer.alloc(0);
  private n = 0;
  private readonly budget: Budget;

  constructor(budget: Budget) {
    this.budget = budget;
  }

  add(digestHex: string, status: "record-citation-malformed" | "record-citation-unresolved"): void {
    if ((this.n + 1) * 33 > this.buffer.length) {
      const grown = Math.max(33 * 16, this.buffer.length * 2);
      this.budget.charge(grown - this.buffer.length, "the decision records' findings");
      const buffer = Buffer.alloc(grown);
      this.buffer.copy(buffer);
      this.buffer = buffer;
    }
    this.buffer.write(digestHex, this.n * 33, "hex");
    this.buffer[this.n * 33 + 32] = status === "record-citation-malformed" ? 0 : 1;
    this.n++;
  }

  *findings(): Generator<Finding> {
    for (let i = 0; i < this.n; i++) {
      yield [
        ["recordDigest", "sha256:" + this.buffer.toString("hex", i * 33, i * 33 + 32)],
        ["status", this.buffer[i * 33 + 32] === 0 ? "record-citation-malformed" : "record-citation-unresolved"],
      ];
    }
  }
}

// recordCitations is §4 step 7's finding for a candidate it reads, or
// null: one that is one JSON object with a top-level cites member is a
// record that cites, its cites held to the canonical domain and to the
// shape of action.cites, and each entry resolved.
function recordCitations(record: Value | null, resolves: (c: Citation) => boolean): "record-citation-malformed" | "record-citation-unresolved" | null {
  if (record === null || record.type !== "object") {
    return null;
  }
  const n = count(record, "cites");
  if (n === 0) {
    return null;
  }
  const cites = member(record, "cites")!;
  const cited = n === 1 && canonical(cites) !== null ? citations(cites) : null;
  if (cited === null) {
    return "record-citation-malformed";
  }
  return cited.every(resolves) ? null : "record-citation-unresolved";
}

// writeVerdict writes the verdict as the process contract does, a finding
// at a time: no more of it is handed to write at once than one finding.
// Observations follow the findings, when there are any.
export function writeVerdict(v: Verdict, write: (text: string) => void): void {
  const entry = (f: Finding) =>
    "{" + f.map(([name, value]) => JSON.stringify(name) + ":" + (typeof value === "bigint" ? value.toString() : JSON.stringify(value))).join(",") + "}";
  write(`{"ok":${v.ok},"findings":[`);
  let first = true;
  for (const f of v.findings) {
    write((first ? "" : ",") + entry(f));
    first = false;
  }
  // The findings' close is written with the first observation, so a
  // verdict with none is written as it always was; so are the witnesses.
  let observed = false;
  for (const o of v.observations) {
    write((observed ? "," : `],"observations":[`) + entry(o));
    observed = true;
  }
  let named = false;
  for (const w of v.witnesses) {
    write((named ? "," : `],"witnesses":[`) + JSON.stringify({ trail: w.trail, origin: w.origin, keyId: w.keyId }));
    named = true;
  }
  // The rotations followed close the verdict, with the last array.
  const rotations = v.rotations === null ? "" : `,"rotations":${JSON.stringify({ count: v.rotations.count, keyId: v.rotations.keyId })}`;
  const cut =
    v.cut === undefined
      ? ""
      : `,"cut":${JSON.stringify({ scope: v.cut.scope, sessions: v.cut.sessions, unattributed: v.cut.unattributed, ...(v.cut.passedOverUnnamed !== undefined && { passedOverUnnamed: v.cut.passedOverUnnamed }) })}`;
  const scopeExport = v.scopeExport === undefined ? "" : `,"scopeExport":${JSON.stringify({ operatorJournal: v.scopeExport.operatorJournal })}`;
  write(`]${rotations}${cut}${scopeExport}}\n`);
}

// registryLink is what a store continuation names of a registry (§3d): its
// line count, an empty piece after the last line feed no line, and the
// SHA-256 of its bytes, whole.
function registryLink(data: Buffer): { readonly lines: bigint; readonly digest: string } {
  const digest = crypto.createHash("sha256").update(data).digest("hex");
  if (data.length === 0) {
    return { lines: 0n, digest };
  }
  const end = data[data.length - 1] === 0x0a ? data.length - 1 : data.length;
  let count = 1n;
  for (let i = 0; i < end; i++) {
    if (data[i] === 0x0a) {
      count++;
    }
  }
  return { lines: count, digest };
}

// lastKeyOf is the key id the registry at previous's rotations end at (§3d, under
// --previous), walked as a gateway walks its own (§3b): from the previous key
// its first key-continuation names, where it has one, and from the key pinned
// otherwise; null where the walk finds a rotation finding, or where the
// keyId its last seal states is not the key in force at that seal's line, so
// that a registry that never rotated is held to the key its seals name. A
// registry holding no seal is held by its walk's last key alone.
function lastKeyOf(previous: string, pinned: { readonly raw: Uint8Array; readonly alg: Alg }): string | null {
  const values: (Value | null)[] = [];
  const texts: Uint8Array[] = [];
  eachRegistryLine({ absent: false, path: previous }, (line) => {
    if (line.bytes === null) {
      if (line.opensObject) {
        throw new NoVerdict(`a line of the previous registry of more than ${documentBound} bytes cannot be read`);
      }
      values.push(null);
      texts.push(new Uint8Array(0));
      return;
    }
    const bytes = line.bytes;
    texts.push(bytes);
    values.push(
      parseOr(bytes, () => {
        if (opensObject(bytes)) {
          throw new NoVerdict(`a line of the previous registry of more than ${maxValues} values cannot be read`);
        }
        return null;
      }),
    );
  });
  let start = pinned;
  for (const v of values) {
    const statement = rotationKind(v);
    if (statement?.kind !== "key-continuation") {
      continue;
    }
    // with its previousAlg (ADR-0053 §7, "The gateway's own reading")
    const previous = member(statement.value, "previous");
    const alg = recordAlg(statement.value, "previousAlg");
    if (alg !== null && previous?.type === "string" && new RegExp(`^[0-9a-fA-F]{${alg === "ES256" ? 66 : 64}}$`).test(previous.value)) {
      start = { raw: Buffer.from(previous.value, "hex"), alg };
    }
    break;
  }
  const walk = new RegistryWalk(start.raw, start.alg, () => {});
  // §3i: a line of kind removal-key is a statement and never a seal
  const statements = new RemovalKeyLines();
  walk.stated = statements;
  // the last seal: the keyId it states, and the key in force at its line
  let lastSeal: { readonly stated: string; readonly inForce: string } | null = null;
  for (const [i, v] of values.entries()) {
    const statement = removalKeyLine(v);
    if (statement !== null) {
      walk.take(null);
      statements.read(statement, texts[i]!, i, walk.keys);
      continue;
    }
    if (walk.take(isContinuation(v) ? null : v) || isContinuation(v) || rotationKind(v) !== null || v === null || v.type !== "object") {
      continue;
    }
    const keyId = member(v, "keyId");
    const session = member(v, "sessionId");
    if (keyId?.type === "string" && session?.type === "string") {
      lastSeal = { stated: keyId.value, inForce: walk.current().keyId };
    }
  }
  walk.end();
  const seal = lastSeal as { readonly stated: string; readonly inForce: string } | null;
  if (walk.finding !== null || (seal !== null && seal.stated !== seal.inForce)) {
    return null;
  }
  return walk.current().keyId;
}

// --- §3f and §4 step 9: the journals (ADR-0056) -----------------------------

const journalPrefix = "judgment-pack-gateway/journal-entry/1:";
const journalLineBound = 4096;
const removalLineBound = 4096;
const journalEnvelope = ["journal", "journalVersion", "ordinal", "previous", "at", "keyId", "alg", "body", "signature"];
// The operator journal's body kinds, each with exactly its members beside
// kind, registryFrom and removalFrom: true where the member is required.
const operatorBodies: ReadonlyMap<string, ReadonlyMap<string, boolean>> = new Map([
  ["retain", new Map([["by", true], ["scope", false], ["acknowledgments", true], ["acknowledgedBy", true], ["sessions", true], ["removalBytes", true], ["removalDigest", true]])],
  ["remove-scope", new Map([["by", true], ["scope", true], ["removalBytes", true], ["removalDigest", true], ["refusalJournalBytes", false], ["refusalJournalDigest", false]])],
  ["remove-artifact", new Map([["by", true], ["removalBytes", true], ["removalDigest", true]])],
  ["seal-open", new Map([["seals", true], ["sealDigest", true], ["delivered", true]])],
  ["store-rotate", new Map([["seals", true], ["sealDigest", true], ["delivered", true]])],
  ["store-continued", new Map([["continuation", true], ["previousJournalBytes", true], ["previousJournalDigest", true]])],
  // gateway journal reset --unscoped and gateway store journal-reset
  // --unscoped (gateway #611): the journal of the sources of no scope, named
  // by both members, which are required here
  ["refusal-journal-reset", new Map([["by", true], ["refusalJournalBytes", true], ["refusalJournalDigest", true]])],
  // a platform re-read (ADR-0064 section 8): its outcome, the platforms it
  // added and removed, the file's digest, and on a refusal its reason; from
  // engine configuration version 69 also inFlightChanged (gateway #783),
  // which an entry of an earlier version does not have
  ["platform-reread", new Map([["outcome", true], ["added", true], ["removed", true], ["config", true], ["reason", false], ["inFlightChanged", false]])],
  // an identity key re-read (ADR-0064's amendment): its outcome, the key ids
  // it added and removed, the key file's digest, and on a refusal its reason
  ["identity-keys-reread", new Map([["outcome", true], ["added", true], ["removed", true], ["keyFile", true], ["reason", false]])],
  // a re-read of the MCP front's key file (ADR-0075 section 6): the shape of
  // an identity key re-read's, its key ids the front's key set's
  ["front-keys-reread", new Map([["outcome", true], ["added", true], ["removed", true], ["keyFile", true], ["reason", false]])],
  // a repin (ADR-0073 section 8): its outcome, the platforms it repinned with
  // the pair each moved from and to, the overlap in force, the file's
  // digest, and on a refusal its reason
  ["descriptor-repin", new Map([["outcome", true], ["repinned", true], ["overlapSeconds", true], ["config", true], ["reason", false]])],
  // a seal within the grace after its scope's removal (ADR-0078 section 4):
  // the session, its scope, when the instance removed the scope, and the
  // grace in force
  ["removed-scope-seal", new Map([["session", true], ["scope", true], ["removedAt", true], ["graceSeconds", true]])],
  // a statement of the removal key (ADR-0092, §3i): who wrote it, its
  // ordinal, and the SHA-256 of its line without its 0x0A
  ["removal-key", new Map([["by", true], ["statement", true], ["statementDigest", true]])],
  // an action key abandoned by an operator (ADR-0097 section 9): who, the
  // scope identifier, the key's entry, and the one state abandoned, its
  // answer's digest or its attempt, with the attempt's holder and time
  // written on the PostgreSQL kind
  ["abandon-action-key", new Map([["by", true], ["scope", true], ["entry", true], ["answerDigest", false], ["attempt", false], ["holder", false], ["written", false]])],
  // a scope identifier marked removed, released by an operator (ADR-0095
  // section 8): who, and the identifier; on the PostgreSQL kind the
  // record's row is the authority, and the entry the trail
  ["release-scope", new Map([["by", true], ["scope", true]])],
]);

// The most attempts a key's dispatch takes (go/action_journal.go,
// actionDispatchAttempts): an abandonment's attempt is from 1 to this.
const actionDispatchAttempts = 16;

// The fixed sentences a refused identity key re-read gives as its reason, as
// the gateway writes them (go/identity_reread.go).
const identityRereadReasons: ReadonlySet<string> = new Set([
  "the caller identity key file could not be read or does not load",
  "the caller identity key file, or the way to it, could be written by a user other than root and the signer",
  "one change per re-read",
  "the operator journal entry could not be appended",
  "the entry would pass 4096 bytes: add or remove fewer keys per re-read",
]);

// The fixed sentences a refused re-read of the MCP front's key file gives as
// its reason, as the gateway writes them (go/front_keys_reread.go).
const frontKeysRereadReasons: ReadonlySet<string> = new Set([
  "the MCP front's identity key file could not be read or does not load",
  "the MCP front's identity key file, or the way to it, could be written by a user other than root and the signer",
  "one change per re-read",
  "the operator journal entry could not be appended",
  "the entry would pass 4096 bytes: add or remove fewer keys per re-read",
]);

// rereadKeyIDs is whether v is an identity-keys-reread body's added or
// removed: an array of key ids, each a string of at least one byte, in byte
// order with no id twice. An id may be in both arrays, where its key was
// replaced.
function rereadKeyIDs(v: Value): boolean {
  if (v.type !== "array") {
    return false;
  }
  let previous: Buffer | undefined;
  for (const item of v.items) {
    if (item.type !== "string" || item.value === "") {
      return false;
    }
    const id = Buffer.from(item.value, "utf8");
    if (previous !== undefined && Buffer.compare(previous, id) >= 0) {
      return false;
    }
    previous = id;
  }
  return true;
}

// The fixed sentences a refused platform re-read gives as its reason, as
// the gateway writes them (go/platform_reread.go).
const rereadReasons: ReadonlySet<string> = new Set([
  "the configuration file could not be read or does not load",
  "one change per re-read",
  "a platform entry that stays changed",
  "a member outside platforms changed",
  "the added platforms did not pass the start's checks",
  "an added scope could not be set up",
  "the operator journal entry could not be appended",
  "the added scope identifiers could not be recorded",
  "the entry would pass 4096 bytes: add or remove fewer platforms per re-read",
  "an added platform's user is one a removed platform's calls may still run as",
  "an added scope's teardown has not ended",
  "the store's socket is not held apart from an added platform's users",
]);

// The fixed sentences a refused repin gives as its reason, as the gateway
// writes them (go/descriptor_repin.go).
const repinReasons: ReadonlySet<string> = new Set([
  "one change per re-read",
  "a member outside platforms changed",
  "the repinned platforms did not pass the start's checks",
  "a repinned platform's binding differs past its live tools",
  "a repinned platform's descriptor capture is missing or does not verify",
  "a repinned platform's live descriptors carry no statement",
  "the operator journal entry could not be appended",
  "the entry would pass 4096 bytes: repin fewer platforms per re-read",
]);

// The bound of a repin's overlap, in seconds (descriptorOverlapSeconds).
const maxDescriptorOverlap = 86400;

// The bound of the seal grace after a scope's removal, in seconds
// (maxRemovedScopeSealGrace, ADR-0078 section 1); a removed-scope-seal entry
// is written only where the grace is more than 0.
const maxRemovedScopeSealGrace = 3600;

// isSessionID is a session id of the form the gateway takes (requireSession):
// 1 to 128 of A-Z, a-z, 0-9, ".", "_" and "-", and neither "." nor "..".
function isSessionID(s: string): boolean {
  return /^[A-Za-z0-9._-]{1,128}$/.test(s) && s !== "." && s !== "..";
}

// descriptorDigestForm is whether s is a digest as a receipt's
// descriptorProvenance names one: sha256: and 64 lowercase hexadecimal
// characters.
function descriptorDigestForm(s: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(s);
}

// descriptorPairForm is whether v is of the form descriptorProvenance has in
// a receipt: exactly snapshot, statement and binding, the first two digests
// and the binding a name and a digest joined by @, the name not . or .. and
// holding no /, \ or @.
function descriptorPairForm(v: Value | undefined): boolean {
  if (v === undefined || v.type !== "object" || v.members.length !== 3) {
    return false;
  }
  const snapshot = member(v, "snapshot");
  const statement = member(v, "statement");
  const binding = member(v, "binding");
  if (snapshot?.type !== "string" || statement?.type !== "string" || binding?.type !== "string") {
    return false;
  }
  const at = binding.value.indexOf("@");
  const name = at < 0 ? "" : binding.value.slice(0, at);
  return descriptorDigestForm(snapshot.value) && descriptorDigestForm(statement.value) &&
    name !== "" && name !== "." && name !== ".." && !/[/\\@]/.test(name) && descriptorDigestForm(binding.value.slice(at + 1));
}

// repinnedEntries is whether v is a descriptor-repin body's repinned: an
// array of exactly {platform, scope, from, to} objects, each platform of the
// form a re-read body names, each scope a scope identifier, from and to
// each of descriptorProvenance's form, in platform byte order with no name
// twice.
function repinnedEntries(v: Value): boolean {
  if (v.type !== "array") {
    return false;
  }
  let previous: Buffer | undefined;
  for (const item of v.items) {
    if (item.type !== "object" || item.members.length !== 4 || !item.members.every((m) => ["platform", "scope", "from", "to"].includes(m.name))) {
      return false;
    }
    const platform = member(item, "platform");
    const scope = member(item, "scope");
    if (platform?.type !== "string" || scope?.type !== "string" || !rereadPlatformForm(platform.value) || !isScopeIdentifier(scope.value)) {
      return false;
    }
    if (!descriptorPairForm(member(item, "from")) || !descriptorPairForm(member(item, "to"))) {
      return false;
    }
    const name = Buffer.from(platform.value, "utf8");
    if (previous !== undefined && Buffer.compare(previous, name) >= 0) {
      return false;
    }
    previous = name;
  }
  return true;
}

// rereadPlatformForm is the form a platform name has in a re-read body, as
// gateway verify reads it: 1 to 256 bytes, no "/", "=" or character below
// U+0020 or U+007F, and no leading or trailing space.
function rereadPlatformForm(name: string): boolean {
  const bytes = Buffer.byteLength(name, "utf8");
  if (bytes === 0 || bytes > 256 || name.startsWith(" ") || name.endsWith(" ")) {
    return false;
  }
  for (const ch of name) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x20 || c === 0x7f || ch === "/" || ch === "=") {
      return false;
    }
  }
  return true;
}

// rereadInFlightChanged is whether v is a re-read body's inFlightChanged: an
// array of the fixed names beforeScope, default, scopes and total, in that
// byte order, none twice, and empty where no in-flight value changed.
const inFlightChangedNames: readonly string[] = ["beforeScope", "default", "scopes", "total"];
function rereadInFlightChanged(v: Value): boolean {
  if (v.type !== "array") {
    return false;
  }
  let previous = "";
  for (const item of v.items) {
    if (item.type !== "string" || item.value <= previous || !inFlightChangedNames.includes(item.value)) {
      return false;
    }
    previous = item.value;
  }
  return true;
}

// rereadPlatforms is whether v is a re-read body's added or removed: an
// array of exactly {platform, scope} objects in (platform, scope) byte
// order, no pair twice. A platform with scopes, and a staying entry that
// adds or removes several, is named once per scope (ADR-0077 section 6,
// gateway #722); an entry of one item per platform, as v0.48.0 wrote it, is
// in that order too.
function rereadPlatforms(v: Value): boolean {
  if (v.type !== "array") {
    return false;
  }
  let previous: Buffer | undefined;
  let previousScope: Buffer | undefined;
  for (const item of v.items) {
    if (item.type !== "object" || item.members.length !== 2 || !item.members.every((m) => m.name === "platform" || m.name === "scope")) {
      return false;
    }
    const platform = member(item, "platform");
    const scope = member(item, "scope");
    if (platform === undefined || scope === undefined || platform.type !== "string" || scope.type !== "string") {
      return false;
    }
    if (!rereadPlatformForm(platform.value) || !isScopeIdentifier(scope.value)) {
      return false;
    }
    const name = Buffer.from(platform.value, "utf8");
    const scopeBytes = Buffer.from(scope.value, "utf8");
    if (previous !== undefined && previousScope !== undefined) {
      const byName = Buffer.compare(previous, name);
      if (byName > 0 || (byName === 0 && Buffer.compare(previousScope, scopeBytes) >= 0)) {
        return false;
      }
    }
    previous = name;
    previousScope = scopeBytes;
  }
  return true;
}

interface JournalEntry {
  readonly ordinal: number;
  readonly previous: string | undefined;
  readonly keyPos: number;
  readonly kind: string;
  readonly registryFrom: number;
  readonly removalFrom: number;
  readonly removal: boolean;
  readonly removalBytes: number;
  readonly removalDigest: string;
  readonly sealing: boolean;
  readonly seals: number;
  readonly sealDigest: string;
  readonly continuation: string;
  // a retain entry's acknowledgedBy and sessions
  readonly acknowledgedBy?: readonly string[];
  readonly sessions?: number;
  // a removal-key entry's statement and statementDigest (§3i)
  readonly statement?: number;
  readonly statementDigest?: string;
  // for an entry under a removal key, the statement in whose force the
  // chain places it, and that removal key's id (§3i)
  readonly under?: RemovalStatement;
  readonly underKeyId?: string;
}

function countOf(v: Value | undefined): number | null {
  if (v === undefined || v.type !== "number" || v.integer === null || v.integer < 0n || v.integer > 2n ** 53n - 1n) {
    return null;
  }
  return Number(v.integer);
}

function hexOf(v: Value | undefined, n: number): string | undefined {
  return v?.type === "string" && v.value.length === n && /^[0-9a-f]*$/.test(v.value) ? v.value : undefined;
}

function isEntryInstant(at: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(at)) {
    return false;
  }
  const d = new Date(at);
  return !Number.isNaN(d.getTime()) && d.toISOString() === at.replace("Z", ".000Z");
}

// --- the refusal journals (ADR-0059 §1, §3, §8) ---------------------------------

const refusalJournalPrefix = "refusal-";
const refusalNameContext = "judgment-pack-gateway/refusal-journal-name/1:";
const writeRequestersStep = "write-requesters";
// the closed lists of ADR-0059 §4, by route
const refusalReasons: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["/acquire", new Set(["session", "source", "scope", "trail", "body", "publisher-policy", "grant", "delegation"])],
  ["/act", new Set(["session", "platform", "tool", writeRequestersStep, "arguments", "action-key", "decision", "cites", "approvals",
    "record", "consistency", "policy-bind", "policy-signed", "policy-packs", "policy-reviewed", "policy-outcome", "policy-handoff",
    "policy-approvals", "policy-record-age", "policy-record-used", "receipt-version", "dry-run", "scope-identifier", "delegation", "grant"])],
  ["/seal", new Set(["session", "scope", "body"])],
]);
const limitCountNames = ["scope-rate", "scope-in-flight", "caller-rate", "caller-in-flight", "callers"];
const dropNames = ["queue-full", "write-failed", "journal-full"];

// refusalJournalName is the journal of a scope key: "refusal-" and the first
// 12 bytes of SHA-256 over the context and the key, each half-byte a letter
// from a (0) to p (15).
export function refusalJournalName(scopeKey: string): string {
  const sum = crypto.createHash("sha256").update(refusalNameContext + scopeKey, "utf8").digest();
  let out = refusalJournalPrefix;
  for (const c of sum.subarray(0, 12)) {
    out += String.fromCharCode(97 + (c >> 4), 97 + (c & 0x0f));
  }
  return out;
}

// isKnownJournalFile is whether this verifier knows a file of journals/ so
// named: the operator journal's two, and a refusal journal, its key, its
// forwarding cursor and a cursor's staging file, by the refusal journal
// name's form (ADR-0059 §1, §8, §9). It reads the journal alone.
function isKnownJournalFile(name: string): boolean {
  if (name === "operator.jsonl" || name === "operator.pending") {
    return true;
  }
  for (const suffix of [".jsonl", ".key", ".forwarded"]) {
    if (name.endsWith(suffix) && isRefusalJournalName(name.slice(0, -suffix.length))) {
      return true;
    }
  }
  return isStagedCursorName(name);
}

// isStagedCursorName is the name a gateway stages a forwarding cursor under
// before it renames it into place, as Go's stagedCursorForm.
function isStagedCursorName(name: string): boolean {
  return /^refusal-[a-p]{24}\.forwarded\.[0-9]{1,10}\.[0-9a-f]{12}\.tmp$/.test(name);
}

function isRefusalJournalName(s: string): boolean {
  return /^refusal-[a-p]{24}$/.test(s);
}

function onlyMembers(v: ObjectValue, names: readonly string[]): boolean {
  return v.members.every((m) => names.includes(m.name));
}

function countsOf(v: Value | undefined, names: readonly string[]): number | null {
  if (v?.type !== "object" || hasDuplicate(v) || !onlyMembers(v, names)) {
    return null;
  }
  for (const m of v.members) {
    if (m.value.type !== "number" || m.value.integer === null || m.value.integer < 1n) {
      return null;
    }
  }
  return v.members.length;
}

function isRefusalCode(s: string | undefined): boolean {
  return s !== undefined && /^[a-z0-9-]{1,64}$/.test(s);
}

// refusalBodyOf is §8's structural check of a refusal journal's body:
// exactly a refusal or a tally, of its form, whose scope gives the journal's
// name; null for any other.
function refusalBodyOf(body: ObjectValue, journal: string): Omit<JournalEntry, "ordinal" | "previous" | "keyPos"> | null {
  const kind = str(member(body, "kind"));
  const scope = str(member(body, "scope"));
  if (hasDuplicate(body) || scope === undefined || !(scope === "unscoped" || isScopeIdentifier(scope)) || refusalJournalName(scope) !== journal) {
    return null;
  }
  const e = { kind: kind ?? "", registryFrom: 0, removalFrom: 0, removal: false, removalBytes: 0, removalDigest: "", sealing: false, seals: 0, sealDigest: "", continuation: "" };
  if (kind === "refusal") {
    if (!onlyMembers(body, ["kind", "scope", "route", "reason", "refusal", "outOfScope", "tool", "descriptorDigest", "status", "answeredAt", "caller", "delegation", "nonce", "request"])) {
      return null;
    }
    const route = str(member(body, "route"));
    const reason = str(member(body, "reason"));
    if (route === undefined || reason === undefined || refusalReasons.get(route)?.has(reason) !== true) {
      return null;
    }
    const refusal = member(body, "refusal");
    if ((refusal !== undefined) !== (reason === "delegation" || reason === "grant") || (refusal !== undefined && !isRefusalCode(str(refusal)))) {
      return null;
    }
    const outOfScope = member(body, "outOfScope");
    if ((outOfScope !== undefined) !== (str(refusal) === "out-of-scope") || (outOfScope !== undefined && (str(outOfScope) ?? "") === "")) {
      return null;
    }
    // a descriptor digest is the resolved tool's, never without it
    const tool = member(body, "tool");
    if (tool !== undefined && (str(tool) ?? "") === "") {
      return null;
    }
    const descriptorDigest = member(body, "descriptorDigest");
    if (descriptorDigest !== undefined && (tool === undefined || !digestForm.test(str(descriptorDigest) ?? ""))) {
      return null;
    }
    const status = member(body, "status");
    if (status?.type !== "number" || status.integer === null || status.integer < 400n || status.integer > 499n) {
      return null;
    }
    const at = str(member(body, "answeredAt"));
    if (at === undefined || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(at) || Number.isNaN(new Date(at).getTime()) || new Date(at).toISOString() !== at) {
      return null;
    }
    const caller = member(body, "caller");
    if (caller?.type !== "object" || hasDuplicate(caller) || caller.members.length !== 3 || !onlyMembers(caller, ["issuer", "subject", "tokenDigest"])) {
      return null;
    }
    const digest = str(member(caller, "tokenDigest"));
    if (!str(member(caller, "issuer")) || !str(member(caller, "subject")) || digest === undefined || !/^sha256:[0-9a-f]{64}$/.test(digest)) {
      return null;
    }
    const delegation = member(body, "delegation");
    if (delegation !== undefined && (delegation.type !== "object" || hasDuplicate(delegation) || delegation.members.length !== 5 ||
      !onlyMembers(delegation, ["id", "host", "actor", "subject", "chain"]) || member(delegation, "chain")?.type !== "array")) {
      return null;
    }
    if (hexOf(member(body, "nonce"), 64) === undefined || !/^sha256:[0-9a-f]{64}$/.test(str(member(body, "request")) ?? "")) {
      return null;
    }
    return e;
  }
  if (kind === "tally") {
    if (!onlyMembers(body, ["kind", "scope", "from", "to", "limit", "dropped", "full"])) {
      return null;
    }
    const from = str(member(body, "from"));
    const to = str(member(body, "to"));
    if (from === undefined || to === undefined || !isEntryInstant(from) || !isEntryInstant(to) || to < from) {
      return null;
    }
    const limits = countsOf(member(body, "limit"), limitCountNames);
    const dropped = countsOf(member(body, "dropped"), dropNames);
    if (limits === null || dropped === null || limits + dropped === 0) {
      return null;
    }
    const full = member(body, "full");
    if (full !== undefined && !(full.type === "boolean" && full.value)) {
      return null;
    }
    return e;
  }
  return null;
}

function journalBodyOf(body: ObjectValue): Omit<JournalEntry, "ordinal" | "previous" | "keyPos"> | null {
  const kind = str(member(body, "kind"));
  const members = kind === undefined ? undefined : operatorBodies.get(kind);
  if (kind === undefined || members === undefined) {
    return null;
  }
  const allowed = new Set(["kind", "registryFrom", "removalFrom", ...members.keys()]);
  for (const [name, required] of members) {
    if (required && member(body, name) === undefined) {
      return null;
    }
  }
  if (!body.members.every((m) => allowed.has(m.name))) {
    return null;
  }
  const registryFrom = countOf(member(body, "registryFrom"));
  const removalFrom = countOf(member(body, "removalFrom"));
  if (registryFrom === null || removalFrom === null) {
    return null;
  }
  const e = { kind, registryFrom, removalFrom, removal: false, removalBytes: 0, removalDigest: "", sealing: false, seals: 0, sealDigest: "", continuation: "", acknowledgedBy: [] as string[], sessions: 0, statement: 0, statementDigest: "" };
  for (const name of members.keys()) {
    const m = member(body, name);
    if (m === undefined) {
      continue;
    }
    let holds = false;
    switch (name) {
      case "by":
      case "scope":
        holds = m.type === "string" && isScopeIdentifier(m.value);
        break;
      case "acknowledgments":
      case "previousJournalDigest":
        holds = hexOf(m, 64) !== undefined;
        break;
      case "removalDigest":
        e.removalDigest = hexOf(m, 64) ?? "";
        holds = e.removalDigest !== "";
        break;
      case "sealDigest":
        e.sealDigest = hexOf(m, 64) ?? "";
        holds = e.sealDigest !== "";
        break;
      case "continuation":
        e.continuation = hexOf(m, 64) ?? "";
        holds = e.continuation !== "";
        break;
      case "acknowledgedBy":
        holds = m.type === "array" && m.items.length >= 1 && m.items.length <= 4 && m.items.every((id) => hexOf(id, 32) !== undefined);
        e.acknowledgedBy = m.type === "array" ? m.items.map((id) => hexOf(id, 32) ?? "") : [];
        break;
      case "sessions": {
        const n = countOf(m);
        holds = n !== null;
        e.sessions = n ?? 0;
        break;
      }
      case "statement": {
        const n = countOf(m);
        holds = n !== null && n >= 1;
        e.statement = n ?? 0;
        break;
      }
      case "statementDigest":
        e.statementDigest = hexOf(m, 64) ?? "";
        holds = e.statementDigest !== "";
        break;
      case "previousJournalBytes":
        holds = countOf(m) !== null;
        break;
      case "removalBytes": {
        const n = countOf(m);
        holds = n !== null;
        e.removalBytes = n ?? 0;
        e.removal = holds;
        break;
      }
      case "seals": {
        const n = countOf(m);
        holds = n !== null;
        e.seals = n ?? 0;
        e.sealing = holds;
        break;
      }
      case "delivered":
        holds = m.type === "boolean";
        break;
      case "refusalJournalBytes": {
        const n = countOf(m);
        holds = n !== null && n > 0;
        break;
      }
      case "refusalJournalDigest":
      case "config":
      case "keyFile":
      case "entry":
      case "answerDigest":
        holds = hexOf(m, 64) !== undefined;
        break;
      case "attempt": {
        const n = countOf(m);
        holds = n !== null && n >= 1 && n <= actionDispatchAttempts;
        break;
      }
      case "holder":
        holds = m.type === "string" && /^instance-[0-9a-f]{32}$/.test(m.value);
        break;
      case "written":
        holds = countOf(m) !== null;
        break;
      case "outcome":
        holds = m.type === "string" && (m.value === "applied" || m.value === "refused");
        break;
      case "added":
      case "removed":
        holds = kind === "identity-keys-reread" || kind === "front-keys-reread" ? rereadKeyIDs(m) : rereadPlatforms(m);
        break;
      case "inFlightChanged":
        holds = rereadInFlightChanged(m);
        break;
      case "repinned":
        holds = repinnedEntries(m);
        break;
      case "overlapSeconds": {
        const n = countOf(m);
        holds = n !== null && n <= maxDescriptorOverlap;
        break;
      }
      case "session":
        holds = m.type === "string" && isSessionID(m.value);
        break;
      case "removedAt":
        holds = m.type === "string" && isRemovalTime(m.value);
        break;
      case "graceSeconds": {
        const n = countOf(m);
        holds = n !== null && n >= 1 && n <= maxRemovedScopeSealGrace;
        break;
      }
      case "reason":
        holds = m.type === "string" && (kind === "identity-keys-reread" ? identityRereadReasons : kind === "front-keys-reread" ? frontKeysRereadReasons : kind === "descriptor-repin" ? repinReasons : rereadReasons).has(m.value);
        break;
    }
    if (!holds) {
      return null;
    }
  }
  // a re-read gives its reason exactly where it was refused (ADR-0064 section 8)
  if (kind === "platform-reread" || kind === "identity-keys-reread" || kind === "front-keys-reread" || kind === "descriptor-repin") {
    const outcome = member(body, "outcome");
    const refused = outcome !== undefined && outcome.type === "string" && outcome.value === "refused";
    if ((member(body, "reason") !== undefined) !== refused) {
      return null;
    }
    // a repin names the platforms it repinned where it was applied, and none
    // where it was refused (ADR-0073 section 8, #702), as gateway verify reads it
    if (kind === "descriptor-repin") {
      const repinned = member(body, "repinned");
      const named = repinned !== undefined && repinned.type === "array" && repinned.items.length > 0;
      if (named === refused) {
        return null;
      }
    }
  }
  // a removed refusal journal is named by both members or by neither
  // (ADR-0059 section 8, amending ADR-0056 section 4), as gateway verify reads it
  if ((member(body, "refusalJournalBytes") === undefined) !== (member(body, "refusalJournalDigest") === undefined)) {
    return null;
  }
  // an abandonment names exactly one state: an answer's digest or an
  // attempt, and a holder and a time written both or neither, only beside an
  // attempt (ADR-0097 section 9), as gateway verify reads it
  if (kind === "abandon-action-key") {
    const byDigest = member(body, "answerDigest") !== undefined;
    const byAttempt = member(body, "attempt") !== undefined;
    const withHolder = member(body, "holder") !== undefined;
    if (byDigest === byAttempt || withHolder !== (member(body, "written") !== undefined) || (withHolder && !byAttempt)) {
      return null;
    }
  }
  return e;
}

// journalEntryOf is a complete line of a journal as an entry that loads
// (ADR-0056 §6, journal-entry-forged); null for one that does not.
function journalEntryOf(line: Buffer, journal: string, keys: readonly ReachedKey[]): JournalEntry | null {
  if (line.length > journalLineBound) {
    return null;
  }
  const v = parseOr(line, () => null);
  if (v === null || v.type !== "object" || hasDuplicate(v)) {
    return null;
  }
  const canon = canonical(v);
  if (canon === null || !Buffer.from(canon).equals(line) || !v.members.every((m) => journalEnvelope.includes(m.name))) {
    return null;
  }
  if (str(member(v, "journal")) !== journal || str(member(v, "journalVersion")) !== "1") {
    return null;
  }
  const ordinal = countOf(member(v, "ordinal"));
  const hasPrevious = member(v, "previous") !== undefined;
  const previous = hexOf(member(v, "previous"), 64);
  const at = str(member(v, "at"));
  const keyId = hexOf(member(v, "keyId"), 32);
  const signature = hexOf(member(v, "signature"), 128);
  const body = member(v, "body");
  if (ordinal === null || (hasPrevious && previous === undefined) || at === undefined || !isEntryInstant(at) || keyId === undefined || signature === undefined || body?.type !== "object") {
    return null;
  }
  // a body of the journal's own kinds alone: an operator body in a refusal
  // journal, or a refusal body in operator, does not load (ADR-0059 §8)
  const e = isRefusalJournalName(journal) ? refusalBodyOf(body, journal) : journalBodyOf(body);
  if (e === null) {
    return null;
  }
  const keyPos = keys.findIndex((k) => k.keyId === keyId);
  const alg = recordAlg(v, "alg");
  if (keyPos < 0 || alg === null || keys[keyPos]!.alg !== alg) {
    return null;
  }
  const payload: ObjectValue = { type: "object", members: v.members.filter((m) => m.name !== "signature") };
  if (!signed(keys[keyPos]!, alg, journalPrefix, payload, signature)) {
    return null;
  }
  return { ...e, ordinal, previous, keyPos };
}

const scopeRemovalPrefix = "judgment-pack-gateway/scope-removal/1:";
const scopeRemovalMembers = ["keyId", "kind", "openSessions", "payloads", "receipts", "removedAt", "removedBy", "scope", "sealedSessions", "signature"];

// scopeRemovalLoads is whether a line of the removal file is a scope-removal
// record that loads (§1.3a): read by no step of §4 but this one's torn tail.
function scopeRemovalLoads(v: Value | null, keys: readonly ReachedKey[]): boolean {
  if (v === null || v.type !== "object" || hasDuplicate(v)) {
    return false;
  }
  const names = member(v, "alg") !== undefined ? [...scopeRemovalMembers, "alg"] : scopeRemovalMembers;
  const alg = recordAlg(v, "alg");
  if (alg === null || !v.members.every((m) => names.includes(m.name))) {
    return false;
  }
  const scope = str(member(v, "scope"));
  const removedAt = str(member(v, "removedAt"));
  const removedBy = str(member(v, "removedBy"));
  const keyId = hexOf(member(v, "keyId"), 32);
  const signature = hexOf(member(v, "signature"), 128);
  if (
    str(member(v, "kind")) !== "scope-removal" ||
    scope === undefined || !isScopeIdentifier(scope) ||
    ["sealedSessions", "openSessions", "receipts", "payloads"].some((n) => countOf(member(v, n)) === null) ||
    removedAt === undefined || !isRemovalTime(removedAt) ||
    removedBy === undefined || !isScopeIdentifier(removedBy) ||
    keyId === undefined || signature === undefined
  ) {
    return false;
  }
  const keyPos = keys.findIndex((k) => k.keyId === keyId);
  if (keyPos < 0 || keys[keyPos]!.alg !== alg) {
    return false;
  }
  const payload: ObjectValue = { type: "object", members: v.members.filter((m) => m.name !== "signature") };
  return signed(keys[keyPos]!, alg, scopeRemovalPrefix, payload, signature);
}

// pieceLoads is whether a torn piece of the removal file, read as a line,
// loads as a removal record of any kind (ADR-0056, Amendment B).
function pieceLoads(piece: Buffer, keys: readonly ReachedKey[]): boolean {
  if (piece.length === 0 || piece.length > removalLineBound) {
    return false;
  }
  const v = parseOr(piece, () => null);
  if (v === null || v.type !== "object") {
    return false;
  }
  switch (str(member(v, "kind"))) {
    case "artifact-removal":
      return removalOf(v, keys) !== null;
    case "session-removal":
      return sessionRemovalOf(v, keys) !== null;
    case "scope-removal":
      return scopeRemovalLoads(v, keys);
  }
  return false;
}

function splitLines(data: Buffer): { lines: Buffer[]; torn: number } {
  const lines: Buffer[] = [];
  let at = 0;
  for (let i = data.indexOf(0x0a, at); i >= 0; i = data.indexOf(0x0a, at)) {
    lines.push(data.subarray(at, i));
    at = i + 1;
  }
  return { lines, torn: data.length - at };
}

// commandSealsOf is each registry line §1.1's parser reads as one JSON
// object of kind seal-after-interruption and sealedVia command, whether or
// not it loads: where it starts, and its bytes with its 0x0A.
function commandSealsOf(registry: Buffer): { readonly at: number; readonly line: Buffer }[] {
  const out: { at: number; line: Buffer }[] = [];
  let at = 0;
  for (let i = registry.indexOf(0x0a, at); i >= 0; i = registry.indexOf(0x0a, at)) {
    const v = parseOr(registry.subarray(at, i), () => null);
    if (v !== null && v.type === "object" && !hasDuplicate(v) && str(member(v, "kind")) === "seal-after-interruption" && str(member(v, "sealedVia")) === "command") {
      out.push({ at, line: registry.subarray(at, i + 1) });
    }
    at = i + 1;
  }
  return out;
}

function journalFinding(status: string, journal: string, ordinal: number): Finding {
  return [["status", status], ["journal", journal], ["ordinal", BigInt(ordinal)]];
}

// --- §3i: records under a removal key ---------------------------------------

// registryLineStarts is where each of the registry's lines begins, as the
// walk counts them, and the registry's length last.
function registryLineStarts(registry: Buffer): number[] {
  const starts = [0];
  for (let i = registry.indexOf(0x0a); i >= 0; i = registry.indexOf(0x0a, i + 1)) {
    starts.push(i + 1);
  }
  if (starts[starts.length - 1] !== registry.length) {
    starts.push(registry.length);
  }
  return starts;
}

// lineEnd is where line place ends, its 0x0A within: the next line's start.
function lineEnd(starts: readonly number[], place: number): number {
  return place + 1 < starts.length ? starts[place + 1]! : starts[starts.length - 1]!;
}

// lineStart is where line place begins, the registry's end past its last.
function lineStart(starts: readonly number[], place: number): number {
  return place < starts.length ? starts[place]! : starts[starts.length - 1]!;
}

// What step 9 holds of the operator journal for step 4: its entries, and
// how many of them, from the first, it held to every rule without a finding.
type OperatorJudgment = { readonly entries: readonly JournalEntry[]; readonly checked: number };

// KeyedReading is what step 4 reads records under a removal key by: the
// statements and their force, the operator journal's entries where the
// store holds the journal (undefined where it holds none), and the
// registry's line places.
class KeyedReading {
  private readonly starts: readonly number[];
  private readonly lines: RemovalKeyLines;
  private readonly records: ReadonlyMap<string, readonly KeyedRecord[]>;
  private readonly journal: OperatorJudgment | undefined;

  constructor(lines: RemovalKeyLines, registry: Buffer, records: ReadonlyMap<string, readonly KeyedRecord[]>, journal: OperatorJudgment | undefined) {
    this.lines = lines;
    this.records = records;
    this.journal = journal;
    this.starts = registryLineStarts(registry);
  }

  names(sessionId: string): boolean {
    return (this.records.get(sessionId)?.length ?? 0) > 0;
  }

  // judgeSession holds every record under a removal key naming the session:
  // null where each holds, otherwise the first failing one's finding, in the
  // removal file's order.
  judgeSession(sessionId: string, s: Seal): RemovalStatus | null {
    for (const rec of this.records.get(sessionId) ?? []) {
      const status = this.judge(rec, s);
      if (status !== null) {
        return status;
      }
    }
    return null;
  }

  // judge holds one record: with the operator journal, under the statement
  // the chain places its run in; without it, under any loaded statement
  // naming its key for which the rest holds, the first such statement's
  // finding where none does.
  judge(rec: KeyedRecord, s: Seal): RemovalStatus | null {
    if (this.journal !== undefined) {
      const run = this.runOf(rec);
      if (run === null || lineEnd(this.starts, s.line ?? 0) > run.registryFrom) {
        return "sealed-session-missing";
      }
      return this.judgeUnder(rec, s, run.under!);
    }
    let first: RemovalStatus | null = null;
    for (const st of this.lines.statements) {
      if (st.keyId !== rec.keyId) {
        continue;
      }
      const status = this.judgeUnder(rec, s, st);
      if (status === null) {
        return null;
      }
      first ??= status;
    }
    return first ?? "sealed-session-missing";
  }

  // runOf is the retain entry under the record's key whose removal range
  // holds it, among those step 9 reached without a finding.
  private runOf(rec: KeyedRecord): JournalEntry | null {
    const j = this.journal!;
    for (const [i, e] of j.entries.entries()) {
      if (i >= j.checked || e.under === undefined || !e.removal) {
        continue;
      }
      if (e.underKeyId === rec.keyId && e.removalFrom <= rec.from && rec.end <= e.removalFrom + e.removalBytes) {
        return e;
      }
    }
    return null;
  }

  // judgeUnder holds the record to the statement: its form, the seal it
  // names, the statement's reach, the scope the seal names, and what it
  // carries.
  private judgeUnder(rec: KeyedRecord, s: Seal, st: RemovalStatement): RemovalStatus | null {
    const missing = "sealed-session-missing";
    const r = keyedRecordForm(rec.v, isRemovalTime);
    if (r === null || r.keyId !== st.keyId || r.sealSignature !== s.signature || r.finalCount !== s.finalCount) {
      return missing;
    }
    // reach: the seal under the statement's signer or a key before it, its
    // line before the end of the statement's force
    if (s.keyPos > st.signerPos || (s.line ?? 0) >= this.lines.forceEnd(st)) {
      return missing;
    }
    // the scope: a seal naming none excuses no record under a removal key
    if (s.scopeDigest === undefined || !namesScope(s, r.sessionId, r.scope, r.scopeSalt)) {
      return missing;
    }
    const carried = judgeCarried({ sessionId: s.sessionId, signature: s.signature, finalCount: s.finalCount, sealedAt: s.sealedAt ?? "" }, r.ack, r.permit, statementKeys(st), st.window, "the statement's acknowledgedBy");
    return carried === null ? null : carried.status;
  }

  // scopeOf is the scope a record under a removal key names the sealed
  // session of, where its scope digests to the seal's: what a verdict by
  // scope attributes an absent session by.
  scopeOf(sessionId: string, s: Seal): string | undefined {
    for (const rec of this.records.get(sessionId) ?? []) {
      const r = keyedRecordForm(rec.v, isRemovalTime);
      if (r !== null && s.scopeDigest !== undefined && namesScope(s, sessionId, r.scope, r.scopeSalt)) {
        return r.scope;
      }
    }
    return undefined;
  }
}

// entryUnderRemovalKey loads an entry signed by a stated removal key (§3i,
// §3f): a retain entry, within the force of the statement the chain stands
// in, which names its key: its registryFrom past that statement's line and
// at or before the end of its force. It takes the place of the key that
// stated it. Anything else is no entry.
function entryUnderRemovalKey(line: Buffer, journal: string, stated: readonly ReachedKey[], force: RemovalStatement | null, statements: RemovalKeyLines, starts: readonly number[]): JournalEntry | null {
  const e = journalEntryOf(line, journal, stated);
  if (e === null || force === null || e.kind !== "retain" || stated[e.keyPos]!.keyId !== force.keyId) {
    return null;
  }
  if (e.registryFrom < lineEnd(starts, force.line) || e.registryFrom > lineStart(starts, statements.forceEnd(force))) {
    return null;
  }
  return { ...e, keyPos: force.signerPos, under: force, underKeyId: force.keyId };
}

// namesStatementLine is whether a removal-key entry names a line of kind
// removal-key: where its registryFrom is, the line's SHA-256 without its
// 0x0A its statementDigest, and its statement member the entry's.
function namesStatementLine(e: JournalEntry, statements: RemovalKeyLines, registry: Buffer, starts: readonly number[]): boolean {
  for (const [k, place] of statements.places.entries()) {
    if (lineStart(starts, place) !== e.registryFrom) {
      continue;
    }
    let text = registry.subarray(e.registryFrom, lineEnd(starts, place));
    if (text.length > 0 && text[text.length - 1] === 0x0a) {
      text = text.subarray(0, text.length - 1);
    }
    const n = member(statements.objects[k]!, "statement");
    return sha256Hex(text) === e.statementDigest && n?.type === "number" && n.integral && n.integer !== null && n.integer === BigInt(e.statement ?? 0);
  }
  return false;
}

// judgeOperatorJournal is §4 step 9 for the operator journal: at most one
// finding, the first of journal-entry-forged, journal-order,
// journal-entry-mismatch and journal-entry-missing. With the registry's
// statements of a removal key (§3i): an entry under a removal key is a
// retain entry within its key's force, at the place of the key that stated
// it; each removal-key entry names its line; and every line of kind
// removal-key is named.
function judgeOperatorJournal(data: Buffer, pending: boolean, keys: readonly ReachedKey[], registry: Buffer, removal: Buffer, continued: boolean, statements: RemovalKeyLines) {
  const name = "operator";
  const entries: JournalEntry[] = [];
  const { lines } = splitLines(data);
  const starts = registryLineStarts(registry);
  const stated: ReachedKey[] = [];
  for (const st of statements.statements) {
    if (st.key !== null && !stated.some((k) => k.keyId === st.keyId)) {
      stated.push(st.key);
    }
  }
  // force is the statement the chain stands in: the one the last
  // removal-key entry names by its place, null for none, for a withdrawal
  // or for a line that did not load
  let force: RemovalStatement | null = null;
  for (const [i, line] of lines.entries()) {
    let e = journalEntryOf(line, name, keys);
    if (e !== null && e.kind === removalKeyKind) {
      const from = e.registryFrom;
      force = statements.statements.find((st) => lineStart(starts, st.line) === from) ?? null;
    }
    if (e === null && stated.length > 0) {
      e = entryUnderRemovalKey(line, name, stated, force, statements, starts);
    }
    if (e === null) {
      return { entries, finding: journalFinding("journal-entry-forged", name, i), tornAt: 0, torn: 0, checked: 0 };
    }
    entries.push(e);
  }
  for (const [i, e] of entries.entries()) {
    if (e.ordinal !== i || (i === 0 && e.previous !== undefined) || (i > 0 && (e.previous === undefined || e.previous !== sha256Hex(lines[i - 1]!))) || (i > 0 && e.keyPos < entries[i - 1]!.keyPos)) {
      return { entries, finding: journalFinding("journal-order", name, i), tornAt: 0, torn: 0, checked: 0 };
    }
  }
  const checked = entries.length;
  const seals = commandSealsOf(registry);
  let gap = false;
  let tornAt = 0;
  let torn = 0;
  let unnamed = 0;
  if (entries.length > 0) {
    const first = entries[0]!;
    let cursor = first.removalFrom;
    let taken = 0;
    let registryAt = 0;
    while (taken < seals.length && seals[taken]!.at < first.registryFrom) {
      taken++;
    }
    for (const [i, e] of entries.entries()) {
      let mismatch = e.removalFrom < cursor || e.removalFrom > removal.length || e.registryFrom > registry.length || e.registryFrom < registryAt;
      registryAt = e.registryFrom;
      if (!mismatch && e.removal) {
        const end = e.removalFrom + e.removalBytes;
        if (end > removal.length || sha256Hex(removal.subarray(e.removalFrom, end)) !== e.removalDigest) {
          mismatch = true;
        } else {
          gap ||= e.removalFrom > cursor;
          cursor = end;
        }
      } else if (!mismatch && e.sealing) {
        if (seals.length - taken < e.seals || sha256Hex(Buffer.concat(seals.slice(taken, taken + e.seals).map((s) => s.line))) !== e.sealDigest) {
          mismatch = true;
        } else {
          taken += e.seals;
        }
      } else if (!mismatch && e.kind === "store-continued") {
        const nl = registry.indexOf(0x0a);
        const firstLine = nl < 0 ? registry : registry.subarray(0, nl);
        mismatch = i !== 0 || !continued || sha256Hex(firstLine) !== e.continuation;
      } else if (!mismatch && e.kind === removalKeyKind) {
        mismatch = !namesStatementLine(e, statements, registry, starts);
      }
      // a retain entry under a removal key, held to its run: the
      // statement's acknowledging keys in their order, records of its key
      // alone, and at least as many sessions as records
      if (!mismatch && e.under !== undefined) {
        const ids = e.under.ackKeys.map((k) => k.keyId);
        const listed = e.acknowledgedBy ?? [];
        mismatch = listed.length !== ids.length || listed.some((id, k) => id !== ids[k]) || !rangeOfKeyedRecords(removal.subarray(e.removalFrom, e.removalFrom + e.removalBytes), e.under.key!, e.sessions ?? 0);
      }
      if (mismatch) {
        return { entries, finding: journalFinding("journal-entry-mismatch", name, i), tornAt: 0, torn: 0, checked: i };
      }
    }
    // every line of kind removal-key, loaded or not, is named by a
    // removal-key entry
    const named = new Set(entries.filter((e) => e.kind === removalKeyKind).map((e) => e.registryFrom));
    for (const place of statements.places) {
      gap ||= !named.has(lineStart(starts, place));
    }
    // the one uncovered piece that is no finding (Amendment B)
    const start = removal.lastIndexOf(0x0a) + 1;
    const piece = removal.subarray(start);
    if (!gap && !pending && piece.length > 0 && cursor === start && !pieceLoads(piece, keys)) {
      tornAt = start;
      torn = piece.length;
    } else {
      gap ||= cursor < removal.length;
    }
    unnamed = seals.length - taken;
  }
  if (pending || gap || unnamed > 0) {
    return { entries, finding: journalFinding("journal-entry-missing", name, entries.length), tornAt: 0, torn: 0, checked };
  }
  return { entries, finding: undefined, tornAt, torn, checked };
}

// readUnder is the bytes of a regular file under root, following no link,
// and whether one is there: "other" for something there that is not one.
function readUnder(root: string, ...names: string[]): Buffer | "absent" | "other" {
  let at = root;
  for (const [i, name] of names.entries()) {
    at = path.join(at, name);
    let info: fs.Stats;
    try {
      info = fs.lstatSync(at);
    } catch {
      return "absent";
    }
    if (i < names.length - 1 ? !info.isDirectory() : !info.isFile()) {
      return i < names.length - 1 ? "absent" : "other";
    }
  }
  return fs.readFileSync(at);
}

// judgeJournals is §4 step 9 on a store's root, and --require-journal: the
// findings and observations it adds to the verdict. A verdict by scope
// names its scope's refusal journal as only, and reads no other, as it
// reports no other.
function judgeJournals(
  root: string,
  registryPath: string,
  keys: readonly ReachedKey[],
  continued: boolean,
  required: readonly string[],
  statements: RemovalKeyLines,
  scopeExport: boolean,
  scope: string | undefined,
  only?: string,
): { findings: Finding[]; observations: Finding[]; operator: OperatorJudgment | undefined; operatorHeld: boolean; registry: Buffer; removal: Buffer } {
  const findings: Finding[] = [];
  const observations: Finding[] = [];
  // any file of journals/ but the operator journal's two, and a refusal
  // journal and its key (ADR-0059 §8), is journal-unknown, by its name, in
  // name order: a journal this verifier cannot judge is never passed over as
  // though it held
  const dir = path.join(root, "journals");
  let entries: fs.Dirent[] = [];
  try {
    if (fs.lstatSync(dir).isDirectory()) {
      entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => Buffer.compare(Buffer.from(a.name), Buffer.from(b.name)));
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT" && (err as NodeJS.ErrnoException).code !== "ENOTDIR") {
      throw err;
    }
  }
  // a known name that is not a regular file (a link, a directory, a pipe)
  // is not read either, and is named with the rest rather than read as no
  // journal
  // the operator journal's projection is read where journals/ holds no
  // operator journal (ADR-0096 §5); beside one it is a file of no journal
  const projectable = projectionReadable(dir);
  for (const e of entries) {
    if (e.name === projectionFile && projectable) {
      continue;
    }
    if (!isKnownJournalFile(e.name) || !e.isFile()) {
      findings.push([["status", "journal-unknown"], ["file", e.name]]);
    }
  }
  const read = readUnder(root, "journals", "operator.jsonl");
  const data = typeof read === "string" ? Buffer.alloc(0) : read;
  const pending = readUnder(root, "journals", "operator.pending") !== "absent";
  const removalRead = readUnder(root, "artifact-removals.jsonl");
  const removal = typeof removalRead === "string" ? Buffer.alloc(0) : removalRead;
  let registry: Buffer;
  try {
    registry = fs.readFileSync(registryPath);
  } catch {
    registry = Buffer.alloc(0);
  }
  const evidence = removal.includes(0x0a) || commandSealsOf(registry).length > 0;
  const held = new Set<string>();
  let operator: OperatorJudgment | undefined;
  if (splitLines(data).lines.length > 0 || pending) {
    held.add("operator");
    const j = judgeOperatorJournal(data, pending, keys, registry, removal, continued, statements);
    operator = j;
    if (j.finding !== undefined) {
      findings.push(j.finding);
    } else {
      const first = j.entries[0]!;
      observations.push([["observation", "journal-from"], ["journal", "operator"], ["registryFrom", BigInt(first.registryFrom)], ["removalFrom", BigInt(first.removalFrom)]]);
      if (j.torn > 0) {
        observations.push([["observation", "journal-torn-tail"], ["journal", "operator"], ["removalFrom", BigInt(j.tornAt)], ["bytes", BigInt(j.torn)]]);
      }
    }
  }
  // the projection, judged against the export alone (ADR-0096 §5)
  let projected = false;
  if (!held.has("operator") && projectable) {
    const got = readUnder(root, "journals", projectionFile);
    if (typeof got === "string") {
      throw new NoVerdict(`journals/${projectionFile} cannot be read`);
    }
    projected = true;
    const p = judgeProjection(got, registry, removal, keys, scope);
    if ("status" in p) {
      findings.push([["status", p.status], ["journal", "operator"]]);
    } else {
      observations.push([["observation", "journal-projected"], ["journal", "operator"], ["scope", p.scope], ["registryFrom", BigInt(p.registryFrom)], ["removalFrom", BigInt(p.removalFrom)]]);
    }
  }
  // each refusal journal, judged alone: it binds nothing in the store
  // (ADR-0059 §8)
  let listed: string[] = [];
  try {
    listed = fs.readdirSync(path.join(root, "journals"));
  } catch {
    listed = [];
  }
  const refusalNames = listed.filter((f) => f.endsWith(".jsonl") && isRefusalJournalName(f.slice(0, -6))).map((f) => f.slice(0, -6)).sort();
  for (const name of refusalNames) {
    if (only !== undefined && name !== only) {
      continue;
    }
    const got = readUnder(root, "journals", name + ".jsonl");
    if (typeof got === "string" || got.length === 0) {
      continue;
    }
    held.add(name);
    const { lines, torn } = splitLines(got);
    const j = judgeRefusalJournal(lines, name, keys);
    if (j !== undefined) {
      findings.push(j);
      continue;
    }
    if (lines.length > 0) {
      observations.push([["observation", "journal-from"], ["journal", name], ["entries", BigInt(lines.length)]]);
    }
    if (torn > 0) {
      observations.push([["observation", "journal-torn-tail"], ["journal", name], ["bytes", BigInt(torn)]]);
    }
  }
  // a statement of a removal key that loaded asks for the journal that
  // orders it against every run (§3i), but in a store read as an export by
  // scope, which holds none (§5a)
  const operatorHeld = held.has("operator");
  if (!operatorHeld && statements.statements.length > 0 && !scopeExport) {
    held.add("operator");
    findings.push([["status", "journal-missing"], ["journal", "operator"]]);
  }
  // read as an export by scope, the projection meets a requirement of the
  // operator journal (ADR-0096 §5)
  for (const name of required) {
    if (!held.has(name) && !(name === "operator" && projected && scopeExport) && (evidence || isRefusalJournalName(name))) {
      findings.push([["status", "journal-missing"], ["journal", name]]);
    }
  }
  return { findings, observations, operator, operatorHeld, registry, removal };
}

// --- the operator journal's projection (SPEC.md §3f; ADR-0096) -------------

const projectionFile = "operator.projection.jsonl";
const projectionPrefix = "judgment-pack-gateway/journal-projection/1:";
// the kinds whose body can name a scope by its top-level scope member: an
// entry of one is the scope's own where it names the scope
const projectedKinds: ReadonlySet<string> = new Set(["retain", "remove-scope", "removed-scope-seal", "abandon-action-key", "release-scope"]);
const projectionItemMembers = ["alg", "at", "body", "entry", "keyId"];
const projectionMembers = ["projection", "projectionVersion", "scope", "salt", "head", "items", "journalFrom", "registry", "removals", "at", "keyId", "alg", "signature"];

type ProjectionJudgment = { readonly status: string } | { readonly scope: string; readonly registryFrom: number; readonly removalFrom: number };

interface ProjectedItem {
  readonly hidden: boolean;
  readonly entry?: Omit<JournalEntry, "ordinal" | "previous" | "keyPos">;
  readonly scope?: string;
}

// projectionReadable is whether journals/ holds the projection as a regular
// file and neither of the operator journal's files. Any of the three that
// cannot be looked at for a reason other than its absence is no verdict,
// naming which it is, as the reference gives.
function projectionReadable(dir: string): boolean {
  try {
    if (!fs.lstatSync(dir).isDirectory()) {
      return false;
    }
  } catch {
    return false;
  }
  const look = (name: string, role: string): fs.Stats | undefined => {
    try {
      return fs.lstatSync(path.join(dir, name));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return undefined;
      }
      throw new NoVerdict(`journal: ${role} cannot be looked at: ${(err as Error).message}`);
    }
  };
  if (look(projectionFile, "the operator journal's projection")?.isFile() !== true) {
    return false;
  }
  for (const [name, role] of [
    ["operator.jsonl", "the operator journal"],
    ["operator.pending", "the operator journal's staged entry"],
  ] as const) {
    if (look(name, role) !== undefined) {
      return false;
    }
  }
  return true;
}

// canonicalObject is a line read as one canonical JSON object within the
// journal's bound, or null.
function canonicalObject(line: Buffer): ObjectValue | null {
  if (line.length > journalLineBound) {
    return null;
  }
  const v = parseOr(line, () => null);
  if (v === null || v.type !== "object" || hasDuplicate(v)) {
    return null;
  }
  const canon = canonical(v);
  return canon !== null && Buffer.from(canon).equals(line) ? v : null;
}

// projectionItemOf is an item line as it loads: a hidden item, or an own
// item of a projected kind whose body loads as an operator entry's.
function projectionItemOf(line: Buffer): ProjectedItem | null {
  const v = canonicalObject(line);
  if (v === null) {
    return null;
  }
  if (member(v, "hidden") !== undefined) {
    return onlyMembers(v, ["hidden"]) && hexOf(member(v, "hidden"), 64) !== undefined ? { hidden: true } : null;
  }
  const at = str(member(v, "at"));
  const body = member(v, "body");
  if (!onlyMembers(v, projectionItemMembers) || at === undefined || !isEntryInstant(at) || hexOf(member(v, "entry"), 64) === undefined ||
    hexOf(member(v, "keyId"), 32) === undefined || recordAlg(v, "alg") === null || body?.type !== "object") {
    return null;
  }
  const e = journalBodyOf(body);
  if (e === null || !projectedKinds.has(e.kind)) {
    return null;
  }
  return { hidden: false, entry: e, scope: str(member(body, "scope")) };
}

interface ProjectionStatement {
  readonly v: ObjectValue;
  readonly scope: string;
  readonly items: string;
  readonly keyId: string;
  readonly signature: string;
  readonly registryFrom: number;
  readonly removalFrom: number;
  readonly files: readonly (readonly [number, string])[];
}

// projectionStatementOf is the statement line as it loads: exactly its
// members, each of its form.
function projectionStatementOf(line: Buffer): ProjectionStatement | null {
  const v = canonicalObject(line);
  if (v === null || !onlyMembers(v, projectionMembers) || str(member(v, "projection")) !== "operator" || str(member(v, "projectionVersion")) !== "1") {
    return null;
  }
  const scope = str(member(v, "scope"));
  const at = str(member(v, "at"));
  const items = hexOf(member(v, "items"), 64);
  const keyId = hexOf(member(v, "keyId"), 32);
  const signature = hexOf(member(v, "signature"), 128);
  const from = member(v, "journalFrom");
  if (scope === undefined || !isScopeIdentifier(scope) || hexOf(member(v, "salt"), 64) === undefined || hexOf(member(v, "head"), 64) === undefined ||
    items === undefined || at === undefined || !isEntryInstant(at) || keyId === undefined || signature === undefined ||
    from?.type !== "object" || !onlyMembers(from, ["registryFrom", "removalFrom"])) {
    return null;
  }
  const registryFrom = countOf(member(from, "registryFrom"));
  const removalFrom = countOf(member(from, "removalFrom"));
  if (registryFrom === null || removalFrom === null) {
    return null;
  }
  const files: (readonly [number, string])[] = [];
  for (const name of ["registry", "removals"]) {
    const o = member(v, name);
    if (o?.type !== "object" || !onlyMembers(o, ["bytes", "digest"])) {
      return null;
    }
    const n = countOf(member(o, "bytes"));
    const digest = hexOf(member(o, "digest"), 64);
    if (n === null || digest === undefined) {
      return null;
    }
    files.push([n, digest]);
  }
  return { v, scope, items, keyId, signature, registryFrom, removalFrom, files };
}

// removalLineObjects is each complete line of the removal file that reads
// as a JSON object: where it begins and ends, its kind and its scope.
function removalLineObjects(removal: Buffer): { from: number; to: number; kind: string | undefined; scope: string | undefined }[] {
  const out: { from: number; to: number; kind: string | undefined; scope: string | undefined }[] = [];
  let at = 0;
  for (;;) {
    const i = removal.indexOf(0x0a, at);
    if (i < 0) {
      return out;
    }
    const v = parseOr(removal.subarray(at, i), () => null);
    if (v !== null && v.type === "object") {
      out.push({ from: at, to: i + 1, kind: str(member(v, "kind")), scope: str(member(v, "scope")) });
    }
    at = i + 1;
  }
}

// judgeProjection is ADR-0096 §5's four checks, in order, against the
// export alone: the first that fails is the finding.
function judgeProjection(data: Buffer, registry: Buffer, removal: Buffer, keys: readonly ReachedKey[], scope: string | undefined): ProjectionJudgment {
  const forged = { status: "journal-projection-forged" };
  // 1. its form and signature
  const { lines, torn } = splitLines(data);
  if (torn !== 0 || lines.length < 2) {
    return forged;
  }
  const items: ProjectedItem[] = [];
  const itemBytes: Buffer[] = [];
  for (const line of lines.slice(0, -1)) {
    const item = projectionItemOf(line);
    if (item === null || (item.hidden && items.length > 0 && items[items.length - 1]!.hidden)) {
      return forged;
    }
    items.push(item);
    itemBytes.push(line, Buffer.from("\n"));
  }
  const st = projectionStatementOf(lines[lines.length - 1]!);
  if (st === null || st.items !== sha256Hex(Buffer.concat(itemBytes))) {
    return forged;
  }
  const keyPos = keys.findIndex((k) => k.keyId === st.keyId);
  const alg = recordAlg(st.v, "alg");
  if (keyPos < 0 || alg === null || keys[keyPos]!.alg !== alg) {
    return forged;
  }
  const payload: ObjectValue = { type: "object", members: st.v.members.filter((m) => m.name !== "signature") };
  if (!signed(keys[keyPos]!, alg, projectionPrefix, payload, st.signature)) {
    return forged;
  }
  // 2. the scope
  const outOfScope = { status: "journal-projection-scope" };
  if (scope !== undefined && st.scope !== scope) {
    return outOfScope;
  }
  if (items.some((item) => !item.hidden && item.scope !== st.scope)) {
    return outOfScope;
  }
  const records = removalLineObjects(removal);
  if (records.some((r) => r.kind === "scope-removal" && r.scope !== st.scope)) {
    return outOfScope;
  }
  // 3. this export, at the key in force
  const [[registryBytes, registryDigest], [removalBytes, removalDigest]] = st.files as [readonly [number, string], readonly [number, string]];
  if (registryBytes !== registry.length || registryDigest !== sha256Hex(registry) || removalBytes !== removal.length || removalDigest !== sha256Hex(removal) || keyPos !== keys.length - 1) {
    return { status: "journal-projection-stale" };
  }
  // 4. what it says holds
  const mismatch = { status: "journal-projection-mismatch" };
  if (st.registryFrom > registry.length || st.removalFrom > removal.length) {
    return mismatch;
  }
  let registryAt = st.registryFrom;
  let cursor = st.removalFrom;
  const held: [number, number][] = [];
  for (const item of items) {
    const e = item.entry;
    if (e === undefined) {
      continue;
    }
    if (e.registryFrom > registry.length || e.registryFrom < registryAt || e.removalFrom > removal.length || e.removalFrom < cursor) {
      return mismatch;
    }
    registryAt = e.registryFrom;
    if (e.removal) {
      const end = e.removalFrom + e.removalBytes;
      if (end > removal.length || sha256Hex(removal.subarray(e.removalFrom, end)) !== e.removalDigest) {
        return mismatch;
      }
      cursor = end;
      if (e.kind === "remove-scope") {
        held.push([e.removalFrom, end]);
      }
    }
  }
  for (const r of records) {
    if (r.kind === "scope-removal" && r.from >= st.removalFrom && !held.some(([from, to]) => r.from >= from && r.to <= to)) {
      return mismatch;
    }
  }
  return { scope: st.scope, registryFrom: st.registryFrom, removalFrom: st.removalFrom };
}

// judgeRefusalJournal is §4 step 9 on one refusal journal: at most one
// finding, journal-entry-forged or journal-order.
function judgeRefusalJournal(lines: readonly Buffer[], name: string, keys: readonly ReachedKey[]): Finding | undefined {
  const entries: JournalEntry[] = [];
  for (const [i, line] of lines.entries()) {
    const e = journalEntryOf(line, name, keys);
    if (e === null) {
      return journalFinding("journal-entry-forged", name, i);
    }
    entries.push(e);
  }
  for (const [i, e] of entries.entries()) {
    if (e.ordinal !== i || (i === 0 && e.previous !== undefined) || (i > 0 && (e.previous === undefined || e.previous !== sha256Hex(lines[i - 1]!) || e.keyPos < entries[i - 1]!.keyPos))) {
      return journalFinding("journal-order", name, i);
    }
  }
  return undefined;
}

// The key history's consumer check (SPEC.md §3e, both versions; ADR-0055),
// beside the store verifier.
export { checkKeyHistory } from "./key-history.ts";
export type { KeyHistoryAnswer, KeyHistoryClass, KeyHistoryEntry, KeyHistoryPin } from "./key-history.ts";
