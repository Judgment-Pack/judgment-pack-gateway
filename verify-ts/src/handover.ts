// The hand-over record and the take-up line (SPEC.md §3h; ADR-0084,
// decision 2): a holder that stops cleanly releases a session at the count
// its memory kept by a signed registry line, and the instance that takes it
// up names that line by digest in a signed line of its own. Each is read as
// its own kind and never as a seal; each loads under the key current at its
// line, over a prefix of its own. A verdict holds each session's lines to
// the store and to their order. From engine version 69 (ADR-0088) a third
// kind, the take-up line of a session left open, states the count and head
// of a chain an instance verified whole from the store where no record was
// written: a take-up line that names no record.

import * as crypto from "node:crypto";

import { recordAlg, verifyByAlg } from "./alg.ts";
import type { Alg } from "./alg.ts";
import { canonical } from "./canon.ts";
import { hasDuplicate, member } from "./json.ts";
import type { ObjectValue, Value } from "./json.ts";
import type { ReachedKey } from "./rotation.ts";

const handoverKind = "session-handover";
const takeupKind = "session-takeup";
const takeupLeftOpenKind = "session-takeup-left-open";
const handoverPrefix = "judgment-pack-gateway/session-handover/1:";
const takeupPrefix = "judgment-pack-gateway/session-takeup/1:";
const takeupLeftOpenPrefix = "judgment-pack-gateway/session-takeup-left-open/1:";
const handoverMembers = ["count", "handoverVersion", "headSignature", "holderDigest", "keyId", "kind", "releasedAt", "sessionId", "signature"];
const takeupMembers = ["count", "handoverDigest", "headSignature", "holderDigest", "keyId", "kind", "sessionId", "signature", "takenUpAt", "takeupVersion"];
const takeupLeftOpenMembers = ["count", "headSignature", "holderDigest", "keyId", "kind", "sessionId", "signature", "takenUpAt", "takeupVersion"];
const digestForm = /^sha256:[0-9a-f]{64}$/;

// A line of any of the kinds that loaded, at its place in the registry.
// digest is a record's own; names is the record a take-up line names;
// leftOpen marks a take-up line of a session left open, a take-up line
// that names no record and names the session's scope as a record does.
export type HandoverLine = {
  readonly sessionId: string;
  readonly takeup: boolean;
  readonly leftOpen: boolean;
  readonly at: number;
  readonly count: bigint;
  readonly head: string;
  readonly holderDigest: string;
  readonly scopeDigest?: string;
  readonly digest?: string;
  readonly names?: string;
};

// isHandoverKind is whether a registry line is to be read as a hand-over
// record or a take-up line, and as nothing else: one JSON object whose kind
// is one of the three.
export function isHandoverKind(v: Value | null): v is ObjectValue {
  if (v === null || v.type !== "object") {
    return false;
  }
  const kind = member(v, "kind");
  return kind?.type === "string" && (kind.value === handoverKind || kind.value === takeupKind || kind.value === takeupLeftOpenKind);
}

// handoverLineOf is such a line, read, as a line that loads: exactly its
// members, the optional ones only as its form allows, no name twice, each
// of its form, its key id the current key's at its line, its alg that key's
// algorithm, and its signature verifying under that key over its own prefix
// and the canonical form of everything but the signature; and the line, its
// bytes before its line feed less one carriage return, is the canonical form
// of the whole object. Any other line is null: it loads nothing and is no
// finding.
export function handoverLineOf(v: ObjectValue, line: Uint8Array, current: ReachedKey, at: number): HandoverLine | null {
  const kind = member(v, "kind");
  const leftOpen = kind?.type === "string" && kind.value === takeupLeftOpenKind;
  const takeup = leftOpen || (kind?.type === "string" && kind.value === takeupKind);
  // a record and a take-up line of a session left open name the scope
  const scoping = !takeup || leftOpen;
  const alg: Alg | null = recordAlg(v, "alg");
  const allowed = [
    ...(leftOpen ? takeupLeftOpenMembers : takeup ? takeupMembers : handoverMembers),
    ...(member(v, "alg") !== undefined ? ["alg"] : []),
    ...(scoping && member(v, "scopeDigest") !== undefined ? ["scopeDigest"] : []),
  ];
  if (alg === null || hasDuplicate(v) || v.members.length !== allowed.length || !v.members.every((m) => allowed.includes(m.name))) {
    return null;
  }
  const of = (name: string, form: RegExp): string | undefined => {
    const m = member(v, name);
    return m?.type === "string" && form.test(m.value) ? m.value : undefined;
  };
  const version = of(takeup ? "takeupVersion" : "handoverVersion", /^1$/);
  const sessionId = of("sessionId", /^[A-Za-z0-9._-]{1,128}$/);
  const count = member(v, "count");
  const head = of("headSignature", /^[0-9a-f]{128}$/);
  const holderDigest = of("holderDigest", digestForm);
  const time = of(takeup ? "takenUpAt" : "releasedAt", /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/);
  const keyId = of("keyId", /^[0-9a-f]{32}$/);
  const signature = of("signature", /^[0-9a-f]{128}$/);
  const names = takeup && !leftOpen ? of("handoverDigest", digestForm) : undefined;
  const scopeDigest = scoping ? of("scopeDigest", digestForm) : undefined;
  if (
    version === undefined ||
    sessionId === undefined ||
    sessionId === "." ||
    sessionId === ".." ||
    count?.type !== "number" ||
    count.integer === null ||
    count.integer < 1n ||
    head === undefined ||
    holderDigest === undefined ||
    time === undefined ||
    keyId === undefined ||
    signature === undefined ||
    (takeup && !leftOpen && names === undefined) ||
    (scoping && member(v, "scopeDigest") !== undefined && scopeDigest === undefined)
  ) {
    return null;
  }
  // the line is the canonical form of its object (§1.1), its one trailing
  // carriage return taken off as the registry's reading takes it, and loads
  // in no other spelling: a record's digest is then its content's, so no
  // copy of it that loads has another digest than its take-up line names
  const whole = canonical(v);
  if (whole === null || Buffer.compare(Buffer.from(whole), Buffer.from(line)) !== 0) {
    return null;
  }
  if (keyId !== current.keyId || alg !== current.alg) {
    return null;
  }
  const body = canonical({ type: "object", members: v.members.filter((m) => m.name !== "signature") });
  const prefix = leftOpen ? takeupLeftOpenPrefix : takeup ? takeupPrefix : handoverPrefix;
  if (body === null || !verifyByAlg(alg, current, Buffer.concat([Buffer.from(prefix, "utf8"), body]), signature)) {
    return null;
  }
  return {
    sessionId,
    takeup,
    leftOpen,
    at,
    count: count.integer,
    head,
    holderDigest,
    ...(scopeDigest !== undefined && { scopeDigest }),
    ...(leftOpen ? {} : takeup ? { names } : { digest: "sha256:" + crypto.createHash("sha256").update(whole).digest("hex") }),
  };
}

// What judgeHandovers reads of the store and the registry for a session:
// whether the store holds it, its count of receipt files, the signature
// the file at a stem gives, whether a record's scope digest names its
// receipts that passed (and whether one of them carries a scope), whether
// step 4 finds it removed, and its first loaded seal's place and kind.
export type HandoverStore = {
  readonly held: (sessionId: string) => boolean;
  readonly count: (sessionId: string) => bigint;
  readonly signature: (sessionId: string, stem: string) => string | undefined;
  readonly offScope: (sessionId: string, scopeDigest: string) => boolean;
  readonly scoped: (sessionId: string) => boolean;
  readonly removed: (sessionId: string) => boolean;
  readonly firstSeal: (sessionId: string) => { readonly at: number; readonly interrupted: boolean } | undefined;
};

export const handedOver = "handed-over";
export const takenUpLeftOpen = "taken-up-left-open";

// judgeHandovers holds each session's lines to the store and to their order
// (SPEC.md §3h, "What a verifier finds"): each finding at most once a
// session, as {sessionId, status}; where none holds and the store holds the
// session, the observation handed-over on the receipt at each record's
// count - 1 and taken-up-left-open on the receipt at each take-up line of a
// session left open's count - 1, or, under --ordinary-seals-only, the
// finding handed-over where a record loads and taken-up-left-open where
// such a take-up line does.
export function judgeHandovers(lines: readonly HandoverLine[], store: HandoverStore, ordinarySealsOnly: boolean): { findings: [string, string][]; observations: [string, bigint, string][] } {
  const bySession = new Map<string, HandoverLine[]>();
  for (const h of lines) {
    const of = bySession.get(h.sessionId);
    if (of === undefined) {
      bySession.set(h.sessionId, [h]);
    } else {
      of.push(h);
    }
  }
  const findings: [string, string][] = [];
  const observations: [string, bigint, string][] = [];
  for (const [sessionId, of] of bySession) {
    const statuses = new Set<string>();
    const seal = store.firstSeal(sessionId);
    // no line of either kind follows the first loaded seal
    const before = of.filter((h) => seal === undefined || h.at < seal.at);
    if (before.length < of.length) {
      statuses.add("handover-order");
    }
    const held = store.held(sessionId);
    const have = store.count(sessionId);
    if (!held && !store.removed(sessionId)) {
      statuses.add("handover-session-missing");
    } else if (held) {
      for (const h of of) {
        if (have < h.count) {
          statuses.add("handover-rollback");
        } else if (store.signature(sessionId, String(h.count - 1n)) !== h.head) {
          statuses.add("handover-head-mismatch");
        }
        if ((!h.takeup || h.leftOpen) && (h.scopeDigest !== undefined ? store.offScope(sessionId, h.scopeDigest) : store.scoped(sessionId))) {
          statuses.add("handover-scope-mismatch");
        }
      }
    }
    const records = new Map<string, HandoverLine>();
    const taken = new Set<string>();
    const named = new Set<string>();
    let highest = 0n;
    before.forEach((h, i) => {
      const previous = i > 0 ? before[i - 1] : undefined;
      if (h.leftOpen) {
        // no line stood before the take-up of a session left open
        if (previous !== undefined) {
          statuses.add("handover-order");
        }
      } else if (h.takeup) {
        named.add(h.names!);
        const record = records.get(h.names!);
        if (record === undefined) {
          statuses.add("takeup-without-handover");
        } else if (taken.has(h.names!)) {
          statuses.add("handover-taken-twice");
        } else {
          taken.add(h.names!);
          if (h.count !== record.count || h.head !== record.head) {
            statuses.add("takeup-mismatch");
          }
          if (previous === undefined || previous.takeup || previous.digest !== h.names) {
            statuses.add("handover-order");
          }
        }
      } else {
        if (previous?.takeup === true && previous.holderDigest !== h.holderDigest) {
          statuses.add("handover-order");
        }
        if (h.count < highest) {
          statuses.add("handover-order");
        }
        if (!records.has(h.digest!)) {
          records.set(h.digest!, h);
        }
        // the line after it: a take-up line naming it, or a seal made after
        // an interruption
        const next = before[i + 1];
        if (next !== undefined) {
          if (!next.takeup || next.names !== h.digest) {
            statuses.add("handover-not-taken-up");
          }
        } else if (seal !== undefined && !seal.interrupted) {
          statuses.add("handover-not-taken-up");
        }
      }
      if (h.count > highest) {
        highest = h.count;
      }
    });
    // receipts past a record no take-up line names
    if (held && before.some((h) => !h.takeup && !named.has(h.digest!) && have > h.count)) {
      statuses.add("handover-not-taken-up");
    }
    for (const status of statuses) {
      findings.push([sessionId, status]);
    }
    if (statuses.size > 0 || !held) {
      continue;
    }
    if (ordinarySealsOnly) {
      if (of.some((h) => !h.takeup)) {
        findings.push([sessionId, handedOver]);
      }
      if (of.some((h) => h.leftOpen)) {
        findings.push([sessionId, takenUpLeftOpen]);
      }
      continue;
    }
    for (const h of of) {
      if (h.leftOpen) {
        observations.push([sessionId, h.count - 1n, takenUpLeftOpen]);
      } else if (!h.takeup) {
        observations.push([sessionId, h.count - 1n, handedOver]);
      }
    }
  }
  return { findings, observations };
}
