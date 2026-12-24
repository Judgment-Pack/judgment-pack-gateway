// The removal key (SPEC.md §3i; ADR-0092): the one grammar of the three
// times a record under a removal key is read by, and the permit-line
// vectors (corpus/retention-permit/), read as a reader reads the two lines a
// record carries. The store vectors of the removal key (v3-removal-key-*,
// v3-session-retained-*, v3-session-removed-*) run with every store vector.

import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";

import { hasDuplicate, parse } from "../src/json.ts";
import type { Value } from "../src/json.ts";
import { acknowledgingKey, judgeCarried, removalInstant, windowMet } from "../src/removal-key.ts";
import type { ReachedKey } from "../src/rotation.ts";
import { corpus } from "./support.ts";

test("a removal time is exactly YYYY-MM-DDThh:mm:ssZ, an instant the calendar holds", () => {
  assert.equal(removalInstant("1970-01-01T00:00:00Z"), 0);
  assert.equal(removalInstant("2026-09-12T00:00:01Z"), Date.UTC(2026, 8, 12, 0, 0, 1) / 1000);
  assert.equal(removalInstant("2024-02-29T23:59:59Z"), Date.UTC(2024, 1, 29, 23, 59, 59) / 1000);
  assert.equal(removalInstant("1969-12-31T23:59:59Z"), -1);
  for (const refused of [
    "2026-09-12T00:00:01.5Z",
    "2026-09-12T00:00:01+00:00",
    "2026-09-12 00:00:01Z",
    "2026-09-12T00:00:60Z",
    "2026-02-29T00:00:00Z",
    "1900-02-29T00:00:00Z",
    "2026-13-01T00:00:00Z",
    "2026-04-31T00:00:00Z",
    "2026-09-12T24:00:00Z",
    "2026-09-12t00:00:01z",
    "",
  ]) {
    assert.equal(removalInstant(refused), null, refused);
  }
});

test("the window counts from the later of the seal's time and the acknowledgment's", () => {
  const day = 86400;
  assert.ok(windowMet(0, 10, 10 + 30 * day, 30n));
  assert.ok(!windowMet(0, 10, 10 + 30 * day - 1, 30n));
  assert.ok(windowMet(10, 0, 10 + 30 * day, 30n));
  assert.ok(!windowMet(10, 0, 30 * day, 30n));
});

type PermitVector = {
  readonly name: string;
  readonly acknowledgedBy: unknown;
  readonly window: number;
  readonly seal: { readonly sessionId: string; readonly signature: string; readonly finalCount: number; readonly sealedAt: string };
  readonly acknowledgment: string;
  readonly line: string;
  readonly expected: { readonly accepted?: boolean; readonly refused?: string; readonly finding?: string };
};

// object is a line read as one JSON object with no name given twice, as a
// record holds it; anything else is none.
function object(line: string): Value | undefined {
  let v: Value | null;
  try {
    v = parse(Buffer.from(line, "utf8"));
  } catch {
    return undefined;
  }
  return v !== null && v.type === "object" && !hasDuplicate(v) ? v : undefined;
}

test("every permit-line vector, as a reader reads the two lines a record carries", () => {
  const dir = path.join(corpus, "retention-permit");
  const names = fs.readdirSync(dir).filter((n) => n.endsWith(".json")).sort();
  assert.equal(names.length, 28);
  for (const file of names) {
    const v = JSON.parse(fs.readFileSync(path.join(dir, file), "utf8")) as PermitVector;
    assert.equal(v.name + ".json", file);
    assert.ok((v.expected.accepted === true) !== (v.expected.refused !== undefined), v.name);
    const listed = parse(Buffer.from(JSON.stringify(v.acknowledgedBy), "utf8"));
    assert.ok(listed !== null && listed.type === "array", v.name);
    const keys: ReachedKey[] = listed.items.map((each) => {
      const k = acknowledgingKey(each);
      assert.ok(k !== null, v.name);
      return k;
    });
    const got = judgeCarried(
      { sessionId: v.seal.sessionId, signature: v.seal.signature, finalCount: BigInt(v.seal.finalCount), sealedAt: v.seal.sealedAt },
      object(v.acknowledgment),
      object(v.line),
      (keyId) => keys.find((k) => k.keyId === keyId),
      BigInt(v.window),
      "retention.acknowledgedBy",
    );
    if (v.expected.accepted === true) {
      assert.equal(got, null, v.name);
    } else {
      assert.deepEqual(got, { status: v.expected.finding, why: v.expected.refused }, v.name);
    }
  }
});
