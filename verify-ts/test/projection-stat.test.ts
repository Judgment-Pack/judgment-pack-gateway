// A file of journals/ that the verifier looks at to decide whether it reads
// the operator journal's projection (ADR-0096 §5) -- the projection, the
// operator journal and its staged entry -- and that cannot be looked at for
// a reason other than its absence gives no verdict, naming which file it
// is: never the projection passed over as a file of no journal
// (journal-unknown). The reference holds the same
// (TestAJournalFileThatCannotBeLookedAtIsNoVerdict).

import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { test } from "node:test";

import { NoVerdict } from "../src/inputs.ts";
import { verifyStore } from "../src/verify.ts";
import { acquisitionV3, authority, newStore, publicKey, put, signed } from "./support.ts";

// The platform's own module is what verification reads through, rebound
// for the run.
const nodeFs = createRequire(import.meta.url)("node:fs") as { lstatSync: typeof fs.lstatSync };

function withLstatFailing(failing: string, run: () => void): void {
  const lstatSync = nodeFs.lstatSync;
  const refused = ((p: fs.PathLike, ...rest: unknown[]) => {
    if (String(p) === failing) {
      throw Object.assign(new Error(`EACCES: permission denied, lstat '${String(p)}'`), { code: "EACCES" });
    }
    return (lstatSync as (p: fs.PathLike, ...rest: unknown[]) => fs.Stats)(p, ...rest);
  }) as typeof fs.lstatSync;
  nodeFs.lstatSync = refused;
  syncBuiltinESMExports();
  try {
    run();
  } finally {
    nodeFs.lstatSync = lstatSync;
    syncBuiltinESMExports();
  }
}

test("a journal file that cannot be looked at is no verdict, naming its role", () => {
  const store = newStore();
  put(store, "s1", "0.json", JSON.stringify(signed(acquisitionV3())));
  const dir = path.join(store.root, "journals");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "operator.projection.jsonl"), "{}\n");
  const verify = () => verifyStore(store.root, store.registry, authority, undefined, publicKey);
  // looked at whole, the projection is judged, not refused
  verify();
  for (const [name, role] of [
    ["operator.projection.jsonl", "the operator journal's projection"],
    ["operator.jsonl", "the operator journal"],
    ["operator.pending", "the operator journal's staged entry"],
  ] as const) {
    withLstatFailing(path.join(dir, name), () => {
      assert.throws(verify, (err: unknown) => err instanceof NoVerdict && err.message.includes(`${role} cannot be looked at`), name);
    });
  }
});
