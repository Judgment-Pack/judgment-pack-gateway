// The process contract of corpus/README.md: `canon` and `verify`, so the
// gateway's `conform --impl` can hold this implementation to the frozen
// corpus.
//
//   main.ts canon      stdin: one JSON document; stdout: its canonical
//                      bytes; exit 0 inside the domain, 1 refused, 2
//                      past what this implementation reads
//   main.ts verify [--public-key-alg ES256] [--scope <identifier>] [--scope-export] [--ordinary-seals-only] [--artifacts <dir>] [--require-journal <name>]... [--previous <registry>] <store-root> <registry-path> <authority> [<decision-records-dir>]
//                      stdin: the 32-byte Ed25519 public key, or under
//                      --public-key-alg ES256, first or not at all,
//                      exactly the 66 lowercase hexadecimal characters of
//                      a P-256 compressed point (ADR-0053 §11); stdout:
//                      {"ok": bool, "findings": [...]}; exit 0 whenever a
//                      verdict was reached, 2 when none could be; with
//                      the option, first or not at all, a session a seal
//                      made after an interruption anchors is a finding
//                      (SPEC.md §4 step 3); the option in a later place
//                      is a usage error, exit 64, and a directory so
//                      spelled is given as ./--ordinary-seals-only;
//                      --artifacts <dir>, after it and before the store
//                      root, is the bytes a reader supplied (SPEC.md §4,
//                      "Supplied bytes"), and in any other place a usage
//                      error, exit 64; --scope <identifier>, first or not
//                      at all, cuts the verdict by the scope identifier
//                      (SPEC.md §4, "A verdict by scope") and takes no
//                      decision-records directory, and in any other place,
//                      or with one, is a usage error, exit 64;
//                      --scope-export, after --scope and before every
//                      other option, reads the store as an export by scope
//                      (SPEC.md §5a): a statement of a removal key does not
//                      ask for an operator journal the store does not hold,
//                      the verdict says so in its scopeExport member and on
//                      standard error, and it takes no decision-records
//                      directory and no --require-journal operator; in any
//                      other place, or with either, a usage error, exit 64
//   main.ts verify-key-history [--public-key <key> [--public-key-alg ES256]] [--require-version 2] <file|->
//                      the consumer's check of a fetched key history
//                      (SPEC.md §3e; ADR-0055); <key> is the first key's
//                      lowercase hexadecimal characters (64 for Ed25519,
//                      the 66 of a compressed point under ES256), and the
//                      file, or standard input for -, at most 16 MiB;
//                      stdout: one line of JSON, {"accepted":true,
//                      "version","keys","inForce"} or {"accepted":false,
//                      "refused":<class>}; exit 0 accepted, 1 refused, 64
//                      for a usage error, an input that cannot be read or
//                      is over the bound
//   main.ts witness --trail <hex> --witness-key <file>... [--witness <file>]... [--witness-head <file>]
//                      a reading of a chain of witness statements
//                      (SPEC.md §8.6); stdout: the answer, a refusal
//                      among them; exit 0 whenever one was given, 2 when
//                      none could be

import * as fs from "node:fs";

import type { Alg, Pin } from "./alg.ts";
import { canonical } from "./canon.ts";
import { Bytes, NoVerdict, code, documentBound, readDocument } from "./inputs.ts";
import { TooLarge, maxValues, parse } from "./json.ts";
import type { Value } from "./json.ts";
import { checkKeyHistory, keyHistoryInputBound } from "./key-history.ts";
import type { KeyHistoryAnswer, KeyHistoryPin } from "./key-history.ts";
import { keySound } from "./rotation.ts";
import { isScopeIdentifier } from "./structure.ts";
import { verifyStore, writeVerdict } from "./verify.ts";
import { readWitnessFiles } from "./witness.ts";

// readInput is standard input to its end, or null past limit bytes, which
// are no more than documentBound: no more than a byte past the limit is
// read.
function readInput(limit: number): Uint8Array | null {
  const bytes = new Bytes();
  const buffer = Buffer.alloc(1 << 16);
  let n = 0;
  for (;;) {
    let read: number;
    try {
      read = fs.readSync(0, buffer, 0, Math.min(buffer.length, limit + 1 - n), null);
    } catch (e) {
      if (code(e) === "EAGAIN") {
        wait();
        continue;
      }
      if (code(e) === "EOF") {
        break;
      }
      throw e;
    }
    if (read === 0) {
      break;
    }
    n += read;
    if (n > limit || !bytes.add(buffer.subarray(0, read))) {
      return null;
    }
  }
  return bytes.take();
}

// wait is a pause for a descriptor that is not ready.
function wait(): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
}

// Output is standard output written as it is made: text is held until
// there is a chunk of it, and a chunk is written whole before more is
// taken, so no more than a chunk and the text last handed over is held.
class Output {
  private parts: string[] = [];
  private held = 0;

  write(text: string): void {
    this.parts.push(text);
    this.held += text.length;
    if (this.held >= 1 << 16) {
      this.flush();
    }
  }

  flush(): void {
    let bytes = Buffer.from(this.parts.join(""));
    this.parts = [];
    this.held = 0;
    while (bytes.length > 0) {
      let n: number;
      try {
        n = fs.writeSync(1, bytes);
      } catch (e) {
        if (code(e) === "EAGAIN") {
          wait();
          continue;
        }
        throw e;
      }
      bytes = bytes.subarray(n);
    }
  }
}

const strictUTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// exactArguments is the arguments as the strings their bytes are. The
// platform hands a program its arguments decoded as UTF-8 with
// replacement, so a path holding a byte that is not UTF-8 would arrive as
// another path, one that may exist. Where the platform shows a process
// its own arguments' bytes (Linux, /proc/self/cmdline), each is decoded
// strictly and one that is not UTF-8 is no verdict; where it does not, an
// argument holding a replacement character cannot be told from one that
// was not UTF-8, and is no verdict.
function exactArguments(args: string[]): string[] {
  let raw: Buffer | undefined;
  try {
    raw = fs.readFileSync("/proc/self/cmdline");
  } catch {
    raw = undefined;
  }
  if (raw === undefined) {
    for (const a of args) {
      if (a.includes("\ufffd")) {
        throw new NoVerdict(`an argument holds U+FFFD, which here cannot be told from bytes that are not UTF-8: ${JSON.stringify(a)}`);
      }
    }
    return args;
  }
  // The arguments are the command line's last entries, each ended by a
  // NUL; the platform's and node's own come before them.
  const entries: Buffer[] = [];
  let start = 0;
  for (let i = raw.indexOf(0); i !== -1; i = raw.indexOf(0, start)) {
    entries.push(raw.subarray(start, i));
    start = i + 1;
  }
  const mine = entries.slice(entries.length - args.length - 1);
  return args.map((a, k) => {
    const bytes = mine[k + 1];
    let exact: string;
    try {
      exact = bytes === undefined ? a : strictUTF8.decode(bytes);
    } catch {
      throw new NoVerdict(`an argument is not UTF-8: ${JSON.stringify(a)}`);
    }
    if (exact !== a) {
      throw new NoVerdict(`an argument is not the string it was given as: ${JSON.stringify(a)}`);
    }
    return exact;
  });
}

function main(args: string[]): number {
  const [command, ...rest] = args;
  if (command === "canon" && rest.length === 0) {
    const input = readInput(documentBound);
    if (input === null) {
      process.stderr.write(`canon: the document is more than ${documentBound} bytes, more than this implementation reads\n`);
      return 2;
    }
    let value: Value | null;
    try {
      value = parse(input);
    } catch (e) {
      if (e instanceof TooLarge) {
        process.stderr.write(`canon: the document holds more than ${maxValues} values, more than this implementation reads\n`);
        return 2;
      }
      throw e;
    }
    const bytes = value === null ? null : canonical(value);
    if (bytes === null) {
      process.stderr.write("canon: outside the domain\n");
      return 1;
    }
    process.stdout.write(bytes);
    return 0;
  }
  if (command === "verify-key-history") {
    return verifyKeyHistory(rest);
  }
  // --public-key-alg ES256, first or not at all (ADR-0053 §11).
  const p256 = command === "verify" && rest[0] === "--public-key-alg";
  const badAlg = p256 && rest[1] !== "ES256";
  const unpinned = p256 ? rest.slice(2) : rest;
  const misplacedAlg = command === "verify" && unpinned.includes("--public-key-alg");
  // --scope <identifier>, first after it or not at all.
  const scoped = command === "verify" && unpinned[0] === "--scope";
  const badScope = scoped && (unpinned.length < 2 || !isScopeIdentifier(unpinned[1]!));
  const scopedOptions = scoped ? unpinned.slice(2) : unpinned;
  // --scope-export, after --scope and before every other option, or not at
  // all (SPEC.md §5a, "An export by scope").
  const scopeExport = command === "verify" && scopedOptions[0] === "--scope-export";
  const options = scopeExport ? scopedOptions.slice(1) : scopedOptions;
  const misplacedScope = command === "verify" && options.includes("--scope");
  const misplacedScopeExport = command === "verify" && options.includes("--scope-export");
  const ordinarySealsOnly = command === "verify" && options[0] === "--ordinary-seals-only";
  const afterOption = ordinarySealsOnly ? options.slice(1) : options;
  // --artifacts <dir>, after --ordinary-seals-only and before the store
  // root, or not at all.
  const supplied = command === "verify" && afterOption[0] === "--artifacts" && afterOption.length > 1 && afterOption[1] !== "";
  const afterArtifacts = supplied ? afterOption.slice(2) : afterOption;
  // --previous <registry>, after --artifacts and before the store root, or
  // not at all (SPEC.md §3d).
  // --require-journal <name>, after --artifacts and before --previous, at
  // most once for each name (ADR-0056 §6), or not at all.
  const requireJournal: string[] = [];
  let afterRequire = afterArtifacts;
  let badRequire = false;
  while (command === "verify" && afterRequire[0] === "--require-journal") {
    const name = afterRequire[1];
    if (name === undefined || !/^[a-z-]{1,32}$/.test(name) || requireJournal.includes(name)) {
      badRequire = true;
      break;
    }
    requireJournal.push(name);
    afterRequire = afterRequire.slice(2);
  }
  const linked = command === "verify" && afterRequire[0] === "--previous" && afterRequire.length > 1 && afterRequire[1] !== "";
  const positional = linked ? afterRequire.slice(2) : afterRequire;
  const misplacedPrevious = command === "verify" && (positional.includes("--previous") || (afterRequire[0] === "--previous" && !linked));
  const misplacedRequire = command === "verify" && (badRequire || positional.includes("--require-journal"));
  // Either option in any later place is a usage error, never taken as an
  // argument and the plain verdict run in its stead.
  const misplaced = command === "verify" && options.slice(1).includes("--ordinary-seals-only");
  const misplacedArtifacts = command === "verify" && (positional.includes("--artifacts") || (afterOption[0] === "--artifacts" && !supplied));
  // An export by scope holds no operator journal and no action receipt.
  const scopeExportRefused = scopeExport && (requireJournal.includes("operator") || positional.length === 4);
  if (command === "verify" && !badAlg && !misplacedAlg && !badScope && !misplacedScope && !misplacedScopeExport && !scopeExportRefused && !misplaced && !misplacedArtifacts && !misplacedPrevious && !misplacedRequire && (positional.length === 3 || (positional.length === 4 && !scoped))) {
    try {
      // The directory comes right before the positional arguments, so the
      // command line's last entries are it and them.
      const exact = exactArguments(supplied ? [afterOption[1]!, ...positional] : positional);
      const artifacts = supplied ? exact[0] : undefined;
      const [root, registry, authority, decisionRecords] = (supplied ? exact.slice(1) : exact) as [string, string, string, string | undefined];
      let key: Uint8Array | Pin;
      if (p256) {
        const text = readInput(66);
        const hex = text === null ? "" : Buffer.from(text).toString("latin1");
        if (!/^[0-9a-f]{66}$/.test(hex)) {
          throw new NoVerdict("expected exactly the 66 lowercase hexadecimal characters of a P-256 compressed point under --public-key-alg ES256");
        }
        key = { alg: "ES256", key: hex };
      } else {
        const raw = readInput(32);
        if (raw === null) {
          throw new NoVerdict("the public key on standard input is more than 32 bytes");
        }
        key = raw;
      }
      // The scope's own bytes, as the command line holds them.
      const scope = scoped ? exactArguments(unpinned)[1] : undefined;
      const verdict = verifyStore(root, registry, authority, decisionRecords, key, {
        ordinarySealsOnly,
        ...(requireJournal.length > 0 && { requireJournal }),
        ...(artifacts !== undefined && { artifacts }),
        ...(scope !== undefined && { scope }),
        ...(scopeExport && { scopeExport }),
        ...(linked && { previous: afterArtifacts[1]! }),
      });
      const output = new Output();
      writeVerdict(verdict, (text) => output.write(text));
      output.flush();
      // read as an export by scope, the verdict says so where a reader
      // looks as well, so it is never taken for a full check (§5a)
      if (verdict.scopeExport !== undefined) {
        process.stderr.write(
          verdict.scopeExport.operatorJournal === "checked"
            ? "verify: scope export: operator journal checked\n"
            : "verify: scope export: operator journal not checked; a run's place in the force of the statement naming its key is not checked (SPEC.md §5a)\n",
        );
      }
      return 0;
    } catch (e) {
      if (e instanceof NoVerdict) {
        process.stderr.write(`verify: no verdict: ${e.message}\n`);
        return 2;
      }
      throw e;
    }
  }
  if (command === "witness") {
    return witness(rest);
  }
  if (badAlg || misplacedAlg) {
    process.stderr.write("verify: --public-key-alg is ES256, given first; without it the key on standard input is Ed25519's 32 raw bytes\n");
  }
  if (badScope) {
    process.stderr.write("verify: --scope names a scope identifier\n");
  }
  if (misplacedScope) {
    process.stderr.write("verify: --scope goes first, before every other option; a directory so named is given as ./--scope\n");
  }
  if (scoped && !badScope && positional.length === 4) {
    process.stderr.write("verify: a verdict by scope reads no decision records\n");
  }
  if (misplacedScopeExport) {
    process.stderr.write("verify: --scope-export goes after --scope, before every other option; a directory so named is given as ./--scope-export\n");
  }
  if (scopeExport && requireJournal.includes("operator")) {
    process.stderr.write("verify: --scope-export reads an export by scope, which holds no operator journal; it takes no --require-journal operator\n");
  }
  if (scopeExport && !misplacedScopeExport && positional.length === 4) {
    process.stderr.write("verify: --scope-export reads an export by scope, which holds no action receipt; it takes no decision records\n");
  }
  if (misplaced) {
    process.stderr.write("verify: --ordinary-seals-only goes first, before the store root; a directory so named is given as ./--ordinary-seals-only\n");
  }
  if (misplacedArtifacts) {
    process.stderr.write("verify: --artifacts <dir> goes before the store root, after --ordinary-seals-only; a directory so named is given as ./--artifacts\n");
  }
  process.stderr.write(
    "usage: main.ts canon | main.ts verify [--public-key-alg ES256] [--scope <identifier>] [--scope-export] [--ordinary-seals-only] [--artifacts <dir>] <store-root> <registry-path> <authority> [<decision-records-dir>] | main.ts verify-key-history [--public-key <key> [--public-key-alg ES256]] [--require-version 2] <file|-> | main.ts witness --trail <hex> --witness-key <file>... [--witness <file>]... [--witness-head <file>]\n",
  );
  return 64;
}

const keyHistoryUsage = "usage: main.ts verify-key-history [--public-key <key> [--public-key-alg ES256]] [--require-version 2] <file|->\n";

// verifyKeyHistory is main.ts verify-key-history [--public-key <key>
// [--public-key-alg ES256]] [--require-version 2] <file|->: checkKeyHistory
// on the file's bytes, or on standard input for -, from the key pinned
// where one is given, and its verdict as one line of JSON on standard
// output, in the members and order of the gateway's command. Exit 0 for a
// history that holds, 1 for one that is refused, naming the class, 64 for a
// usage error or an input that cannot be read or is over
// keyHistoryInputBound, and 2 for a check that threw: then nothing is
// written on standard output.
function verifyKeyHistory(args: string[]): number {
  const usage = (why: string): number => {
    process.stderr.write(`verify-key-history: ${why}\n${keyHistoryUsage}`);
    return 64;
  };
  let rest = args;
  let pin: KeyHistoryPin | null = null;
  if (rest[0] === "--public-key") {
    const text = rest[1];
    if (text === undefined) {
      return usage("--public-key takes a key");
    }
    let alg: Alg = "";
    rest = rest.slice(2);
    if (rest[0] === "--public-key-alg") {
      if (rest[1] !== "ES256") {
        return usage("--public-key-alg is ES256; without it the key is an Ed25519 key's 64 lowercase hexadecimal characters");
      }
      alg = "ES256";
      rest = rest.slice(2);
    }
    const raw = (alg === "" ? /^[0-9a-f]{64}$/ : /^[0-9a-f]{66}$/).test(text) ? Buffer.from(text, "hex") : null;
    if (raw === null || !keySound(alg, raw)) {
      return usage(`--public-key is not a ${alg === "" ? "ed25519" : alg} public key of its form`);
    }
    pin = { alg, key: raw };
  }
  let requireVersion: string | undefined;
  if (rest[0] === "--require-version") {
    if (rest[1] !== "2") {
      return usage('--require-version is "2"');
    }
    requireVersion = "2";
    rest = rest.slice(2);
  }
  if (rest.length !== 1) {
    return usage("exactly one file, or - for standard input");
  }
  const target = rest[0]!;
  if (target !== "-" && target.startsWith("--")) {
    return usage(`unknown or misplaced option ${target}; a file so named is given as ./${target}`);
  }
  let bytes: Uint8Array;
  try {
    if (target === "-") {
      const input = readInput(keyHistoryInputBound);
      if (input === null) {
        throw new NoVerdict(`standard input is larger than ${keyHistoryInputBound} bytes`);
      }
      bytes = input;
    } else {
      // the file is the command line's last entry
      bytes = readDocument(exactArguments([target])[0]!, "the key history", keyHistoryInputBound);
    }
  } catch (e) {
    if (e instanceof NoVerdict) {
      process.stderr.write(`verify-key-history: ${e.message}\n`);
      return 64;
    }
    throw e;
  }
  let got: KeyHistoryAnswer;
  try {
    got = checkKeyHistory(bytes, pin, requireVersion === undefined ? {} : { requireVersion });
  } catch (e) {
    process.stderr.write(`verify-key-history: the check failed with no class: ${e instanceof Error ? e.message : String(e)}\n`);
    return 2;
  }
  if (!got.accepted) {
    process.stderr.write(`verify-key-history: refused (${got.class}): ${got.reason}\n`);
    process.stdout.write(JSON.stringify({ accepted: false, refused: got.class }) + "\n");
    return 1;
  }
  const last = got.entries[got.entries.length - 1]!;
  process.stdout.write(JSON.stringify({ accepted: true, version: got.version, keys: got.entries.length, inForce: last.keyId }) + "\n");
  return 0;
}

// witness answers the process contract's witness command.
function witness(args: string[]): number {
  let trail: string | null = null;
  let head: string | null = null;
  const keys: string[] = [];
  const files: string[] = [];
  try {
    const exact = exactArguments(args);
    for (let i = 0; i < exact.length; i += 2) {
      const flag = exact[i]!;
      const value = exact[i + 1];
      if (value === undefined) {
        return usage(`${flag} needs a value`);
      }
      if (flag === "--trail") {
        trail = value;
      } else if (flag === "--witness-key") {
        keys.push(value);
      } else if (flag === "--witness") {
        files.push(value);
      } else if (flag === "--witness-head") {
        head = value;
      } else {
        return usage(`unknown flag ${flag}`);
      }
    }
    if (trail === null || keys.length === 0) {
      return usage("--trail and at least one --witness-key are required");
    }
    const answer = readWitnessFiles(trail, keys, files, head);
    process.stdout.write(JSON.stringify(answer));
    return 0;
  } catch (e) {
    if (e instanceof NoVerdict) {
      process.stderr.write(`witness: no answer: ${e.message}\n`);
      return 2;
    }
    throw e;
  }
}

function usage(why: string): number {
  process.stderr.write(`witness: ${why}\n`);
  return 64;
}

process.exitCode = main(process.argv.slice(2));
