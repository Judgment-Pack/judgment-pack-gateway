// Absent and unreadable inputs (SPEC.md §4.1), and reading what is there
// within bounds. An input is absent only when the platform confirms
// nothing is there; anything present that cannot be read is no verdict at
// all, never an absence. Nothing is read but a regular file, opened
// without waiting on a writer, so a FIFO or a device in a store is no
// verdict rather than a hang; and nothing is held whole but one JSON
// document at a time.

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

// NoVerdict is an input present and unreadable: the verifier reaches no
// verdict and says why.
export class NoVerdict extends Error {}

// documentBound is the most a single JSON document the verifier reads --
// a receipt, a seal line, a decision record -- may take. SPEC.md sets no
// bound; this one keeps memory within reach whatever a store holds.
export const documentBound = 64 << 20;

// Budget is what verification may keep, in bytes, charged as it is kept:
// each entry kept -- a session, a receipt file, a seal, a directory still
// to walk, a finding -- at entryCost, and its strings by their length. A
// charge past the limit is no verdict, at once, before anything more is
// kept.
export class Budget {
  private used = 0;
  private readonly limit: number;

  constructor(limit: number) {
    this.limit = limit;
  }

  charge(bytes: number, what: string): void {
    this.used += bytes;
    if (this.used > this.limit) {
      throw new NoVerdict(`${what}: more than the ${this.limit} bytes this verifier keeps`);
    }
  }

  refund(bytes: number): void {
    this.used -= bytes;
  }
}

// entryCost is what an entry kept is charged beyond its strings.
export const entryCost = 256;

// readChunk is how much of a file is read at a time.
export const readChunk = 1 << 20;
const chunk = readChunk;

export function code(e: unknown): string | undefined {
  return (e as NodeJS.ErrnoException | undefined)?.code;
}

// shown is a path as a message shows it; the bytes of a name that is not
// UTF-8 are shown with replacement characters, and read as they are.
function shown(p: fs.PathLike): string {
  return JSON.stringify(typeof p === "string" ? p : p.toString());
}

function unreadable(what: string, p: fs.PathLike, e: unknown): NoVerdict {
  return e instanceof NoVerdict ? e : new NoVerdict(`${what} ${shown(p)} cannot be read: ${code(e) ?? e}`);
}

const strictUTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

// nameOf is a name read from a directory, as the string it is in UTF-8. A
// name that is not UTF-8 has no string to be in a finding, and decoded
// with replacement it could be taken for another entry's, so it is no
// verdict.
export function nameOf(bytes: Uint8Array, what: string): string {
  try {
    return strictUTF8.decode(bytes);
  } catch {
    throw new NoVerdict(`${what} ${JSON.stringify(Buffer.from(bytes).toString())} is named in bytes that are not UTF-8`);
  }
}

// endsWith is whether a name's bytes end with the ASCII suffix.
export function endsWith(name: Uint8Array, suffix: string): boolean {
  return name.length >= suffix.length && Buffer.from(name.subarray(name.length - suffix.length)).toString("latin1") === suffix;
}

// eachEntry hands each entry of a directory to visit, one at a time, with
// its name as the bytes it is: no directory is read whole. A failure to
// open the directory is thrown as it is, for the caller to read.
export function eachEntry(dir: fs.PathLike, what: string, visit: (name: Buffer, entry: fs.Dirent) => void): void {
  // Node reads a name as bytes when asked; its typings do not say so.
  const handle = fs.opendirSync(dir, { encoding: "buffer" as BufferEncoding });
  try {
    for (;;) {
      let entry: fs.Dirent | null;
      try {
        entry = handle.readSync();
      } catch (e) {
        throw unreadable(what, dir, e);
      }
      if (entry === null) {
        return;
      }
      visit(entry.name as unknown as Buffer, entry);
    }
  } finally {
    handle.closeSync();
  }
}

// The Windows spelling rules of §4.1 are not implemented here, so this
// verifier does not run there rather than read a path as spelled that
// Windows would resolve otherwise.
export function refuseUnsupportedPlatform(): void {
  if (process.platform === "win32") {
    throw new NoVerdict("this verifier does not implement SPEC.md §4.1's Windows spelling rules");
  }
}

// checkSpelling refuses a path the platform could resolve to another file
// than the one its spelling names: a ".." after a named component, which
// steps back from where that component leads, a link's target included.
function checkSpelling(p: string, what: string): void {
  let named = false;
  for (const component of p.split(path.sep)) {
    if (component === "..") {
      if (named) {
        throw new NoVerdict(`${what} ${JSON.stringify(p)} steps back after a named component`);
      }
    } else if (component !== "" && component !== ".") {
      named = true;
    }
  }
}

// checkSpellings refuses, before anything is read, an anchor spelled so the
// platform could resolve it otherwise -- and, for the registry, which is a
// file, a path naming none.
// suppliedDirectory holds the directory a reader named with --artifacts
// (§4, "Supplied bytes"; §4.1): taken by its spelling, there, a directory,
// and one that can be read, or no verdict.
export function suppliedDirectory(p: string): void {
  checkSpelling(p, "the supplied-bytes directory");
  let stat: fs.Stats;
  try {
    stat = fs.statSync(p);
    if (stat.isDirectory()) {
      fs.readdirSync(p);
    }
  } catch (e) {
    throw unreadable("the supplied-bytes directory", p, e);
  }
  if (!stat.isDirectory()) {
    throw new NoVerdict(`the supplied-bytes directory ${JSON.stringify(p)} is not a directory`);
  }
}

// nothingAt is whether the path names nothing at all: no file, no
// directory and no link, a link that leads nowhere being something
// (§1.3a, "The artifact step").
export function nothingAt(p: string): boolean {
  try {
    fs.lstatSync(p);
    return false;
  } catch (e) {
    return code(e) === "ENOENT";
  }
}

// digestSupplied is the SHA-256 of the file a reader supplied at p, or null
// when the directory holds no entry of its name; an entry that is not a
// regular file, or that cannot be read, is no verdict (§4.1).
export function digestSupplied(p: string): string | null {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(p);
  } catch (e) {
    if (code(e) === "ENOENT") {
      return null;
    }
    throw unreadable("the supplied bytes", p, e);
  }
  if (!stat.isFile()) {
    throw new NoVerdict(`the supplied bytes ${JSON.stringify(p)} are not a regular file`);
  }
  try {
    return withRegular(p, "the supplied bytes", (fd) => {
      const hash = crypto.createHash("sha256");
      const buffer = Buffer.alloc(chunk);
      for (;;) {
        const read = fs.readSync(fd, buffer, 0, buffer.length, null);
        if (read === 0) {
          return hash.digest("hex");
        }
        hash.update(buffer.subarray(0, read));
      }
    });
  } catch (e) {
    throw unreadable("the supplied bytes", p, e);
  }
}

export function checkSpellings(registry: string, decisionRecords: string | undefined): void {
  if (registry === "" || registry.endsWith(path.sep)) {
    throw new NoVerdict(`the registry path ${JSON.stringify(registry)} names no file`);
  }
  checkSpelling(registry, "the registry");
  if (decisionRecords !== undefined) {
    checkSpelling(decisionRecords, "the decision-record directory");
  }
}

type Found = { readonly present: false } | { readonly present: true; readonly stat: fs.Stats };

// look is what is at p, following links, or confirmed absence: a stat that
// finds nothing, and a look at the path itself that finds nothing too. A
// link that leads nowhere, or any other failure, is present and unreadable.
function look(p: string, what: string): Found {
  try {
    return { present: true, stat: fs.statSync(p) };
  } catch (e) {
    if (code(e) !== "ENOENT") {
      throw unreadable(what, p, e);
    }
  }
  try {
    fs.lstatSync(p);
  } catch (e) {
    if (code(e) === "ENOENT") {
      return { present: false };
    }
    throw unreadable(what, p, e);
  }
  throw new NoVerdict(`${what} ${JSON.stringify(p)} is a link that leads nowhere`);
}

// locate walks the directories above p -- the prefixes of its spelling,
// each cut before a separator -- and then p itself: absent when any of them
// is confirmed missing, since nothing below a missing directory is looked
// at; present as what p is otherwise. A file above p is found by the look
// below it, which the platform answers ENOTDIR: present and unreadable.
function locate(p: string, what: string): Found {
  for (let at = p.indexOf(path.sep, 1); at !== -1; at = p.indexOf(path.sep, at + 1)) {
    const found = look(p.slice(0, at), what);
    if (!found.present) {
      return found;
    }
  }
  return look(p, what);
}

// An anchor as §4.1 classifies it: confirmed absent, or a path to read.
export type Anchor = { readonly absent: true } | { readonly absent: false; readonly path: string };

// locateRegistry classifies the registry; what is there is read only if
// it is a regular file (withRegular).
export function locateRegistry(p: string): Anchor {
  return locate(p, "the registry").present ? { absent: false, path: p } : { absent: true };
}

// locateDecisionRecords classifies the decision-record directory; one not
// given is absent.
export function locateDecisionRecords(p: string | undefined): Anchor {
  if (p === undefined) {
    return { absent: true };
  }
  const found = locate(p, "the decision-record directory");
  if (!found.present) {
    return { absent: true };
  }
  if (!found.stat.isDirectory()) {
    throw new NoVerdict(`the decision-record directory ${JSON.stringify(p)} is not a directory`);
  }
  return { absent: false, path: p };
}

// withRegular opens p, following a link, without waiting on a writer, and
// hands its descriptor and size to use when it is a regular file; anything
// else there is no verdict. A failure to open is thrown as it is, for the
// caller to read.
export function withRegular<T>(p: fs.PathLike, what: string, use: (fd: number, size: number) => T): T {
  const fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
  try {
    let stat: fs.Stats;
    try {
      stat = fs.fstatSync(fd);
    } catch (e) {
      throw unreadable(what, p, e);
    }
    if (!stat.isFile()) {
      throw new NoVerdict(`${what} ${shown(p)} is not a regular file`);
    }
    try {
      return use(fd, stat.size);
    } catch (e) {
      throw unreadable(what, p, e);
    }
  } finally {
    fs.closeSync(fd);
  }
}

// readDocument is a regular file's bytes, when within its bound; a
// larger file, or one that cannot be read, is no verdict.
export function readDocument(p: string, what: string, limit = documentBound): Uint8Array {
  if (!Number.isSafeInteger(limit) || limit < 0 || limit > documentBound) {
    throw new NoVerdict("invalid document bound");
  }
  try {
    return withRegular(p, what, (fd) => {
      const bytes = readBounded(fd, limit);
      if (bytes === null) {
        throw new NoVerdict(`${what} ${JSON.stringify(p)} is over ${limit} bytes`);
      }
      return bytes;
    });
  } catch (e) {
    throw unreadable(what, p, e);
  }
}

// Bytes are a document's bytes as they are read, kept in one buffer grown
// by doubling: what they hold is at most twice the bytes read, however
// few each read returns -- a file under /proc returns a page at a time,
// and a pipe what its writer wrote. Past documentBound they are dropped.
export class Bytes {
  private buffer = Buffer.alloc(0);
  private length = 0;

  // add keeps the bytes; when they would pass documentBound it drops
  // everything and answers false.
  add(bytes: Uint8Array): boolean {
    const length = this.length + bytes.length;
    if (length > documentBound) {
      this.buffer = Buffer.alloc(0);
      this.length = 0;
      return false;
    }
    if (length > this.buffer.length) {
      let size = Math.max(256, this.buffer.length);
      while (size < length) {
        size *= 2;
      }
      const grown = Buffer.alloc(Math.min(size, documentBound));
      this.buffer.copy(grown, 0, 0, this.length);
      this.buffer = grown;
    }
    this.buffer.set(bytes, this.length);
    this.length = length;
    return true;
  }

  // take is the bytes in storage of their own length, the buffer they
  // grew in let go.
  take(): Uint8Array {
    const bytes = Buffer.alloc(this.length);
    this.buffer.copy(bytes, 0, 0, this.length);
    this.buffer = Buffer.alloc(0);
    this.length = 0;
    return bytes;
  }
}

// readBounded is the open file's bytes to its end, or null past
// limit. Read at most one byte past it, even when the file grows after open.
function readBounded(fd: number, limit: number): Uint8Array | null {
  const bytes = new Bytes();
  const buffer = Buffer.alloc(Math.min(chunk, limit + 1));
  let total = 0;
  for (;;) {
    const read = fs.readSync(fd, buffer, 0, Math.min(buffer.length, limit + 1 - total), null);
    if (read === 0) {
      return bytes.take();
    }
    total += read;
    if (total > limit || !bytes.add(buffer.subarray(0, read))) {
      return null;
    }
  }
}

// A candidate as read: its SHA-256, and either its bytes or, past
// documentBound, whether its first byte that is not JSON whitespace opens
// an object -- the one thing that could make it a record step 7 reads.
export type Read = {
  readonly digest: string;
  readonly bytes: Uint8Array | null;
  readonly opensObject: boolean;
  // For a line of a .jsonl file: the SHA-256 of all its bytes before its
  // 0x0A, a trailing 0x0D among them (the exact reading of SPEC.md §4 step
  // 6), and whether those are none. Absent for anything else, which is the
  // same bytes under both readings.
  readonly exact?: { readonly digest: string; readonly empty: boolean };
};

const isSpace = (b: number) => b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d;

// Accumulating is a document read a piece at a time: hashed throughout,
// kept while within documentBound, and past it only its first byte that is
// not whitespace remembered.
class Accumulating {
  private readonly hash = crypto.createHash("sha256");
  private readonly bytes = new Bytes();
  private first = -1;
  private over = false;

  add(bytes: Uint8Array): void {
    if (bytes.length === 0) {
      return;
    }
    this.hash.update(bytes);
    if (this.first === -1) {
      const at = bytes.findIndex((b) => !isSpace(b));
      if (at !== -1) {
        this.first = bytes[at]!;
      }
    }
    if (!this.over && !this.bytes.add(bytes)) {
      this.over = true;
    }
  }

  done(): Read {
    return {
      digest: this.hash.digest("hex"),
      bytes: this.over ? null : this.bytes.take(),
      opensObject: this.first === 0x7b,
    };
  }
}

// eachLine hands each line of the open file to visit, in order: its bytes
// split on each line feed, one trailing carriage return taken off, the
// empty ones included, and beside them the digest of all the line's bytes,
// its carriage return kept. The whole file's SHA-256 is the result.
function eachLine(fd: number, visit: (line: Read) => void): string {
  const whole = crypto.createHash("sha256");
  const buffer = Buffer.alloc(chunk);
  let line = new Accumulating();
  let exact = crypto.createHash("sha256");
  let exactEmpty = true;
  // A carriage return is taken off only at a line's end, so one is held
  // back until what follows it is known.
  let heldReturn = false;
  let any = false;
  const end = () => {
    visit({ ...line.done(), exact: { digest: exact.digest("hex"), empty: exactEmpty } });
    line = new Accumulating();
    exact = crypto.createHash("sha256");
    exactEmpty = true;
    any = false;
  };
  for (;;) {
    const read = fs.readSync(fd, buffer, 0, buffer.length, null);
    if (read === 0) {
      break;
    }
    const bytes = buffer.subarray(0, read);
    whole.update(bytes);
    let start = 0;
    for (;;) {
      const at = bytes.indexOf(0x0a, start);
      const piece = bytes.subarray(start, at === -1 ? bytes.length : at);
      if (piece.length > 0) {
        exact.update(piece);
        exactEmpty = false;
        if (heldReturn) {
          line.add(Buffer.from([0x0d]));
        }
        heldReturn = piece[piece.length - 1] === 0x0d;
        line.add(heldReturn ? piece.subarray(0, piece.length - 1) : piece);
        any = true;
      }
      if (at === -1) {
        break;
      }
      heldReturn = false;
      end();
      start = at + 1;
    }
  }
  if (any) {
    // The last line, with no line feed after it, keeps no trailing
    // carriage return either.
    end();
  }
  return whole.digest("hex");
}

// eachRegistryLine hands each line of the registry to visit, in order.
export function eachRegistryLine(anchor: Anchor, visit: (line: Read) => void): void {
  if (anchor.absent) {
    return;
  }
  try {
    withRegular(anchor.path, "the registry", (fd) => eachLine(fd, visit));
  } catch (e) {
    throw unreadable("the registry", anchor.path, e);
  }
}

// removalLineBound is the most bytes a line of the removal file holds, its
// line feed not counted, for a record on it to load (§1.3a).
export const removalLineBound = 4096;

// eachRemovalLine hands each line of the store's removal file at p to
// visit, in order: its bytes before its line feed, when there are at most
// removalLineBound of them; a longer line is passed over, held no further
// than the bound, and the text after the last line feed is no line an
// append finished. One line is held at a time. Nothing at p is no line,
// and nor is anything there that is not a regular file -- a link, whatever
// it leads to, a directory, a FIFO -- which is not read (§1.3a, §4.1): it
// is judged by lstat, opened following no link and waiting on no writer,
// and must be the file opened, before the open and after it. A regular
// file that cannot be read is no verdict.
export function eachRemovalLine(p: string, visit: (line: Uint8Array) => void): void {
  withRemovalFile(p, (fd) => {
    const buffer = Buffer.alloc(chunk);
    const line = Buffer.alloc(removalLineBound);
    let length = 0;
    let over = false;
    for (;;) {
      const read = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (read === 0) {
        return;
      }
      const bytes = buffer.subarray(0, read);
      let start = 0;
      for (;;) {
        const at = bytes.indexOf(0x0a, start);
        const end = at === -1 ? bytes.length : at;
        if (!over) {
          if (length + (end - start) > removalLineBound) {
            over = true;
          } else {
            bytes.copy(line, length, start, end);
            length += end - start;
          }
        }
        if (at === -1) {
          break;
        }
        if (!over) {
          visit(line.subarray(0, length));
        }
        length = 0;
        over = false;
        start = at + 1;
      }
    }
  });
}

// eachRemovalPiece hands visit each piece of the removal file at p between
// line feeds, as eachLine hands the registry's lines: every one, of any
// length, the text after the last line feed among them, one trailing
// carriage return taken off. A piece past documentBound comes without its
// bytes, saying whether it opens an object. It is what a verdict by scope
// reads of the file for the sessions a line names, whether or not a record
// on it loads (§4, "A verdict by scope"; §5a); the file is judged and
// opened as eachRemovalLine opens it.
export function eachRemovalPiece(p: string, visit: (line: Read) => void): void {
  withRemovalFile(p, (fd) => {
    eachLine(fd, visit);
  });
}

// withRemovalFile opens the store's removal file at p, as eachRemovalLine
// says, and hands use its descriptor: nothing at p, and anything there that
// is not a regular file, is not read.
function withRemovalFile(p: string, use: (fd: number) => void): void {
  const what = "the removal records";
  let entry: fs.BigIntStats;
  try {
    entry = fs.lstatSync(p, { bigint: true });
  } catch (e) {
    if (code(e) === "ENOENT") {
      return;
    }
    throw unreadable(what, p, e);
  }
  if (!entry.isFile()) {
    return;
  }
  let fd: number;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | (fs.constants.O_NOFOLLOW ?? 0));
  } catch (e) {
    throw unreadable(what, p, e);
  }
  try {
    const opened = fs.fstatSync(fd, { bigint: true });
    const after = fs.lstatSync(p, { bigint: true });
    if (!opened.isFile() || opened.dev !== entry.dev || opened.ino !== entry.ino || after.dev !== entry.dev || after.ino !== entry.ino) {
      throw new NoVerdict(`${what} ${shown(p)} are not the file their name held a moment ago`);
    }
    use(fd);
  } catch (e) {
    throw unreadable(what, p, e);
  } finally {
    fs.closeSync(fd);
  }
}

// digestArtifact is the SHA-256 of the artifact's bytes, read in chunks,
// or null when no artifact is at the path: nothing there, something above
// it that is not a directory, or a directory in its place.
export function digestArtifact(p: string): string | null {
  try {
    return withRegular(p, "the artifact", (fd) => {
      const hash = crypto.createHash("sha256");
      const buffer = Buffer.alloc(chunk);
      for (;;) {
        const read = fs.readSync(fd, buffer, 0, buffer.length, null);
        if (read === 0) {
          return hash.digest("hex");
        }
        hash.update(buffer.subarray(0, read));
      }
    });
  } catch (e) {
    const c = code(e);
    if (c === "ENOENT" || c === "ENOTDIR") {
      return null;
    }
    if (e instanceof NoVerdict && fs.statSync(p, { throwIfNoEntry: false })?.isDirectory()) {
      return null;
    }
    throw unreadable("the artifact", p, e);
  }
}

// eachDecisionRecord walks the directory (§4 step 6) and hands each
// candidate to visit: a regular file whole, and each line of a .jsonl file.
// Step 7 reads a candidate's bytes; a .jsonl file whole comes without
// them, since step 7 reads its lines and not the file. An empty line is no
// candidate.
export function eachDecisionRecord(anchor: Anchor, budget: Budget, visit: (candidate: Read) => void): void {
  if (anchor.absent) {
    return;
  }
  const p = anchor.path;
  // The walk takes the directory as its path is spelled and follows no
  // link: named without a trailing separator, a link to a directory is a
  // link, and the walk stops at it; with one, the platform resolves it.
  let top: fs.Stats;
  try {
    top = fs.lstatSync(p);
  } catch (e) {
    throw unreadable("the decision-record directory", p, e);
  }
  if (!top.isDirectory()) {
    return;
  }
  // Names are read as the bytes they are, and paths made of them, so two
  // files whose names decode alike are two candidates. A directory is read
  // an entry at a time, each file read as it is met. Each directory still
  // to walk is kept as a string of its path's bytes, a character a byte
  // (Latin-1), which holds any bytes and, unlike a small buffer, shares its
  // storage with nothing it could keep alive; it is charged to the budget
  // until it is walked.
  const separator = Buffer.from(path.sep);
  const dirs: string[] = [];
  const cost = (dir: string) => entryCost + 2 * dir.length;
  const push = (dir: Buffer) => {
    const kept = dir.toString("latin1");
    budget.charge(cost(kept), "the decision-record directories still to walk");
    dirs.push(kept);
  };
  push(Buffer.from(p));
  for (let dir = dirs.pop(); dir !== undefined; dir = dirs.pop()) {
    budget.refund(cost(dir));
    const parent = Buffer.from(dir, "latin1");
    try {
      eachEntry(parent, "under the decision-record directory,", (name, entry) => {
        const at = Buffer.concat([parent, separator, name]);
        if (entry.isDirectory()) {
          push(at);
        } else if (entry.isFile()) {
          readCandidate(at, name, visit);
        }
        // a link is not followed, and nothing else is a file
      });
    } catch (e) {
      throw unreadable("under the decision-record directory,", parent, e);
    }
  }
}

// readCandidate hands visit the candidates of one regular file under the
// decision-record directory: the file whole, and each line of a .jsonl file.
function readCandidate(at: Buffer, name: Buffer, visit: (candidate: Read) => void): void {
  const what = "under the decision-record directory, the file";
  try {
    withRegular(at, what, (fd) => {
      if (endsWith(name, ".jsonl")) {
        // A line is a candidate when it is not empty under either reading:
        // a line of a carriage return alone is one under the exact reading
        // only.
        const whole = eachLine(fd, (line) => {
          if (line.bytes === null || line.bytes.length > 0 || line.exact?.empty === false) {
            visit(line);
          }
        });
        visit({ digest: whole, bytes: null, opensObject: false });
        return;
      }
      const file = new Accumulating();
      const buffer = Buffer.alloc(chunk);
      for (;;) {
        const read = fs.readSync(fd, buffer, 0, buffer.length, null);
        if (read === 0) {
          break;
        }
        file.add(buffer.subarray(0, read));
      }
      visit(file.done());
    });
  } catch (e) {
    throw unreadable(what, at, e);
  }
}
