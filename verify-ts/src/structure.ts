// The structural conditions of §1.4 order 1, by the receipt's version.
// Each is a condition of form -- presence, type, enumeration, shape, the
// form of a string -- and none is relational: whether prevSignature names
// the previous receipt, whether a citation resolves, whether a digest
// matches bytes, is each checked at its own stage.

import { isIPv6 } from "node:net";

import { member, negative } from "./json.ts";
import type { ObjectValue, Value } from "./json.ts";
import { citations, isFlatToken } from "./citations.ts";
import { displayRefused } from "./display-policy-table.ts";

const digestForm = /^sha256:[0-9a-f]{64}$/;
const signatureV3Form = /^[0-9a-f]{128}$/;

function isString(v: Value | undefined): v is Extract<Value, { type: "string" }> {
  return v?.type === "string";
}

function isDigest(v: Value | undefined): boolean {
  return isString(v) && digestForm.test(v.value);
}

// The signed admission contains no operator-only configuration material.
export function isConfigAdmission(v: Value | undefined): boolean {
  if (v?.type !== "object" || v.members.length !== 2 ||
      !["admissionVersion", "configCommitment"].every(n => v.members.filter(m => m.name === n).length === 1)) return false;
  const version = member(v, "admissionVersion");
  return isString(version) && version.value === "1" && isDigest(member(v, "configCommitment"));
}

// A key id is §1.2's: the first 32 characters of a SHA-256 in hex, whose
// case §1.2 leaves unstated.
function isKeyId(v: Value | undefined): boolean {
  return isString(v) && /^[0-9a-fA-F]{32}$/.test(v.value);
}

function isInteger(v: Value | undefined): boolean {
  return v?.type === "number" && v.integral;
}

// A nullable member is present, as null or as its stated shape.
function nullableString(v: Value | undefined): boolean {
  return v?.type === "null" || isString(v);
}

function nullableDigest(v: Value | undefined): boolean {
  return v?.type === "null" || isDigest(v);
}

// structureV2 is order 1 for a receipt that is not version 3 (§1.4): a
// signature present and hex, callIndex an integer, and resultDigest a
// digest. A version 2 signature's hex may be of either case; one of
// another length than an Ed25519 signature's fails at order 4.
export function structureV2(r: ObjectValue): boolean {
  const signature = member(r, "signature");
  return (
    isString(signature) &&
    /^(?:[0-9a-fA-F]{2})*$/.test(signature.value) &&
    isInteger(member(r, "callIndex")) &&
    isDigest(member(r, "resultDigest"))
  );
}

// An identity: the issuer and subject of a verified token, and the digest
// of its bytes.
function isIdentity(v: Value | undefined): boolean {
  return (
    v?.type === "object" &&
    isString(member(v, "issuer")) &&
    isString(member(v, "subject")) &&
    isDigest(member(v, "tokenDigest"))
  );
}

// An adapter: the program that fetched or performed, by name, version and
// digest.
function isAdapter(v: Value | undefined): boolean {
  return (
    v?.type === "object" &&
    isString(member(v, "name")) &&
    isString(member(v, "version")) &&
    isDigest(member(v, "digest"))
  );
}

const shapes = new Set(["airbyte", "mcp", "http", "command"]);

// isRemoteEndpoint is the form of a remote MCP server's endpoint (§1.2a,
// ADR-0015; testdata/remote-endpoints/cases.json is the table it is tested
// against): at most 2048 characters, each from U+0021 to U+007E; no "?"
// and no "#"; "https://" or "http://"; then an authority, a host and
// optionally ":" and a port; then nothing, or "/" and a path. The host is
// a name of letters, digits, "-", "." and "_", or "[", an IPv6 address, and
// "]", so no "@" is in the authority and no user is named;
// the port a decimal from 1 to 65535 with no leading zero; and every "%" in
// the path is followed by exactly two hexadecimal digits. An "@" in the
// path names no user, and is a path's character like any other. After "http://", the host is a loopback
// address written as one, an IPv4 address of 127.0.0.0/8 in dotted decimal
// or [::1]; a name is not one, localhost included.
export function isRemoteEndpoint(s: string): boolean {
  if (s.length > 2048 || !/^[\x21-\x7e]*$/.test(s) || /[?#]/.test(s)) {
    return false;
  }
  const scheme = /^(https?):\/\/(.*)$/s.exec(s);
  if (scheme === null) {
    return false;
  }
  const rest = scheme[2]!;
  const slash = rest.indexOf("/");
  const authority = slash < 0 ? rest : rest.slice(0, slash);
  const path = slash < 0 ? "" : rest.slice(slash + 1);
  const split = splitAuthority(authority);
  if (split === null || split.host === "") {
    return false;
  }
  if (!/^[A-Za-z0-9._-]+$/.test(split.host) && !/^\[[0-9A-Fa-f:.]+\]$/.test(split.host)) {
    return false;
  }
  if (split.host.startsWith("[") && !isIPv6Address(split.host.slice(1, -1))) {
    return false;
  }
  if (split.port !== null && (!/^[1-9][0-9]{0,4}$/.test(split.port) || Number(split.port) > 65535)) {
    return false;
  }
  if (/%(?![0-9A-Fa-f]{2})/.test(path)) {
    return false;
  }
  return scheme[1] === "https" || isLoopbackHost(split.host);
}

// isIPv6Address is an IPv6 address in the form RFC 3986 names IPv6address
// (§1.2a): eight groups of one to four hexadecimal digits separated by ":",
// "::" standing once for one or more groups of zeros, and the last two
// groups optionally an IPv4 address in dotted decimal, each part from 0 to
// 255 with no leading zero; no zone.
function isIPv6Address(s: string): boolean {
  let groups = s;
  let wanted = 8;
  if (s.includes(".")) {
    const colon = s.lastIndexOf(":");
    if (colon < 0 || colon > s.indexOf(".") || !isIPv4Dotted(s.slice(colon + 1))) {
      return false;
    }
    // The address's last two groups are the IPv4 address: what is before
    // it ends in ":", or in "::" when that stands for groups before it.
    groups = s.slice(0, colon + 1);
    groups = groups.endsWith("::") ? groups : groups.slice(0, -1);
    wanted = 6;
  }
  const halves = groups.split("::");
  if (halves.length > 2) {
    return false;
  }
  const written = halves.flatMap((half) => (half === "" ? [] : half.split(":")));
  if (!written.every((group) => /^[0-9A-Fa-f]{1,4}$/.test(group))) {
    return false;
  }
  return halves.length === 2 ? written.length < wanted : written.length === wanted;
}

// isIPv4Dotted is an IPv4 address in dotted decimal, each part from 0 to
// 255 with no leading zero.
function isIPv4Dotted(s: string): boolean {
  const octets = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.exec(s);
  return octets !== null && octets.slice(1).every((o) => Number(o) <= 255);
}

// splitAuthority is an authority's host and its port, null when no ":"
// follows the host: a host in brackets runs to the first "]", any other to
// the first ":". It is null itself when the "]" is missing or anything
// but ":" follows it.
function splitAuthority(authority: string): { host: string; port: string | null } | null {
  if (!authority.startsWith("[")) {
    const colon = authority.indexOf(":");
    return colon < 0 ? { host: authority, port: null } : { host: authority.slice(0, colon), port: authority.slice(colon + 1) };
  }
  const end = authority.indexOf("]");
  if (end < 0) {
    return null;
  }
  const host = authority.slice(0, end + 1);
  const rest = authority.slice(end + 1);
  if (rest === "") {
    return { host, port: null };
  }
  return rest.startsWith(":") ? { host, port: rest.slice(1) } : null;
}

// isLoopbackHost is a loopback address written as one: [::1], or an IPv4
// address of 127.0.0.0/8 in dotted decimal, each part from 0 to 255 with
// no leading zero.
function isLoopbackHost(host: string): boolean {
  if (host === "[::1]") {
    return true;
  }
  const octets = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.exec(host);
  return octets !== null && octets[1] === "127" && octets.slice(2).every((o) => Number(o) <= 255);
}

// remoteHolds is what a remote MCP server adds to an acquisition (§1.2a,
// ADR-0015), held to its form, or true when neither member is there:
// transport and server together, on shape mcp alone; transport "http";
// server an object of a string name and a string version, another member
// of it tolerated; the endpoint of a remote server's form; and the peer
// identity "tls:sha256:" and 64 lowercase hex after "https://", null after
// "http://".
function remoteHolds(v: ObjectValue): boolean {
  const transport = member(v, "transport");
  const server = member(v, "server");
  if (transport === undefined && server === undefined) {
    return true;
  }
  const shape = member(v, "shape");
  const endpoint = member(v, "endpoint");
  const peer = member(v, "peerIdentity");
  if (
    !isString(transport) ||
    transport.value !== "http" ||
    server?.type !== "object" ||
    !isString(member(server, "name")) ||
    !isString(member(server, "version")) ||
    !isString(shape) ||
    shape.value !== "mcp" ||
    !isString(endpoint) ||
    !isRemoteEndpoint(endpoint.value)
  ) {
    return false;
  }
  if (endpoint.value.startsWith("https://")) {
    return isString(peer) && /^tls:sha256:[0-9a-f]{64}$/.test(peer.value);
  }
  return peer?.type === "null";
}

export function isActionDelivery(v: Value): boolean {
  if (v.type !== "object" || v.members.length !== 3 || !v.members.every(m => ["key", "contract", "outcome"].includes(m.name))) return false;
  const key = member(v,"key"), outcome = member(v,"outcome");
  return isString(key) && /^[0-9a-f]{64}$/.test(key.value) && isDigest(member(v,"contract")) && isString(outcome) && ["response","uncertain"].includes(outcome.value);
}
export function isActionReconciliation(v: Value): boolean {
  if (v.type !== "object" || v.members.length !== 4 || !v.members.every(m => ["action","key", "contract", "outcome"].includes(m.name))) return false;
  const key = member(v,"key"), outcome = member(v,"outcome"), action = member(v,"action");
  if (action?.type !== "object" || action.members.length !== 3 || !action.members.every(m => ["sessionId","callIndex","signature"].includes(m.name))) return false;
  return isString(key) && /^[0-9a-f]{64}$/.test(key.value) && isDigest(member(v,"contract")) && isString(outcome) && ["committed","unknown"].includes(outcome.value) && citations({type:"array",items:[action]}) !== null;
}

function isAcquisition(v: Value | undefined): boolean {
  if (v?.type !== "object") {
    return false;
  }
  const shape = member(v, "shape");
  const pageItems = member(v, "pageItems");
  const provenance = member(v, "descriptorProvenance");
 const reconciliation=member(v,"reconciliation");
  return (
    (reconciliation===undefined || isActionReconciliation(reconciliation)) &&
 isAdapter(member(v, "adapter")) &&
    isString(shape) &&
    shapes.has(shape.value) &&
    (provenance === undefined || (shape.value === "mcp" && isDescriptorProvenance(provenance))) &&
    nullableString(member(v, "endpoint")) &&
    nullableDigest(member(v, "statement")) &&
    nullableString(member(v, "snapshot")) &&
    nullableString(member(v, "peerIdentity")) &&
    nullableDigest(member(v, "schema")) &&
    nullableString(member(v, "upstreamToken")) &&
    (pageItems === undefined || (pageItems.type === "array" && pageItems.items.every(isDigest))) &&
    isString(member(v, "observedAt")) &&
    remoteHolds(v)
  );
}

export function isBindingReference(s: string): boolean {
  const parts = s.split("@");
  return parts.length === 2 && parts[0] !== "" && parts[0] !== "." && parts[0] !== ".." && !/[\\/]/.test(parts[0]!) && /^sha256:[0-9a-f]{64}$/.test(parts[1]!);
}

function isDescriptorProvenance(v: Value): boolean {
  if (v.type !== "object" || v.members.length !== 3 || !v.members.every(m => ["snapshot", "statement", "binding"].includes(m.name))) return false;
  const binding = member(v, "binding");
  return isDigest(member(v, "snapshot")) && isDigest(member(v, "statement")) && isString(binding) && isBindingReference(binding.value);
}

// toolTransportHolds is what a write to a remote MCP server adds to an
// action's tool (§1.2a, #268), held to its form, or true when it adds
// nothing: transport, when present, is "http", on shape mcp alone, and the
// endpoint is then a string of a remote server's form. Without transport
// the endpoint is the platform's, a string or null, held to nothing more:
// it may even begin with "https://", so its spelling says nothing of the
// transport.
function toolTransportHolds(tool: ObjectValue): boolean {
  const transport = member(tool, "transport");
  if (transport === undefined) {
    return true;
  }
  const shape = member(tool, "shape");
  const endpoint = member(tool, "endpoint");
  return (
    isString(transport) &&
    transport.value === "http" &&
    isString(shape) &&
    shape.value === "mcp" &&
    isString(endpoint) &&
    isRemoteEndpoint(endpoint.value)
  );
}

// isActionClaims is what an action receipt and a dry-run receipt (§1.2c) both
// carry of an action: the requester, the decision, the citations, the tool,
// the request, the policy and the approvals.
export function isActionClaims(v: Value | undefined): v is ObjectValue {
  if (v?.type !== "object") {
    return false;
  }
  const decision = member(v, "decision");
  const recordBytes = decision?.type === "object" ? member(decision, "recordBytes") : undefined;
  const cites = member(v, "cites");
  const tool = member(v, "tool");
  const policy = member(v, "policy");
  const approvals = member(v, "approvals");
  const resolved = member(v, "approvalsResolved");
  return (
    isIdentity(member(v, "requester")) &&
    decision?.type === "object" &&
    isDigest(member(decision, "recordDigest")) &&
    isDigest(member(decision, "packDigest")) &&
    // how the record was found: optional, and "exact" when present
    (recordBytes === undefined || (recordBytes.type === "string" && recordBytes.value === "exact")) &&
    cites !== undefined &&
    citations(cites) !== null &&
    tool?.type === "object" &&
    isString(member(tool, "shape")) &&
    nullableString(member(tool, "endpoint")) &&
    isString(member(tool, "name")) &&
    // a write to a remote server: its transport, and its endpoint of the form
    toolTransportHolds(tool) &&
    isDigest(member(v, "request")) &&
    // the policy the write was held to: optional, and a digest when present
    (policy === undefined || isDigest(policy)) &&
    // the approval records the requester cites (ADR-0054): optional, and of
    // their form when present
    (approvals === undefined || isApprovals(approvals)) &&
    // the gateway's mark that every citation resolved before the write
    // (ADR-0063): optional, true when present, and only beside approvals
    (resolved === undefined || (resolved.type === "boolean" && resolved.value && approvals !== undefined))
  );
}

// isApprovals is action.approvals' form: 1 to 8 entries, each exactly {kind,
// id, digest}; kind "single" or "standing"; id of the scope identifier's
// form, and no id twice; digest "sha256:" and 64 lowercase hexadecimal
// characters.
export function isApprovals(v: Value): boolean {
  if (v.type !== "array" || v.items.length === 0 || v.items.length > 8) {
    return false;
  }
  const seen = new Set<string>();
  for (const e of v.items) {
    if (e.type !== "object" || e.members.length !== 3) {
      return false;
    }
    const kind = member(e, "kind");
    const id = member(e, "id");
    if (!isString(kind) || (kind.value !== "single" && kind.value !== "standing")) {
      return false;
    }
    if (!isString(id) || !isScopeIdentifier(id.value) || seen.has(id.value) || !isDigest(member(e, "digest"))) {
      return false;
    }
    seen.add(id.value);
  }
  return true;
}

function isAction(v: Value | undefined): boolean {
  if (!isActionClaims(v)) {
    return false;
  }
  const delivery = member(v, "delivery");
  return (delivery === undefined || isActionDelivery(delivery)) && isAdapter(member(v, "adapter")) && isString(member(v, "observedAt"));
}

// isWitnessOrigin is the form of a witness's origin (§1.2a, ADR-0014):
// "https://" or "http://", a host in lowercase, ":" and a port in decimal
// with no leading zero, from 1 to 65535, and nothing after; "http" only
// with a loopback address written as one -- an IPv4 address of
// 127.0.0.0/8 in dotted decimal, or [::1] -- and at most 2048 characters.
// A host is a name of lowercase letters, digits and hyphens in labels
// joined by single dots, or an IPv6 address of lowercase hexadecimal and
// colons in brackets.
export function isWitnessOrigin(s: string): boolean {
  if (s.length > 2048) {
    return false;
  }
  const scheme = /^(https?):\/\/(.*)$/s.exec(s);
  if (scheme === null) {
    return false;
  }
  const rest = scheme[2]!;
  const colon = rest.lastIndexOf(":");
  if (colon < 0) {
    return false;
  }
  const host = rest.slice(0, colon);
  const port = rest.slice(colon + 1);
  if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
    return false;
  }
  if (scheme[1] === "http") {
    if (host === "[::1]") {
      return true;
    }
    const octets = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.exec(host);
    return octets !== null && octets[1] === "127" && octets.slice(2).every((o) => Number(o) <= 255);
  }
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(host)) {
    return true;
  }
  return /^\[[0-9a-f:]+\]$/.test(host) && isIPv6(host.slice(1, -1));
}

// isWitness is the witness member's form (§1.2a): an object whose origin
// is a witness's origin and whose keyId and trail are each 32 lowercase
// hexadecimal characters. A member it does not name is tolerated.
function isWitness(v: Value | undefined): boolean {
  if (v?.type !== "object") {
    return false;
  }
  const origin = member(v, "origin");
  const keyId = member(v, "keyId");
  const trail = member(v, "trail");
  return (
    isString(origin) &&
    isWitnessOrigin(origin.value) &&
    isString(keyId) &&
    /^[0-9a-f]{32}$/.test(keyId.value) &&
    isString(trail) &&
    /^[0-9a-f]{32}$/.test(trail.value)
  );
}

// refusedByPolicy is whether display policy 1 refuses the code point: a
// search of its ranges.
function refusedByPolicy(cp: number): boolean {
  let lo = 0;
  let hi = displayRefused.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [first, last] = displayRefused[mid]!;
    if (cp < first) {
      hi = mid - 1;
    } else if (cp > last) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

// isScopeIdentifier is the scope member's form (§1.2a): 1 to 128 bytes of
// UTF-8, no code point display policy 1 refuses, and neither tab nor line
// feed. A string holding a surrogate alone is no UTF-8, and no scope
// identifier. Nothing is folded, trimmed or normalized.
export function isScopeIdentifier(s: string): boolean {
  if (!s.isWellFormed()) {
    return false;
  }
  const bytes = Buffer.byteLength(s, "utf8");
  if (bytes < 1 || bytes > 128) {
    return false;
  }
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp === 0x09 || cp === 0x0a || refusedByPolicy(cp)) {
      return false;
    }
  }
  return true;
}

// isPrincipal is a principal reference (§11.1): exactly kind, issuer and
// subject, the kind person or service, issuer and subject non-empty.
function isPrincipal(v: Value | undefined): v is ObjectValue {
  if (v?.type !== "object" || v.members.length !== 3) {
    return false;
  }
  const kind = member(v, "kind");
  const issuer = member(v, "issuer");
  const subject = member(v, "subject");
  return (
    isString(kind) &&
    (kind.value === "person" || kind.value === "service") &&
    isString(issuer) &&
    issuer.value !== "" &&
    isString(subject) &&
    subject.value !== ""
  );
}

// isDelegationTime is the RFC 0030 time: UTC with exactly milliseconds, of a
// date that exists.
function isDelegationTime(s: string): boolean {
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.[0-9]{3}Z$/.exec(s);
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

// namesSubject is an identity whose issuer and subject are the principal's.
function namesSubject(identity: Value | undefined, subject: ObjectValue): boolean {
  if (identity?.type !== "object") {
    return false;
  }
  const a = member(identity, "issuer");
  const b = member(identity, "subject");
  const x = member(subject, "issuer");
  const y = member(subject, "subject");
  return isString(a) && isString(b) && isString(x) && isString(y) && a.value === x.value && b.value === y.value;
}

// delegationHolds is the delegation member of a call made under a
// delegation (§11.7), held to its form, with the caller -- and an action's
// requester -- naming its subject; true when the receipt carries none. A
// member it does not name is tolerated; subject is exactly a principal
// reference.
export function delegationHolds(r: ObjectValue, kind: string): boolean {
  const d = member(r, "delegation");
  if (d === undefined) {
    return true;
  }
  if (d.type !== "object") {
    return false;
  }
  const id = member(d, "id");
  const host = member(d, "host");
  const actor = member(d, "actor");
  const admittedAt = member(d, "admittedAt");
  const subject = member(d, "subject");
  const chain = member(d, "chain");
  if (
    !isString(id) || !/^[0-9a-f]{32}$/.test(id.value) ||
    !isString(host) || !isFlatToken(host.value) ||
    !isString(actor) || !/^[0-9a-f]{32}$/.test(actor.value) ||
    !isString(admittedAt) || !isDelegationTime(admittedAt.value) ||
    !isPrincipal(subject) ||
    chain?.type !== "array" || chain.items.length < 1 || chain.items.length > 5 || !chain.items.every(isDigest)
  ) {
    return false;
  }
  if (!namesSubject(member(r, "caller"), subject)) {
    return false;
  }
  if (kind === "action") {
    const action = member(r, "action");
    return action?.type === "object" && namesSubject(member(action, "requester"), subject);
  }
  return true;
}

// reconcilerHolds is a read-back's reconciler (§11.7), held to its form, on
// an acquisition carrying reconciliation alone; true when the receipt
// carries none.
function reconcilerHolds(r: ObjectValue, kind: string): boolean {
  const rec = member(r, "reconciler");
  if (rec === undefined) {
    return true;
  }
  if (rec.type !== "object") {
    return false;
  }
  const sender = member(rec, "kind");
  const acquisition = member(r, "acquisition");
  return (
    isString(sender) &&
    ["actor", "subject", "host", "operator"].includes(sender.value) &&
    isString(member(rec, "issuer")) &&
    isString(member(rec, "subject")) &&
    kind === "acquisition" &&
    acquisition?.type === "object" &&
    member(acquisition, "reconciliation") !== undefined
  );
}

// structureV3 is order 1 for a version 3 receipt (§1.2a): every structural
// constraint it states. A member it does not name is tolerated at any
// depth, a signed one being the signer's own -- but for argumentsDigest,
// which it says does not exist in version 3.
export function structureV3(r: ObjectValue): boolean {
  const sessionId = member(r, "sessionId");
  const callIndex = member(r, "callIndex");
  const signature = member(r, "signature");
  const kind = member(r, "kind");
  const caller = member(r, "caller");
  const acquisition = member(r, "acquisition");
  const action = member(r, "action");
  const witness = member(r, "witness");
  const scope = member(r, "scope");
  const scopeSalt = member(r, "scopeSalt");
  const artifact = member(r, "artifact");
  const callRef = member(r, "callRef");
  const admission = member(r, "admission");
  if (
    !isString(sessionId) ||
    !isFlatToken(sessionId.value) ||
    callIndex?.type !== "number" ||
    !callIndex.integral ||
    negative(callIndex) ||
    !nullableString(member(r, "prevSignature")) ||
    !isString(member(r, "source")) ||
    !isDigest(member(r, "resultDigest")) ||
    !isString(member(r, "servedAt")) ||
    !isString(member(r, "authority")) ||
    !isKeyId(member(r, "keyId")) ||
    !isString(signature) ||
    !signatureV3Form.test(signature.value) ||
    !isDigest(member(r, "argumentsCommitment")) ||
    !(caller?.type === "null" || isIdentity(caller)) ||
    member(r, "argumentsDigest") !== undefined ||
    // the witness the receipt names: optional, of its form when present
    (witness !== undefined && !isWitness(witness)) ||
    // the scope identifier the source was fixed to: optional, on either
    // kind, of its form when present
    (scope !== undefined && !(isString(scope) && isScopeIdentifier(scope.value))) ||
    // the session's scope salt (ADR-0042): optional, with a scope alone, 64
    // lowercase hexadecimal characters when present
    (scopeSalt !== undefined && !(scope !== undefined && isString(scopeSalt) && /^[0-9a-f]{64}$/.test(scopeSalt.value))) ||
    // the call reference the binding was sent (ADR-0060): optional, on
    // either kind, 64 lowercase hexadecimal characters when present
    (callRef !== undefined && !(isString(callRef) && /^[0-9a-f]{64}$/.test(callRef.value))) ||
    !isString(kind) ||
    (admission !== undefined && !(kind.value === "acquisition" && isConfigAdmission(admission))) ||
    // that the call kept no payload (§1.3a): optional, on an acquisition
    // alone, and the one string when present
    (artifact !== undefined && !(isString(artifact) && artifact.value === "not-retained" && kind.value === "acquisition")) ||
    // the members of a call made under a delegation (§11.7)
    !delegationHolds(r, kind.value) ||
    !reconcilerHolds(r, kind.value)
  ) {
    return false;
  }
  switch (kind.value) {
    case "acquisition":
      return action === undefined && isAcquisition(acquisition);
    case "action":
      return acquisition === undefined && isAction(action);
    default:
      return false;
  }
}
