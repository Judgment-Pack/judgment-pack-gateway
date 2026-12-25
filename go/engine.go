package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The engine's one configuration file (docs/design/engine-config.md): it
// names platforms, credentials, the store and the signer's identity, never a
// process, and `serve --config` derives every source from it. It is read
// through the same strict parser as everything else -- duplicate names
// refused, integers only, unknown members refused by name -- so a
// misspelled key is an error, never an intention silently dropped.

// engineVersion is the newest version this engine reads; engineVersions are
// all it reads. Version 2 adds the optional `mcp` member (docs/design/
// mcp-server.md), version 3 a platform's optional `descriptors` pin
// (docs/design/tool-descriptors.md), version 4 a platform's optional
// `decisionPolicy` (docs/adr/0011-hold-a-write-to-its-decision.md), and
// version 5 a decision policy's optional `requireSignedRecord`
// (docs/adr/0012-hold-a-write-to-a-signed-record.md), version 6 the
// optional `witness` (docs/adr/0013-checkpoint-witness.md), and version 7
// the optional `witnessedBy` (docs/adr/0014-a-receipt-names-the-witness.md),
// version 8 a platform's optional `parameters`, which fill a remote
// binding's templates (binding_template.go; ADR-0015, amended 2026-10-13),
// version 9 a decision policy's optional `fix` and `closed`
// (docs/adr/0016-a-policy-fixes-a-value-and-closes-the-argument-set.md),
// version 10 a decision policy's optional `shape`, version 11 per-operation
// owner descriptor approvals, version 12 signed `descriptorStatements`, and
// version 13 the source sandbox wrapper and optional `sandbox` configuration,
// version 14 a required action key, version 15 the optional `delegation`
// (SPEC.md §11.2), version 16 a platform's optional `grant`, the
// connection grant its delegated calls are admitted under (SPEC.md §10,
// rule 3; grant_gate.go), version 17 the optional `sealOpenAtStart`,
// which seals at the start each session an earlier process left open
// (SPEC.md §3c; seal_open.go), version 18 a platform's optional
// `writeRequesters`, the requesters each write tool admits a write from
// (SPEC.md §6; write_requesters.go), and version 19 the optional
// `acceptOtherHostsOverPlainHTTP`, without which `listen` is a loopback
// address (docs/adr/0025-serve-config-listens-off-loopback-with-an-identity-when-acknowledged.md;
// engineListen), version 20 a platform's optional `scope`, the scope
// identifier its sources are fixed to (docs/adr/0026-a-scope-identifier-fixed-on-a-platform.md;
// scope.go), and version 21 a live operation's optional
// `credentials.live.tokenStep`, by which an http source obtains the access
// token it sends (docs/adr/0027-an-http-source-obtains-its-token-by-a-client-assertion.md;
// token_step.go), version 22 a platform's optional `artifact`, by which
// its sources keep no payload (docs/adr/0028-payloads-a-gateway-does-not-keep.md;
// retention.go), and version 23 the optional `measureSandboxAtStart`, by
// which the start measures every source's sandbox as its user and does not
// start where a launch of one would be refused
// (docs/adr/0030-the-engine-image-carries-the-sandbox-launcher.md;
// sandbox_at_start.go), and version 24 the optional `storage`, by which
// the PostgreSQL storage kind keeps the store and the registry in place of
// the store and registry paths (docs/adr/0032-a-configuration-names-its-storage-kind.md;
// storage_kind.go), and version 25 the storage member's optional
// `startWaitSeconds`, by which a start on the PostgreSQL kind waits for an
// instance serving the database to hand it over
// (docs/adr/0035-several-instances-on-one-postgresql-database.md, option D;
// handover.go), and version 26 the storage member's optional `instances`,
// "one" (the default) or "several", by which instances on the PostgreSQL
// kind serve one database beside one another, each session held by the
// instance that admitted its first call (ADR-0035, option C;
// store_pg_lease.go), and version 27 identity's optional `callerScopes`,
// by which a caller is held to the scope identifiers its token's scope_ids
// names and the configuration grants its subject (ADR-0037;
// caller_scopes.go) -- the check is the default at every version, and
// "unchecked" keeps the behavior before it --, and version 28 the mcp
// member's optional `scope` and `scopeFrom`, by which the MCP server serves
// platforms fixed to a scope identifier: fixed to one, or holding each caller
// to the scope identifiers its token reaches (ADR-0038; mcp_scope.go):
// a file of an earlier version without the member still loads, and one with
// it is refused by name, as any member a version does not have, and version
// 29 a live operation of the gcp-asset shape, a read-only Cloud Asset
// Inventory source with a platform's `credentials.live.tokenSource` and its
// `artifact` "retained" beside it (ADR-0039 and its Amendment;
// gcp_asset_binding.go): a binding of the shape is refused under an earlier
// version, and nothing about the other shapes changes, and version 30 the
// gcp-asset operation's optional `groups`, by which the grants an
// IAM_POLICY page makes through a group are resolved with a third,
// read-only token, opt-in and bounded (ADR-0039, Amendment (gateway #496);
// gcp_asset_groups.go): a binding with the member is refused under an
// earlier version, and a source without it serves as before, and version 31
// an http live operation's path template, a path whose one {id} segment a
// GUID fills (ADR-0040; http_request_target.go): a binding with one is
// refused under an earlier version, and a binding without one derives the
// sources it did; and version 32 (metadataTokenVersion) a token step's
// optional `federatedToken`, by which adapter-http asks the platform's
// metadata server, at the address it has built in, for the identity token it
// presents (docs/adr/0043-a-federated-token-from-the-platforms-metadata-server.md;
// token_step.go): a file with the member is refused under an earlier
// version, and the other forms are unchanged; and version 33
// (delegatedTokenVersion) a token step's `signedBy` and `subject`, a
// JWT-bearer assertion naming a delegated subject that the service account
// credentials API signs, and an http path's {numericId} and {alnumId}
// placeholders (docs/adr/0045-a-delegated-subject-token-signed-by-the-credentials-api.md;
// token_step.go, http_request_target.go): a file or binding with one is
// refused under an earlier version; and version 34
// (assertionAlgorithmVersion) a token step's `assertionAlgorithm`, RS256 or
// PS256 beside an RSA privateKey (docs/adr/0027-an-http-source-obtains-its-token-by-a-client-assertion.md,
// amendment #513; token_step.go): a file with the member is refused under an
// earlier version, and a file without it signs as before; and version 35
// (receiptSinkVersion) the optional `receiptSink`, the endpoint each receipt
// /acquire mints is delivered to before /acquire answers
// (docs/adr/0049-a-receipt-is-acknowledged-by-the-sink-before-it-is-answered.md;
// receipt_sink.go): a file with the member is refused under an earlier
// version, and a file without it serves as before; and version 37
// (sealSinkVersion) receiptSink's `seals`, each seal delivered to the sink
// after the session's receipts and acknowledged by its digest before /seal
// answers (ADR-0049, amendment of 2026-11-19; seal_sink.go): a file with the
// member is refused under an earlier version, and a sink without it is sent
// receipts alone, as before; version 36 (keyServiceSignerVersion) is the
// key service's signingKeyVersion (ADR-0050). connect raises a file to
// version 12 when a capture is signed, retaining older registrations as they
// were; it never lowers a configuration version, and it raises none to 31, 32, 33, 34, 35, 36, 37 or 38.
// Version 38 (retentionVersion) is the optional `retention`, by which
// gateway retain and gateway store retain remove a sealed session an
// acknowledgment signed under a pinned key names, once a window has passed
// (docs/adr/0048-retention-by-acknowledgment-and-store-rotation.md; retain.go):
// a file with the member is refused under an earlier version, and with no
// member nothing is removed by age. Version 39 (labelsVersion) reads the
// session a request to /acquire, /seal or /act names as a label in its
// scope's namespace, mapped to a session id the gateway mints and keeps in
// the store (docs/adr/0051-a-session-name-is-a-label-in-its-scope-mapped-to-a-minted-session-id.md;
// session_labels.go): it adds no member, and the start refuses while the
// store holds a session open that no label names. connect raises no file to
// 39 either. Version 40 (p256SignerVersion) adds signingKeyAlgorithm: a key
// service's ECDSA P-256 key version at the HSM protection level signs, and
// each record it signs names its alg (ADR-0053; signature_alg.go). Version
// 41 (delegationP256Version) lets delegation.hosts[].keys pin an issuing
// host's P-256 key as {"alg": "ES256", "key": <66 lowercase hex>}, under
// which a delegation statement holding alg "ES256" verifies (spec RFC 0030,
// amendment of 2026-11-22; delegation_config.go): an earlier version refuses
// the object form by name, and the 64-character Ed25519 form is unchanged at
// every version. connect raises no file to 41.
// Version 42 (keyHistoryV2Version) adds keyHistoryVersion: "2" answers the
// key history that marks each store continuation (ADR-0055).
// Version 43 (actScopeVersion) adds a scoped write platform, with its own
// decisionRecords and checked caller scopes (ADR-0054; act_scope.go).
// Version 44 (requestLimitsVersion) adds limits: a request rate and an
// in-flight cap for each scope and each caller within it, beside a
// gateway-wide cap on the requests not yet tied to a scope, counted by each
// instance alone (ADR-0057; limits_config.go).
// Version 45 (operatorJournalVersion) adds no member: from it the journaled
// commands begin the store's operator journal (ADR-0056; operator_journal.go).
// Version 46 (delegationScopeBindingVersion; delegation_config.go) lets an
// issuing host's entry name scopeIds, the scope identifiers its delegations
// may be bound to (spec RFC 0030 §2, Binding a chain to one scope identifier; open question 27;
// delegation_scope_binding.go): an earlier version refuses the member by
// name, and an issuing host that names none has every bound chain refused,
// at binding and at a call. connect raises no file to it.
// Version 47 (admissionReadV2Version)
// adds an issuing host's admission.readVersion and the tools/list _meta
// members descriptorDigest and versionLabel (ADR-0058; delegation_config.go).
// Version 48 (refusalJournalVersion) adds refusalJournal: each refused
// request charged to a scope is signed into that scope's refusal journal
// after it is answered (ADR-0059; refusal_journal.go).
// Version 49 (callReferenceVersion; call_reference.go) adds a platform's
// callReference: the binding's tools/call requests carry a per-call reference
// in _meta, and the receipt signs the same reference (ADR-0060). connect
// raises no file to it.
// Version 50 (sinkDeliveryV3Version; sink_delivery_v3.go) adds receiptSink's
// deliveryVersion "3", one envelope for each acquisition receipt, action
// receipt, seal and refusal entry, acknowledged by a digest under a domain
// prefix of its own, and its refusalEntries switch (ADR-0059 section 9): an
// earlier version refuses both by name, and a sink without the member is
// sent exactly what it is sent before.
// Version 51 (sharedLimitsVersion; limits_shared.go) adds limits.shared: the
// instances serving one PostgreSQL database (storage.instances "several")
// count each scope's request limits together, the rate from a row of the
// database leased in batches and the in-flight and per-caller limits split
// by the live instances (ADR-0061). An earlier version refuses the member
// by name, and a configuration without it counts as before.
// Version 52 (approvalRecordsVersion; approval_records.go) adds
// approvalRecords, the gateway's and a scoped write platform's: where the
// action's directory is named, every approval citation /act is sent is
// resolved there before anything is sent, and the receipt says so
// (ADR-0063). An earlier version refuses the member by name, and a
// configuration without it reads every citation as a claim, as before.
// Version 53 (delegatedScopeRuleVersion; token_step.go) holds a signedBy
// token step's requestScope to a rule in place of five fixed scopes: each
// scope under https://www.googleapis.com/auth/, its name ending .readonly,
// none refused by name, and /posture shows them (ADR-0045, Amendment A1).
// An earlier version keeps the five scopes, and its sources are derived as
// before. Version 53 (mixedCaseIDVersion; http_request_target.go) also has
// {alnumId} admit upper-case letters, case preserved, and adapter-http is
// told so (ADR-0045, Amendment A2); under an earlier version it is
// lowercase alone. Version 53 (identityTokenVersion) also admits
// credentials.live.tokenStep's identityToken, an upstream bearer the
// metadata server issues (ADR-0067). Version 53 (dropRootVersion;
// root_drop.go) also adds engineUser: a signer started as root switches to
// that user on every thread before anything else, keeping CAP_SETUID,
// CAP_SETGID and CAP_KILL alone, its securebits locked, and is then held to
// the non-root checks (ADR-0065). An earlier version refuses the member by
// name, and it is refused beside rootSigner. Version 53
// (storeSocketLoginVersion; pgsocket.go) also adds the socket form of the
// PostgreSQL kind's connection string, host= a directory, in which a login
// may give no password, and storage.connectorUser: the socket and its
// directory are held at each connect to an owner that is root or that uid,
// no platform's user nor the gateway's own, that no one else may write but
// the gateway's own group with no platform user a member, with the
// listening process's uid checked (ADR-0031, amended for #646). An earlier
// version refuses both, and a TCP login without a password stays refused at
// every version. Version 53 (receiptKeyWindowVersion; receipt_keys.go) also
// adds receiptKeyWindow: each receipt is signed by a short-lived key the
// key-service key admits for at most that many seconds (ADR-0068). An
// earlier version refuses the member by name, and a configuration without
// it signs every receipt with the configured signer, as before. Version 53
// (mcpPublicURLVersion; mcp_delegation.go) also adds mcp.publicURL, the URL
// a client POSTs the MCP server's messages to, for which /acquire also
// accepts a delegated call's DPoP proof (ADR-0069). An earlier version
// refuses the member by name, and a configuration without it accepts a
// proof for /acquire's own URL alone, as before. Version 53
// (platformRereadVersion; platform_reread.go) also adds no member: serve
// re-reads its configuration at SIGHUP and when a watcher sees the file
// change, adding and removing platform entries, and re-reads the caller
// identity key file (ADR-0064). An earlier version has SIGHUP as the
// rotation alone. One key, delegatedScopeRuleVersion, lists 53 below.
// Version 54 (passthroughHeaderVersion; passthrough_header.go) adds a
// remote mcp live server's passthroughHeaders: up to two headers a caller's
// call carries, which the MCP front and /acquire read and adapter-mcp is
// handed on stdin and sends on the tools/call request beside the bearer,
// never recorded (ADR-0070). An
// earlier version refuses a binding naming it, and a binding without it is
// called as before. Version 55 (descriptorRepinVersion; descriptor_repin.go)
// adds descriptorOverlapSeconds: a re-read repins a staying platform's live
// descriptors, and the pair in force before it is served for that many
// seconds to the calls that name its snapshot; /acquire reads
// descriptorSnapshot (ADR-0073). An earlier version refuses the member by
// name, refuses a staying entry that differs, and reads no snapshot.
// Version 56 (refusalLogVersion; refusal_log.go) adds refusalLog: true
// where absent, serve and the MCP front write one line on stderr for each
// refused request, after its answer, from one closed code table, and the
// refusal answers that carried no code carry one (ADR-0074); false writes
// no line. An earlier version refuses the member by name and writes and
// answers as before. Version 57 (frontUnitVersion; front_listener.go) adds
// mcp.signer: serve binds a second listener, mcp.signer.listen, that admits
// the MCP front by its platform-issued identity token and serves POST
// /acquire and POST /seal alone, the front's identity is never a caller on
// either listener, and acceptOtherHostsOverPlainHTTP acknowledges the
// front's hop where it crosses hosts in plain HTTP (ADR-0075). An earlier
// version refuses the member by name, and serves as before. Version 58
// (nonceLabelVersion; session_labels.go) adds no member: a session label of
// the nonce form, "agent-" and 64 lowercase hexadecimal characters, the
// prefix reserved for a random value of each call, is its own session's id, which the
// receipt carries, where the gateway minted one before; its first use is
// refused where the value is a session id the store holds or names already
// (ADR-0051, amended 2026-12-06). An earlier version mints an id for such a
// label as for any.
//
// Version 60 (scopeAnswersVersion; scope_answers.go) tells a caller granted
// the scope it asks for an unknown scope from a removed one, and reads
// removedScopeSealGraceSeconds, the seal grace after a removal (ADR-0078).
// Version 61 admits per-binding HTTP output and timeout bounds.
// Version 62 admits Graph read batches and eligible token-step HTTP reuse.
// Version 63 binds admission evidence and allows compatible HTTP reloads.
const httpReloadVersion = "63"

// Version 64 admits idle scoped platforms and bounded HTTP read controls.
const emptyScopesVersion = "64"

// Version 65 (frontResendVersion; mcp_resend.go) adds no member: the MCP
// front resends a call once in a new session where the signer refuses the
// front's own receipt session as held by another instance or left open
// (ADR-0084 decision 7). An earlier version relays the refusal as before.
const frontResendVersion = "65"

// Version 65 also (ADR-0084) adds storage.drainSeconds, a stopping
// instance's drain in the several-instances mode, and the open route GET
// /ready: one version, the two changes of one release.
const drainVersion = frontResendVersion

// Version 66 (ADR-0084, decision 3) adds storage.handOver, true or false,
// in the several-instances mode alone: an instance with it true marks its
// row of the start lease as stopping at its stop signal, answers a call
// into a session whose holder's row is live and marked 503
// session_handing_over, and at the end of a clean stop writes a signed
// hand-over record (SPEC.md §3h) for each open session it holds. false, or
// no member, is version 65's behaviour.
const handOverVersion = "66"

// Version 67 (recordUseVersion; record_use.go) adds three members to a
// decision policy, none of them set by default (ADR-0085): singleUse, true
// or false, which lets one action key alone act on a signed record under a
// tool's binding; maxRecordAgeSeconds, an integer from 60 to 31622400,
// past which a signed record's own time no longer admits a write; and
// requireApproval, the approval kinds of which a resolved citation must be
// among the request's (gateway #622). An earlier version refuses each by
// name.
const recordUseVersion = "67"

// Version 68 (shortWindowVersion; retain.go) lets retention.window be as
// short as 1 day (ADR-0048, amendment of 2026-12-22, §2; gateway #764):
// below it 7 days stays the least, with the same refusal, and a window of
// zero or less is refused at every version. It also admits
// receiptSink.retentionAcks (sinkRetentionAcksVersion; sink_retention_ack.go):
// each seal answered by the sink only with a retention-ack line it signs
// under retention.acknowledgedBy, which the gateway checks and keeps.
const shortWindowVersion = "68"

// Version 68 also (inFlightRereadVersion; platform_reread.go, gateway #772)
// lets a platform re-read change the request limits' in-flight values: the
// gateway-wide cap (limits.beforeScope) and the inFlight of limits.default
// and of each limits.scopes entry that gives one, outside limits.shared for
// the last two. Below it a re-read refuses any change of limits as before.
const inFlightRereadVersion = shortWindowVersion

// Version 68 also (connectionWaitVersion; admission_wait.go, gateway #772)
// adds storage.connectionWaitSeconds, from 1 to one less than
// storage.operationSeconds:
// the longest a request's store step that comes before its source and
// before any write of its own waits for a pooled connection, past which
// the request is answered 503 store_unavailable. An earlier version
// refuses it by name.
const connectionWaitVersion = shortWindowVersion

// Version 68 also (totalInFlightVersion; limits.go, gateway #772) adds
// limits.total, {"inFlight": n} from 1 to 65536: every request in flight on
// this instance, from its arrival to its answer, of every scope and of
// none, refused 429 limit_reached total-in-flight over it. Each instance
// holds its own, under limits.shared too. An earlier version refuses it by
// name.
const totalInFlightVersion = shortWindowVersion

// Version 68 also (acquisitionLogVersion; acquisition_log.go, gateway #774)
// adds acquisitionLog: true writes one line on stderr for each acquisition
// /acquire answers after its admission, with its durations, under a bound
// of its own (ADR-0074, amendment of 2026-12-22); false or absent writes
// none. /posture's timings then name the reads before the source
// (admissionConnectionWait, admissionStatements, admissionTransactions).
// An earlier version refuses the member by name.

// Version 69 (takeUpLeftOpenVersion; takeup_left_open.go, gateway #778,
// ADR-0088) changes no member: with storage.handOver on, in the
// several-instances mode on the PostgreSQL kind, a session left open by an
// instance whose row of the start lease has ended, and that no hand-over
// record or take-up line names, is taken up by another instance once it
// verifies the session's whole chain to its head from the store, and
// writes its own signed line of kind session-takeup-left-open (SPEC.md
// §3h). Every chained receipt write then also reads the series' latest
// turn, and one of another instance's is refused (faultNotFollowing), so
// the ended instance writes nothing after the take-up. A file of version
// 68 or earlier answers such a session session_left_open, as before.
const takeUpLeftOpenVersion = "69"

// Version 69 also (handOverFirstVersion; handover_stop.go, gateway #778,
// ADR-0089) changes no member: with storage.handOver on, a stopping
// instance writes the hand-over record of each session it holds with
// nothing in flight and every receipt acknowledged by the receipt sink at
// once, after its stopping mark and before its drain, and each other
// session's once nothing is in flight in it, as far as the stop's bound
// allows, rather than all of them once serving has ended. A session handed
// over is answered from then as the stop answers it (503
// instance_stopping), its seal included. A file of version 68 or earlier
// writes the records once serving has ended, as before.
const handOverFirstVersion = takeUpLeftOpenVersion

// Version 69 also (headReadVersion; session_head.go, gateway #778,
// ADR-0090) serves POST /head: a caller that may acquire into a session
// reads its head from the store -- the count of its receipts, the
// signature of the last, and whether it is open, sealed or held by another
// instance -- with nothing written, claimed or taken up, so a call whose
// answer was lost is known to have been made or not. Below it the route
// is answered as any route the gateway does not serve.
const headReadVersion = takeUpLeftOpenVersion

// Version 69 also (inFlightChangedVersion; platform_reread.go, gateway
// #783) adds one member to the operator journal's platform-reread entry:
// inFlightChanged, the sorted fixed names of the limits' in-flight values
// the re-read changed, from total, beforeScope, default and scopes (a
// scopes entry of a scope that stays), [] where none changed, written in
// every platform-reread entry, applied or refused. A file of version 68
// or earlier writes the entry without it, as before.
const inFlightChangedVersion = takeUpLeftOpenVersion

// Version 69 also (actOnPostgreSQLVersion; act_pg.go, gateway #755,
// ADR-0086, decision 6) changes no member: on the PostgreSQL kind a
// platform's write: true is admitted at the load, and /act, its dry run
// and the read-back of an uncertain dispatch are served through the
// action rows of migration 0016, one dispatch per key across the
// instances of one database. A file of version 68 or earlier refuses
// write: true on that kind at the load, and /act answers 501 there, as
// before. The filesystem kind is unchanged.
const actOnPostgreSQLVersion = takeUpLeftOpenVersion

// removalKeyVersion is the engine configuration version 70 (ADR-0092,
// point 5; gateway #808): it adds retention.removalKey, read by retain and
// store retain alone, and the statement commands, gateway removal-key and
// gateway store removal-key (removal_key_statement.go), which write the
// registry's line of kind removal-key and its operator journal entry. A
// serving instance reads no member of it and needs no file of it: a file
// of version 69 or earlier serves on this binary as before.
const removalKeyVersion = "70"

// Version 71 (approvalLookupVersion; approval_lookup.go, gateway #626,
// ADR-0063, amendment of 2026-12-25) changes no member: the start probes
// each approval-record directory, the gateway's and each scope's, with one
// scratch file made and removed, and refuses one that finds a name under
// another case or another normalization of it; /act then looks a cited
// record up by its name with no listing, in a directory held to the
// filesystem the start probed, and refuses a citation where it is not
// (approvalUnprobed). A directory where the probe cannot make its file is
// listed by each request, as before. A file of version 70 or earlier lists
// each request's levels, as before, and probes nothing.

// Version 71 also (actStoreUnavailableVersion; act_pg.go, gateway #822)
// changes no member: on the PostgreSQL kind a database failure of /act's
// read of a session's series, its admission of the series, or its read of
// who holds a dispatch marker is answered 503 store_unavailable, as an
// acquisition's is (actStoreRefusal). A file of version 70 or earlier
// answers 400 at the step, as before.
const actStoreUnavailableVersion = approvalLookupVersion

const engineVersion = approvalLookupVersion

// actScopeVersion is the engine configuration version from which a platform
// may set scope beside write: true, and /act reads scope, dryRun and
// approvals (docs/adr/0054-act-takes-a-scope-a-dry-run-is-signed-as-no-action-and-an-action-cites-approval-records.md).
// From it a platform may set scope beside write: true, with its own
// decisionRecords and checked caller scopes, and /act reads scope there
// (decision 1; act_scope.go), and dryRun and approvals everywhere (decisions
// 2 and 3; act_dry_run.go).
const actScopeVersion = "43"

var engineVersions = map[string]bool{"1": true, "2": true, "3": true, "4": true, "5": true, "6": true, "7": true, "8": true, "9": true, "10": true, "11": true, "12": true, "13": true, "14": true, "15": true, "16": true, "17": true, "18": true, "19": true, "20": true, "21": true, "22": true, "23": true, "24": true, "25": true, "26": true, "27": true, "28": true, "29": true, "30": true, "31": true, metadataTokenVersion: true, delegatedTokenVersion: true, assertionAlgorithmVersion: true, receiptSinkVersion: true, keyServiceSignerVersion: true, sealSinkVersion: true, retentionVersion: true, labelsVersion: true, p256SignerVersion: true, delegationP256Version: true, keyHistoryV2Version: true, actScopeVersion: true, requestLimitsVersion: true, operatorJournalVersion: true, delegationScopeBindingVersion: true, admissionReadV2Version: true, refusalJournalVersion: true, callReferenceVersion: true, sinkDeliveryV3Version: true, sharedLimitsVersion: true, approvalRecordsVersion: true, delegatedScopeRuleVersion: true, passthroughHeaderVersion: true, descriptorRepinVersion: true, refusalLogVersion: true, frontUnitVersion: true, nonceLabelVersion: true, multiScopeVersion: true, scopeAnswersVersion: true, httpBoundsVersion: true, httpBatchVersion: true, httpReloadVersion: true, emptyScopesVersion: true, frontResendVersion: true, handOverVersion: true, recordUseVersion: true, shortWindowVersion: true, takeUpLeftOpenVersion: true, removalKeyVersion: true, approvalLookupVersion: true}

// versionAtLeast reports whether a version this engine reads is the given
// one or later.
func versionAtLeast(version, least string) bool {
	v, _ := strconv.Atoi(version)
	l, _ := strconv.Atoi(least)
	return v >= l
}

// The frontend's user (docs/design/mcp-server.md): the MCP server runs as
// it, so no platform may, or a credentials file could belong to the user
// that process runs as.
const (
	frontendUser = "engine-mcp"
	frontendUID  = 65533
)

const maxEngineConfigBytes = 1 << 20

type engineConfig struct {
	configPath string // internal path for approval-bound adapter snapshot arguments
	// document is the file's bytes as read, which a platform re-read
	// (platformRereadVersion, platform_reread.go) holds the file read
	// again to; nil where the configuration was not read from a file
	document []byte
	// retention is the retention member (retentionVersion, retain.go); nil
	// when the configuration carries none, and nothing is removed by age.
	retention *retentionConfig
	sandbox   *engineSandbox

	authority string
	seed      string
	// signingKeyVersion names the key service's key version that signs in
	// place of the seed's key (ADR-0050); "" where the seed signs
	signingKeyVersion string
	// signingPublicKey, where it is named, is the public key signingKeyVersion's
	// key version must answer, 64 lowercase hexadecimal characters: a key
	// version whose key is another signs nothing (ADR-0050)
	signingPublicKey string
	// signingKeyAlgorithm is signingKeyVersion's algorithm (ADR-0053 §6):
	// algES256 for a P-256 key version at the key service's HSM protection
	// level, from p256SignerVersion; algEd25519, absent, otherwise.
	signingKeyAlgorithm string
	// keyHistoryVersion is "2" where the configuration asks for the key
	// history that marks each store continuation (ADR-0055 §8), and "" for
	// the history the carried one implies
	keyHistoryVersion string
	store             string
	registry          string
	decisionRecords   string
	listen            string
	catalog           string
	runtime           string
	adapters          string
	rootSigner        bool
	hostRuntime       bool
	identity          *identitySpec    // who may call; nil records caller null
	platforms         []platformConfig // in name order
	version           string
	mcp               *mcpConfig // the MCP server's own settings; nil when the configuration has none
	// approvalRecords is the gateway's approval-record directory
	// (ADR-0063), "" where the configuration names none
	approvalRecords string
	// approvalLookups is what the start's probe found of each
	// approval-record directory, by its path, from approvalLookupVersion
	// (probeApprovalDirectories); set by the start, never by the load
	approvalLookups map[string]*approvalLookup
	// receiptKeyWindow is the window, in seconds, of a short-lived
	// receipt key (ADR-0068); 0 where the configuration names none
	receiptKeyWindow int
	// witness makes the signer a checkpoint witness (ADR-0013); nil when the
	// configuration has none.
	witness *witnessSpec
	// witnessedBy names the witness each trail is registered with, which a
	// receipt minted for the trail names (ADR-0014); nil when none is.
	witnessedBy map[string]namedWitness
	// delegation makes the gateway an enforcing host of delegated calls
	// (SPEC.md §11.2); nil when the configuration has none.
	delegation *delegationSpec
	// sealOpenAtStart is the switch by which the start seals each session
	// an earlier process left open, after the interruption (SPEC.md §3c);
	// off unless the configuration sets it.
	sealOpenAtStart bool
	// measureSandboxAtStart is the switch by which the start probes every
	// source's sandbox and refuses to start unless each source would
	// launch (sandbox_at_start.go); off unless the configuration sets it.
	measureSandboxAtStart bool
	// receiptSink is where each receipt /acquire mints is delivered before
	// /acquire answers (engineVersion 35, receipt_sink.go); nil for none.
	receiptSink *receiptSinkSpec
	// limits is the limits member (requestLimitsVersion, limits_config.go);
	// nil when the configuration carries none, and nothing is counted.
	limits *limitsConfig
	// refusalJournal is the refusalJournal member (refusalJournalVersion,
	// refusal_journal.go); nil journals nothing.
	refusalJournal *refusalJournalConfig
	// storage names the PostgreSQL kind that keeps the store and the
	// registry (engineVersion 24, storage_kind.go); nil when the filesystem
	// kind keeps them at store and registry, as before the member. With it,
	// store and registry are "".
	storage *storageSpec
	// engineUser is the user a signer started as root drops to
	// (dropRootVersion, ADR-0065; root_drop.go); "" where none is named.
	engineUser string
	// removedScopeSealGrace is removedScopeSealGraceSeconds
	// (scopeAnswersVersion, ADR-0078): 0 to 3600, 0 where absent
	removedScopeSealGrace int
	// descriptorOverlap is descriptorOverlapSeconds (descriptorRepinVersion,
	// ADR-0073 §4): how long, in seconds, a repinned source's earlier pair
	// is served to the calls that name it; 300 where the member is absent,
	// 0 below the version.
	descriptorOverlap int
	// refusalLog is the refusalLog member (refusalLogVersion, ADR-0074):
	// true where absent from the version, false below it.
	refusalLog bool
	// acquisitionLog is the acquisitionLog member (acquisitionLogVersion;
	// acquisition_log.go): false where absent.
	acquisitionLog bool
	// bindings are the bindings the configuration pins, resolved with each
	// platform's parameters, as loadEngineConfigBytes loaded them: what a
	// repin holds a binding loaded at a new pin to (ADR-0073 §3), since the
	// catalog may no longer hold the one in force. nil where the
	// configuration was not loaded from a file.
	bindings map[string]binding
}

// mcpConfig is the `mcp` member (docs/design/mcp-server.md): where the MCP
// server listens, the resource it is reached as, the origins its HTTP
// transport admits, and its bounds.
type mcpConfig struct {
	listen         string
	resource       string   // the protected resource's identifier; "" when not given
	origins        []string // exact origins, when given
	originsGiven   bool     // the member was present, even empty; absent means loopback origins
	sessions       int
	idleSeconds    int
	concurrency    int
	callsPerMinute int
	// scope is the scope identifier the server is fixed to (engineVersion
	// 28, ADR-0038): it serves the tools of the platforms fixed to it alone,
	// and every acquisition it forwards names it; "" when not given.
	scope string
	// scopeFromCaller is scopeFrom: "caller" (engineVersion 28, ADR-0038):
	// the server serves each caller the tools of the sources its token
	// reaches (ADR-0037), and each acquisition names its platform's scope
	// identifier; false when not given.
	scopeFromCaller bool
	// publicURL is the URL a client POSTs this server's messages to
	// (engineVersion 53, ADR-0069): /acquire accepts a delegated call's
	// proof made for it as well as for its own URL; "" when not given.
	publicURL string
	// signer is mcp.signer (engineVersion 57, ADR-0075): the front reaches
	// the signer at its url, and the signer listens for it at its listen;
	// nil when not given, and the front reaches http://<listen>.
	signer *mcpSignerConfig
	// sealUnlisted is sealTool: false (engineVersion 57, frontUnitVersion):
	// tools/list holds no engine.seal and a call of it is answered as an
	// unknown tool, for a host whose model is never offered the seal;
	// sessions are then sealed by the host or by gateway seal-open. false
	// when not given, and with sealTool: true.
	sealUnlisted bool
}

var mcpMembers = map[string]bool{
	"listen": true, "resource": false, "origins": false,
	"sessions": false, "idleSeconds": false, "concurrency": false, "callsPerMinute": false,
	"scope": false, "scopeFrom": false, "publicURL": false, "signer": false, "sealTool": false,
}

// mcpBounds are the four bounds' defaults and ranges, in the note's order.
var mcpBounds = []struct {
	name          string
	def, min, max int
	into          func(*mcpConfig) *int
}{
	{"sessions", 64, 1, 4096, func(m *mcpConfig) *int { return &m.sessions }},
	{"idleSeconds", 1800, 60, 86400, func(m *mcpConfig) *int { return &m.idleSeconds }},
	{"concurrency", 8, 1, 64, func(m *mcpConfig) *int { return &m.concurrency }},
	{"callsPerMinute", 120, 1, 6000, func(m *mcpConfig) *int { return &m.callsPerMinute }},
}

type platformConfig struct {
	name        string
	binding     string            // name@sha256:hex
	credentials map[string]string // by operation (history, live): a path, never a value
	user        string
	uid         int    // resolved from the user database
	home        string // the user's home, from the user database
	endpoint    string
	environment []string // KEY=VALUE, for the runtime's selection, never a secret
	write       bool
	// decisionRecords is the directory a write fixed to a scope identifier
	// finds its decision record in (ADR-0054), "" for every other platform.
	decisionRecords string
	// approvalRecords is the directory a write fixed to a scope identifier
	// resolves its approval citations in (ADR-0063), "" where it names none
	// and for every other platform.
	approvalRecords string
	// descriptors pins the snapshot of the live operation's tool
	// descriptors that connect captured, sha256:<64 hex>; "" when none. The
	// frontend reads it; a new capture also has descriptorStatements provenance.
	descriptors          string
	operationDescriptors map[string]string
	descriptorStatements map[string]string
	// policies are the decision policies the operator holds write tools
	// to (ADR-0011), by tool; nil when the platform carries none.
	policies map[string]*decisionPolicy
	// parameters fill the placeholders of the platform's remote binding
	// (engineVersion 8, binding_template.go): a tenant's part of a URL and
	// of a tool's name, never a secret; nil when the platform gives none.
	parameters map[string]string
	// grant is the connection grant the platform's delegated calls are
	// admitted under (engineVersion 16, grant_gate.go): its writes, its
	// acquisitions and the read-backs of its delegated keys; nil when it
	// names none, and then no delegated call is admitted.
	grant *platformGrant
	// requesters are who may ask for a write through each write tool
	// (engineVersion 18, write_requesters.go); nil when the platform gives
	// no writeRequesters, and then every authenticated requester may.
	requesters *writeRequesters
	// scope is the scope identifier the platform's sources are fixed to
	// (engineVersion 20, scope.go): a request to one of them names it, and
	// its receipts carry it; "" when the platform gives none, and when it
	// gives scopes.
	scope string
	// scopes are the scope identifiers a platform serves, each mapped to its
	// parameters (multiScopeVersion, multi_scope.go): each is served as a
	// source of its own, its token step filled from its parameters; nil
	// only when omitted. An explicit empty map serves nothing. scopeParameters declares each
	// parameter's form.
	scopes          map[string]map[string]string
	scopeParameters map[string]string
	// scopeSlice marks one scope of a staying entry a re-read adds or
	// removes (scopeSlice in multi_scope.go); never set by a read.
	scopeSlice bool
	// httpTokenReuse admits token-step workers only under version 62.
	httpTokenReuse bool
	// tokenStep is credentials.live.tokenStep (engineVersion 21,
	// token_step.go): how the platform's http live source obtains the access
	// token it sends; nil when the source sends a member of its file.
	tokenStep *tokenStepConfig
	// notRetained is artifact: "not-retained" (engineVersion 22, SPEC.md
	// §1.3a): the platform's history and live sources write no payload to
	// the store, and their receipts say so; false when the platform keeps
	// every payload, as before the member. For a binding of the gcp-asset
	// shape it is the default, set when the configuration is resolved,
	// unless artifactRetained.
	notRetained bool
	// callReference is callReference: true (callReferenceVersion, ADR-0060):
	// the operator's opt-in for this platform's binding alone to receive a
	// per-call reference with each call, signed into its receipt.
	callReference bool
	// artifactRetained is artifact: "retained" (engineVersion 29), which
	// only a platform of the gcp-asset shape gives: the operator keeps the
	// payloads the shape does not keep by default.
	artifactRetained bool
	// tokenSource is credentials.live.tokenSource (engineVersion 29,
	// gcp_asset_binding.go): where a gcp-asset source's adapter obtains
	// its tokens, "metadata" or "key"; "" for every other platform.
	tokenSource string
}

// identitySpec is the identity member as written: the token issuer, the
// audience this engine is named as, and the file holding the issuer's
// public keys, read when the configuration is loaded and never fetched.
type identitySpec struct {
	issuer   string
	audience string
	keys     string // an absolute path to a JSON Web Key Set
	// keysNamed is keys as the configuration names it, where the start
	// held the file's way and keys became the path it resolved to
	// (version 53): what a re-read walks again (holdKeyFile)
	keysNamed string
	// keysHeld is whether a start held keys to the trusted-file rule
	// (holdKeyFile, version 53), and keysEUID the uid besides root that
	// may own it: loadIdentity then holds the file it opens to that owner
	// and mode by its descriptor (readKeyFileHeld)
	keysHeld bool
	keysEUID int
	// callers is callerScopes (version 27); its zero value, the member
	// absent, is checked with every subject "unscoped".
	callers callerScopes
}

// binding is a catalog entry: which pinned artifact serves which operation
// of a platform, with the licence of each stated.
type binding struct {
	customer bool
	// publisher is who publishes a customer server, as its binding declares
	// (publisher.go); nil where it declares none.
	publisher      *publisherDecl
	version        string
	actionRecovery map[string]*actionRecovery

	platform string
	history  *operation
	live     *operation
	// write is the operation an executor is pointed at (executor.md): the
	// same mcp shape as live, its own tools, its own credentials. Stated in
	// the binding and derived only for a platform whose configuration sets
	// write: true.
	write *operation
}

type operation struct {
	customer      bool
	name          string
	command       []string
	workspace     string
	sandboxPolicy string

	taxonomy   ToolTaxonomy
	taxonomies map[string]ToolTaxonomy
	profile    CapabilityProfile
	// toolVersions are the binding author's version labels, by allowed
	// tool (bindingVersion 2, admissionReadV2Version; ADR-0058 decision 8):
	// served in tools/list _meta as versionLabel, read as no authority.
	toolVersions map[string]string

	shape string
	image string
	args  []string // the server's own arguments inside its container (mcp)
	// url is a remote server's endpoint, instead of an image (mcp,
	// ADR-0015): the adapter reaches it over Streamable HTTP, and the
	// receipt names it as the endpoint.
	url string
	// bearer is the member of the operation's credentials file a remote
	// server is sent as its bearer credential.
	bearer string
	// headers are NAME=VALUE pairs sent to a remote server on every
	// request: a read-only header it honours, say, the server's promise.
	headers []string
	// passthrough is a remote live server's passthroughHeader (ADR-0070):
	// the header a caller's call carries and the server is sent beside the
	// bearer; nil for none.
	passthrough []passthroughHeader
	tools       []string
	probe       string // a tool a check calls once to reach the platform (mcp)
	// probeFailure is text the probe's answer begins with when the
	// platform was not reached, for a server that answers its own failure
	// as ordinary text.
	probeFailure string
	licence      string
	// http is a live operation's of the http shape (ADR-0024): what
	// adapter-http is started with; nil for every other shape.
	http *httpOperation
	// gcpAsset is a live operation's of the gcp-asset shape (ADR-0039):
	// what adapter-gcp-asset is started with; nil for every other shape.
	gcpAsset *gcpAssetOperation
}

// engineHost is what the engine asks the operating system while it holds
// a configuration to the isolation claim: who it runs as, what it may do,
// who owns a file, who a user is. Tests stand each in.
type engineHost struct {
	euid         int
	sockets      func(runtime string) []string
	capabilities func() capabilitySets
	fileOwner    func(path string) (fileOwnership, error)
	readLink     func(path string) (string, error) // where a symbolic link points
	account      func(name string) (uid int, home string, err error)
	// switching is why this process could not run the sources as the
	// users they name -- the requirement serve holds every source to
	// at start (requireUserSwitching) -- or nil.
	switching func(sources map[string]sourceSpec) error
	// executable is this binary as the kernel sees it (exeFacts).
	executable func() (exeFacts, error)
	// lookPath finds an adapter named without a directory on the engine's
	// PATH, as a launch would (exec.LookPath); nil leaves such a name to the
	// launch.
	lookPath func(file string) (string, error)
	// executableFormat holds an adapter's file to a native executable of
	// this host (readNativeExecutable) and answers the loader it names, if
	// any; nil leaves that unchecked, as a test of other things may.
	executableFormat func(path string) (loader string, err error)
	// device is the device a directory is on (stat's st_dev), by which a
	// witness's marks are held to storage apart from its log's; nil leaves
	// that unchecked, as a test of other things may.
	device func(path string) (uint64, error)
}

// exeFacts is what the engine knows about its own binary: its path, its
// permission bits, and whether it carries file capabilities, which make it
// a file that grants privilege to whoever executes it.
type exeFacts struct {
	path         string
	mode         os.FileMode
	capabilities bool
}

type fileOwnership struct {
	uid    int
	mode   os.FileMode // permission bits
	dir    bool
	link   bool // a symbolic link, judged as itself and not as its target
	sticky bool // a directory in which only a file's owner may remove or rename it
}

// engineMembers lists every member the configuration may carry and whether
// it must.
var engineMembers = map[string]bool{
	// store and registry are required unless storage is given, and absent
	// when it is (parseEngineConfig)
	"engineVersion": true, "authority": true, "seed": true, "store": false, "registry": false, "storage": false,
	"decisionRecords": true, "listen": true, "catalog": true, "platforms": true,
	"runtime": false, "adapters": false, "rootSigner": false, "hostRuntime": false, "identity": false,
	"mcp": false, "witness": false, "witnessedBy": false, "sandbox": false, "delegation": false,
	"sealOpenAtStart": false, "signingKeyVersion": false, "signingPublicKey": false, "signingKeyAlgorithm": false, "acceptOtherHostsOverPlainHTTP": false, "measureSandboxAtStart": false,
	"receiptSink": false, "retention": false, "keyHistoryVersion": false, "limits": false, "refusalJournal": false,
	"approvalRecords": false, "engineUser": false, "receiptKeyWindow": false, "descriptorOverlapSeconds": false, "removedScopeSealGraceSeconds": false, "refusalLog": false, "acquisitionLog": false,
}

var platformMembers = map[string]bool{
	"binding": true, "credentials": true, "user": true,
	"endpoint": false, "environment": false, "write": false, "descriptors": false, "operationDescriptors": false, "descriptorStatements": false,
	"decisionPolicy": false, "parameters": false, "grant": false, "writeRequesters": false,
	"scope": false, "artifact": false, "decisionRecords": false, "callReference": false,
	"approvalRecords": false, "scopes": false, "scopeParameters": false,
}

// parseEngineConfig holds the file to the shape the design note states.
func parseEngineConfig(data []byte) (engineConfig, error) {
	v, err := parseJSON(data)
	if err != nil {
		return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
	}
	obj, ok := v.(*vObject)
	if !ok {
		return engineConfig{}, errors.New("engine configuration: not an object")
	}
	if err := exactlyMembers(obj, engineMembers, "engine configuration"); err != nil {
		return engineConfig{}, err
	}
	// Without storage the filesystem kind keeps the store and the registry
	// at their paths, which are then required, as they were before the
	// member, and refused as missing where exactlyMembers refused them.
	if _, withStorage := obj.get("storage"); !withStorage {
		for _, name := range []string{"store", "registry"} {
			if _, given := obj.get(name); !given {
				return engineConfig{}, fmt.Errorf("engine configuration: missing member %q", name)
			}
		}
	}
	var cfg engineConfig
	version, _ := memberString(obj, "engineVersion")
	if !engineVersions[version] {
		return engineConfig{}, fmt.Errorf("engine configuration: unsupported engineVersion %q (latest %q)", version, engineVersion)
	}
	cfg.version = version
	if sandboxValue, present := obj.get("sandbox"); present {
		if !versionAtLeast(version, "13") {
			return engineConfig{}, errors.New("sandbox requires engineVersion 13")
		}
		var err error
		cfg.sandbox, err = parseEngineSandbox(sandboxValue)
		if err != nil {
			return engineConfig{}, err
		}
	} else if versionAtLeast(version, "13") {
		cfg.sandbox = &engineSandbox{workspaces: map[string]string{}}
	}
	if _, present := obj.get("mcp"); present && version == "1" {
		return engineConfig{}, errors.New("engine configuration: mcp is a version-2 member; engineVersion 1 has no mcp")
	}
	// With storage, neither the store's path nor the registry's is given.
	paths := []struct {
		name string
		into *string
	}{
		{"seed", &cfg.seed}, {"store", &cfg.store}, {"registry", &cfg.registry},
		{"decisionRecords", &cfg.decisionRecords}, {"catalog", &cfg.catalog},
	}
	if storageValue, present := obj.get("storage"); present {
		spec, err := parseStorage(storageValue, version)
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		for _, name := range []string{"store", "registry"} {
			if _, given := obj.get(name); given {
				return engineConfig{}, fmt.Errorf("engine configuration: %s is the filesystem kind's; with storage naming the %s kind, store and registry are not given", name, storagePostgreSQL)
			}
		}
		cfg.storage = spec
		paths = []struct {
			name string
			into *string
		}{{"seed", &cfg.seed}, {"decisionRecords", &cfg.decisionRecords}, {"catalog", &cfg.catalog}}
	}
	authority, err := requireString(obj, "authority")
	if err != nil || authority == "" {
		return engineConfig{}, errors.New("engine configuration: authority must be a non-empty string")
	}
	cfg.authority = authority
	// Every path is absolute: a path relative to wherever the engine was
	// started names nothing an operator can reason about.
	for _, m := range paths {
		s, err := requireAbsolutePath(obj, m.name)
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		*m.into = s
	}
	if cfg.approvalRecords, err = parseApprovalRecords(obj, version); err != nil {
		return engineConfig{}, err
	}
	if identityValue, present := obj.get("identity"); present {
		identity, err := requireObject(identityValue, "identity")
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		if _, present := identity.get("callerScopes"); present && !versionAtLeast(version, "27") {
			return engineConfig{}, fmt.Errorf("engine configuration: identity.callerScopes is a version-27 member; engineVersion %s has no identity.callerScopes", version)
		}
		if err := exactlyMembers(identity, map[string]bool{"issuer": true, "audience": true, "keys": true, "callerScopes": false}, "identity"); err != nil {
			return engineConfig{}, err
		}
		spec := &identitySpec{}
		if spec.issuer, err = requireString(identity, "issuer"); err != nil || spec.issuer == "" {
			return engineConfig{}, errors.New("engine configuration: identity.issuer must be the token issuer, as its tokens name it")
		}
		if spec.audience, err = requireString(identity, "audience"); err != nil || spec.audience == "" {
			return engineConfig{}, errors.New("engine configuration: identity.audience must be the audience this engine is named as in a token")
		}
		if spec.keys, err = requireAbsolutePath(identity, "keys"); err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: identity.%v", err)
		}
		if v, present := identity.get("callerScopes"); present {
			if spec.callers, err = parseCallerScopes(v); err != nil {
				return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
			}
		}
		cfg.identity = spec
	}
	if witnessValue, present := obj.get("witness"); present {
		if !versionAtLeast(version, "6") {
			return engineConfig{}, fmt.Errorf("engine configuration: witness is a version-6 member; engineVersion %s has no witness", version)
		}
		if cfg.storage != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %w", storageUnsupported("witness, which keeps its files beside the registry on disk,"))
		}
		// A submission is authenticated, by a bearer token from the
		// configured issuer (ADR-0013 §4): a witness with no issuer would
		// have nobody to take a submission from.
		if cfg.identity == nil {
			return engineConfig{}, errors.New("engine configuration: witness needs identity: a submission to a witness is authenticated by a bearer token from the configured issuer")
		}
		w, err := parseWitnessConfig(witnessValue, cfg.identity.issuer, cfg.identity.audience)
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		if err := w.apart(cfg); err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		cfg.witness = w
	}
	if delegationValue, present := obj.get("delegation"); present {
		spec, err := parseDelegationConfig(delegationValue, version, cfg.identity)
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		cfg.delegation = spec
	}
	if witnessedByValue, present := obj.get("witnessedBy"); present {
		named, err := parseWitnessedBy(witnessedByValue, version)
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		cfg.witnessedBy = named
	}
	cfg.runtime = "docker"
	if _, present := obj.get("runtime"); present {
		s, err := requireString(obj, "runtime")
		if err != nil || s == "" {
			return engineConfig{}, errors.New("engine configuration: runtime must be a non-empty string, the container runtime command (docker or podman)")
		}
		cfg.runtime = s
	}
	if _, present := obj.get("adapters"); present {
		s, err := requireAbsolutePath(obj, "adapters")
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		cfg.adapters = s
	}
	if value, present := obj.get("sealOpenAtStart"); present {
		if !versionAtLeast(version, "17") {
			return engineConfig{}, fmt.Errorf("engine configuration: sealOpenAtStart is a version-17 member; engineVersion %s has no sealOpenAtStart", version)
		}
		on, ok := value.(vBool)
		if !ok {
			return engineConfig{}, errors.New("engine configuration: sealOpenAtStart, when present, is true or false")
		}
		cfg.sealOpenAtStart = bool(on)
	}
	if value, present := obj.get("retention"); present {
		if !versionAtLeast(version, retentionVersion) {
			return engineConfig{}, fmt.Errorf("engine configuration: retention is a version-%s member; engineVersion %s has no retention", retentionVersion, version)
		}
		r, err := parseRetentionConfig(value, version)
		if err != nil {
			return engineConfig{}, err
		}
		cfg.retention = r
	}
	if value, present := obj.get("measureSandboxAtStart"); present {
		if !versionAtLeast(version, "23") {
			return engineConfig{}, fmt.Errorf("engine configuration: measureSandboxAtStart is a version-23 member; engineVersion %s has no measureSandboxAtStart", version)
		}
		on, ok := value.(vBool)
		if !ok {
			return engineConfig{}, errors.New("engine configuration: measureSandboxAtStart, when present, is true or false")
		}
		cfg.measureSandboxAtStart = bool(on)
	}
	if value, present := obj.get("receiptSink"); present {
		if !versionAtLeast(version, receiptSinkVersion) {
			return engineConfig{}, fmt.Errorf("engine configuration: receiptSink is a version-%s member; engineVersion %s has no receiptSink", receiptSinkVersion, version)
		}
		sink, err := parseReceiptSink(value, version)
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		// the sink's line is checked under the keys retention pins
		// (sink_retention_ack.go), so the member needs retention beside it
		if sink.retentionAcks {
			if cfg.retention == nil {
				return engineConfig{}, errors.New("engine configuration: receiptSink.retentionAcks checks the sink's line under retention.acknowledgedBy; a configuration without retention has no retentionAcks")
			}
			sink.retention = cfg.retention
		}
		cfg.receiptSink = sink
	}
	for _, name := range []string{"rootSigner", "hostRuntime"} {
		if _, present := obj.get(name); !present {
			continue
		}
		s, err := requireString(obj, name)
		if err != nil || s != "accepted" {
			return engineConfig{}, fmt.Errorf(`engine configuration: %s, when present, is the string "accepted" and nothing else`, name)
		}
		if name == "rootSigner" {
			cfg.rootSigner = true
		} else {
			cfg.hostRuntime = true
		}
	}
	if cfg.engineUser, err = parseEngineUser(obj, version, cfg.rootSigner); err != nil {
		return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
	}
	listen, err := requireString(obj, "listen")
	if err != nil {
		return engineConfig{}, errors.New("engine configuration: listen must be a string")
	}
	if cfg.listen, err = engineListen(obj, listen, version, cfg); err != nil {
		return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
	}
	if mcpValue, present := obj.get("mcp"); present {
		m, err := parseMCPConfig(mcpValue, version)
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		if err := mcpScopeFromRefusal(m, cfg.identity); err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		// The frontend finds the signer by the configured address and
		// nothing else, so an address the kernel picks is no address.
		if portIsZero(cfg.listen) {
			return engineConfig{}, errors.New("engine configuration: listen names port 0, which the MCP server cannot find the signer by; with mcp present the signer's port is explicit")
		}
		cfg.mcp = m
		if m.signer != nil {
			accept, _ := obj.get("acceptOtherHostsOverPlainHTTP")
			if err := frontUnitRefusal(cfg, accept == vBool(true)); err != nil {
				return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
			}
		}
	}
	platformsValue, _ := obj.get("platforms")
	platforms, err := requireObject(platformsValue, "platforms")
	if err != nil {
		return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
	}
	// An empty platforms object parses: it is what a configuration looks
	// like before its first `connect`, and serving it is refused where the
	// configuration is held to what it must name (engineRefusals).
	names := append([]string(nil), platforms.names...)
	sort.Strings(names)
	for _, name := range names {
		if err := validPlatformName(name); err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		// From platformRereadVersion a name is at most the 256 bytes a
		// platform-reread entry admits (ADR-0064 §8), so a start never
		// serves a platform whose re-read gateway verify would reject.
		if versionAtLeast(version, platformRereadVersion) && len(name) > platformNameBound {
			return engineConfig{}, fmt.Errorf("engine configuration: a platform name is at most %d bytes from engineVersion %s; one is %d", platformNameBound, platformRereadVersion, len(name))
		}
		raw, _ := platforms.get(name)
		p, err := requireObject(raw, "platform "+name)
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
		}
		if err := exactlyMembers(p, platformMembers, "platform "+name); err != nil {
			return engineConfig{}, err
		}
		pc := platformConfig{name: name}
		if pc.binding, err = requireString(p, "binding"); err != nil || !isBindingRef(pc.binding) {
			return engineConfig{}, fmt.Errorf("engine configuration: platform %s: binding must be name@sha256:<64 hex>, the name a catalog file's without / or \\", name)
		}
		// One credentials file per operation: a connector's configuration
		// and a server's environment are different files, and a binding's
		// operations each name theirs. Which operations must be named is
		// the binding's to say (resolveEngineConfig).
		credentialsValue, _ := p.get("credentials")
		credentials, err := requireObject(credentialsValue, "credentials")
		if err != nil {
			return engineConfig{}, fmt.Errorf("engine configuration: platform %s: %v", name, err)
		}
		if err := exactlyMembers(credentials, map[string]bool{"history": false, "live": false, "write": false}, "platform "+name+" credentials"); err != nil {
			return engineConfig{}, err
		}
		if len(credentials.names) == 0 {
			return engineConfig{}, fmt.Errorf("engine configuration: platform %s: credentials names no operation", name)
		}
		pc.credentials = map[string]string{}
		for _, op := range credentials.names {
			raw, _ := credentials.get(op)
			entry, err := requireObject(raw, "credentials."+op)
			if err != nil {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: %v", name, err)
			}
			if err := exactlyMembers(entry, map[string]bool{"file": true, "tokenStep": false, "tokenSource": false}, "platform "+name+" credentials."+op); err != nil {
				return engineConfig{}, err
			}
			if pc.credentials[op], err = requireAbsolutePath(entry, "file"); err != nil {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: credentials.%s.%v", name, op, err)
			}
			if stepValue, present := entry.get("tokenStep"); present {
				if pc.tokenStep, err = parseTokenStep(stepValue, name, op, version); err != nil {
					return engineConfig{}, err
				}
			}
			if sourceValue, present := entry.get("tokenSource"); present {
				if pc.tokenSource, err = parseGCPAssetTokenSource(sourceValue, name, op, version); err != nil {
					return engineConfig{}, err
				}
			}
		}
		if pc.user, err = requireString(p, "user"); err != nil || pc.user == "" {
			return engineConfig{}, fmt.Errorf("engine configuration: platform %s: user must name the OS user its adapters run as; an adapter running as the signer could read the seed", name)
		}
		if _, present := p.get("endpoint"); present {
			if pc.endpoint, err = requireString(p, "endpoint"); err != nil || pc.endpoint == "" {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: endpoint, when present, is a non-empty string", name)
			}
		}
		if envValue, present := p.get("environment"); present {
			env, err := requireObject(envValue, "environment")
			if err != nil {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: %v", name, err)
			}
			for _, key := range env.names {
				value, ok := memberString(env, key)
				if !ok || key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsAny(value, "\n\x00") {
					return engineConfig{}, fmt.Errorf("engine configuration: platform %s: environment.%s must be a string value under a variable name", name, key)
				}
				if sameEnvKey(key, "HOME") || sameEnvKey(key, "PATH") {
					return engineConfig{}, fmt.Errorf("engine configuration: platform %s: environment may not set %s; HOME is the user's own and PATH the engine's", name, key)
				}
				if sameEnvKey(key, callRefVariable) || sameEnvKey(key, callSessionIDVariable) {
					return engineConfig{}, fmt.Errorf("engine configuration: platform %s: environment may not set %s, in which the gateway hands adapter-mcp a call's reference (ADR-0060)", name, key)
				}
				if pc.tokenStep != nil && sameEnvKey(key, sealedTokenVariable) {
					return engineConfig{}, fmt.Errorf("engine configuration: platform %s: environment may not set %s, in which the signer hands the token step's sealed token to the adapter", name, key)
				}
				if pc.tokenSource != "" && sameEnvKey(key, gcpAssetSealedTokenVariable) {
					return engineConfig{}, fmt.Errorf("engine configuration: platform %s: environment may not set %s, in which the signer hands the sealed list token to the adapter", name, key)
				}
				pc.environment = append(pc.environment, key+"="+value)
			}
		}
		if w, present := p.get("write"); present {
			b, ok := w.(vBool)
			if !ok {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: write, when present, is a boolean", name)
			}
			pc.write = bool(b)
		}
		if _, present := p.get("descriptors"); present {
			if !versionAtLeast(version, "3") {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: descriptors is a version-3 member; engineVersion %s has no descriptors", name, version)
			}
			pin, ok := memberString(p, "descriptors")
			if !ok || !isDigest(pin) {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: descriptors must be sha256:<64 lowercase hex>, the digest of a snapshot", name)
			}
			pc.descriptors = pin
		}
		if pins, present := p.get("operationDescriptors"); present {
			if !versionAtLeast(version, "11") || pc.descriptors != "" {
				return engineConfig{}, errors.New("operationDescriptors requires engineVersion11 and no legacy descriptors")
			}
			obj, ok := pins.(*vObject)
			if !ok {
				return engineConfig{}, errors.New("operationDescriptors must be an object")
			}
			pc.operationDescriptors = map[string]string{}
			for _, name := range obj.names {
				pin, ok := memberString(obj, name)
				if (name != "live" && name != "write") || !ok || !isDigest(pin) {
					return engineConfig{}, errors.New("invalid operation descriptor pin")
				}
				pc.operationDescriptors[name] = pin
			}
		}
		if pins, present := p.get("descriptorStatements"); present {
			obj, ok := pins.(*vObject)
			if !versionAtLeast(version, "12") || !ok || len(obj.names) == 0 {
				return engineConfig{}, errors.New("descriptorStatements requires engineVersion12 and a nonempty object")
			}
			pc.descriptorStatements = map[string]string{}
			for _, name := range obj.names {
				pin, ok := memberString(obj, name)
				if !ok || !isDigest(pin) || (name != "live" && name != "write") {
					return engineConfig{}, errors.New("invalid descriptor statement pin")
				}
				pc.descriptorStatements[name] = pin
			}
		}
		if policiesValue, present := p.get("decisionPolicy"); present {
			if !versionAtLeast(version, "4") {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: decisionPolicy is a version-4 member; engineVersion %s has no decisionPolicy", name, version)
			}
			// A policy holds a write; a platform that allows none has
			// nothing to hold, and a policy on it would read as a hold.
			if !pc.write {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: decisionPolicy holds write tools to a decision, and the platform does not set write: true", name)
			}
			if pc.policies, err = parseDecisionPolicies(policiesValue, name, version); err != nil {
				return engineConfig{}, err
			}
		}
		if parametersValue, present := p.get("parameters"); present {
			if !versionAtLeast(version, "8") {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: parameters is a version-8 member; engineVersion %s has no parameters", name, version)
			}
			if pc.parameters, err = parsePlatformParameters(parametersValue); err != nil {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: %v", name, err)
			}
		}
		if grantValue, present := p.get("grant"); present {
			if !versionAtLeast(version, "16") {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: grant is a version-16 member; engineVersion %s has no grant", name, version)
			}
			// A grant admits every delegated call on the platform, an
			// acquisition and a read-back as well as a write (gateway #372),
			// so a platform that allows no write may name one too.
			if pc.grant, err = parsePlatformGrant(grantValue); err != nil {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: %v", name, err)
			}
		}
		if requestersValue, present := p.get("writeRequesters"); present {
			if !versionAtLeast(version, "18") {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: writeRequesters is a version-18 member; engineVersion %s has no writeRequesters", name, version)
			}
			// The lists say who may ask for a write: a platform that allows
			// none has no write to hold, and a gateway that authenticates
			// nobody has no requester to hold one to.
			if !pc.write {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: writeRequesters holds write tools to their requesters, and the platform does not set write: true", name)
			}
			if cfg.identity == nil {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: writeRequesters needs identity: a requester is who a bearer token or a delegation authenticates, and with no identity nobody is", name)
			}
			if pc.requesters, err = parseWriteRequesters(requestersValue, name, cfg.identity.issuer, cfg.delegation != nil); err != nil {
				return engineConfig{}, err
			}
		}
		if scopeValue, present := p.get("scope"); present {
			if pc.scope, err = parsePlatformScope(scopeValue, name, version, pc.write, cfg.mcp); err != nil {
				return engineConfig{}, err
			}
		}
		if err := parsePlatformScopes(p, name, version, &pc, cfg.mcp); err != nil {
			return engineConfig{}, err
		}
		var callers *callerScopes
		if cfg.identity != nil {
			callers = &cfg.identity.callers
		}
		if pc.decisionRecords, err = parsePlatformDecisionRecords(p, name, version, pc.write, pc.scope, callers); err != nil {
			return engineConfig{}, err
		}
		if pc.approvalRecords, err = parsePlatformApprovalRecords(p, name, version, pc.write, pc.scope); err != nil {
			return engineConfig{}, err
		}
		if artifactValue, present := p.get("artifact"); present {
			if pc.artifactRetained, err = parsePlatformArtifact(artifactValue, name, version, pc.write); err != nil {
				return engineConfig{}, err
			}
			pc.notRetained = !pc.artifactRetained
		}
		if v, present := p.get("callReference"); present {
			if pc.callReference, err = parsePlatformCallReference(v, name, version); err != nil {
				return engineConfig{}, err
			}
			// a platform with scopes has no source a call reference
			// reaches: its live operation is http, and its source is one
			// per scope (ADR-0077 §1, gateway #719); refused, never
			// silently ignored
			if pc.callReference && pc.scopes != nil {
				return engineConfig{}, fmt.Errorf("engine configuration: platform %s: callReference reaches an MCP server's tools/call, and a platform with scopes has none", name)
			}
		}
		cfg.platforms = append(cfg.platforms, pc)
	}
	if err := storageRefusals(&cfg); err != nil {
		return engineConfig{}, fmt.Errorf("engine configuration: %w", err)
	}
	// signingKeyVersion (ADR-0050): one key version's resource name, of its
	// closed form, from keyServiceSignerVersion; not yet beside a witness,
	// whose checkpoints the seed's key signs
	if keyValue, present := obj.get("signingKeyVersion"); present {
		if !versionAtLeast(version, keyServiceSignerVersion) {
			return engineConfig{}, fmt.Errorf("engine configuration: signingKeyVersion is a version-%s member; engineVersion %s has no signingKeyVersion", keyServiceSignerVersion, version)
		}
		named, ok := keyValue.(vString)
		if !ok || !keyVersionForm.MatchString(string(named)) {
			return engineConfig{}, fmt.Errorf("engine configuration: signingKeyVersion is one key version's resource name, %s", keyVersionFormText)
		}
		if cfg.witness != nil {
			return engineConfig{}, errors.New("engine configuration: signingKeyVersion is not yet taken beside witness, whose checkpoints the seed's key signs (ADR-0050)")
		}
		cfg.signingKeyVersion = string(named)
	}
	// keyHistoryVersion (ADR-0055 §8): "2", from keyHistoryV2Version;
	// absent, the history of version "1", as before, unless the store
	// carries one of version "2"
	if kh, present := obj.get("keyHistoryVersion"); present {
		if !versionAtLeast(version, keyHistoryV2Version) {
			return engineConfig{}, fmt.Errorf("engine configuration: keyHistoryVersion is a version-%s member; engineVersion %s has no keyHistoryVersion", keyHistoryV2Version, version)
		}
		if named, ok := kh.(vString); !ok || string(named) != keyHistoryVersion2 {
			return engineConfig{}, errors.New(`engine configuration: keyHistoryVersion is "2", or absent`)
		}
		cfg.keyHistoryVersion = keyHistoryVersion2
	}
	// signingKeyAlgorithm (ADR-0053 §6): "ES256", from p256SignerVersion and
	// only beside signingKeyVersion, since the seed stays Ed25519; absent,
	// Ed25519, as before
	if algValue, present := obj.get("signingKeyAlgorithm"); present {
		if !versionAtLeast(version, p256SignerVersion) {
			return engineConfig{}, fmt.Errorf("engine configuration: signingKeyAlgorithm is a version-%s member; engineVersion %s has no signingKeyAlgorithm", p256SignerVersion, version)
		}
		if named, ok := algValue.(vString); !ok || string(named) != algES256 {
			return engineConfig{}, errors.New(`engine configuration: signingKeyAlgorithm is "ES256", a P-256 key version at the key service's HSM protection level, or absent for Ed25519`)
		}
		if cfg.signingKeyVersion == "" {
			return engineConfig{}, errors.New("engine configuration: signingKeyAlgorithm names the algorithm of signingKeyVersion's key version, and is not given without it: the seed's key is Ed25519 (ADR-0053)")
		}
		cfg.signingKeyAlgorithm = algES256
	}
	// signingPublicKey (ADR-0050): the key version's public key, pinned
	// beside its name, as the seed's expected key is pinned elsewhere
	if keyValue, present := obj.get("signingPublicKey"); present {
		if !versionAtLeast(version, keyServiceSignerVersion) {
			return engineConfig{}, fmt.Errorf("engine configuration: signingPublicKey is a version-%s member; engineVersion %s has no signingPublicKey", keyServiceSignerVersion, version)
		}
		named, ok := keyValue.(vString)
		// each form is refused under the other algorithm (ADR-0053 §6)
		if cfg.signingKeyAlgorithm == algES256 && (!ok || !isLowerHexOfLen(string(named), publicKeyHexLen(algES256))) {
			return engineConfig{}, errors.New("engine configuration: signingPublicKey is the key version's P-256 public key under signingKeyAlgorithm ES256, its compressed point in 66 lowercase hexadecimal characters")
		}
		if cfg.signingKeyAlgorithm == algEd25519 && (!ok || !signingPublicKeyForm.MatchString(string(named))) {
			return engineConfig{}, errors.New("engine configuration: signingPublicKey is the key version's Ed25519 public key, 64 lowercase hexadecimal characters")
		}
		if cfg.signingKeyVersion == "" {
			return engineConfig{}, errors.New("engine configuration: signingPublicKey is the public key of signingKeyVersion's key version, and is not given without it")
		}
		cfg.signingPublicKey = string(named)
	}
	// retention.removalKey's pin of the signing key in force (ADR-0092,
	// point 5) is the top-level signingPublicKey where the file gives both
	if r := cfg.retention; r != nil && r.removalKey != nil && cfg.signingPublicKey != "" &&
		(r.removalKey.signingPublicKey != cfg.signingPublicKey || r.removalKey.signingKeyAlgorithm != cfg.signingKeyAlgorithm) {
		return engineConfig{}, errors.New("engine configuration: retention.removalKey.signingPublicKey, with its signingKeyAlgorithm, is the top-level signingPublicKey where the file gives both")
	}
	// the removal key is a key of its own (ADR-0092, point 4, "At load")
	if r := cfg.retention; r != nil && r.removalKey != nil {
		if err := removalKeyAtLoad(cfg); err != nil {
			return engineConfig{}, err
		}
	}
	if cfg.signingKeyVersion != "" && cfg.signingPublicKey == "" {
		if cfg.signingKeyAlgorithm == algES256 {
			return engineConfig{}, errSigningPublicKeyRequiredP256
		}
		return engineConfig{}, errSigningPublicKeyRequired
	}
	if err := decisionRecordsApart(cfg.decisionRecords, cfg.platforms, nestedAsSpelled); err != nil {
		return engineConfig{}, err
	}
	if cfg.receiptKeyWindow, err = parseReceiptKeyWindow(obj, version, cfg.signingKeyVersion != "", cfg.receiptSink); err != nil {
		return engineConfig{}, err
	}
	if cfg.descriptorOverlap, err = parseDescriptorOverlap(obj, version); err != nil {
		return engineConfig{}, err
	}
	if cfg.removedScopeSealGrace, err = parseRemovedScopeSealGrace(obj, version); err != nil {
		return engineConfig{}, err
	}
	if cfg.refusalLog, err = parseRefusalLog(obj, version); err != nil {
		return engineConfig{}, err
	}
	if cfg.acquisitionLog, err = parseAcquisitionLog(obj, version); err != nil {
		return engineConfig{}, err
	}
	if err := approvalRecordsApart(cfg.approvalRecords, cfg.platforms, nestedAsSpelled); err != nil {
		return engineConfig{}, err
	}
	if value, present := obj.get("limits"); present {
		if !versionAtLeast(version, requestLimitsVersion) {
			return engineConfig{}, fmt.Errorf("engine configuration: limits is a version-%s member; engineVersion %s has no limits", requestLimitsVersion, version)
		}
		scopes := map[string]bool{}
		for _, p := range cfg.platforms {
			for _, key := range platformScopeKeys(p) {
				scopes[key] = true
			}
		}
		limits, err := parseLimitsConfig(value, scopes, cfg.identity != nil)
		if err != nil {
			return engineConfig{}, err
		}
		if err := holdTotalLimit(limits, version); err != nil {
			return engineConfig{}, err
		}
		if err := holdSharedLimits(limits, version, cfg.storage); err != nil {
			return engineConfig{}, err
		}
		cfg.limits = limits
	}
	if value, present := obj.get("refusalJournal"); present {
		if !versionAtLeast(version, refusalJournalVersion) {
			return engineConfig{}, fmt.Errorf("engine configuration: refusalJournal is a version-%s member; engineVersion %s has no refusalJournal", refusalJournalVersion, version)
		}
		rj, err := parseRefusalJournal(value)
		if err != nil {
			return engineConfig{}, err
		}
		scopes := map[string]bool{}
		for _, p := range cfg.platforms {
			for _, key := range platformScopeKeys(p) {
				scopes[key] = true
			}
		}
		if err := holdRefusalJournal(rj, cfg.identity != nil, cfg.limits, scopes); err != nil {
			return engineConfig{}, err
		}
		cfg.refusalJournal = rj
	}
	return cfg, nil
}

// parsePlatformArtifact reads a platform's artifact (engineVersion 22,
// ADR-0028): "not-retained", on a platform that allows no write, since /act
// and its recovery read an action's result back from the store; or, from
// version 29, "retained", which a platform of the gcp-asset shape alone
// gives (gcpAssetPlatformMatch) to keep the payloads it does not keep by
// default. It reports whether the value is "retained". A refusal names the
// platform and the form, and quotes nothing of the value.
func parsePlatformArtifact(v value, name, version string, write bool) (bool, error) {
	if !versionAtLeast(version, "22") {
		return false, fmt.Errorf("engine configuration: platform %s: artifact is a version-22 member; engineVersion %s has no artifact", name, version)
	}
	s, ok := stringOf(v)
	if ok && s == artifactRetained && versionAtLeast(version, "29") {
		return true, nil
	}
	if !ok || s != artifactNotRetained {
		if versionAtLeast(version, "29") {
			return false, fmt.Errorf("engine configuration: platform %s: artifact must be the string %q or, on a platform of the gcp-asset shape, %q; a platform of another shape that keeps its payloads gives no artifact", name, artifactNotRetained, artifactRetained)
		}
		return false, fmt.Errorf("engine configuration: platform %s: artifact must be the string %q, the one value it has; a platform that keeps its payloads gives no artifact", name, artifactNotRetained)
	}
	if write {
		return false, fmt.Errorf("engine configuration: platform %s: artifact %q keeps no payload, and the platform sets write: true, whose results /act and its recovery read back from the store; a platform that keeps no payload allows no write", name, artifactNotRetained)
	}
	return false, nil
}

// parsePlatformScope reads a platform's scope (engineVersion 20, ADR-0026):
// a scope identifier of its form, on a platform that allows no write, in a
// configuration with no MCP server or one that names how it forwards a scope
// identifier (ADR-0038). A refusal names the platform and the form, and
// quotes nothing of the value.
func parsePlatformScope(v value, name, version string, write bool, mcp *mcpConfig) (string, error) {
	if !versionAtLeast(version, "20") {
		return "", fmt.Errorf("engine configuration: platform %s: scope is a version-20 member; engineVersion %s has no scope", name, version)
	}
	s, ok := stringOf(v)
	if !ok || !isScopeIdentifier(s) {
		return "", fmt.Errorf("engine configuration: platform %s: scope must be a scope identifier, %s", name, scopeForm)
	}
	// From version 27 the bytes "unscoped" are the caller scope marker
	// (ADR-0037), which names the sources of no scope identifier and is never
	// a scope identifier a caller is granted: a platform fixed to them would
	// be reached by an installation caller alone. An earlier file loads as it
	// did.
	if s == unscopedMarker && versionAtLeast(version, "27") {
		return "", fmt.Errorf("engine configuration: platform %s: scope is %q, the marker of the sources of no scope identifier from engineVersion 27, which no caller is granted as a scope identifier; fix the platform to another scope identifier, or leave scope out", name, unscopedMarker)
	}
	// Below actScopeVersion /act takes no scope: a write the platform
	// allowed would be run under a receipt that does not name it. From it
	// the write is held to the scope (ADR-0054), and the platform to checked
	// caller scopes and its own decision records (parsePlatformDecisionRecords).
	if write && !versionAtLeast(version, actScopeVersion) {
		return "", fmt.Errorf("engine configuration: platform %s: scope fixes the platform's reads to a scope identifier, /act takes none, and the platform sets write: true; a platform with a scope allows no write", name)
	}
	// An MCP server of neither form forwards an acquisition with no scope
	// member, so it could serve none of the platform's sources; one of
	// either names one on each (ADR-0038).
	if mcp != nil && !mcp.scoped() {
		return "", fmt.Errorf("engine configuration: platform %s: scope is refused beside mcp unless mcp names scope or scopeFrom (engineVersion 28), since an MCP server of neither names no scope identifier when it forwards a call", name)
	}
	return s, nil
}

// parsePlatformParameters reads a platform's parameters: an object of at
// least one string value, each name and value of its form
// (parameterProblem). Whether each fills a placeholder of the platform's
// binding is judged where the binding is read (resolveParameters).
func parsePlatformParameters(v value) (map[string]string, error) {
	obj, ok := v.(*vObject)
	if !ok || len(obj.names) == 0 {
		return nil, errors.New("parameters, when present, is an object of at least one string value")
	}
	parameters := map[string]string{}
	for _, name := range obj.names {
		value, ok := memberString(obj, name)
		if !ok {
			return nil, fmt.Errorf("parameters.%s must be a string", requestText(name))
		}
		if err := parameterProblem(name, value); err != nil {
			return nil, err
		}
		parameters[name] = value
	}
	return parameters, nil
}

// parseMCPConfig holds the `mcp` member to the note's shape: a loopback
// listen address with an explicit port, a resource identifier that is an
// absolute https URL without a fragment, exact origins, the four bounds
// within their ranges, and, from version 28, the scope identifier it is
// fixed to or that its scope identifiers are its callers' (mcp_scope.go).
func parseMCPConfig(v value, version string) (*mcpConfig, error) {
	obj, err := requireObject(v, "mcp")
	if err != nil {
		return nil, err
	}
	if _, present := obj.get("signer"); present && !versionAtLeast(version, frontUnitVersion) {
		return nil, fmt.Errorf("mcp.signer is a version-%s member; engineVersion %s has no mcp.signer", frontUnitVersion, version)
	}
	if _, present := obj.get("sealTool"); present && !versionAtLeast(version, frontUnitVersion) {
		return nil, fmt.Errorf("mcp.sealTool is a version-%s member; engineVersion %s has no mcp.sealTool", frontUnitVersion, version)
	}
	if err := exactlyMembers(obj, mcpMembers, "mcp"); err != nil {
		return nil, err
	}
	m := &mcpConfig{}
	if v, present := obj.get("sealTool"); present {
		on, ok := v.(vBool)
		if !ok {
			return nil, errors.New("mcp.sealTool, when present, is true or false")
		}
		m.sealUnlisted = !bool(on)
	}
	if v, present := obj.get("signer"); present {
		if m.signer, err = parseMCPSigner(v); err != nil {
			return nil, err
		}
	}
	if err := parseMCPScope(obj, version, m); err != nil {
		return nil, err
	}
	listen, err := requireString(obj, "listen")
	if err != nil {
		return nil, errors.New("mcp.listen must be a string")
	}
	if m.listen, err = loopbackAddress(listen); err != nil {
		return nil, fmt.Errorf("mcp.%v", err)
	}
	if portIsZero(m.listen) {
		return nil, errors.New("mcp.listen names port 0; the MCP server's port is explicit, since the resource it is reached as names it")
	}
	if _, present := obj.get("resource"); present {
		s, err := requireString(obj, "resource")
		if err != nil {
			return nil, errors.New("mcp.resource must be a string")
		}
		if err := validResourceURL(s); err != nil {
			return nil, fmt.Errorf("mcp.resource: %v", err)
		}
		m.resource = s
	}
	if _, present := obj.get("publicURL"); present {
		if !versionAtLeast(version, mcpPublicURLVersion) {
			return nil, fmt.Errorf("mcp.publicURL is a version-%s member; engineVersion %s has no mcp.publicURL", mcpPublicURLVersion, version)
		}
		s, err := requireString(obj, "publicURL")
		if err != nil {
			return nil, errors.New("mcp.publicURL must be a string")
		}
		if err := validPublicURL(s); err != nil {
			return nil, fmt.Errorf("mcp.publicURL: %v", err)
		}
		m.publicURL = s
	}
	if originsValue, present := obj.get("origins"); present {
		arr, ok := originsValue.(vArray)
		if !ok {
			return nil, errors.New("mcp.origins must be an array of origins")
		}
		// present and empty is a statement: no origin at all is admitted
		m.originsGiven = true
		for _, item := range arr {
			s, ok := item.(vString)
			if !ok {
				return nil, errors.New("mcp.origins must be an array of origins, each a string")
			}
			if err := validOrigin(string(s)); err != nil {
				return nil, fmt.Errorf("mcp.origins: %v", err)
			}
			m.origins = append(m.origins, string(s))
		}
	}
	for _, b := range mcpBounds {
		*b.into(m) = b.def
		n, present, err := integerMember(obj, b.name)
		if err != nil {
			return nil, fmt.Errorf("mcp.%s must be an integer", b.name)
		}
		if !present {
			continue
		}
		if n < int64(b.min) || n > int64(b.max) {
			return nil, fmt.Errorf("mcp.%s %d is outside %d to %d", b.name, n, b.min, b.max)
		}
		*b.into(m) = int(n)
	}
	return m, nil
}

// validResourceURL is what a protected resource's identifier must be
// (RFC 9728, RFC 8707): an absolute https URL with a host and no fragment.
func validResourceURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" || u.RawFragment != "" || strings.Contains(s, "#") {
		return fmt.Errorf("%q is not an absolute https URL without a fragment", s)
	}
	return nil
}

// validIssuerURL is what an authorization server's identifier must be
// (RFC 8414 §2): an absolute https URL with no query and no fragment.
func validIssuerURL(s string) error {
	if err := validResourceURL(s); err != nil {
		return err
	}
	if strings.ContainsAny(s, "?#") {
		return fmt.Errorf("%q carries a query or a fragment, which an issuer identifier may not", s)
	}
	return nil
}

// validOrigin is an origin as a browser sends it: scheme://host[:port],
// nothing more -- no path, no query or fragment delimiter even empty, no
// userinfo, no trailing slash.
func validOrigin(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.User != nil || strings.HasSuffix(s, "/") || strings.ContainsAny(s, "?#") || u.Opaque != "" {
		return fmt.Errorf("%q is not an origin (scheme://host[:port])", s)
	}
	return nil
}

func requireAbsolutePath(obj *vObject, name string) (string, error) {
	s, err := requireString(obj, name)
	if err != nil || s == "" {
		return "", fmt.Errorf("%s must be a non-empty absolute path", name)
	}
	return cleanAbsolutePath(name, s)
}

// platformNameBound is the longest platform name, in bytes, from
// platformRereadVersion: the bound of a name in a platform-reread entry
// (rereadPlatformForm).
const platformNameBound = 256

// validPlatformName is why a platform name cannot be one, or nil: it is a
// source name's first segment, an environment value and a word an operator
// reads, so it is neither empty nor padded, holds no separator, and is
// made of graphic characters -- no control character, no line break, no
// escape that a terminal would act on.
func validPlatformName(name string) error {
	if strings.ContainsAny(name, "/=\x00") || strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
		return fmt.Errorf("platform name %q may not be empty, padded, or contain / or =", name)
	}
	for _, r := range name {
		if !unicode.IsGraphic(r) {
			return fmt.Errorf("platform name %q may not contain a control or other non-graphic character", name)
		}
	}
	return nil
}

// cleanAbsolutePath holds a configured path to being absolute and clean.
func cleanAbsolutePath(name, s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("%s must be a non-empty absolute path", name)
	}
	if !filepath.IsAbs(s) {
		return "", fmt.Errorf("%s must be an absolute path, not %q", name, s)
	}
	// Clean as written: a "." or ".." component, or a doubled separator,
	// would be resolved by a walk in a way a reader of the file cannot see.
	if filepath.Clean(s) != s {
		return "", fmt.Errorf("%s must be a clean path, without . or .. components or a trailing separator, not %q", name, s)
	}
	return s, nil
}

// exactlyMembers refuses a member the shape does not name and a required
// one that is absent.
func exactlyMembers(obj *vObject, members map[string]bool, what string) error {
	for _, name := range obj.names {
		if _, known := members[name]; !known {
			return fmt.Errorf("%s: unknown member %q", what, requestText(name))
		}
	}
	for name, required := range members {
		if _, present := obj.get(name); required && !present {
			return fmt.Errorf("%s: missing member %q", what, name)
		}
	}
	return nil
}

// engineListen holds the configuration's listen (#400). A loopback
// address, and under engineVersion 18 or earlier any address, is held to
// loopbackAddress, as it always was; acceptOtherHostsOverPlainHTTP true
// beside a loopback address is refused, so the acknowledgment never sits
// in a file with nothing to acknowledge. From engineVersion 19 an address
// that is not loopback is held to otherHostsListen's rule, and taken only
// where the configuration has an identity -- so every endpoint but
// /registry and /publickey holds its caller to a token -- and
// acceptOtherHostsOverPlainHTTP true, which says that the tokens cross
// plain HTTP unless TLS terminates in front: either alone is refused, as a
// changed address alone must not expose the listener. Neither witness nor
// mcp is taken beside it: a witness's two reads are open to anyone, and its
// signer listens on loopback behind the front SPEC.md §6 describes; the MCP
// server reaches the signer at listen and fronts a signer on loopback. The
// address comes back as it is bound.
func engineListen(obj *vObject, listen, version string, cfg engineConfig) (string, error) {
	accept := false
	if value, present := obj.get("acceptOtherHostsOverPlainHTTP"); present {
		if !versionAtLeast(version, "19") {
			return "", fmt.Errorf("acceptOtherHostsOverPlainHTTP is a version-19 member; engineVersion %s has no acceptOtherHostsOverPlainHTTP", version)
		}
		on, ok := value.(vBool)
		if !ok {
			return "", errors.New("acceptOtherHostsOverPlainHTTP, when present, is true or false")
		}
		accept = bool(on)
	}
	if listenIsLoopback(listen) || !versionAtLeast(version, "19") {
		held, err := loopbackAddress(listen)
		if err != nil {
			return "", err
		}
		// from frontUnitVersion the member may acknowledge the front's hop
		// instead, which frontUnitRefusal decides once mcp.signer is read
		if accept && !frontHopMayAcknowledge(obj, version) {
			return "", fmt.Errorf("acceptOtherHostsOverPlainHTTP is true, and listen %s is a loopback address: the member acknowledges a listen that is not loopback, and is true only beside one", held)
		}
		return held, nil
	}
	at, err := otherHostsListen(listen)
	if err != nil {
		return "", err
	}
	var missing string
	switch {
	case cfg.identity == nil && !accept:
		missing = "this configuration has neither"
	case cfg.identity == nil:
		missing = "this configuration has no identity"
	case !accept:
		missing = "this configuration does not set acceptOtherHostsOverPlainHTTP to true"
	}
	if missing != "" {
		return "", fmt.Errorf("listen %s is not a loopback address: other hosts can reach it, so the engine listens there only with identity, "+
			"by which every endpoint but /registry and /publickey holds its caller to a token, and acceptOtherHostsOverPlainHTTP: true, "+
			"which acknowledges that the tokens cross plain HTTP unless TLS terminates in front of the engine; %s", at, missing)
	}
	if cfg.witness != nil {
		return "", fmt.Errorf("witness beside listen %s, which is not a loopback address: a witness's two reads are open to anyone, "+
			"and its signer listens on a loopback address, behind a front that passes other parties the submission, the two reads and /publickey alone", at)
	}
	if _, present := obj.get("mcp"); present {
		return "", fmt.Errorf("mcp beside listen %s, which is not a loopback address: the MCP server reaches the signer at listen, "+
			"and fronts a signer that listens on a loopback address", at)
	}
	return at.String(), nil
}

// loopbackAddress holds listen to a literal loopback address with a valid
// port: 127.0.0.1 or ::1, never a name that a resolver may map elsewhere.
// It is the signer's rule for a loopback listen, and every listen's under
// engineVersion 18 or earlier (engineListen), and the MCP server's
// mcp.listen's rule whatever the version. The address comes back in one
// spelling: the IP as the parser prints it, the port as a number.
func loopbackAddress(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("listen %q is not host:port", listen)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("listen %q is not a literal loopback address; the engine listens on 127.0.0.1 or ::1 only", listen)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 || strings.TrimSpace(port) != port || strings.HasPrefix(port, "+") || strings.HasPrefix(port, "-") {
		return "", fmt.Errorf("listen %q has no valid port", listen)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(n)), nil
}

// portIsZero says whether a listen address names port zero, by its number
// and not its spelling: "00" is as much port zero as "0".
func portIsZero(listen string) bool {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n == 0
}

func isBindingRef(ref string) bool {
	name, digest, ok := strings.Cut(ref, "@")
	return ok && name != "" && name == filepath.Base(name) && !strings.ContainsAny(name, "/\\@") && name != "." && name != ".." && isDigest(digest)
}

// loadBinding reads the catalog entry a platform names and holds it to the
// digest the configuration pinned: a catalog update never silently changes
// what a running engine reaches.
func loadBinding(catalog, ref string) (binding, error) {
	name, digest, _ := strings.Cut(ref, "@")
	path := filepath.Join(catalog, name+".json")
	data, err := readBounded(path, maxEngineConfigBytes)
	if err != nil {
		return binding{}, fmt.Errorf("binding %s: %v", ref, err)
	}
	sum := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return binding{}, fmt.Errorf("binding %s: %s does not digest to the pinned %s; the catalog changed under the configuration", ref, path, digest)
	}
	b, err := parseBinding(data)
	if err != nil {
		return binding{}, fmt.Errorf("binding %s: %v", ref, err)
	}
	if b.platform != name {
		return binding{}, fmt.Errorf("binding %s: the file names platform %q", ref, b.platform)
	}
	return b, nil
}

var bindingMembers = map[string]bool{"bindingVersion": true, "platform": true, "operations": true, "customer": false, "actionRecovery": false, "publisher": false}

// parseBinding holds a catalog entry to its shape: one entry per operation,
// each naming its shape, a digest-pinned artifact, and its licence.
func parseBinding(data []byte) (binding, error) {
	v, err := parseJSON(data)
	if err != nil {
		return binding{}, err
	}
	obj, ok := v.(*vObject)
	if !ok {
		return binding{}, errors.New("not an object")
	}
	if err := exactlyMembers(obj, bindingMembers, "binding"); err != nil {
		return binding{}, err
	}
	version, _ := memberString(obj, "bindingVersion")
	if version != "1" && version != "2" && version != "3" {
		return binding{}, fmt.Errorf("unsupported bindingVersion %q", version)
	}
	b := binding{version: version}
	if raw, present := obj.get("customer"); present {
		flag, ok := raw.(vBool)
		if !ok || !bool(flag) || (version != "2" && version != "3") {
			return binding{}, errors.New("customer must be true on a bindingVersion 2 binding")
		}
		b.customer = true
	}
	if raw, present := obj.get("publisher"); present {
		if !b.customer {
			return binding{}, errors.New("publisher is declared only on a customer binding")
		}
		if b.publisher, err = parsePublisher(raw); err != nil {
			return binding{}, err
		}
	}
	if b.platform, err = requireString(obj, "platform"); err != nil || b.platform == "" {
		return binding{}, errors.New("platform must be a non-empty string")
	}
	opsValue, _ := obj.get("operations")
	ops, err := requireObject(opsValue, "operations")
	if err != nil {
		return binding{}, err
	}
	for _, name := range ops.names {
		raw, _ := ops.get(name)
		op, err := requireObject(raw, "operation "+name)
		if err != nil {
			return binding{}, err
		}
		parsed, err := parseOperation(op, name)
		if version == "2" || version == "3" {
			parsed, err = parseTaxonomyOperation(op, name)
		}
		if err != nil {
			return binding{}, err
		}
		parsed.customer = b.customer
		if b.customer && (parsed.shape != "mcp" || parsed.probe != "") {
			return binding{}, errors.New("customer bindings contain MCP operations without probes")
		}
		if len(parsed.command) > 0 && !b.customer {
			return binding{}, errors.New("customer command bindings require customer: true and bindingVersion 2 owner declarations")
		}
		switch name {
		case "history":
			if parsed.shape != "airbyte" {
				return binding{}, fmt.Errorf("operation history is served by the airbyte shape, not %q", parsed.shape)
			}
			b.history = &parsed
		case "live":
			if parsed.shape != "mcp" && parsed.shape != "http" && parsed.shape != gcpAssetShape {
				return binding{}, fmt.Errorf("operation live is served by the mcp, the http or the gcp-asset shape, not %q", parsed.shape)
			}
			b.live = &parsed
		case "write":
			if parsed.shape != "mcp" {
				return binding{}, fmt.Errorf("operation write is served by the mcp shape, not %q", parsed.shape)
			}
			if parsed.probe != "" {
				// A check of a write source starts the server, completes the
				// handshake and lists its tools, and calls nothing: a probe
				// would call a write tool, which no check may.
				return binding{}, errors.New("operation write accepts no probe: a write source's check calls no tool")
			}
			b.write = &parsed
		default:
			return binding{}, fmt.Errorf("unknown operation %q", name)
		}
	}
	// A binding may state a write operation alone: a platform whose reads
	// are a connection's, and whose writes go through the executor.
	if b.history == nil && b.live == nil && b.write == nil {
		return binding{}, errors.New("no operation")
	}
	// An http live operation is its binding's only one (ADR-0024): a
	// platform that reads by it acts elsewhere, through another platform's
	// write, and /act reads a write platform's live operation as an MCP
	// server's.
	if b.live != nil && b.live.http != nil && (b.history != nil || b.write != nil) {
		return binding{}, errors.New("operation live of the http shape is its binding's only operation")
	}
	// So is a gcp-asset live operation (ADR-0039): a read-only source has
	// no write beside it, and nothing else reads its platform.
	if b.live != nil && b.live.gcpAsset != nil && (b.history != nil || b.write != nil) {
		return binding{}, errors.New("operation live of the gcp-asset shape is its binding's only operation")
	}
	if raw, present := obj.get("actionRecovery"); present {
		if version != "3" {
			return binding{}, errors.New("actionRecovery requires bindingVersion 3")
		}
		b.actionRecovery, err = parseActionRecovery(raw, b)
		if err != nil {
			return binding{}, err
		}
	} else if version == "3" && b.write != nil {
		return binding{}, errors.New("bindingVersion 3 write requires actionRecovery")
	}
	return b, nil
}

func (b binding) hasOwnerDeclarations() bool { return b.version == "2" || b.version == "3" }

func parseOperation(op *vObject, name string) (operation, error) {
	var o operation
	var err error
	if o.shape, err = requireString(op, "shape"); err != nil {
		return o, fmt.Errorf("operation %s: shape must be a string", name)
	}
	if o.licence, err = requireString(op, "licence"); err != nil || o.licence == "" {
		return o, fmt.Errorf("operation %s: licence must be stated", name)
	}
	switch o.shape {
	case "airbyte":
		// A streams restriction is not yet enforced at acquisition, so a
		// binding may not declare one: a restriction accepted and not
		// applied would read as applied.
		if err := exactlyMembers(op, map[string]bool{"shape": true, "image": true, "licence": true}, "operation "+name); err != nil {
			return o, err
		}
		if o.image, err = requireString(op, "image"); err != nil || !isPinnedImage(o.image) {
			return o, fmt.Errorf("operation %s: image must be pinned, name[:tag]@sha256:<64 hex>", name)
		}
	case "mcp":
		if err := exactlyMembers(op, map[string]bool{"shape": true, "server": true, "licence": true, "tools": true, "probe": false}, "operation "+name); err != nil {
			return o, err
		}
		serverValue, _ := op.get("server")
		server, err := requireObject(serverValue, "server")
		if err != nil {
			return o, fmt.Errorf("operation %s: %v", name, err)
		}
		if _, command := server.get("command"); command {
			if err := exactlyMembers(server, map[string]bool{"command": true, "workspace": true, "sandboxPolicy": false}, "customer server"); err != nil {
				return o, err
			}
			words, _ := server.get("command")
			argv, ok := words.(vArray)
			if !ok || len(argv) == 0 || len(argv) > 128 {
				return o, errors.New("customer server.command must contain 1 to 128 words")
			}
			for _, word := range argv {
				s, ok := word.(vString)
				if !ok || s == "" || len(s) > 4096 || strings.ContainsAny(string(s), "\r\n\x00") {
					return o, errors.New("customer server.command has an invalid word")
				}
				o.command = append(o.command, string(s))
			}
			o.workspace, err = requireString(server, "workspace")
			if err != nil || !filepath.IsAbs(o.workspace) {
				return o, errors.New("customer server.workspace must be an absolute directory")
			}
			if _, present := server.get("sandboxPolicy"); present {
				o.sandboxPolicy, err = requireString(server, "sandboxPolicy")
				if err != nil || !filepath.IsAbs(o.sandboxPolicy) {
					return o, errors.New("customer server.sandboxPolicy must be an absolute policy-file path")
				}
			}
		} else if _, remote := server.get("url"); remote {
			if err := parseRemoteServer(server, name, &o); err != nil {
				return o, err
			}
		} else if err := exactlyMembers(server, map[string]bool{"image": true, "args": false}, "operation "+name+" server"); err != nil {
			return o, err
		} else if o.image, err = requireString(server, "image"); err != nil || !isPinnedImage(o.image) {
			return o, fmt.Errorf("operation %s: server.image must be pinned, name[:tag]@sha256:<64 hex>", name)
		}
		if argsValue, present := server.get("args"); present {
			// The server's own arguments, handed to the adapter after "--"
			// and by it to the runtime after the image: each one word as
			// written, since the engine builds the command line and splits
			// nothing.
			args, ok := argsValue.(vArray)
			if !ok || len(args) == 0 {
				return o, fmt.Errorf("operation %s: server.args, when present, is a non-empty array of the server's arguments", name)
			}
			for _, a := range args {
				s, ok := a.(vString)
				if !ok || s == "" || strings.ContainsAny(string(s), "\n\x00") {
					return o, fmt.Errorf("operation %s: server.args must be non-empty strings without newlines", name)
				}
				o.args = append(o.args, string(s))
			}
		}
		toolsValue, _ := op.get("tools")
		tools, ok := toolsValue.(vArray)
		if !ok || len(tools) == 0 {
			return o, fmt.Errorf("operation %s: tools must be a non-empty array of tool names", name)
		}
		for _, t := range tools {
			s, ok := t.(vString)
			if !ok || s == "" || strings.Contains(string(s), ",") {
				return o, fmt.Errorf("operation %s: tools must be non-empty names without commas", name)
			}
			// A remote server's tool may name a placeholder its platform's
			// parameters fill (binding_template.go); an image's tools are
			// names as written.
			if o.url != "" {
				if _, err := templatePlaceholders(string(s)); err != nil {
					return o, fmt.Errorf("operation %s: a tool %v", name, err)
				}
			}
			o.tools = append(o.tools, string(s))
		}
		// The probe is the tool a check calls once to establish that the
		// server reaches its platform: one of the tools the operation may
		// call, so a check calls nothing an acquisition could not.
		if probeValue, present := op.get("probe"); present {
			probe, err := requireObject(probeValue, "probe")
			if err != nil {
				return o, fmt.Errorf("operation %s: probe, when present, is an object naming a tool", name)
			}
			if err := exactlyMembers(probe, map[string]bool{"tool": true, "failure": false}, "operation "+name+" probe"); err != nil {
				return o, err
			}
			if o.probe, err = requireString(probe, "tool"); err != nil || o.probe == "" {
				return o, fmt.Errorf("operation %s: probe.tool names a tool", name)
			}
			found := false
			for _, t := range o.tools {
				found = found || t == o.probe
			}
			if !found {
				return o, fmt.Errorf("operation %s: probe %q is not one of its tools", name, o.probe)
			}
			if _, present := probe.get("failure"); present {
				if o.probeFailure, err = requireString(probe, "failure"); err != nil || o.probeFailure == "" {
					return o, fmt.Errorf("operation %s: probe.failure, when present, is the text a failed answer begins with", name)
				}
				// Matched as written on both sides; a prefix that begins or
				// ends with whitespace is one the operator did not mean.
				if strings.TrimSpace(o.probeFailure) != o.probeFailure {
					return o, fmt.Errorf("operation %s: probe.failure may not begin or end with whitespace", name)
				}
			}
		}
	case "http":
		if err := parseHTTPOperation(op, name, &o); err != nil {
			return o, err
		}
	case gcpAssetShape:
		if err := parseGCPAssetOperation(op, name, &o); err != nil {
			return o, err
		}
	default:
		return o, fmt.Errorf("operation %s: unknown shape %q", name, o.shape)
	}
	return o, nil
}

// remoteHeaderName is a header's name as a token; reservedRemoteHeaders
// are the names adapter-mcp refuses as a fixed header -- a credential's,
// the protocol's, the client's and the transport's -- refused in a binding
// before the engine starts rather than at every run.
var (
	remoteHeaderName      = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]+$`)
	reservedRemoteHeaders = map[string]bool{
		"authorization": true, "proxy-authorization": true, "cookie": true, "mcp-session-id": true, "mcp-protocol-version": true,
		"last-event-id": true, "content-type": true, "accept": true, "content-length": true, "host": true,
		"transfer-encoding": true, "connection": true, "accept-encoding": true,
	}
)

// parseRemoteServer holds an mcp operation's remote server to its shape
// (ADR-0015): exactly url, bearer and, optionally, headers; the url of a
// remote server's endpoint form, which the receipt will carry; bearer the
// member of the operation's credentials file sent as the credential, which
// a platform's credentials name a file for; and each header NAME=VALUE of
// a name an operator may fix.
func parseRemoteServer(server *vObject, name string, o *operation) error {
	if err := exactlyMembers(server, map[string]bool{"url": true, "bearer": true, "headers": false, "passthroughHeaders": false}, "operation "+name+" server"); err != nil {
		return err
	}
	var err error
	if o.url, err = requireString(server, "url"); err != nil {
		return fmt.Errorf("operation %s: server.url must be %s", name, remoteEndpointForm)
	}
	// A URL may be a template whose placeholders a platform's parameters
	// fill (binding_template.go): held here to the template's rules, and,
	// once resolved, to the endpoint form, before the engine starts.
	placeholders, err := templatePlaceholders(o.url)
	if err != nil {
		return fmt.Errorf("operation %s: server.url %v", name, err)
	}
	if len(placeholders) > 0 {
		if err := urlTemplateProblem(o.url); err != nil {
			return fmt.Errorf("operation %s: server.url, a template, %v", name, err)
		}
	} else if !isRemoteEndpoint(o.url) {
		return fmt.Errorf("operation %s: server.url must be %s", name, remoteEndpointForm)
	}
	if o.bearer, err = requireString(server, "bearer"); err != nil || o.bearer == "" || strings.ContainsAny(o.bearer, "\n\x00") {
		return fmt.Errorf("operation %s: server.bearer names the credentials member sent as the bearer", name)
	}
	if headersValue, present := server.get("headers"); present {
		headers, ok := headersValue.(vArray)
		if !ok || len(headers) == 0 {
			return fmt.Errorf("operation %s: server.headers, when present, is a non-empty array of NAME=VALUE", name)
		}
		for _, h := range headers {
			pair, ok := h.(vString)
			header, value, isPair := strings.Cut(string(pair), "=")
			if !ok || !isPair || !remoteHeaderName.MatchString(header) || strings.ContainsAny(value, "\r\n\x00") {
				return fmt.Errorf("operation %s: server.headers must be NAME=VALUE with a header name", name)
			}
			if reservedRemoteHeaders[strings.ToLower(header)] {
				return fmt.Errorf("operation %s: server.headers names %s, which is not one an operator fixes", name, header)
			}
			o.headers = append(o.headers, string(pair))
		}
	}
	if v, present := server.get("passthroughHeaders"); present {
		if o.passthrough, err = parsePassthroughHeaders(v, name, o.headers); err != nil {
			return err
		}
	}
	return nil
}

// imageReference is the shape of an image's name[:tag], as the adapters
// hold it: registry with an optional port, path components and a tag,
// each beginning with a letter or digit, so nothing a binding names as an
// image can be read by a runtime as an option.
var imageReference = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?::[0-9]+)?(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?$`)

func isPinnedImage(ref string) bool {
	name, digest, ok := strings.Cut(ref, "@")
	return ok && imageReference.MatchString(name) && isDigest(digest)
}

// customerPublishers is the publisher record a customer binding's sources
// are held to (publisher.go): the file beside the configuration it was
// loaded from; none for another binding, or a configuration with no path.
func customerPublishers(cfg engineConfig, b binding) string {
	if !b.customer || cfg.configPath == "" {
		return ""
	}
	return publishersPath(cfg.configPath)
}

// deriveSources turns platforms and their bindings into the sources `serve`
// runs: `<platform>/history` through adapter-airbyte, `<platform>/live`
// through adapter-mcp, each with the adapter's command line, the platform's
// user, and an environment of the user's own HOME, the engine's PATH, and
// what the platform declared for its runtime's selection -- a secret never
// travels this way.
func deriveSources(cfg engineConfig, bindings map[string]binding) map[string]sourceSpec {
	sources := map[string]sourceSpec{}
	adapter := func(name string) string {
		if cfg.adapters != "" {
			return filepath.Join(cfg.adapters, name)
		}
		return name
	}
	for _, p := range cfg.platforms {
		b := bindings[p.name]
		env := append([]string{"HOME=" + p.home}, p.environment...)
		// The connection grant every delegated call on the platform is
		// admitted under, whichever of its sources it runs (SPEC.md §10,
		// rule 3); nil where the platform names none.
		grant := grantGateOf(p, adapter("gateway-connections"))
		if b.history != nil {
			// Every flag and its value as one word, flag=value: a value that
			// is "--" would otherwise be the delimiter the adapter splits its
			// line at, and a tool, an endpoint or a runtime can be so named.
			argv := []string{adapter("adapter-airbyte"), "--image=" + b.history.image, "--credentials=" + p.credentials["history"], "--runtime=" + cfg.runtime}
			if p.endpoint != "" {
				argv = append(argv, "--endpoint="+p.endpoint)
			}
			sources[p.name+"/history"] = sourceSpec{argv: argv, env: env, user: p.user, shape: "airbyte", grant: grant, scope: p.scope, notRetained: p.notRetained}
		}
		if b.live != nil && b.live.http != nil {
			// adapter-http as `serve --source-shape NAME=http` runs it, as
			// the platform's user with its live credentials file
			// (ADR-0024): no tools, no descriptors, no grant, since an
			// http acquisition names no tool; the check GETs the check
			// path, when the binding names one.
			var check []string
			if b.live.http.checkPath != "" {
				check = []string{"--check-path=" + b.live.http.checkPath}
			}
			spec := sourceSpec{structuredHTTP: versionAtLeast(cfg.version, emptyScopesVersion), httpMaxBody: b.live.http.maxBodyBytes, requestBatchProfile: b.live.http.batchProfile, tokenReuse: p.tokenStep != nil && versionAtLeast(cfg.version, httpBatchVersion), argv: httpSourceArgv(adapter("adapter-http"), *b.live.http, p.credentials["live"], p.tokenStep, versionAtLeast(cfg.version, mixedCaseIDVersion)), env: env, user: p.user, shape: "http", binding: p.binding, check: check, scope: p.scope, tokenStep: p.tokenStep != nil, notRetained: p.notRetained,
				errorCodes: b.live.http.errorCodes, reuseConnections: b.live.http.reuseConnections, httpResponseHeaders: b.live.http.responseHeaders, httpMaxOutput: b.live.http.maxOutputBytes}
			if spec.requestBatchProfile != "" && spec.httpMaxOutput == 0 {
				spec.httpMaxOutput = 4 << 20
			}
			// Allow startup and token acquisition in the enclosing budget.
			if seconds := b.live.http.timeoutSeconds; seconds > 0 {
				spec.timeout = max(30*time.Second, time.Duration(seconds+15)*time.Second)
			}
			if p.tokenStep != nil && p.tokenStep.scopesByRule {
				spec.tokenScopes = p.tokenStep.requestScope
			}
			if spec.tokenStep || spec.httpMaxBody > 0 || spec.requestBatchProfile != "" {
				spec.requestEndpoint = b.live.http.endpoint
				spec.requestPaths = append([]string(nil), b.live.http.paths...)
				spec.requestMethods = append([]string(nil), b.live.http.methods...)
				// Set only where a path carries {alnumId}, as adapter-http is
				// handed --alnum-id-case=mixed only there (httpSourceArgv).
				spec.requestMixedCaseIDs = versionAtLeast(cfg.version, mixedCaseIDVersion) &&
					slices.ContainsFunc(b.live.http.paths, func(path string) bool { return strings.Contains(path, httpAlnumIDPlaceholder) })
			}
			if p.scopes != nil {
				// One source per scope (ADR-0077 §1): fixed to that scope
				// identifier alone, its token step filled from its
				// parameters, its sealed token's key derived for it.
				for _, scope := range platformScopeList(p) {
					variant := spec
					variant.scope = scope
					step := scopeTokenStep(p, scope)
					variant.tokenRequest = tokenRequestDigest(step)
					variant.argv = append(httpSourceArgv(adapter("adapter-http"), *b.live.http, p.credentials["live"], step, versionAtLeast(cfg.version, mixedCaseIDVersion)), sealScopeFlag+scope)
					sources[scopedSourceKey(p.name+"/live", scope)] = variant
				}
				continue
			}
			sources[p.name+"/live"] = spec
		} else if b.live != nil && b.live.gcpAsset != nil {
			// adapter-gcp-asset as the platform's user with its live
			// credentials file (ADR-0039, Amendment A1): fixed to the
			// platform's scope identifier, keeping no payload unless the
			// operator said otherwise, its envelope and receipt those of the
			// http shape; no tools, no descriptors, no grant.
			op := *b.live.gcpAsset
			sources[p.name+"/live"] = sourceSpec{argv: gcpAssetSourceArgv(adapter(gcpAssetAdapter), op, p.credentials["live"], p.tokenSource), env: env, user: p.user, shape: "http", binding: p.binding,
				scope: p.scope, notRetained: p.notRetained, gcpAsset: newGCPAssetSource(op, p.tokenSource, p.artifactRetained)}
		} else if b.live != nil {
			argv := mcpServerArgv(adapter("adapter-mcp"), *b.live, p.credentials["live"], cfg.runtime, p.endpoint, p.name+"/"+b.live.name, append(ownerFileArguments(cfg, p, b.live), approvedArguments(cfg, p, b.live)...)...)
			// An identity token step's flag in place of the binding's
			// --bearer (ADR-0067, tokenStepMatch).
			argv = identityBearerArgv(argv, *b.live, p.tokenStep)
			// Each as one word, flag=value: a value of "--" as its own word
			// would be the delimiter the adapter splits its line at.
			var check []string
			if b.live.probe != "" {
				check = []string{"--probe=" + b.live.probe}
				if b.live.probeFailure != "" {
					check = append(check, "--probe-failure="+b.live.probeFailure)
				}
			}
			if len(b.live.args) > 0 {
				argv = append(append(argv, "--"), b.live.args...)
			}
			if len(b.live.command) > 0 {
				argv = append(append(argv, "--"), b.live.command...)
			}
			sources[p.name+"/live"] = sourceSpec{argv: argv, env: env, user: p.user, shape: "mcp", binding: p.binding, tools: b.live.tools, check: check, endpoint: b.live.url, descriptorProvenance: platformProvenance(p, b, "live"), approval: approvalOf(p, b.live), publishers: customerPublishers(cfg, b), effects: declaredEffects(b.live), grant: grant, scope: p.scope, notRetained: p.notRetained, tokenStep: p.tokenStep != nil, passthrough: b.live.passthrough}
		}
		// The write operation, for a platform that allows writes: the
		// executor is adapter-mcp on the binding's write server with the
		// write tools and the write credentials (executor.md). A platform
		// that does not allow writes derives none, whatever the binding
		// states.
		if b.write != nil && p.write {
			// --error-results: a target's refusal of a write is a response
			// to receipt, not a read that did not happen (executor.md).
			argv := mcpServerArgv(adapter("adapter-mcp"), *b.write, p.credentials["write"], cfg.runtime, p.endpoint, p.name+"/"+b.write.name, append(append([]string{"--error-results"}, ownerFileArguments(cfg, p, b.write)...), approvedArguments(cfg, p, b.write)...)...)
			if len(b.write.args) > 0 {
				argv = append(append(argv, "--"), b.write.args...)
			}
			if len(b.write.command) > 0 {
				argv = append(append(argv, "--"), b.write.command...)
			}
			// What the action receipt names as the tool's endpoint: the
			// platform's, for a server the adapter runs; a remote server's
			// URL, which is where the write went (ADR-0015), with the
			// transport that reached it, so a verifier holds that URL to the
			// endpoint form and the platform's endpoint to nothing (#268).
			endpoint, transport := p.endpoint, ""
			if b.write.url != "" {
				endpoint, transport = b.write.url, "http"
			}
			sources[p.name+"/write"] = sourceSpec{argv: argv, env: env, user: p.user, shape: "mcp", tools: b.write.tools, endpoint: endpoint, transport: transport, policies: p.policies, binding: p.binding, actionRecovery: b.actionRecovery, approval: approvalOf(p, b.write), publishers: customerPublishers(cfg, b), effects: declaredEffects(b.write), grant: grant, requesters: p.requesters, scope: p.scope, decisionRecords: p.decisionRecords, approvalRecords: p.approvalRecords, approvalLookup: cfg.approvalLookups[p.approvalRecords]}
		}
	}
	if cfg.sandbox != nil {
		for name, spec := range sources {
			// the source of one scope of a platform with scopes is selected
			// by its platform's source name, which every scope shares: one
			// user, one credentials file (ADR-0077 §3), one sandbox
			// selection (gateway #719); a "#" in the platform's own name
			// is kept (requestName, gateway #722)
			selector := requestName(name)
			workspace, policy := cfg.sandbox.workspaces[selector], cfg.sandbox.policy
			classes := []string{"adapter"}
			platform, opName, _ := strings.Cut(selector, "/")
			b := bindings[platform]
			var op *operation
			switch opName {
			case "history":
				op = b.history
			case "live":
				op = b.live
			case "write":
				op = b.write
			}
			if op != nil && len(op.command) > 0 {
				workspace = op.workspace
				if policy == "" {
					policy = op.sandboxPolicy
				}
				// One effective selection for wrapper, adapter, and posture. The
				// adapter skips redundant native setup only under this explicit
				// operator launch assertion; its report does not claim enforcement.
				for i, arg := range spec.argv {
					if arg == "--" {
						spec.argv = append(spec.argv[:i:i], append([]string{"--sandbox-enclosing"}, spec.argv[i:]...)...)
						break
					}
					if strings.HasPrefix(arg, "--sandbox-policy=") {
						spec.argv[i] = "--sandbox-policy=" + policy
					}
				}
				classes = append(classes, "customer-command")
			} else if op != nil && op.image != "" {
				classes = append(classes, "container-helper")
			}
			spec.sandbox = &sourceSandbox{helper: adapter("adapter-sandbox"), policy: policy, workspace: workspace, source: selector, classes: classes, probe: &sourceSandboxProbe{}}
			sources[name] = spec
		}
	}
	// A platform's callReference reaches the sources a call runs, its live
	// and write operations, whatever their shape: one that is not an MCP
	// server is refused at start (callReferenceRefusal), never ignored.
	for _, p := range cfg.platforms {
		for _, op := range []string{"/live", "/write"} {
			if spec, ok := sources[p.name+op]; ok && p.callReference {
				spec.callReference = true
				sources[p.name+op] = spec
			}
		}
	}
	return sources
}

// declaredEffects is the effect the owner's taxonomy declares for each tool of
// an operation (ADR-0021), which a delegation's scope admits calls by
// (SPEC.md §11.5); a tool with none declared, or an invalid declaration, has
// no entry.
func declaredEffects(op *operation) map[string]string {
	var out map[string]string
	for tool, t := range op.taxonomies {
		if t.Valid() && contains(op.tools, tool) {
			if out == nil {
				out = map[string]string{}
			}
			out[tool] = t.Effect
		}
	}
	return out
}

// approvalOf is what the platform's configuration and pinned binding approve
// an mcp operation to run, by named field: the fields mcpServerArgv,
// ownerFileArguments and approvedArguments compose the command line from,
// read here from the configuration itself, so that a keyed action's identity
// does not depend on that composition (#355).
func approvalOf(p platformConfig, op *operation) *sourceApproval {
	a := &sourceApproval{image: op.image, url: op.url, headers: op.headers, serverArgs: op.args, command: op.command, customer: op.customer}
	if op.url == "" {
		a.platformEndpoint = p.endpoint
	}
	if len(op.command) > 0 {
		a.sandboxSource = p.name + "/" + op.name
	}
	a.ownerDeclarationPin = ownerFilePin(p, op)
	if pin := approvedPin(p, op); pin != "" {
		a.descriptorPin, a.approvedOperation, a.approvedPlatform, a.approvedBinding = pin, op.name, p.name, p.binding
	}
	return a
}

// mcpServerArgv is adapter-mcp's command line for an mcp operation, up to
// the server's own arguments: the pinned image run by the runtime, with
// the platform's endpoint recorded, or a remote server's URL with the
// member of the credentials file it is sent and its fixed headers -- no
// runtime, and no endpoint but the URL, which the receipt records. extra
// follows the tools.
func mcpServerArgv(adapter string, op operation, credentials, runtime, endpoint, source string, extra ...string) []string {
	if op.customer {
		extra = append(extra, "--customer-binding")
	}
	if len(op.command) > 0 {
		argv := []string{adapter, "--credentials=" + credentials, "--tools=" + strings.Join(op.tools, ","), "--sandbox-workspace=" + op.workspace, "--sandbox-policy=" + op.sandboxPolicy, "--sandbox-source=" + source}
		if endpoint != "" {
			argv = append(argv, "--endpoint="+endpoint)
		}
		return append(argv, extra...)
	}
	if op.url != "" {
		argv := []string{adapter, "--url=" + op.url, "--credentials=" + credentials, "--bearer=" + op.bearer}
		for _, h := range op.headers {
			argv = append(argv, "--header="+h)
		}
		// The header's name alone: its value is a call's, handed in on
		// stdin (ADR-0070), never on a command line.
		for _, h := range op.passthrough {
			flag := "--passthrough-header="
			if h.session {
				flag = "--passthrough-session-header="
			}
			argv = append(argv, flag+h.upstream)
		}
		return append(append(argv, "--tools="+strings.Join(op.tools, ",")), extra...)
	}
	argv := append([]string{adapter, "--image=" + op.image, "--credentials=" + credentials, "--runtime=" + runtime, "--tools=" + strings.Join(op.tools, ",")}, extra...)
	if endpoint != "" {
		argv = append(argv, "--endpoint="+endpoint)
	}
	return argv
}

// preflightPaths is why serve could not make what the configuration
// names, or nil: the store must be a directory or absent with a parent to
// make it in, the registry a regular file or absent likewise, and the
// decision-record directory a directory or absent likewise; a link to
// nothing, or a lookup that fails for any reason but absence, is refused
// rather than taken for absence, since making a directory over a dangling
// link fails; and where serve must make or write something, this process
// must be allowed to, judged as the kernel would (canWrite). Connect judges
// the same before any adapter is run, so it does not succeed where the
// next start would fail. Nothing is made here.
func preflightPaths(store, registry, decisionRecords string) error {
	return preflightPathsOf(store, registry, decisionRecords, true)
}

// preflightPathsOf is preflightPaths, judging the store and the registry
// only where withStore says the filesystem kind keeps them at their paths:
// with another kind keeping them (storage_kind.go) there are none, and the
// decision-record directory alone is judged.
func preflightPathsOf(store, registry, decisionRecords string, withStore bool) error {
	// present is what is at a path -- the target of a link, when it is
	// one that leads somewhere -- or nil for absence; anything else that
	// goes wrong on the way is an error.
	present := func(name, path string) (os.FileInfo, error) {
		entry, err := os.Lstat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, nil
		case err != nil:
			return nil, fmt.Errorf("%s %s: %v", name, path, err)
		case entry.Mode()&os.ModeSymlink == 0:
			return entry, nil
		}
		target, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("%s %s is a link that leads nowhere: %v", name, path, err)
		}
		return target, nil
	}
	// judged is what is at the registry or the decision-record directory, as
	// the verifier's reader judges it (SPEC.md §4.1) -- the walk above it, a
	// link to nothing refused, absence only by the plain answer for a
	// missing name, and a second look at the path itself -- or nil for
	// absence; a directory above it that is not there is a start that fails.
	judged := func(name, path, link string) (os.FileInfo, error) {
		there, err := registryContainerReachable(path)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %v", name, path, err)
		}
		if !there {
			return nil, fmt.Errorf("%s %s cannot be made: its directory is not there", name, path)
		}
		info, err := statInput(path, link)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %v", name, path, err)
		}
		return info, nil
	}
	// makeable holds a path that must be made to a parent that is there
	// and that this process may write into.
	makeable := func(name, path string) error {
		parent, err := present(name, filepath.Dir(path))
		if err != nil {
			return err
		}
		if parent == nil || !parent.IsDir() {
			return fmt.Errorf("%s %s cannot be made: its directory is not there", name, path)
		}
		if !canWrite(filepath.Dir(path)) {
			return fmt.Errorf("%s %s cannot be made: this process may not write in its directory", name, path)
		}
		return nil
	}
	// the registry and the decision-record directory are read by their
	// spelling: one the platform could resolve otherwise is a start that
	// fails, as the reader and the writer would refuse it (SPEC.md §4.1)
	if withStore {
		if err := requirePlainSpelling(registry, true); err != nil {
			return fmt.Errorf("registry: %w", err)
		}
	}
	if err := requirePlainSpelling(decisionRecords, false); err != nil {
		return fmt.Errorf("decisionRecords: %w", err)
	}
	if withStore {
		info, err := present("store", store)
		if err != nil {
			return err
		}
		switch {
		case info == nil:
			if err := makeable("store", store); err != nil {
				return err
			}
		case !info.IsDir():
			return fmt.Errorf("store %s is not a directory", store)
		default:
			// The store's own directories, which serve makes on start and
			// writes into: a file or a dangling link in the place of either
			// is a start that fails, and so is one this process may not
			// write in, or may not make.
			for _, child := range []string{"artifacts", "receipts"} {
				path := filepath.Join(store, child)
				info, err := present("store", path)
				if err != nil {
					return err
				}
				switch {
				case info == nil:
					if !canWrite(store) {
						return fmt.Errorf("store %s: %s cannot be made: this process may not write in the store", store, child)
					}
				case !info.IsDir():
					return fmt.Errorf("store %s: %s is not a directory", store, child)
				case !canWrite(path):
					return fmt.Errorf("store %s: this process may not write in %s", store, child)
				}
			}
		}
		info, err = judged("registry", registry, "the registry is a link that leads nowhere")
		if err != nil {
			return err
		}
		switch {
		case info == nil:
			if err := makeable("registry", registry); err != nil {
				return err
			}
		case !info.Mode().IsRegular():
			return fmt.Errorf("registry %s is not a regular file", registry)
		case !canWrite(registry):
			return fmt.Errorf("registry %s: this process may not write it", registry)
		}
	}
	info, err := judged("decisionRecords", decisionRecords, "the decision-record directory is a link that leads nowhere")
	if err != nil {
		return err
	}
	switch {
	case info == nil:
		return makeable("decisionRecords", decisionRecords)
	case !info.IsDir():
		return fmt.Errorf("decisionRecords %s is not a directory", decisionRecords)
	}
	return nil
}

// hostRuntimeSockets are where a host container runtime listens when it is
// present, by the runtime command's base name: a socket an adapter's user
// could reach is host authority, which includes the seed
// (docs/design/engine-image.md).
func hostRuntimeSockets(runtime string) []string {
	base := strings.TrimSuffix(filepath.Base(runtime), ".exe")
	switch base {
	case "docker":
		return []string{"/var/run/docker.sock"}
	case "podman":
		return []string{"/run/podman/podman.sock"}
	}
	return nil
}

// Capability bits of Linux that the isolation claim turns on.
const (
	capDacOverride    = 1
	capDacReadSearch  = 2
	capSetgid         = 6
	capSetuid         = 7
	capKill           = 5
	dacCapabilityBits = 1<<capDacOverride | 1<<capDacReadSearch
)

// capabilityRefusal is why a non-root signer's capability sets are refused,
// or nil. Effective and permitted alike may not read past permissions,
// since a permitted capability is raised without any privilege gained.
// Nothing may be inheritable or ambient: an ambient capability survives
// the switch into an adapter and the exec; an inheritable one is granted
// to any file carrying it as inheritable, which an adapter could execute;
// and clearing either is per thread, so it cannot be verified for every
// thread this process spawns from. The three capabilities the signer
// needs are held as file capabilities on the gateway binary, which put
// them in the permitted and effective sets and nowhere else.
func capabilityRefusal(sets capabilitySets) error {
	if !sets.known {
		return nil
	}
	if (sets.effective|sets.permitted)&dacCapabilityBits != 0 {
		return errors.New("the signer holds CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH, which read past every permission; it needs CAP_SETUID, CAP_SETGID and CAP_KILL and nothing more")
	}
	if sets.ambient != 0 {
		return errors.New("the signer holds ambient capabilities, which survive the switch into an adapter and let it switch back; hold the capabilities as file capabilities on the gateway binary instead")
	}
	if sets.inheritable != 0 {
		return errors.New("the signer holds inheritable capabilities, which a file an adapter executes could take up; hold the capabilities as file capabilities on the gateway binary instead")
	}
	return nil
}

// engineRefusals are the conditions under which the engine does not start,
// checked before anything is written: each is a configuration the isolation
// claim does not survive, refused as a configuration with nothing to clean
// up. The statements returned are what the operator accepted by name,
// printed once at startup. What the checks establish, and no more: every
// adapter runs as a user that is neither root nor the signer nor another
// platform's; no credentials file, and no directory on the way to one, can
// be read or replaced by anyone but its owner and root; nobody but root,
// the signer and the decision-record directory's owner can write a file
// into that directory or beneath it, or replace a directory on the way to
// it (holdDecisionRecords); the signer holds no
// capability that reads past permissions and none an adapter could take
// up, and its binary, where it carries file capabilities, is executable by
// nobody else. A signer that holds CAP_SETUID can assume any
// user, so a compromised signer is not held out of credentials by this;
// the design note says which separation would.
func engineRefusals(cfg *engineConfig, host engineHost) ([]string, error) {
	// A witness may be all an engine is (ADR-0013 §4): with one, no
	// platform is needed.
	if len(cfg.platforms) == 0 && cfg.witness == nil {
		return nil, errors.New("engine configuration: platforms names no platform; `gateway connect` adds one")
	}
	if cfg.witness != nil {
		if err := witnessRefusals(cfg.witness, host); err != nil {
			return nil, err
		}
	}
	var statements []string
	if host.euid == 0 {
		if !cfg.rootSigner {
			return nil, errors.New("the signer runs as root, which reads every credentials file whatever protects it; run it as a user holding CAP_SETUID, CAP_SETGID and CAP_KILL as file capabilities, or accept this by setting rootSigner to \"accepted\"")
		}
		statements = append(statements, "rootSigner accepted: the signer runs as root and can read every platform's credentials; the separation between signer and adapters rests on the host, not on this configuration")
	} else if host.capabilities != nil {
		if err := capabilityRefusal(host.capabilities()); err != nil {
			return nil, err
		}
	}
	// The gateway binary itself, when it carries file capabilities: a
	// process that executes it takes them up, so it must be executable by
	// its owner alone. Every switched source is held to no_new_privs
	// besides (sourceGroup.start), which denies the same to anything the
	// engine started; this holds it against a platform user's process
	// that the engine did not start.
	if host.executable != nil {
		exe, err := host.executable()
		if err != nil {
			return nil, fmt.Errorf("the gateway binary: %v", err)
		}
		if exe.capabilities && exe.mode&0o011 != 0 {
			return nil, fmt.Errorf("the gateway binary %s carries file capabilities and is executable by others (mode %04o): a platform user's process that executed it would take them up; make it executable by the signer alone (chmod 0700)", exe.path, exe.mode)
		}
	}
	// The seed's own file is held by loadSeed, through one descriptor; the
	// way to it, links at its own name included, must not let another user
	// replace it, and the path used from here on is the resolved one, so
	// the file loadSeed opens is the file the walk arrived at. A link on
	// that way may be the signer's own as well as root's.
	seed, err := trustedFile(cfg.seed, host.euid, linkOwners{other: host.euid}, host)
	if err != nil {
		return nil, fmt.Errorf("seed: %v", err)
	}
	cfg.seed = seed
	// The storage kind's connection file, where it names one, holds a
	// password as the seed's file holds the key: its way is held as the
	// seed's is, and the path read from here on is the resolved one
	// (storageConnection opens it as loadSeed opens the seed).
	if cfg.storage != nil && cfg.storage.file != "" {
		resolved, err := trustedFile(cfg.storage.file, host.euid, linkOwners{other: host.euid}, host)
		if err != nil {
			return nil, fmt.Errorf("storage.connection.file: %v", err)
		}
		cfg.storage.file = resolved
	}
	// The caller identity key file, from version 53, where a re-read reads
	// it again (ADR-0064's amendment, F): its way is held as the seed's is,
	// the file itself owned by root or the signer and written by its owner
	// alone, and the path the start reads is the resolved one.
	if versionAtLeast(cfg.version, platformRereadVersion) && cfg.identity != nil {
		resolved, err := holdKeyFile(cfg.identity.keys, host)
		if err != nil {
			return nil, fmt.Errorf("identity.keys: %v", err)
		}
		cfg.identity.keysNamed, cfg.identity.keys = cfg.identity.keys, resolved
		cfg.identity.keysHeld, cfg.identity.keysEUID = true, host.euid
	}
	// The front's issuer's key file (ADR-0075 §2), held as identity.keys
	// is, and read from the resolved path.
	if err := holdFrontKeys(cfg, host); err != nil {
		return nil, fmt.Errorf("mcp.signer.frontIdentity.keys: %v", err)
	}
	// The decision-record directory, whose records a write is held to: a
	// record found there stands for one the runtime wrote only as far as
	// nobody else could have written it there.
	if cfg.decisionRecords != "" {
		if err := holdDecisionRecords(cfg.decisionRecords, host); err != nil {
			return nil, fmt.Errorf("decisionRecords: %v", err)
		}
	}
	// each scoped write's own directory is held as the gateway's is, and
	// apart from it and from every other scope's by what each resolves to
	for _, p := range cfg.platforms {
		if p.decisionRecords == "" {
			continue
		}
		if err := holdDecisionRecords(p.decisionRecords, host); err != nil {
			return nil, fmt.Errorf("platform %s: decisionRecords: %v", p.name, err)
		}
	}
	if err := decisionRecordsApart(cfg.decisionRecords, cfg.platforms, nestedOnDisk); err != nil {
		return nil, err
	}
	// The approval-record directories (ADR-0063): each held as a
	// decision-record directory is, and apart as those are, by what each
	// resolves to.
	if cfg.approvalRecords != "" {
		if err := holdApprovalRecords(cfg.approvalRecords, host); err != nil {
			return nil, fmt.Errorf("approvalRecords: %v", err)
		}
	}
	for _, p := range cfg.platforms {
		if p.approvalRecords == "" {
			continue
		}
		if err := holdApprovalRecords(p.approvalRecords, host); err != nil {
			return nil, fmt.Errorf("platform %s: approvalRecords: %v", p.name, err)
		}
	}
	if err := approvalRecordsApart(cfg.approvalRecords, cfg.platforms, nestedOnDisk); err != nil {
		return nil, err
	}
	seen := map[int]string{}
	for i := range cfg.platforms {
		p := &cfg.platforms[i]
		uid := p.uid
		if uid == 0 {
			return nil, fmt.Errorf("platform %s: user %s is root; an adapter running as root reads the seed", p.name, p.user)
		}
		if uid == host.euid {
			return nil, fmt.Errorf("platform %s: user %s is the signer's own; an adapter running as the signer could read the seed", p.name, p.user)
		}
		if uid == frontendUID || p.user == frontendUser {
			return nil, fmt.Errorf("platform %s: user %s is the MCP server's (%s); a credentials file would belong to the user that process runs as", p.name, p.user, frontendUser)
		}
		if other, dup := seen[uid]; dup {
			return nil, fmt.Errorf("platform %s: user %s is also platform %s's; each platform's adapters run as a user of their own, or one could read the other's credentials", p.name, p.user, other)
		}
		seen[uid] = p.name
		// Every credentials file, in operation order. The directories
		// first, and the path used from here on is the resolved one, so
		// the file judged is the file the adapter opens.
		ops := make([]string, 0, len(p.credentials))
		for op := range p.credentials {
			ops = append(ops, op)
		}
		sort.Strings(ops)
		for _, op := range ops {
			credentials, err := trustedFile(p.credentials[op], uid, linkOwners{other: -1}, host)
			if err != nil {
				return nil, fmt.Errorf("platform %s: credentials.%s: %v", p.name, op, err)
			}
			p.credentials[op] = credentials
			owner, err := host.fileOwner(credentials)
			if err != nil {
				return nil, fmt.Errorf("platform %s: credentials.%s: %v", p.name, op, err)
			}
			if owner.dir {
				return nil, fmt.Errorf("platform %s: credentials.%s %s is a directory", p.name, op, credentials)
			}
			if owner.uid != uid {
				return nil, fmt.Errorf("platform %s: credentials.%s %s must be owned by %s, the user its adapters run as", p.name, op, credentials, p.user)
			}
			if owner.mode&0o077 != 0 {
				return nil, fmt.Errorf("platform %s: credentials.%s %s is readable beyond its owner (mode %04o); chmod 600 %s", p.name, op, credentials, owner.mode, credentials)
			}
		}
		// A token step's federated token is a credential as the file is: held
		// to the same rules. It is not pinned to the file it resolves to now:
		// a projected token is renewed by re-pointing a link, so the adapter
		// finds the file again at each token request, from the directory the
		// configured path is named in, resolved and held here and fixed from
		// here on, never leaving it, and holds what it finds to these same
		// rules (adapters/httpsource/federated.go). A file that already lies
		// outside that directory is refused now rather than at the first
		// token request.
		if t := p.tokenStep; t != nil && t.federatedTokenFile != "" {
			configured := filepath.Clean(t.federatedTokenFile)
			resolved, err := trustedFile(configured, uid, linkOwners{other: -1}, host)
			if err != nil {
				return nil, fmt.Errorf("platform %s: credentials.live.tokenStep.federatedTokenFile: %v", p.name, err)
			}
			dir, err := walkPath(filepath.Dir(configured), host, func(d string) error { return holdDirectory(d, uid, host.fileOwner) })
			if err != nil {
				return nil, fmt.Errorf("platform %s: credentials.live.tokenStep.federatedTokenFile: %v", p.name, err)
			}
			if !withinDirectory(dir, resolved) {
				return nil, fmt.Errorf("platform %s: credentials.live.tokenStep.federatedTokenFile %s resolves to %s, outside %s, the directory it is named in", p.name, configured, resolved, dir)
			}
			owner, err := host.fileOwner(resolved)
			if err != nil {
				return nil, fmt.Errorf("platform %s: credentials.live.tokenStep.federatedTokenFile: %v", p.name, err)
			}
			switch {
			case owner.dir:
				return nil, fmt.Errorf("platform %s: credentials.live.tokenStep.federatedTokenFile %s is a directory", p.name, resolved)
			case owner.uid != uid:
				return nil, fmt.Errorf("platform %s: credentials.live.tokenStep.federatedTokenFile %s must be owned by %s, the user its adapters run as", p.name, resolved, p.user)
			case owner.mode&0o077 != 0:
				return nil, fmt.Errorf("platform %s: credentials.live.tokenStep.federatedTokenFile %s is readable beyond its owner (mode %04o); chmod 600 %s", p.name, resolved, owner.mode, resolved)
			}
			step := *t
			step.federatedTokenFile, step.federatedTokenDir = configured, dir
			p.tokenStep = &step
		}
	}
	// The custody a platform's delegated calls are admitted under is read
	// by its program as the custody's own user (grant_gate.go): never root
	// or the signer, which would read the seed and the custody both, never
	// the MCP server's, and never a platform's, whose adapters would then
	// read the custody's credentials.
	for i := range cfg.platforms {
		p := &cfg.platforms[i]
		if p.grant == nil {
			continue
		}
		uid, user := p.grant.uid, p.grant.user
		switch {
		case uid == 0:
			return nil, fmt.Errorf("platform %s: grant.user %s is root; the custody's program would read the seed", p.name, user)
		case uid == host.euid:
			return nil, fmt.Errorf("platform %s: grant.user %s is the signer's own; the signer never reads the custody", p.name, user)
		case uid == frontendUID || user == frontendUser:
			return nil, fmt.Errorf("platform %s: grant.user %s is the MCP server's (%s)", p.name, user, frontendUser)
		}
		if other, dup := seen[uid]; dup {
			return nil, fmt.Errorf("platform %s: grant.user %s is platform %s's; its adapters would read the custody's credentials", p.name, user, other)
		}
	}
	// a host runtime's socket is an adapter's way to the seed; an engine
	// with no platform runs no adapter
	if host.sockets != nil && len(cfg.platforms) > 0 {
		for _, socket := range host.sockets(cfg.runtime) {
			if _, err := os.Stat(socket); err == nil {
				if !cfg.hostRuntime {
					return nil, fmt.Errorf("a host container runtime socket is present at %s; an adapter that can reach it holds host authority, which includes the seed; use a rootless runtime, or accept this by setting hostRuntime to \"accepted\"", socket)
				}
				statements = append(statements, "hostRuntime accepted: the host runtime socket at "+socket+" is reachable, and an adapter that uses it holds authority equivalent to the signer's; the seed's protection rests on the host")
			}
		}
	}
	return statements, nil
}

// trustedFile holds the way to a file to what the file's owner needs and no
// more, and returns the path with every symbolic link resolved, which is the
// path then used. The walk goes component by component from the root, the
// file's own name included, and every directory and every link it meets is
// held: a directory must be owned by root or by that user, writable by
// nobody else unless the sticky bit keeps others from removing or renaming
// what they do not own (so nobody else can replace what is under it), and
// traversable by that user; a link must be owned by root -- a system's own,
// such as macOS's /var, or a mounted secret's -- or by the one other user
// links names, so nobody else could have placed or could retarget it, and
// the walk then continues through its target's components as written, each
// held in turn, with a bound on hops that also ends a loop. A link at the
// file's own name is followed the same way, so the file the walk arrives at,
// which the caller then judges, is in directories it held. The file itself
// need not exist yet -- a seed does not before keygen -- and the walk then
// ends where it would be.
func trustedFile(path string, uid int, links linkOwners, host engineHost) (string, error) {
	hold := func(dir string) error { return holdDirectory(dir, uid, host.fileOwner) }
	return walkComponents(path, host, hold, links, true)
}

// withinDirectory is whether path is dir or lies under it, both clean.
func withinDirectory(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// linkOwners says whose links a walk follows: root's always, and other's,
// unless other is -1.
type linkOwners struct{ other int }

func (l linkOwners) trust(uid int) bool { return uid == 0 || (l.other >= 0 && uid == l.other) }

func (l linkOwners) String() string {
	if l.other < 0 {
		return "not root"
	}
	return fmt.Sprintf("neither root nor uid %d", l.other)
}

const maxLinkHops = 32

// walkPath walks a directory as trustedFile walks a file's way, with the
// rule each directory is held to given as hold and root's links alone
// followed: every directory, the root first, is handed to hold.
func walkPath(dir string, host engineHost, hold func(dir string) error) (string, error) {
	return walkComponents(dir, host, hold, linkOwners{other: -1}, false)
}

// walkComponents is the walk of trustedFile and walkPath. With file set, the
// last component, after every link is followed, may be anything but a
// directory, or not there, and the walk ends at it without holding it.
func walkComponents(path string, host engineHost, hold func(dir string) error, links linkOwners, file bool) (string, error) {
	root := filepath.VolumeName(path) + string(filepath.Separator)
	remaining := components(path)
	current := root
	if err := hold(current); err != nil {
		return "", err
	}
	hops := 0
	for len(remaining) > 0 {
		token := remaining[0]
		remaining = remaining[1:]
		// A link's target is walked as written: "." stays, ".." goes to
		// the parent of what has been resolved so far -- after a link in
		// front of it was followed, as the kernel does -- and never past
		// the root.
		switch token {
		case "", ".":
			continue
		case "..":
			if parent := filepath.Dir(current); parent != current {
				current = parent
			}
			continue
		}
		next := filepath.Join(current, token)
		last := file && len(remaining) == 0
		owner, err := host.fileOwner(next)
		if last && errors.Is(err, os.ErrNotExist) {
			return next, nil
		}
		if err != nil {
			return "", fmt.Errorf("%s: %v", next, err)
		}
		if owner.link {
			if !links.trust(owner.uid) {
				return "", fmt.Errorf("%s is a symbolic link owned by uid %d, %s, so its owner could retarget it", next, owner.uid, links)
			}
			if hops++; hops > maxLinkHops {
				return "", fmt.Errorf("%s: more than %d symbolic links on the way", next, maxLinkHops)
			}
			target, err := host.readLink(next)
			if err != nil {
				return "", fmt.Errorf("%s: %v", next, err)
			}
			if target == "" {
				return "", fmt.Errorf("%s is a symbolic link with an empty target", next)
			}
			// A target that starts at a root -- absolute, or rooted on the
			// current volume where volumes exist -- restarts the walk at
			// that root; a relative one continues from the link's own
			// directory. Either way the target's components are put in
			// front of what remained of the configured path as written,
			// never joined and cleaned, so each is walked in turn.
			if filepath.IsAbs(target) || os.IsPathSeparator(target[0]) {
				current = filepath.VolumeName(target) + string(filepath.Separator)
			}
			remaining = append(components(target), remaining...)
			continue
		}
		if last && !owner.dir {
			return next, nil
		}
		if err := hold(next); err != nil {
			return "", err
		}
		current = next
	}
	return current, nil
}

// holdAdapterSources holds every adapter executable the sources launch
// (gateway #203) and rewrites each source's command to the path it resolved
// to, which is then the path launched. An adapter runs as a platform's user
// with that platform's credentials, so whoever could replace it could act
// as that platform. Each is found as a launch would find it: by its path
// when it has a directory (the configuration's adapters), and otherwise on
// the engine's PATH, once, here, so a file put on the PATH later is never
// the one launched. Its way is then walked as the seed's is (trustedFile),
// for the signer: every directory owned by root or the signer and writable
// by nobody else unless the sticky bit keeps others from replacing what
// they do not own, every link root's or the signer's and followed, each
// link's directory and every ancestor of its target held in turn. The file
// it arrives at must be there, a regular file, owned by root or the signer,
// writable by nobody else, and a native executable: a script names an
// interpreter, or has env find one, that nothing here holds.
//
// This is a check of owners and modes at start-up. It holds while the file
// and the directories on its way keep that protection, and only against
// access opened after it was in place: a process that opened the file for
// writing before then, or an owner or a mode changed later, is not seen, and
// the launch runs whatever is at the resolved path, not a descriptor held
// from here. It assumes the adapters were installed, by root or the signer,
// from a source they trust.
func holdAdapterSources(sources map[string]sourceSpec, host engineHost) error {
	resolved := map[string]string{}
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		spec := sources[name]
		if len(spec.argv) == 0 {
			continue
		}
		command := spec.argv[0]
		path, held := resolved[command]
		if !held {
			var err error
			if path, err = holdAdapter(command, host); err != nil {
				return fmt.Errorf("source %s: adapter %s: %v", name, command, err)
			}
			resolved[command] = path
		}
		spec.argv = append([]string{path}, spec.argv[1:]...)
		if spec.grant != nil {
			// The custody program a delegated call is admitted through,
			// held as an adapter is.
			command := spec.grant.argv[0]
			custody, held := resolved[command]
			if !held {
				var err error
				if custody, err = holdAdapter(command, host); err != nil {
					return fmt.Errorf("source %s: grant custody %s: %v", name, command, err)
				}
				resolved[command] = custody
			}
			gate := *spec.grant
			gate.argv = append([]string{custody}, gate.argv[1:]...)
			spec.grant = &gate
		}
		if spec.sandbox != nil {
			command := spec.sandbox.helper
			helper, held := resolved[command]
			if !held {
				var err error
				if helper, err = holdAdapter(command, host); err != nil {
					return fmt.Errorf("source %s: sandbox helper %s: %v", name, command, err)
				}
				resolved[command] = helper
			}
			if err := holdSandboxPolicy(spec.sandbox.policy, host); err != nil {
				return fmt.Errorf("source %s: sandbox policy: %v", name, err)
			}
			selection := *spec.sandbox
			selection.helper = helper
			spec.sandbox = &selection
		}
		sources[name] = spec
	}
	return nil
}

// holdSandboxPolicy holds a source sandbox policy file as an adapter is held,
// since its bytes choose every source's filesystem mode: its way walked for
// the signer (trustedFile), and the file, where it is there, owned by root or
// the signer and writable by nobody else. A policy not there is left to the
// helper, which refuses it. Like the adapters' hold, this is a check at
// start-up, and a launch is bound to the digest of the bytes its posture
// probe read.
func holdSandboxPolicy(path string, host engineHost) error {
	if path == "" {
		return nil
	}
	resolved, err := trustedFile(path, host.euid, linkOwners{other: host.euid}, host)
	if err != nil {
		return err
	}
	owner, err := host.fileOwner(resolved)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("%s: %v", resolved, err)
	case owner.dir:
		return fmt.Errorf("%s is a directory, not a policy file", resolved)
	case owner.uid != 0 && owner.uid != host.euid:
		return fmt.Errorf("%s is owned by uid %d, neither root nor the signer (uid %d), so its owner could choose every source's filesystem mode", resolved, owner.uid, host.euid)
	case owner.mode&0o022 != 0:
		return fmt.Errorf("%s is writable beyond its owner (mode %04o), so another user could choose every source's filesystem mode; chmod go-w %s", resolved, owner.mode, resolved)
	}
	return nil
}

// holdAdapter is holdAdapterSources for one command: the path it resolved
// to, or why it is refused. A name without a directory is left as it is
// where the host finds no PATH.
func holdAdapter(command string, host engineHost) (string, error) {
	path := command
	if !strings.ContainsRune(command, filepath.Separator) && !strings.ContainsRune(command, '/') {
		if host.lookPath == nil {
			return command, nil
		}
		found, err := host.lookPath(command)
		if err != nil {
			return "", fmt.Errorf("it is not found on the engine's PATH: %v", err)
		}
		path = found
	}
	resolved, err := holdExecutableFile(path, host)
	if err != nil {
		return "", err
	}
	// A script names its interpreter, and `#!/usr/bin/env` finds one on a
	// PATH, so an adapter must be an executable the kernel runs itself, for
	// this host (nativeExecutable). A dynamically linked one names the loader
	// the kernel hands it to, which is held as the adapter is.
	if host.executableFormat != nil {
		loader, err := host.executableFormat(resolved)
		if err != nil {
			return "", fmt.Errorf("%s %v", resolved, err)
		}
		if loader != "" {
			if _, err := holdExecutableFile(loader, host); err != nil {
				return "", fmt.Errorf("%s is run by the loader %s, which is refused: %v", resolved, loader, err)
			}
		}
	}
	return resolved, nil
}

// holdExecutableFile walks the way to an executable for the signer, as
// trustedFile does, and holds the file it arrives at: there, a regular file,
// owned by root or the signer, and writable by nobody else. It answers the
// resolved path.
func holdExecutableFile(path string, host engineHost) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%s is not an absolute path", path)
	}
	resolved, err := trustedFile(path, host.euid, linkOwners{other: host.euid}, host)
	if err != nil {
		return "", err
	}
	owner, err := host.fileOwner(resolved)
	switch {
	case err != nil:
		return "", fmt.Errorf("%s: %v", resolved, err)
	case owner.dir:
		return "", fmt.Errorf("%s is a directory, not an executable", resolved)
	case owner.uid != 0 && owner.uid != host.euid:
		return "", fmt.Errorf("%s is owned by uid %d, neither root nor the signer (uid %d), so its owner could replace what runs as a platform's user", resolved, owner.uid, host.euid)
	case owner.mode&0o022 != 0:
		return "", fmt.Errorf("%s is writable beyond its owner (mode %04o), so another user could replace what runs as a platform's user; chmod go-w %s", resolved, owner.mode, resolved)
	}
	return resolved, nil
}

// holdDecisionRecords holds the decision-record directory to what lets a
// record found there stand for one the runtime wrote (gateway #195): nobody
// but root, the signer, and the directory's owner, whom the runtime writes
// as, may write a file into it or into any directory beneath it, change a
// file there, or replace it or a directory on the way to it. Without a
// signature (requireSignedRecord), a decision policy holds a write to
// whatever well-shaped record is found there, and the receipt's decision
// means only that such a file existed, so whoever else could write there
// could decide.
//
//   - The directory, and every directory and regular file beneath it,
//     must be owned by one of those three and writable by nobody else. The
//     sticky bit excuses nothing there: whoever may create a file in a
//     directory may create a record.
//   - Every directory on the way to it, from the root, must be owned by one
//     of those three and writable by nobody else unless the sticky bit
//     keeps others from removing or renaming what they do not own, and
//     every link on the way must be owned by root, as the seed's are
//     (walkPath).
//   - A directory not there yet is made later by whoever writes there, so
//     its parent is held instead: owned as above and writable by nobody
//     but its owner, sticky or not, since any other user who may make the
//     directory first owns it. A parent that is a link is refused: name
//     the directory's real place.
//   - A link at the path itself must be owned by root, as a link on the
//     way must. The walk never follows it, so nothing beneath it is read,
//     but preflightPaths follows it and accepts the directory it leads
//     to, and whoever may write the directory the link is in could put a
//     directory of records in its place; so that directory is held as a
//     parent is for a directory not there yet.
//
// A file at the path, or a path that cannot be looked at, is left to
// preflightPaths, which refuses both. Links and special files beneath are
// passed over, as the walk passes over them.
//
// This holds the state at start-up, as the owners and the permission bits
// show it. It does not see a mode, an owner or a file changed after
// start-up, an access control list the permission bits do not show (POSIX
// ACLs show in the group bits; macOS ACLs do not), a mount, or root, which
// writes anywhere. The engine runs only where files have unix owners and
// modes (fileOwnerOf).
func holdDecisionRecords(dir string, host engineHost) error {
	owner, err := host.fileOwner(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return holdDecisionRecordsParent(dir, host, false)
	case err != nil || (!owner.link && !owner.dir):
		return nil
	case owner.link && owner.uid != 0:
		return fmt.Errorf("%s is a symbolic link owned by uid %d, not root, so its owner could have placed it, and could retarget it", dir, owner.uid)
	case owner.link:
		return holdDecisionRecordsParent(dir, host, true)
	case owner.mode&0o022 != 0:
		return fmt.Errorf("%s is writable beyond its owner (mode %04o), so another user could write a record in it; chmod go-w %s", dir, owner.mode, dir)
	}
	trusted := recordWriters{owner: owner.uid, signer: host.euid}
	resolved, err := walkPath(dir, host, func(path string) error { return holdRecordAncestor(path, trusted, host) })
	if err != nil {
		return err
	}
	return holdBeneath(resolved, trusted, host)
}

// holdDecisionRecordsParent holds the directory a decision-record
// directory not there yet would be made in, or the one a link at its path
// is in: whoever may write that directory could put a directory there.
func holdDecisionRecordsParent(dir string, host engineHost, link bool) error {
	parent := filepath.Dir(dir)
	owner, err := host.fileOwner(parent)
	what, then := "is not there, and the directory it would be made in", "make it first and write records in it"
	if link {
		what, then = "is a symbolic link, which the walk for a record does not follow, and the directory it is in", "put a directory of records in its place"
	}
	switch {
	case err != nil || (!owner.link && !owner.dir):
		return nil
	case owner.link:
		return fmt.Errorf("%s %s, %s, is a symbolic link; name the directory where it is", dir, what, parent)
	case owner.mode&0o022 != 0:
		return fmt.Errorf("%s %s, %s, is writable beyond its owner (mode %04o), so another user could %s", dir, what, parent, owner.mode, then)
	}
	trusted := recordWriters{owner: owner.uid, signer: host.euid}
	_, err = walkPath(parent, host, func(path string) error { return holdRecordAncestor(path, trusted, host) })
	return err
}

// recordWriters are the users who may write where decision records are:
// root, the signer, and the owner of the directory, the runtime's user.
type recordWriters struct{ owner, signer int }

func (w recordWriters) trust(uid int) bool { return uid == 0 || uid == w.owner || uid == w.signer }

func (w recordWriters) String() string {
	return fmt.Sprintf("neither root, the signer (uid %d) nor the decision-record directory's owner (uid %d)", w.signer, w.owner)
}

// holdRecordAncestor holds one directory on the way to the decision-record
// directory, the directory itself included.
func holdRecordAncestor(dir string, trusted recordWriters, host engineHost) error {
	owner, err := host.fileOwner(dir)
	if err != nil {
		return fmt.Errorf("%s: %v", dir, err)
	}
	switch {
	case owner.link:
		return fmt.Errorf("%s is a symbolic link where a directory was expected", dir)
	case !owner.dir:
		return fmt.Errorf("%s is not a directory", dir)
	case !trusted.trust(owner.uid):
		return fmt.Errorf("%s is owned by uid %d, %s, so its owner could replace what is under it", dir, owner.uid, trusted)
	case owner.mode&0o022 != 0 && !owner.sticky:
		return fmt.Errorf("%s is writable beyond its owner (mode %04o) without the sticky bit, so another user could replace what is under it", dir, owner.mode)
	}
	return nil
}

// holdBeneath holds every directory and regular file beneath dir, as the
// walk would meet them: links and special files are passed over, never
// followed.
func holdBeneath(dir string, trusted recordWriters, host engineHost) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%s could not be listed, as the walk for a record would need: %v", dir, err)
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if !entry.IsDir() && !entry.Type().IsRegular() {
			continue
		}
		owner, err := host.fileOwner(path)
		if err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
		switch {
		case owner.link:
			continue
		case !trusted.trust(owner.uid):
			return fmt.Errorf("%s is owned by uid %d, %s, so its owner could write a record there", path, owner.uid, trusted)
		case owner.mode&0o022 != 0:
			return fmt.Errorf("%s is writable beyond its owner (mode %04o), so another user could write a record there; chmod go-w %s", path, owner.mode, path)
		}
		if owner.dir {
			if err := holdBeneath(path, trusted, host); err != nil {
				return err
			}
		}
	}
	return nil
}

// components are a path's elements below its root, in order and as
// written: nothing is cleaned away before it has been walked. Every
// separator the platform accepts splits, so a link target written with
// "/" on Windows yields its elements rather than one token.
func components(path string) []string {
	rest := strings.TrimPrefix(path, filepath.VolumeName(path))
	return strings.FieldsFunc(rest, func(r rune) bool { return r < 0x80 && os.IsPathSeparator(uint8(r)) })
}

// holdDirectory holds one directory to the ancestor rules.
func holdDirectory(dir string, uid int, fileOwner func(string) (fileOwnership, error)) error {
	owner, err := fileOwner(dir)
	if err != nil {
		return fmt.Errorf("%s: %v", dir, err)
	}
	if owner.link {
		return fmt.Errorf("%s is a symbolic link where a directory was expected", dir)
	}
	if !owner.dir {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if owner.uid != 0 && owner.uid != uid {
		return fmt.Errorf("%s is owned by uid %d, neither root nor uid %d, so its owner could replace what is under it", dir, owner.uid, uid)
	}
	if owner.mode&0o022 != 0 && !owner.sticky {
		return fmt.Errorf("%s is writable beyond its owner (mode %04o) without the sticky bit, so another user could replace what is under it", dir, owner.mode)
	}
	// Traversal is judged by the class that applies to the user: the owner
	// bits when the directory is the user's, the other bits when it is
	// root's (the group bits would apply to a group the user is in, which
	// is not known here and is not assumed).
	traversable := owner.mode&0o001 != 0
	if owner.uid == uid {
		traversable = owner.mode&0o100 != 0
	}
	if !traversable {
		return fmt.Errorf("%s (mode %04o) cannot be traversed by uid %d", dir, owner.mode, uid)
	}
	return nil
}

// engineServeOptions is what `serve` runs for a configuration: the derived
// sources, the receipt version the design assumes, and the defaults.
func engineServeOptions(cfg engineConfig, sources map[string]sourceSpec, identity *identityConfig) serveOptions {
	return serveOptions{requireActionKey: versionAtLeast(cfg.version, "14"), dryRunApprovals: versionAtLeast(cfg.version, actScopeVersion), sources: sources, maxSourceOutput: defaultMaxSourceOutput, maxRequest: maxRequestBody, receiptVersion: receiptVersion3, identity: identity, decisionRecords: cfg.decisionRecords, approvalRecords: cfg.approvalRecords, approvalLookup: cfg.approvalLookups[cfg.approvalRecords], actStoreUnavailable: versionAtLeast(cfg.version, actStoreUnavailableVersion), witnessedBy: cfg.witnessedBy, seedPath: cfg.seed, receiptSink: cfg.receiptSink, labels: versionAtLeast(cfg.version, labelsVersion), nonceLabels: versionAtLeast(cfg.version, nonceLabelVersion), keyHistoryVersion: cfg.keyHistoryVersion, limits: cfg.limits, refusalJournal: cfg.refusalJournal, receiptKeyWindow: cfg.receiptKeyWindow, descriptorSnapshots: versionAtLeast(cfg.version, descriptorRepinVersion), refusalLog: cfg.refusalLog, acquisitionLog: cfg.acquisitionLog, admissionTimings: versionAtLeast(cfg.version, acquisitionLogVersion), ready: versionAtLeast(cfg.version, drainVersion), headRead: versionAtLeast(cfg.version, headReadVersion), actOnKind: versionAtLeast(cfg.version, actOnPostgreSQLVersion), answerCodes: versionAtLeast(cfg.version, refusalLogVersion), frontReach: frontReachOf(cfg.mcp).at(cfg.version), scopeAnswers: versionAtLeast(cfg.version, scopeAnswersVersion), removedScopeSealGrace: cfg.removedScopeSealGrace}
}

// maxKeySetBytes bounds the issuer's key file.
const maxKeySetBytes = 1 << 20

// loadIdentity reads the issuer's keys the configuration names and
// returns the identity the service verifies against; nil when the
// configuration names none.
func loadIdentity(spec *identitySpec) (*identityConfig, error) {
	if spec == nil {
		return nil, nil
	}
	var data []byte
	var err error
	if spec.keysHeld {
		var untrusted error
		data, untrusted, err = readKeyFileHeld(spec.keys, spec.keysEUID)
		if err == nil && untrusted != nil {
			err = untrusted
		}
	} else {
		data, err = readBounded(spec.keys, maxKeySetBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("identity.keys: %v", err)
	}
	keys, err := parseKeySet(data)
	if err != nil {
		return nil, fmt.Errorf("identity.keys: %v", err)
	}
	// the file as the configuration names it and the digest of the bytes
	// read: what an identity key re-read holds the key file to
	// (identity_reread.go)
	named := spec.keys
	if spec.keysNamed != "" {
		named = spec.keysNamed
	}
	return &identityConfig{issuer: spec.issuer, audience: spec.audience, keys: keys, callers: spec.callers, keysPath: named, keysDigest: rereadDigest(data)}, nil
}

// loadEngineConfig reads and resolves a configuration file: the file, every
// platform's user, and every binding it pins. The sources are derived after
// the refusals, from the paths the refusals resolved.
func loadEngineConfig(path string, account func(name string) (int, string, error)) (engineConfig, map[string]binding, error) {
	data, err := readBounded(path, maxEngineConfigBytes)
	if err != nil {
		return engineConfig{}, nil, fmt.Errorf("engine configuration: %v", err)
	}
	return loadEngineConfigBytes(path, data, account)
}

// loadEngineConfigBytes is loadEngineConfig of the bytes data read from
// path: the bytes a platform re-read digests are the bytes it parses.
func loadEngineConfigBytes(path string, data []byte, account func(name string) (int, string, error)) (engineConfig, map[string]binding, error) {
	return loadEngineConfigBytesFor(path, data, func(*engineConfig) func(string) (int, string, error) { return account })
}

// loadEngineConfigBytesFor is loadEngineConfigBytes with the account lookup
// chosen for the configuration parsed: gateway mcp's with mcp.signer
// answers nothing and refuses nothing (mcpAccount, ADR-0075 §5).
func loadEngineConfigBytesFor(path string, data []byte, accountFor func(cfg *engineConfig) func(name string) (int, string, error)) (engineConfig, map[string]binding, error) {
	cfg, err := parseEngineConfig(data)
	if err != nil {
		return engineConfig{}, nil, err
	}
	cfg.configPath, _ = filepath.Abs(path)
	cfg.document = data
	bindings, err := resolveEngineConfig(&cfg, accountFor(&cfg))
	if err != nil {
		return engineConfig{}, nil, err
	}
	cfg.bindings = bindings
	return cfg, bindings, nil
}

// resolveEngineConfig looks up every platform's user and loads every
// binding a parsed configuration pins.
func resolveEngineConfig(cfg *engineConfig, account func(name string) (int, string, error)) (map[string]binding, error) {
	bindings := map[string]binding{}
	for i := range cfg.platforms {
		p := &cfg.platforms[i]
		uid, home, err := account(p.user)
		if err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		p.uid, p.home = uid, home
		if p.grant != nil {
			if p.grant.uid, _, err = account(p.grant.user); err != nil {
				return nil, fmt.Errorf("platform %s: grant.user: %v", p.name, err)
			}
		}
		b, err := loadBinding(cfg.catalog, p.binding)
		if err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		if err := toolVersionsAdmitted(*p, b, cfg.version); err != nil {
			return nil, err
		}
		// The binding's templates, filled with the platform's parameters:
		// what every source is derived from, and what a policy's tool and
		// a receipt's endpoint name, is the resolved binding.
		if b, err = resolveParameters(b, p.parameters, p.binding); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		if err := credentialsMatch(p.credentials, b, p.write); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		p.httpTokenReuse = versionAtLeast(cfg.version, httpBatchVersion)
		if err := httpPlatformMatch(*p, b); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		if _, err := httpTemplatesMatch(b, p.binding, cfg.version); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		if err := multiScopeMatch(*p, b); err != nil {
			return nil, err
		}
		if err := tokenStepMatch(*p, b); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		if err := passthroughMatch(b, cfg.version, cfg.identity != nil); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		if err := gcpAssetPlatformMatch(*p, b, cfg.version); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		// A gcp-asset source keeps no payload unless the operator set
		// artifact "retained" (decision 5).
		if b.live != nil && b.live.gcpAsset != nil {
			p.notRetained = !p.artifactRetained
		}
		// write: true says an executor may be pointed at the platform; a
		// binding with no write operation has none to point it at, and the
		// flag would read as a write the operator had enabled (#260: the
		// postgres binding has no write operation, since raw SQL is no
		// write tool).
		if p.write && b.write == nil {
			return nil, fmt.Errorf("platform %s: sets write: true, and binding %s has no write operation (raw SQL is no write tool, so a binding names none for a server that takes a statement); remove write: true or pin a binding that offers a write", p.name, p.binding)
		}
		// A snapshot is of the described operation's tools -- the live
		// operation's, or, for a binding with none, the write operation's
		// of a platform that allows writes; a binding with neither has none
		// to pin.
		if p.descriptors != "" && describedOperation(b, p.write) == nil {
			return nil, fmt.Errorf("platform %s: descriptors pins a snapshot of a live MCP operation, or of the write operation of a binding with no live one, and binding %s offers the platform neither", p.name, p.binding)
		}
		if err := policiesMatch(*p, b); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		if err := requestersMatch(*p, b); err != nil {
			return nil, fmt.Errorf("platform %s: %v", p.name, err)
		}
		if err := operationPinsMatch(*p, b); err != nil {
			return nil, err
		}
		if err := descriptorStatementPinsMatch(*p, b); err != nil {
			return nil, err
		}
		if b.hasOwnerDeclarations() {
			for _, op := range enabledMCPOperations(*p, b) {
				if _, err := ownerFileDeclaration(*p, op); err != nil {
					return nil, err
				}
			}
		}
		if err := customerCommandEnvironment(*p, b); err != nil {
			return nil, err
		}
		bindings[p.name] = b
	}
	if err := validateEngineSandbox(*cfg, bindings); err != nil {
		return nil, err
	}
	if err := holdStoreSocketApart(cfg); err != nil {
		return nil, err
	}
	return bindings, nil
}

// describedOperation is the operation whose check captures a platform's
// tool descriptors (docs/design/tool-descriptors.md): the live operation;
// or, for a binding with no live operation, its write operation, when the
// platform allows writes; nil when there is neither, and for a live
// operation of the http shape, which has no tool to describe.
func describedOperation(b binding, write bool) *operation {
	if b.live != nil {
		if b.live.http != nil || b.live.gcpAsset != nil {
			return nil
		}
		return b.live
	}
	if b.write != nil && write {
		return b.write
	}
	return nil
}

// policiesMatch holds a platform's decision policies to its binding: each
// names a tool the binding's write operation names, since a policy for a
// tool no write can reach would read as a hold on nothing; and none binds,
// fixes or shapes the tool's idempotency argument, or a value under it,
// since the gateway sets that argument to the action key (#380).
func policiesMatch(p platformConfig, b binding) error {
	tools := make([]string, 0, len(p.policies))
	for tool := range p.policies {
		tools = append(tools, tool)
	}
	sort.Strings(tools)
	for _, tool := range tools {
		if b.write == nil {
			return fmt.Errorf("decisionPolicy names tool %q, and binding %s states no write operation", requestText(tool), p.binding)
		}
		if !contains(b.write.tools, tool) {
			return fmt.Errorf("decisionPolicy names tool %q, which the binding's write operation does not name", requestText(tool))
		}
		if held := p.policies[tool].heldGatewayArgument(b.actionRecovery[tool]); held != "" {
			return fmt.Errorf("decisionPolicy.%s: %s, which the gateway sets to the action key (actionRecovery); a policy neither binds, fixes nor shapes it, nor a value under it", requestText(tool), held)
		}
	}
	return nil
}

// bindingOperations are the operations a binding derives sources for, in
// order.
func bindingOperations(b binding, write bool) []string {
	var ops []string
	if b.history != nil {
		ops = append(ops, "history")
	}
	if b.live != nil {
		ops = append(ops, "live")
	}
	// The write operation is offered only to a platform that allows
	// writes: a binding may state one that no executor is ever pointed at,
	// and such a platform names no credential for it.
	if b.write != nil && write {
		ops = append(ops, "write")
	}
	return ops
}

// credentialsMatch holds a platform's credentials to its binding: a file
// for every operation the binding offers, and none for an operation it
// does not. It checks only that credentials and operations correspond;
// resolveEngineConfig refuses, at start, a platform with write: true whose
// binding has no write operation, naming the platform and the binding.
func credentialsMatch(credentials map[string]string, b binding, write bool) error {
	offered := map[string]bool{}
	for _, op := range bindingOperations(b, write) {
		offered[op] = true
		if credentials[op] == "" {
			return fmt.Errorf("the binding offers %s but credentials name no %s file", op, op)
		}
	}
	for op := range credentials {
		if !offered[op] {
			return fmt.Errorf("credentials name a %s file but the binding offers no %s", op, op)
		}
	}
	return nil
}

// readBounded reads a regular file of at most limit bytes through one
// descriptor, opened without blocking so that a special file put in the
// regular file's place is judged as what was opened and refused rather
// than waited on, then read at most one byte past the limit, so a file
// that grew between the look and the read is not read in part.
func readBounded(path string, limit int) ([]byte, error) {
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readBoundedFrom(file, path, limit)
}

func readBoundedFrom(file io.Reader, path string, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, pastBoundError{path: path, limit: limit}
	}
	return data, nil
}

// pastBoundError is readBounded's refusal of bytes past the bound asked,
// told apart from a read that failed by its type alone: its text is the
// one it has always been.
type pastBoundError struct {
	path  string
	limit int
}

func (e pastBoundError) Error() string {
	return fmt.Sprintf("%s is larger than %d bytes", e.path, e.limit)
}

// loaderVariable reports whether a dynamic loader honours the variable when
// a program starts: LD_*, DYLD_* and GCONV_PATH.
func loaderVariable(name string) bool {
	upper := strings.ToUpper(name)
	return strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") || upper == "GCONV_PATH"
}

// customerCommandEnvironment refuses a platform environment that names a
// dynamic-loader variable when the platform's binding runs a customer
// command: it would choose code before the command's sandbox applies. The
// adapter refuses the same names, and credentials members, at every start.
func customerCommandEnvironment(p platformConfig, b binding) error {
	for _, op := range []*operation{b.live, b.write} {
		if op == nil || !op.customer || len(op.command) == 0 {
			continue
		}
		for _, pair := range p.environment {
			name, _, _ := strings.Cut(pair, "=")
			if loaderVariable(name) {
				return fmt.Errorf("platform %s: sandbox-loader-variable-refused: environment.%s is a dynamic-loader variable (LD_*, DYLD_* or GCONV_PATH), which a customer command may not carry", p.name, name)
			}
		}
	}
	return nil
}
