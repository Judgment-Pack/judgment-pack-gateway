# The PostgreSQL storage kind

Status: **selectable, one instance per database.** A second storage kind behind the store
contract ([docs/design/store-contract.md](design/store-contract.md)), held to the same
conformance suite and corpus as the filesystem kind
([ADR-0031](adr/0031-a-second-storage-kind-on-postgresql.md)). An engine configuration of version
24 selects it with its `storage` member
([ADR-0032](adr/0032-a-configuration-names-its-storage-kind.md)); `gateway store migrate` makes
and raises its schema. The filesystem kind stays the default: a configuration without `storage`
runs as before, and nothing about it changes. This page is what the kind asks of a database and of
the operator who runs one.

## The server

- PostgreSQL 16 is the major version the kind is tested on: CI runs the tests against
  `postgres:16-alpine` (PostgreSQL 16.15) pinned by digest
  `sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea`. The kind does not
  start on a server older than 16, or on a database whose encoding is not UTF-8. The version is
  the `server_version_num` the server answers to a query on each connection: the checks that
  depend on PostgreSQL 17 (`MAINTAIN`, `transaction_timeout`) use it, and the start is refused,
  naming both, when it disagrees with the `server_version` the server reported at the login.
- Logins use SCRAM-SHA-256 (`password_encryption = scram-sha-256`, the default since
  PostgreSQL 14, and `scram-sha-256` in `pg_hba.conf` for the gateway's logins). The gateway
  refuses a server that asks for a password in the clear or by MD5, before it sends the password,
  and one that admits a login with a password without the exchange.
- A password is used as written, without SASLprep: use printable ASCII. Other passwords may fail
  to log in; they never log in as another password would.

## The connection string

A `postgresql://` URL naming the host, an optional port, the user, the password and the database:

```text
postgresql://gateway_runtime:<password>@db.example.internal:5432/gateway_store?sslmode=verify-full&sslrootcert=/etc/gateway/db-ca.pem
```

- `sslmode` is `verify-full` (the default: TLS 1.2 or later, with the server's certificate checked
  against `sslrootcert`, or the system's roots without it, and against the host name) or
  `disable`, which is accepted only for a loopback host: a literal loopback address such as
  `127.0.0.1` or `[::1]`, or `localhost`. Under `disable` the gateway also checks the address the
  connection reached, and closes it, with nothing sent, unless that is a loopback address: a
  resolver need not answer `localhost` with one. `connect_timeout` is in seconds, 1 to 300, and 10
  without it. Any other parameter is refused, not ignored.
- The password is required: a connection string without one, or with one that is empty or only
  spaces, is refused. A login without a password makes no SCRAM exchange, so the server proves nothing of itself by it,
  and under `disable` nothing else would.
- Over TCP the password is required at every engine configuration version, loopback included:
  any local process could bind a loopback port. A login without one is admitted in the socket
  form alone ("The socket form", below).
- The connection string is a secret. The gateway never prints it: not in an error, a log line, a
  receipt, the start's lines or `gateway store migrate`'s report. A configuration names it only by
  reference, a file or an environment variable ("Selecting the kind", below).
- An error the server reports reaches the gateway's messages as its SQLSTATE alone. The server's
  message, detail and hint are not kept: the server quotes a statement's values there.

## Before the first start

The operator makes three roles and the database. Nothing the gateway runs makes or changes a role,
or stores a setting on a role or a database. The names here are examples:

```sql
-- the owner of the schema and its tables; it cannot log in
CREATE ROLE gateway_owner NOLOGIN;
-- the migration login: it reaches the owner's privileges only by SET ROLE
CREATE ROLE gateway_migrate LOGIN PASSWORD '<a password>';
GRANT gateway_owner TO gateway_migrate WITH INHERIT FALSE, SET TRUE;
-- the run-time login the gateway runs as
CREATE ROLE gateway_runtime LOGIN PASSWORD '<another password>';

CREATE DATABASE gateway_store OWNER gateway_owner ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE gateway_store FROM PUBLIC;
GRANT CONNECT ON DATABASE gateway_store TO gateway_migrate, gateway_runtime;
```

An administrator that is not a superuser, one that holds CREATEROLE and CREATEDB and nothing more,
makes the same, with two differences. It makes the database for the owner only when it may SET
ROLE to the owner, and it gives the database's privileges as the owner: a REVOKE by a role that
neither owns the database nor is a superuser takes nothing back, with a warning and no error, and
PUBLIC keeps TEMPORARY, which the kind's start then refuses.

```sql
GRANT gateway_owner TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;
CREATE DATABASE gateway_store OWNER gateway_owner ENCODING 'UTF8' TEMPLATE template0;
SET ROLE gateway_owner;
REVOKE ALL ON DATABASE gateway_store FROM PUBLIC;
GRANT CONNECT ON DATABASE gateway_store TO gateway_migrate, gateway_runtime;
RESET ROLE;
```

The migration and the kind's start refuse roles outside these conditions:

- the owner cannot log in; neither the owner nor the run-time login is a superuser or holds
  BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION;
- the migration login is neither of the two, is no superuser and holds no BYPASSRLS, is a member
  of the owner with INHERIT FALSE and SET TRUE, and so holds the owner's privileges only after SET
  ROLE;
- the run-time login reaches neither the owner nor any role with such an attribute, holds no CREATE
  or TEMPORARY on the database and no CREATE on any schema, and holds on the schema's tables exactly
  what the grants below give.

## Selecting the kind

A version-24 engine configuration names the kind in `storage`, in place of `store` and
`registry`, which are then not given:

```json
{
  "engineVersion": "24",
  "authority": "gateway:example",
  "seed": "/var/lib/engine/gateway.seed",
  "storage": {
    "kind": "postgresql",
    "connection": { "file": "/run/secrets/gateway-store-url" },
    "connections": 4,
    "operationSeconds": 30
  },
  "decisionRecords": "/var/lib/engine/decisions",
  "listen": "127.0.0.1:8787",
  "catalog": "/usr/local/share/engine/catalog",
  "platforms": { "...": "..." }
}
```

- `kind` is `postgresql`; nothing else is accepted.
- `connection` names the run-time login's connection string by one reference: `file`, an
  absolute path, held as the seed's file is (the gateway's user's, readable by no one else, in
  directories no one else may write, links on the way to it included; at most 4096 bytes; held
  so by the start, `gateway store migrate` and `gateway export --config` alike), or `environment`, a variable's name
  (capital letters, digits and `_`, not starting with a digit), which the start reads and then
  removes from its own environment, so no program it starts inherits it. Both, neither, or the
  string itself are refused.
- `connections`, 1 to 64, 4 without it; `operationSeconds`, 1 to 600, 30 without it: the pool's
  bound and each operation's deadline (ADR-0031, decision 3). An instance holds one connection
  more, its start lease's own ("One instance per database"): `connections` + 1 in all.
- `store` or `registry` beside `storage` is refused by name, and so is `storage` in a
  configuration of version 23 or earlier.
- `gateway mcp` under such a configuration is denied the connection file, and refuses to start if
  its environment holds the connection variable.

The start prints, on standard error, which reference the string was read from, never the string:

```text
start: storage: the PostgreSQL storage kind keeps the store and the registry; its connection string was read from the file /run/secrets/gateway-store-url
start: gateway instance instance-<32 hex> holds the start lease, which runs 30s from each renewal by the database's clock and is renewed every 10s
```

## The socket form

From engine configuration version 53 the connection string may name a Unix-domain socket in
place of a host, in libpq's form, and the login may then give no password:

```text
postgresql://gateway_runtime@/gateway_store?host=/run/db-connector&sslmode=disable
```

This is the form for a connector that adds the IAM credential itself and carries TLS to the
database, such as a cloud SQL proxy listening on a Unix socket. The socket is
`<dir>/.s.PGSQL.<port>`, 5432 unless the URL gives a port (`postgresql://gateway_runtime@:6543/...`).

- `host=` is an absolute directory, written clean (no `..`, no trailing `/`), at most 92 bytes. A
  host before the path besides it, a second `host=`, `sslrootcert` or any `sslmode` but `disable`
  (none included) is refused: a PostgreSQL server offers no TLS on a Unix socket, and the
  connector carries TLS past it. Below version 53 the form is refused, with a password or without.
- A password, when given, is a SCRAM-SHA-256 login as over TCP; a password given blank is refused,
  not read as none.
- `storage.connectorUser` (version 53) is the connector's uid, an integer from 1 to 2147483646: a
  uid and not a name, since the connector often runs in a container whose account the gateway's
  image does not list. Without it only root may own the socket. It is refused beside a TCP host,
  and where it is a platform's user, a `grant.user`, or the MCP server's user.

At each connect, before a byte is sent, the gateway checks the socket's directory and the socket
and refuses the connect, naming neither path, unless:

- neither is a symbolic link, the directory is a directory and the socket a socket;
- each is owned by root or by `connectorUser`, and by none of the platforms' users, the MCP
  server's user or the gateway's own (a gateway run as root therefore needs `connectorUser`);
- neither may be written by others, and the directory not by its group (search is allowed);
- the socket may be written by its group only where that group is the gateway's own (the gid it
  serves as) and no platform's user, `grant.user` or the MCP server's user is a member of it,
  primary or supplementary, as the group database answers at the connect. Connecting to a socket
  takes write on it, and the connector logs in without asking a password: a member of that group
  could log in to the store. A gateway that is not root connects through this group;
- the process listening on the socket runs as the socket's owner, as the kernel reports it of the
  connection (`SO_PEERCRED`). Linux alone reports it, so the form is refused elsewhere.

Two limits of these checks. The group database is read through Go's `os/user`, which in a build
without cgo (the release binaries and the engine image are built so) reads `/etc/group` alone: a
group membership that only NSS supplies (LDAP, SSSD) is not seen, so a platform user who is a
member of the gateway's group by NSS alone is not caught. Keep such an account out of that group
in `/etc/group` as well. And the ancestors of the socket's directory are not checked: a directory
swapped in above it is refused by the peer's uid unless root or the connector user listens there,
so the peer uid stands in for them.

Running the connector: give it a user of its own, not a platform's and not the gateway's; have it
make its directory, mode 0755, owned by it, and listen there with the socket 0660 in the gateway's
own group (for example: the connector a member of that group, with a umask of 0117 and the
socket's group set to it, or a set-group-id directory of that group); and point `host=` at the
directory. The layout the checks admit, with the gateway serving as group `engine`:

```text
drwxr-xr-x  connector  connector  /run/db-connector
srw-rw----  connector  engine     /run/db-connector/.s.PGSQL.5432
```

The gateway's group must have no platform user as a member. A connector listening on TCP is not admitted without a password, whichever address it
listens on.

```json
"storage": {
  "kind": "postgresql",
  "connection": { "file": "/run/secrets/gateway-store-url" },
  "connectorUser": 65540
}
```

`gateway posture --config` then adds the line `store-connector`, naming the uid and the
gateway's group.

### The store commands

`gateway store migrate`, `retain`, `record-references`, `remove-scope`, `release-scope`, `abandon-action-key`,
`journal-reset`, `rotate-key` and `rotate` take their login by `--connection-file` or `--connection-env`. That login is held to the engine
configuration `--config` names, as the start holds the run-time login (from v0.44.1). Its
`engineVersion` decides whether the socket form is admitted, and its `connectorUser` and the users it
holds apart decide who may own the socket, so each connect makes the checks above. A store whose
logins have no password is therefore migrated with the configuration beside the migration login:

```sh
gateway store migrate --config /etc/gateway/engine.json \
  --connection-env GATEWAY_MIGRATE_URL --owner gateway_owner --runtime gateway_runtime
```

`--config` is optional for `store migrate` and for `store remove-scope` given `--seed`. Without it,
no version is stated, so the login is a host over TCP with a password, as before; the socket form
is refused, saying to give `--config`. A configuration that names no PostgreSQL storage is refused.
A command's own login over TCP with a password stays admitted beside the configuration's
`connectorUser`, which is the run-time login's connector: a migration login may reach the database
another way than the start does.

## TLS

`sslmode=verify-full` (the default) or `sslmode=disable` ("The connection string", above).
`disable` is accepted only for a loopback host, and the check is made twice: on the host the string
names, before the dial, and on the address the connection reached, after it, so a name that
resolves off loopback is closed with nothing sent. No other mode (`require`, `verify-ca`,
`prefer`, `allow`) is accepted.

## Not available with this kind yet

What reads or writes the filesystem store directly, and not through the store contract, is refused
with the error `storage-kind-unsupported`, naming what was asked for, at the configuration's load
or at the command, before anything is read; none of them reads an empty directory in the store's
place:

| Asked for | Where it is refused | Why |
|---|---|---|
| `witness` | the configuration's load | its files are beside the registry on disk |
| a platform's `write: true`; `/act`, at engine version 68 or earlier | the configuration's load; `/act` answers 501 | below version 69 an action keeps its journal and evidence on disk alone, and so does a decision policy's take of a record under `singleUse` ([ADR-0085](adr/0085-a-signed-record-is-acted-on-once-within-its-age-and-a-policy-may-require-an-approval.md)); from version 69 both are served on this kind, the policy's `singleUse`, `maxRecordAgeSeconds` and `requireApproval` with them ("Actions on this kind") |
| `/verify` | answers 501 | it verifies the store on disk: export the store and verify the export |
| `gateway remove-artifact --config`, `gateway remove-scope --config` | the command | they keep removal records, and remove files, on disk; on this kind `gateway store remove-scope` removes a scope identifier's rows ("Removing one scope identifier's rows"), and `gateway store retain` an acknowledged session's ("Retention by acknowledgment") |
| `gateway rotate-key` | the start refuses a rotation under way beside the seed | the rotation keeps the registry at a path; on this kind `gateway store rotate-key` rotates the key, every instance stopped ("Rotating the signing key") |

`gateway verify` takes a store directory and a registry file: it reads an export of this kind
(`gateway export --config`), never the database.

Schema version 10 (migration 0010) makes the journals' table of ADR-0056, `gateway.journal_records`:
a row per entry, keyed by the journal's name and the entry's ordinal, each row after the first
naming the one before it through a foreign key, so the database admits a row only at the end of its
journal's chain, and each row's line of 1 to 4096 bytes with no `0x0A`. The run-time login may read
and insert rows, and never update, delete or truncate them; the start refuses a login that may.

The operator journal on this kind is the rows of `gateway.journal_records` under the name
`operator`, each entry the filesystem kind's, with the same envelope, signer and chain:

- `gateway store retain` and `gateway store remove-scope` insert their entry, as the owner, in the
  transaction that inserts their removal records and removes the rows, so the entry and the change
  commit together or not at all;
- `gateway seal-open`, and `gateway store rotate` in the database rotated from, insert theirs after
  the last seal, as the run-time login, in a transaction of its own fenced on the start lease. A stop
  between the seals and the entry leaves command seals that no entry names, which `gateway verify`
  reports as `journal-entry-missing` until the next `seal-open` or `store rotate` names them. So
  does an entry another writer inserted in between, as `gateway store retain` may beside the
  command (ADR-0072): the command's entry is refused, *the operator journal changed while the call
  ran*, and its seals stay in the registry;
- `gateway store rotate` begins the journal of the database rotated to with its `store-continued`
  entry, in the migration's transaction that makes the new registry. A rerun holds an entry there to
  the new registry, and writes it again where it is not there.

The refusal journals (ADR-0059) are rows of the same table, one journal per configured scope, each
under its `refusal-` name (24 letters after it, within the table's CHECK on a name of 1 to 32
characters). Each journal's key is kept in `gateway.secrets`, and its forwarding cursor in
`gateway.documents`, a document of no scope. `gateway store remove-scope` deletes all three for the
scope it removes, as the owner, in its own transaction. A scope that holds no row has its journal
removed too where the journal holds entries, under an operator entry naming no removal record
(`removalBytes` 0) and the journal by `refusalJournalBytes` and `refusalJournalDigest`. A key beside
no entry stays, and a scope holding neither is left as it was (ADR-0059, as built 2026-11-24). The refusal journals need no migration past
0010. Schema version 26 (below) is the last of this release.

An entry's lengths are of the bytes an export writes. `gateway export` writes the rows, in ordinal
order, each line and its `0x0A`, as `store/journals/operator.jsonl`, the path of the filesystem
kind's file, and `gateway verify` reads the export as it reads a store of that kind. An export by
scope carries no journal.

Migration 0010 is one-way. A gateway whose migrations end at version 9 (v0.39.0 and earlier)
refuses a database at schema version 10, by its start and by its `gateway store migrate` alike: "a
gateway older than its schema does not run on it". Stop every instance and back the database up
before `gateway store migrate` applies it; going back to v0.39.0 or earlier means restoring that
backup.

Schema version 11 (migration 0011, [ADR-0061](adr/0061-request-limits-counted-together-by-the-instances-of-one-database.md))
makes `gateway.limit_rates`, a row for each scope whose request rate the instances count together
(`limits.shared`, engine version 51): the scope's form and the bucket's time, in microseconds of
the database's clock. Row security is forced under the scope policy. The run-time login may read,
insert and update its scope's row, and never delete one. Migration 0011 is one-way as 0010 is: a
v0.40.0 gateway refuses a database at schema version 11. Stop every instance and back the database
up before `gateway store migrate` applies it.

Schema version 12 (migration 0012, [ADR-0062](adr/0062-postgresql-instances-of-one-database-answer-one-key-history-version.md))
adds `key_history` to `gateway.start_lease`: the version of the key history the row's instance
answers, `"1"` or `"2"`, default `"1"`. The instances serving one database at once answer one
version ("Several instances on one database"). A row from before reads `"1"`. The grants are
unchanged.

Schema version 13 (migration 0013, [ADR-0072](adr/0072-store-retain-runs-beside-live-instances-held-by-foreign-keys.md))
makes each reference a write names a foreign key, so that `gateway store retain` runs beside the
instances ("Retention by acknowledgment"):

- `gateway.entries.payload`, the payload a receipt's write retained, by its digest name, in the
  receipt's scope, referencing `gateway.blobs`. A write whose source keeps no payload names none,
  and every row from before this version names none: no row is backfilled.
- `gateway.entry_citations`, a row for each session a receipt cites, referencing the receipt
  (checked at the commit) and the cited session's `gateway.series` row, indexed by the cited
  session. `/act`, the write that cites, is served on this kind from engine version 69 ("Actions
  on this kind"); below it no row is written.
- `gateway.capture_pins`, a row for each blob of a descriptor capture ("Descriptor captures"),
  referencing it in its scope's rows.

The key's check holds the row a write names until the write commits, and refuses the write where
the row is gone. The two tables are scoped, under the policy of every scoped table, and the
run-time login may read and insert their rows and never change or delete one ("What the run-time
login may do"). Migration 0013 is one-way as 0010 is: a v0.45.0 gateway refuses a database at
schema version 13. Stop every instance and back the database up, then run `gateway store migrate`
once before the instances of this release start.

Schema version 14 (migration 0014, [ADR-0051, amended 2026-12-06](adr/0051-a-session-name-is-a-label-in-its-scope-mapped-to-a-minted-session-id.md))
widens the check on `gateway.session_labels.series` so that a row may name a nonce label as its
own session id (engine version 58, "Session labels"):

```sql
CHECK (series ~ '^[0-9a-f]{32}$' OR (series = label AND series ~ '^agent-[0-9a-f]{64}$'))
```

The check admits a self-naming row only of the nonce form, `agent-` and 64 lowercase hexadecimal
digits; the database refuses any other.

No row changes, and a row from before reads as it did. The grants are unchanged. Migration 0014 is
one-way as 0010 is: a v0.47.0 gateway refuses a database at schema version 14, by its start and
by its `gateway store migrate` alike, and going back means restoring a backup. Stop every
instance and back the database up, then run `gateway store migrate` once before the instances of
this release start.

Schema version 15 (migration 0015, [ADR-0084](adr/0084-a-stopping-instance-drains-and-hands-its-sessions-over-by-a-signed-registry-record.md),
decision 3) adds the stopping mark to `gateway.start_lease`, two columns with no default:

- `stopping_since timestamptz`, the database's time when an instance marked its own row as
  stopping, finite;
- `stopping_seconds integer`, that instance's stop bound in whole seconds, not negative.

Both are NULL on a row not marked, and a row holds both or neither:

```sql
CHECK ((stopping_since IS NULL) = (stopping_seconds IS NULL))
```

A mark is its holder's alone. The take of a row writes both NULL, the takeover of an expired row
("Several instances on one database") and a new row's take alike, so an instance that takes over
a stopped instance's row never inherits its mark. A row from before reads NULL in both. The grants
are unchanged: the run-time login holds UPDATE on the table already ("What the run-time login may
do"). Migration 0015 is one-way as 0010 is: a gateway whose migrations end at version 14 (v0.52.0
and earlier) refuses a database at schema version 15, by its start and by its
`gateway store migrate` alike, and going back means restoring a backup. Stop every instance and
back the database up, then run `gateway store migrate` once before the instances of this release
start.

Schema version 16 (migration 0016, [ADR-0086](adr/0086-the-action-journal-on-the-postgresql-kind-is-insert-only-tables-behind-a-contract.md),
"The tables") makes the action journal's tables. An instance writes their rows from engine version
`69`, where a write platform loads and `/act` is served on this kind ("Actions on this kind"); at
68 or earlier both are refused as before ("Not available with this kind yet"), and no row is
written.

At version 69 a session an action opens is its series, made for the instance at admission; citations are read through the
store's rows; and a key whose dispatch marker another instance holds, while that instance's row of
the start lease is live and the marker is younger than the write's timeout, the kind's operation
bound, the wait for the write's process and a margin of five minutes for the instances' clocks
(read on the answering instance's clock), is answered `409` `action_held_elsewhere` with
`Retry-After` (SPEC.md §1.2b). Instances whose clocks differ by more than the margin may read a key
back while its write is still running; keep their clocks synchronized.

| Table | Holds | Key | Bounds |
|---|---|---|---|
| `gateway.action_entries` | an action key's reservation, its intent and the delegated scope it was reserved in, or a delegated subject's first scope | `(scope, name)` | intent 1 to 1024 bytes, delegated scope 1 to 16384; at least one of them |
| `gateway.action_records` | an entry's answer, its single-use record's mark, and each attempt's not-dispatched answer | `(scope, entry, name)` | answer 1 byte to 16 MiB, mark 1 to 4096 bytes, not-dispatched answer 1 to 1024 |
| `gateway.action_attempts` | attempt n's one dispatch claim, a marker or a close, naming the instance's row of the start lease and the time the instance's own clock read; under a delegation, the admission and the credential's digest | `(namespace, attempt)` | attempt 1 to 16; admission 1 to 16384 bytes, with a digest or neither; a close records no admission |
| `gateway.action_key_index` | an action key's first scope | `(scope, key)` | 1 to 16384 bytes |
| `gateway.record_takes` | a single-use record's take, naming its entry and the mark's nonce | `(id)` | 1 to 4096 bytes |

The first four carry a scope, under forced row security and the scope policy; a take carries none:
a record is taken once across the store ([ADR-0085](adr/0085-a-signed-record-is-acted-on-once-within-its-age-and-a-policy-may-require-an-approval.md)).
No foreign key ties an action row to a receipt. Each create-once write is an insert the table's key
admits once, across the instances of one database; a dispatch claim that takes a single-use record
inserts the key's mark, the take and the marker in one transaction, so a take refused leaves
neither the mark nor the marker. The run-time login may read and insert the rows, and never update,
delete or truncate them ("What the run-time login may do"); the migration login, acting as the
owner, is the one that removes them. An instance does not remove a scope identifier's action rows;
`gateway store remove-scope` does, with the scope ("Removing one scope identifier's rows").

How the rows grow, once `/act` is served on this kind (ADR-0086, decision 8; compaction is
deferred):

| What happens | Rows it leaves |
|---|---|
| A key reserved | one `gateway.action_entries` row; with a first scope recorded, one `gateway.action_key_index` row; a delegated subject's first use, one more entry |
| Each attempt claimed | one `gateway.action_attempts` row, a marker or a close |
| Each attempt answered not dispatched | one `gateway.action_records` row |
| A key answered | one `gateway.action_records` row, up to 16 MiB |
| A single-use record taken | one mark in `gateway.action_records` and one `gateway.record_takes` row |
| A request refused after its admission | one empty `gateway.series` row, held by the instance that admitted it, and, where its session was a label it minted, the label's `gateway.session_labels` row |

What removes them: `gateway store remove-scope` removes a scope's action rows, empty series and
labels with its other rows, and leaves the takes. `gateway store retain` removes no action row and
no empty series, since it takes only sealed sessions and an empty series is never sealed. An empty
series stands in no export's way: `gateway export --scope` passes over a series its cut lists with
no entry that no registry line or removal record of the same snapshot names. Its summary names
the series in `passedOver` where it is held in the row of the scope exported, and counts it in
`passedOverUnnamed` where it is of the row of no scope, so no other scope's session id is printed;
another scope's empty series is not read, so it is neither named nor counted (SPEC.md §5a, "An
export by scope"; ADR-0042, decision 10; ADR-0093). A first
`/acquire` whose source fails after its admission leaves one too, in the several-instances mode,
where the series is made before the source runs. The action
rows of no scope, and the takes, stay as long as the database does. `gateway store rotate-key`
re-signs no action row; `gateway store rotate` carries the takes and every scope's first scopes
into the new database, leaves the rest in the old one, and is refused while a key is unsettled
("Rotating the store").

No row changes. Migration 0016 is one-way as 0010 is: a gateway whose migrations end at version 15
(v0.53.0 and earlier) refuses a database at schema version 16, by its start and by its
`gateway store migrate` alike, and going back means restoring a backup. Stop every instance and
back the database up, then run `gateway store migrate` once before the instances of this release
start.

Schema version 17 (migration 0017, [ADR-0091](adr/0091-postgresql-instances-of-one-database-run-one-engine-version.md)) adds the
engine configuration version to `gateway.start_lease`, one column with no default:

- `engine_version text`, the `engineVersion` of the configuration its instance started from, as the
  configuration spells it: a decimal number with no leading zero, of at most nine digits (a CHECK).

Every take writes it, the takeover of an expired row and a new row's take alike, in either mode
(`storage.instances` `"one"` too), and `gateway seal-open` and `gateway store rotate` write their
configuration's. A renewal, a release and the stopping mark leave it as it is. A start in the
several-instances mode is refused, `instance-mismatch`, beside a live row of another version, and
beside a live row that records none ("Several instances on one database"). A row from before reads
NULL: its version is not known. The rule is of this binary and this schema, at every engine
version, not of an engine version: an instance at 68 is refused beside one at 69, and the other
way round. The grants are unchanged: the run-time login holds UPDATE on the table already ("What
the run-time login may do"). Migration 0017 is one-way as 0010 is: a gateway whose migrations end
at version 16 (v0.55.0 and earlier) refuses a database at schema version 17, by its start and by
its `gateway store migrate` alike, and going back means restoring a backup. In this order:

1. Stop every instance and wait for each to exit. The migration holds every row of the lease and
   is refused while any is live, so no row from before is live after it.
2. Back the database up.
3. Run `gateway store migrate` of this release once, as the migration login
   (`"schemaVersion":17`).
4. Start every instance of this release at one `engineVersion`, the one they ran before. An
   instance at another version is refused beside the first live one, naming it and both versions.
   To change the version afterwards, stop every instance, change `engineVersion` in each
   configuration, and start them all at the one version: there is no rolling upgrade across
   engine versions. Replacing the binary one instance at a time at one `engineVersion` is admitted
   as before.

Schema version 18 (migration 0018, #826) adds an index of `gateway.entries` that starts with the
scope:

- `entries_scope_series_name_idx`, on `(scope, series, name)`.

The primary key, `(series, name)`, is unchanged and still serves a read of one series. Before 18 no
index of the table started with the scope, so a read of every receipt of one scope -- an export's
cut, and `gateway store retain`'s walk of a scope's receipts and its read of the payloads they spell
-- read the rows of every scope, the rows of other scopes passed and dropped by row security; how
those reads use the index, and what each grows with, is "What one scope's reads grow with", below.
No row changes. The grants are unchanged, and no engine configuration version goes with it: the
index serves every engine version alike. The index is made in the migration's transaction, which
holds `gateway.entries` against writes while it builds, so the migration takes longer on a larger
table: a read of the whole table and a sort of its keys. Migration 0018 is one-way as 0010 is: a
gateway whose migrations end at version 17 (v0.57.0 and earlier) refuses a database at schema
version 18, by its start and by its `gateway store migrate` alike, and going back means restoring a
backup. Stop every instance and back the database up, then run `gateway store migrate` once before
the instances of this release start: one run applies every version the database lacks, 18 and 19
from a store of v0.57.0, and answers `"schemaVersion":19` (the order is under schema version 19,
below).

Schema version 19 (migration 0019, #829,
[ADR-0094](adr/0094-store-retain-reads-only-what-it-removes-where-the-store-records-its-references.md))
adds the mark that the store records its references complete:

- `gateway.references_recorded`, of no scope and one row at most: whether the references are
  complete, the key of the next receipt `gateway store record-references` reads (row scope,
  series, name), and when it completed, by the command host's clock. The owner owns it, and the
  grants give the run-time role nothing on it: an instance neither reads nor writes it. No command
  removes its row or sets it back to incomplete.

The migration inserts the row, complete and with no time, only where `gateway.entries` holds no
row of any scope, read with the forcing of row security lifted for that statement and restored in
its transaction, as migration 0013 reads. A store holding receipts gets no row: `gateway store
record-references` ("Recording the references") records what its receipts name and then writes
it. No receipt row changes and nothing is backfilled by the migration. From 19 a read-back
acquired in another session than the action it reads back records the action's session as a
citation, in `gateway.entry_citations`, as an action's write records its cites, and its write
holds the action's series until it commits: a read-back whose action's session was removed
while it ran fails its write, and is answered `action-reconciliation-unavailable`, writing no
receipt, where before 19 it wrote a read-back that `gateway verify` reported
`action-reconciliation-unresolved`. A retry that starts after its action's session was removed is
refused at its evidence, on both kinds, before 19 as after it. From schema version 20 `gateway
store retain` holds back a session whose uncertain action key is not settled (schema version 20,
below), so either arises only for a session removed before that release, or under the limit that
section states. No engine configuration version goes with it: no receipt, seal, registry line or
configuration member changes. Migration 0019 is one-way: a gateway whose migrations end
at version 18 refuses a database at schema version 19, by its start and by its `gateway store
migrate` alike, and going back means restoring a backup. In this order:

1. Stop every instance and back the database up, then run `gateway store migrate` once
   (`"schemaVersion":19`).
2. Start the instances of this release; the next step runs beside them.
3. Run `gateway store record-references` once, as the migration login. A store the migration
   marked (it held no receipt) says so and reads nothing.
4. From then on `gateway store retain` reads only what it removes (`read=bounded` in its summary).
   Until the command completes, retain reads as before, every receipt of every scope, and says so
   (`read=whole`).

Schema version 20 (migration 0020, #839,
[ADR-0097](adr/0097-retain-holds-back-a-session-whose-uncertain-action-key-is-not-settled.md))
adds an index of the dispatch claims by scope:

- `action_attempts_scope_idx`, on `gateway.action_attempts (scope)`.

The table's primary key, `(namespace, attempt)`, is unchanged; before 20 no index of it started
with the scope, so a read of one scope's dispatch claims read every scope's. `gateway store
retain` now reads the action journal of each scope identifier that holds a session it would
remove, and holds back a session whose uncertain action key is not settled ("Retention by
acknowledgment", *Sessions held back for an action key*); with the index, each scope's read is that
scope's journal alone. No row changes, and the grants are unchanged: the index needs none. No
engine configuration version goes with it. The index is made in the migration's transaction,
which holds `gateway.action_attempts` against writes while it builds: a read of the table, a few
rows for each action key ever dispatched. Migration 0020 is one-way: a gateway whose migrations
end at version 19 (v0.58.0 and earlier) refuses a database at schema version 20, by its start and
by its `gateway store migrate` alike, and going back means restoring a backup. Stop every
instance and back the database up, then run `gateway store migrate` once before the instances of
this release start (`"schemaVersion":20`); one run takes every version the store lacks, so a
store of v0.57.0 takes 18, 19, 20 and each later version in it, and then `gateway store
record-references` as schema version 19 says.

Schema version 21 (migration 0021, #839,
[ADR-0097](adr/0097-retain-holds-back-a-session-whose-uncertain-action-key-is-not-settled.md) §9)
adds the table of the action keys an operator abandoned:

- `gateway.action_abandonments`, one row for each abandonment: the scope, the key's entry, and
  exactly one state of it, the SHA-256 of its answer's bytes (`answer_digest`) or its last begun
  attempt with that claim's `holder` and `written`, as `gateway.action_attempts` holds them. A
  check constraint admits exactly one of the two forms, and no state twice.

Its row security is forced by scope, as the action tables' is. The run-time login holds `SELECT`
alone on it, under that row security, as on `gateway.removal_records`: `gateway store rotate`
reads the old database as the run-time login, and reads each scope's abandonments there. No
instance writes it: `gateway store abandon-action-key` writes it, as the migration login acting as
the owner ("Abandoning an action key", below), and the row is the authority, not the operator
journal's entry written beside it. No engine configuration version goes with it. Migration 0021 is
one-way: a gateway whose migrations end at version 20 refuses a database at schema version 21, by
its start and by its `gateway store migrate` alike, and going back means restoring a backup. Stop
every instance and back the database up, then run `gateway store migrate` once before the
instances of this release start (`"schemaVersion":21`).

Schema version 22 (migration 0022, #767,
[ADR-0095](adr/0095-store-remove-scope-runs-beside-live-instances-and-a-removed-identifier-waits-for-an-explicit-release.md)
§1) holds every row of a scope to the record of its scope identifier:

- `gateway.scope_rows`, one row of no scope for each scope identifier recorded live, and the row
  `'none'`. Its key on `(row, state)` refers to `gateway.scope_identifiers (identifier, state)`,
  and two checks hold its `state` to `'live'` for an identifier and to none for `'none'`, so a row
  of the table is there only while its identifier's record is live.
- A foreign key from the `scope` column of eleven tables to it, named `<table>_scope_row_fkey`:
  `gateway.series`, `gateway.session_labels`, `gateway.blobs`, `gateway.capture_pins`,
  `gateway.documents`, `gateway.limit_rates`, `gateway.action_entries`, `gateway.action_records`,
  `gateway.action_attempts`, `gateway.action_key_index` and `gateway.entry_citations`. A receipt
  and a session's holder are held through their session's key to `gateway.series`, which names the
  scope. A citation is not held through its receipt: its key to the receipt names the series and
  the receipt, not the scope, so it carries a key of its own. A row of a scope whose row is not
  there is refused, whoever writes it, and the row of a scope is not removed while any of those
  tables holds a row of the scope.
- `state` (`'live'` or `'removed'`, `'live'` by default) and `removed_at` on
  `gateway.scope_identifiers`, a check holding `removed_at` set exactly where the state is
  `'removed'`, and a unique key on `(identifier, state)` the scope rows' key refers to. `gateway
  store remove-scope` marks the identifier `'removed'` with the time of its removal, and `gateway
  store release-scope` deletes the mark ("Releasing a removed scope identifier", below).
- `gateway.scope_removal_holders`, of no scope, which this release does not write; `gateway store release-scope` deletes an identifier's rows of it.

Every table of the schema, by what its `scope` column holds and what holds it to a recorded scope
at version 22:

| Table | Its `scope` column | Held by |
|---|---|---|
| `action_attempts`, `action_entries`, `action_key_index`, `action_records` | the scope of the action journal | its key to `gateway.scope_rows` |
| `blobs`, `capture_pins`, `documents`, `limit_rates`, `series`, `session_labels` | the scope of the row | its key to `gateway.scope_rows` |
| `entry_citations` | the scope of the write that recorded the citation | its key to `gateway.scope_rows` |
| `entries`, `series_holders` | the scope of the session | the session's key, `(scope, series)` to `gateway.series` |
| `action_abandonments` | the scope of the action journal | no key: the owner writes it, by `gateway store abandon-action-key`, and the run-time login reads it alone; it goes with the journal |
| `removal_records`, `scope_identifiers`, `scope_removal_holders`, `scope_rows` | `'none'` alone, by a check | nothing: of no scope |
| `references_recorded` | none; its `next_scope` is where `gateway store record-references` resumes, the owner's alone | nothing: of no scope |
| `journal_records` | none. It holds the operator journal and each configured scope's refusal journal, each under its `refusal-` name, a digest of the scope | nothing: of no scope. A refusal journal's append reads the journal's key under the journal's lock, and is refused once the key is gone |
| `secrets` | none. Beside the gateway's own secrets it holds each refusal journal's key, under `refusal-key.` and a digest of the journal's name | nothing: of no scope |
| `key_history`, `log_records`, `logs`, `record_takes`, `rotated`, `schema_migrations`, `start_lease` | none | nothing: of no scope |

A refusal journal's forwarding cursor is a document of no scope (`'none'`), which names the
journal by its digest. None of the three rows of a refusal journal names the scope identifier or
has a key to the scope's row: `gateway store remove-scope` deletes them by the journal's name,
under the journal's lock, and a cursor moves only under that lock, where the entry it moves to is
still there.

The run-time login now inserts the columns `scope` and `identifier` of `gateway.scope_identifiers`
alone, and holds no `UPDATE` or `DELETE` there; it inserts a scope's row of `gateway.scope_rows`
and reads `gateway.scope_removal_holders` ("What the run-time login may do", below). A start, a
platform re-read and a descriptor capture record each identifier and insert its row in one
transaction, before any row of the scope; a re-read makes an added scope's shared rate row
(`limits.shared`) once the scope is recorded. `gateway store rotate` makes the row of each
identifier it carries in the new database before any row of its scope. `gateway store
remove-scope` deletes the scope's citations before the scope's row, those of a scope that holds
no session among them, and the scope's row before it marks its identifier removed. No engine configuration version
goes with it.

A write of a scope at version 22:

- **Refused by the scope's row.** A write that a key to `gateway.scope_rows` refuses, by the name
  of one of the eleven keys, is the scope's removal: the call is answered *the scope identifier was
  removed from the store while the call ran*, and nothing of it is written. So is a receipt or a
  session's holder refused by its key to `gateway.series` where a read of the scope's row, in a
  transaction of no scope after the rollback, finds none; where the scope's row is there, the
  refusal is answered as before, a session not there. A pin refused by its key to its blob, and a
  receipt by its key to its payload, are answered as before. A refusal never carries the
  database's error or the constraint's name.
- **Refused at once while a removal holds the scope.** Every transaction of a scope's view tries
  the scope's advisory key, shared, in its settings statement, so no round trip is added: the
  two-key form, the class `0x5343504b` and the first four bytes of SHA-256 over the scope's row
  (`scope:` and the identifier). While another session holds the key exclusive, or waits for it
  exclusive, the try is refused, the transaction ends without waiting and gives its connection
  back, and the call is answered `503 store_unavailable` with `Retry-After` and *the scope is being
  removed from the store; nothing was written*. Two scopes whose keys are one, one in 2^32 for a
  pair, refuse each other's writes while the key is held and change no outcome of the keys. A
  statement of the run-time login that skips the try is held by the key: it waits on the scope's
  row up to its `lock_timeout`.
- **A seal, a hand-over record and a take-up line** read the named session's row of
  `gateway.series` under the session's scope, after the registry's append lock, and try the
  scope's key: a try refused is answered as the removal in progress, nothing appended. A session
  whose row is not there is refused as the scope's removal only where the scope's row of
  `gateway.scope_rows`, read in the same transaction, is gone too. `gateway store retain` deletes
  a sealed session's rows and leaves its scope's row, so a seal asked again of a session it removed
  is answered as before, *session already sealed*, and the scope is served on. A `/seal` refused
  while the removal holds the key is answered as an `/acquire` is, `503 store_unavailable` with
  `Retry-After`.
- **At a stop.** A hand-over batch that names a session of a scope removed, or being removed,
  leaves that scope's sessions out and is appended again, and the stop goes on with its next
  batches; each session left out is named on the stop's output, with why. A session of a scope
  being removed is left as it is for this stop: it goes with its scope if the removal completes,
  and is left open in the store, to be sealed after the interruption (`gateway seal-open`), if it
  does not.
- **What the instance does.** At the first write refused as the scope's removal, the instance
  records the scope as removed from the store, writes nothing of it again until it stops, says so
  once on standard error (*store: the scope identifier was removed from the store while this
  instance served it; it is no longer served here until a restart, and a restart refuses it while
  it is marked removed*), and drops every session of the scope it holds. From then, an `/acquire`
  of the scope and a `/seal` of one of its sessions are refused, to a caller granted the scope,
  `scope_revoked` with *scope: the request's scope was removed from the store* (from engine
  version 60; before it, as to every other caller), and to any other caller as for a source never
  configured and a session not held. A session with a call in flight is dropped once its last call
  ends. A platform re-read that adds the scope is refused (`reasonRecord`). Every other scope is
  served as before. With `limits.shared`, the removed scope's rate leaves the shared count and every other
  scope stays counted together; a lease refused while the removal runs is tried again.

`gateway store remove-scope` runs beside serving instances from this release ("Removing a scope
beside serving instances"): these are the answers its callers meet. They are met too where a
scope's rows went by another hand. A database restored to a time before a scope's row existed is
one: the scope's first write marks it removed on the instance. A restart, once the scope is
recorded again, serves it. No instance of an earlier release runs beside a removal: each refuses a
database at schema version 22 at its start, and the migration to it runs with every instance
stopped, so every instance beside a removal tries the scope's key.

The migration inserts the row `'none'` and a live row for each identifier recorded, recorded and
never written alike, then adds each key and validates it. Before it changes anything it reads
each of the eleven tables for a row of a scope that `gateway.scope_identifiers` does not record. No
gateway writes such a row (each records the identifier first, #447), but a store restored in
part, or written to by hand, may hold one; the migration is then refused, nothing changed, naming
the table and the scope identifier:

```text
store: gateway.blobs holds a row of the scope identifier "team-b", which gateway.scope_identifiers does not record; ...
```

Where the rows are to stay, record the identifier as the owner, a row of no scope
(`INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ('none', 'scope:team-b')`, with
`gateway.scope` set to `'none'` for the transaction); otherwise remove them. Then run the migration
again.

Its cost: the check walks each table's index on the scope, one probe a scope, and reads
`gateway.entry_citations`, which has no index on the scope at version 22 (schema version 25 adds
one, after this migration in the same run), once whole; the validation reads each
of the eleven tables once, whole, from its heap (the data of a large blob, kept out of line, is
not read). Measured on PostgreSQL 16 with the database in memory, a store of 1.5 GB holding two
million sessions, two million blobs of 200 bytes and a million dispatch claims of 1000 scopes, and
no citation, migrated in under a second, the check taking 63 ms of it. On disk, plan for one
sequential read of the eleven tables and a second of `gateway.entry_citations`, which
`pg_relation_size` of each bounds; the migration's
transaction holds them against writes until it commits, and every instance is stopped. Migration
0022 is one-way: a gateway whose migrations end at version 21 refuses a database at schema version
22, by its start and by its `gateway store migrate` alike, and going back means restoring a
backup. Stop every instance and back the database up, then run `gateway store migrate` once before
the instances of this release start (`"schemaVersion":22`).

Schema version 23 (migration 0023, #816,
[ADR-0099](adr/0099-store-retain-clears-the-empty-series-rows-a-refused-first-call-leaves.md) §2)
adds `gateway.series.made`, the time the database made each session's row, so that `gateway store
retain` can clear the empty rows a refused first call leaves ("Clearing the empty sessions",
below):

- The column is added with no default, so every row there before the migration reads NULL: its
  age is not known, and no run clears it. Its default, `clock_timestamp()`, is set after, and
  applies to the rows inserted from then on alone.
- The run-time role's INSERT on `gateway.series` is narrowed to the columns `scope`, `name` and
  `holder` ("What the run-time login may do"): no instance writes a row's age, and a start
  refuses a run-time login that may.
- The index `series_made_idx`, on `(scope, made, name)` where `made` is known, is what a run
  reads its candidates by: a run that finds none reads the index alone.

Neither column statement rewrites or scans the table: each is a change of the catalog. The index's
build reads the table once and indexes no row, since every row there reads NULL. The first
statement takes the table's ACCESS EXCLUSIVE lock, and the migration's transaction holds it to its
commit, through the build: no reader or writer of `gateway.series` runs until then. The cost is
one pass over `gateway.series`, with every instance stopped, the migration's one cost that grows
with the table.
Every pending migration runs in one transaction, so an interrupted run leaves the store at the
version it started at, and a rerun runs every pending migration again, whole.
Migration 0023 is one-way: a gateway whose migrations end at version 22 refuses a database at
schema version 23, by its start and by its `gateway store migrate` alike, and going back means
restoring a backup. Stop every instance and back the database up, then run `gateway store migrate`
once before the instances of this release start (`"schemaVersion":23`).

Schema version 24 (migration 0024, #630,
[ADR-0100](adr/0100-instances-that-count-the-limits-together-record-what-they-count-on-the-start-lease.md))
adds `gateway.start_lease.shared_limits`, how the instance that holds each row counts the request
limits ("Several instances on one database", below):

- `off` where the instance's configuration does not set `limits.shared`, and otherwise `1` and, for
  each scope its platforms serve, a digest of the scope's key and a digest of what the shared count
  reads of it: whether it is limited, its rate, burst and in-flight cap, and its per-caller values.
  The gateway-wide cap (`beforeScope`) and `limits.total` are each instance's own and are not
  recorded. The check holds the column to that form.
- Every take of a row writes it, in either mode; a re-read under `limits.shared` that adds a scope
  writes it again on the instance's own row. The grants are unchanged: the run-time role holds
  UPDATE on the table already.
- The column is added with no default, so a row there before reads NULL. The migration runs with
  every instance stopped, so no such row is live, and the next take over it writes the taker's.

The statement is a change of the catalog and rewrites no row. Migration 0024 is one-way: a gateway
whose migrations end at version 23 refuses a database at schema version 24, by its start and by its
`gateway store migrate` alike, and going back means restoring a backup. Stop every instance and
back the database up, then run `gateway store migrate` once before the instances of this release
start (`"schemaVersion":24`).

Schema version 25 (migration 0025,
[ADR-0095](adr/0095-store-remove-scope-runs-beside-live-instances-and-a-removed-identifier-waits-for-an-explicit-release.md),
amendment of 2026-12-27) adds an index of the receipts' citations by scope:

- `entry_citations_scope_idx`, on `gateway.entry_citations (scope)`.

From version 22 the citations' `scope` refers to the scope's row of `gateway.scope_rows`
(`entry_citations_scope_row_fkey`), and before 25 no index of the table started with the scope: its
primary key starts with the series, and its other index is on the cited session. So the check of
that key, when `gateway store remove-scope` deletes the scope's row, read every citation of every
scope, and it runs at the removal's last step, under the start lease's lock and the log's append
lock, which every scope's seals, hand-overs, take-ups and starts wait for. A release review
measured the removal beside 2,000,000 citations of another scope: 178 ms in that key's check, the
ten other keys' checks 3 ms or less each, and 0.5 ms for that check with the index. The bound of 2
seconds on the removal's waits bounds lock waits, not this read. With the index, the check reads the scope's
citations alone, and so do the removal's count of the scope's citations and its delete of them.
Retention's reads of the citations are by the cited session and by the series, as before. No row
changes, and the grants are unchanged: the index needs none. No engine configuration version goes
with it. Its cost: one build of the index over `gateway.entry_citations`, in the migration's
transaction, which holds the table against writes while it builds, with every instance stopped. On
PostgreSQL 16 with the data in memory, a table of the same columns and keys holding 2,000,000
citations of one scope (a heap of 160 MB) gave 164 to 170 ms for the key's check at the delete of
another scope's row without the index and 0.25 ms or less with it, and the index's build took
0.8 s. Migration 0025 is one-way: a gateway
whose migrations end at version 24 refuses a database at schema version 25, by its start and by its
`gateway store migrate` alike, and going back means restoring a backup. Stop every instance and
back the database up, then run `gateway store migrate` once before the instances of this release
start (`"schemaVersion":25`).

Schema version 26 (migration 0026, #629,
[ADR-0100](adr/0100-instances-that-count-the-limits-together-record-what-they-count-on-the-start-lease.md),
part 2, amendment of 2026-12-28) adds `gateway.start_lease.limits_alone`, the mark of an instance
counting the request limits alone ("Several instances on one database", below):

- NULL while the instance counts together or is not under `limits.shared`; n, 1 or more, while it
  counts alone at ceil(limit/n). The check holds the column to that form.
- The instance writes it on its own row by its renewal: by one sent at once at each move, to alone
  and back, and by every renewal after, so a mark whose write failed is written by the next. A take
  writes it NULL, so a row taken over never carries its last holder's mark.
- The instances still sharing read the other live rows' marks with N, at the start and at each
  count after, and lease each scope's rate less the alone instances' shares, never less than a
  floor: one instance's share, ceil(limit/N), held lower beside a stale mark (below). A mark lowers only the scopes its row's `shared_limits` lists;
  a marked row whose record lists none the gateway can match (NULL, `off`, an unread form, or a
  form listing nothing) lowers every scope, which admits less. A row with no mark counts
  together; a mark that does not read fails the count, which keeps the last N and marks, or fails
  the start, and a count that fails later is said on `/posture`.
- Where the alone instances' shares leave less than one share of a scope's burst or rate, as at
  a burst of 1 on three instances with one alone, the instances still sharing lease the floor and
  serve the scope, and an instance whose probe finds the database returns, whatever the marks, and
  clears its own. The floor is one share, ceil(limit/N), held so that it and the alone shares, S,
  come to at most N shares, and never less than 1; the instances then admit up to max(N times
  ceil(limit/N), S + 1) of that burst or rate. With every mark at least N that is N times
  ceil(limit/N), what N instances counting alone admit. Beside a stale mark (an alone instance
  whose own count last succeeded while fewer instances were live, so its n is below N) the alone
  shares may by themselves reach N shares, and the instances still sharing then add exactly one;
  it lasts until that instance's count succeeds or its row expires. Until then an instance still
  sharing can lease as little as one request of a scope's burst and one a minute of its rate: with
  three instances alone that marked 3, a fourth counts 4, and at 6000 a minute with a burst of 50
  the three alone take 3 times 17 = 51 of the burst and 3 times 2000 = 6000 of the rate; four
  shares, 52 and 6000, leave 1 of the burst and none of the rate, held at 1 a minute. Treat a
  lasting fallback as an alert condition.
- The grants are unchanged: the run-time role holds UPDATE on the table already. The column has no
  default and no index, and adds no key.

The statement is a change of the catalog and rewrites no row; a row there before reads NULL, and
the migration runs with every instance stopped, so no such row is live. No engine configuration
version goes with it. Migration 0026 is one-way: a gateway whose migrations end at version 25
refuses a database at schema version 26, by its start and by its `gateway store migrate` alike,
and this release refuses a database at 25, so instances of the two releases never serve one
database together; going back means restoring a backup. Stop every instance and back the database
up, then run `gateway store migrate` once before the instances of this release start
(`"schemaVersion":26`).

#### Abandoning an action key

An action key whose write will never settle holds back retention and `gateway store remove-scope`
for good: its answer was uncertain, or does not read, or it was dispatched and never answered. An
operator who has checked the key's target, through the write source itself, abandons it:

```sh
gateway store abandon-action-key --connection-env GATEWAY_MIGRATE_URL \
  --owner gateway_owner --runtime gateway_runtime --seed /etc/gateway/gateway.seed \
  --scope team-a --key <key or entry> --by operator-1
```

It runs as the migration login acting as the owner, under the migration's lock, which it tries
and never waits for (exit 3 where another command holds it). It writes one row of
`gateway.action_abandonments` and the operator journal's `abandon-action-key` entry (SPEC.md §3f)
in one transaction, signed by the signing key in force. It is refused, writing nothing, where the
scope's journal holds no such key, where the key is not pending, where its state is abandoned
already, and where the key was dispatched without an answer and its claim is held by an instance
that is live, or was written within the longest a dispatch may run (the longest operation, the
longest source timeout, the wait after it and five minutes). An abandonment names the state it
read: a key answered uncertain, or whose answer does not read, by its answer's digest; a key
dispatched without an answer by its attempt, the claim's holder and its time written. A later
answer, or a later attempt, matches no abandonment, and the key holds back again.

`gateway store retain` and `gateway store remove-scope` read an abandoned key as not pending, and
name it in a note. `gateway store remove-scope` deletes the scope's abandonments with its journal
and counts them (*removed the scope identifier's action journal, with its N abandonment(s)*), so
none applies to a scope re-created under the identifier. `gateway store rotate` reads each
scope's abandonments as the run-time login, so an abandoned key does not refuse the rotation and
is named in its note (*store rotate: action key K ... was abandoned by an operator ...*); a
rotation carries no abandonment, and the new database holds none. `/act` does not change: a key sent again after an
abandonment is answered as before, and a caller that sends it again may write twice.

## One instance per database

One gateway instance serves a database at a time, unless the configuration says otherwise
("Several instances on one database", below), and the database says which, by a start lease: a
row of `gateway.start_lease` for each instance that has served it (schema version 6), which holds
the instance's identifier, drawn at its start, its mode, the key id it signs under and the
authority it names, when it last renewed the lease and when the lease expires, both by the
database's clock. An instance takes the row of an instance whose lease has expired, or a new one;
no row is removed. A lease runs at most ten minutes from its renewal; the row refuses any later
expiry, and infinity.

- **The start** takes the lease where no other is live, before it writes anything. The takes run
  one at a time, under a transaction advisory lock. While another instance's lease is live the
  start is refused, and exits 1, with
  `start-lease-held`, the other instance's identifier and how many seconds its lease runs; or,
  where the configuration gives `startWaitSeconds`, it waits for the lease ("Handing over to a new
  instance", below). It reads the row first and takes it only where it expired, and then without
  waiting: a start that is refused holds nothing the running instance waits for, however its
  connection ends.
- **From the take until the release**, through the rest of the start and while it serves, the
  instance renews the lease every 10 seconds on a connection of its own, never one of the pool's; each renewal runs the lease 30 seconds from the renewal's statement by
  the database's clock and is bounded by 5 seconds, opening that connection again where it failed.
  A renewal that finds the lease taken or expired stops the instance, and so does a failure that
  leaves less than one renewal's interval of the lease certainly held: it stops serving and exits
  1 with `start-lease-lost`.
- **Every write** of the instance holds the lease's row, as its last statement before its commit,
  `FOR KEY SHARE`, and only where the row is its own with more than 11 seconds of the lease left
  by the database's clock, read once the row is held; otherwise the write fails with
  `start-lease-lost` and writes nothing. A renewal does not wait on the instance's own writes.
- **A database that went back.** A failover to a replica that had not received the newest
  commits loses commits the database acknowledged, while the instance still holds each session's
  count and its last receipt's signature in memory. Two checks keep it from signing past the
  loss, in both modes and with `handOver` or without:
  - *Every receipt's write follows the session's last receipt.* In the write's own transaction,
    after its insert, two lookups by the receipts' key: the receipt before the new one is there
    and carries the signature the new one chains from, and no receipt is at the index after it.
    A database that lost commits loses a session's newest receipts, which the first lookup
    meets; another writer's receipt at the next index is met by the second. Otherwise nothing is
    written, and the session stops at the instance. The call that met it, whose source has run,
    is answered as a failed receipt write is, `400` `request_refused`, which the MCP front does
    not send again. From then each call into the session is refused before its source runs,
    `400` `session_left_open`, with the sentence `session … is left open at this instance: …`;
    a `/seal` of it is answered the same way and signs nothing; a drain does not wait for it, the
    stop writes no hand-over record for it, and the diagnostics say so once. A receipt already
    there at the index is refused as before, and does not stop the session.
  - *A renewal that reads back.* A renewal that reads its row's `renewed` earlier than one the
    database acknowledged stops the instance as a lost lease does, and exits 1 with
    `database-went-back`. From that renewal on the instance admits nothing and seals nothing:
    every acquisition, into a session it holds, one it never signed in, or a new one, is refused
    before its source runs and before anything is made for it, and every `/seal` is refused and
    signs nothing, as the stop refuses a call: `503` `instance_stopping`, `Retry-After` the
    renewal interval (10), and the error `this gateway instance is stopping and admits nothing
    more; …`. No session is made, no receipt written, no seal signed, and, with `handOver`, no
    hand-over record written; an acquisition admitted just before it meets the refused write
    above, and a new session of it is not made.

  Neither check proves that nothing was lost. A loss shorter than one renewal interval
  (10 seconds) holds no renewal of the instance's own row, so the renewal does not see it; in a
  session with no call since, it is seen only at that session's next write, and a `/seal` of the
  session before then seals the count the instance holds, the verifier reporting the receipts
  the store lacks. Receipts answered to callers and then lost are in no export; a seal made
  afterwards counts what the store holds.

  The write's lookups do not see a receipt removed below the one before the new one, or one
  written two or more indexes past it with none between; no receipt's write leaves either, nor
  does a database that lost commits, so each is the work of a party writing to the store itself.

  A party holding the run-time login can stop an instance by moving its lease row's `renewed`
  back: the instance takes it for a database that went back. That is a denial of service, not a
  forgery: nothing is signed or written for it, and the same party can already deny service with
  what the run-time login may do (below), such as updating the lease's rows or removing a lease.

  **After a failover that may have lost commits**, whether or not an instance stopped on its own:
  stop every instance, seal every open session after the interruption (`gateway seal-open`, or
  one start with `sealOpenAtStart`), and only then let any instance serve. A restart alone is not
  enough: a session the store holds open is left open by every instance, and one an instance
  still holds in memory is continued from memory.
- **A stop** (SIGINT or SIGTERM; an interrupt on Windows) drains the instance and then expires
  the lease. From the signal on, each acquisition is answered `503`, with `Retry-After: 10` and
  the error `this gateway instance is stopping and admits nothing more; …`, and nothing more is
  admitted; a seal and the routes that read are still answered. (In the several-instances mode,
  `drainSeconds` makes the signal start a drain first: "Several instances on one database",
  below.) The acquisitions admitted before
  the signal finish, for at most the operation's time limit (`operationSeconds`, 30 seconds
  without it); a source still running then is killed, and its acquisition fails as at any stop.
  The instance then stops listening, answers the requests still open, and sets the lease's expiry
  to the database's now, so the next start, or a waiting one, takes it at once. The lease is
  renewed until then. From the first signal on, a second one ends the process at once, undrained:
  during the drain, and also while a start waits for the lease or makes its checks; a lease it
  held then expires as a crashed instance's does.

**The sessions are bounded.** Every session the instance opens is ended by the server once it sits
idle within a transaction for 10 seconds (`idle_in_transaction_session_timeout`, set at the
session's start and in every transaction); every statement and every lock wait is bounded by the
operation's deadline (`statement_timeout`, `lock_timeout`), and, from PostgreSQL 17, so is every
transaction (`transaction_timeout`). The start checks that the server holds these as set, and is
refused otherwise. The client probes a quiet connection after 5 seconds, every 5 seconds, three
times (TCP keepalive). A paused, partitioned or crashed instance therefore holds no row or lock
past those bounds.

**The timing**, from the moment the last renewal that took effect was sent, at 0 s:

| When | What |
|---|---|
| 10 s, 20 s | the next renewals are sent; each ends within 5 s. One sent between them for a move of the shared count (`limits.shared`, ADR-0100) moves them only where it took effect, and is then the renewal at 0 s |
| 11 s before the expiry (19 s to 24 s) on | less than 11 s of the lease is left; every write fails at its last statement |
| 20 s to 25 s | when both renewals failed, the instance stops serving, with at least 5 s of the lease left |
| 30 s to 35 s | the lease expires, 30 s from that renewal's statement by the database's clock |
| at most 45 s | a second instance is admitted: from the expiry on, or, when a later renewal stopped between its statement and its commit, once the server ended that session, within 10 s more |

No write of the old instance commits after a second instance took the lease. A write passes its
last statement only with more than 11 seconds of the lease left, and its commit is sent within
the 10 seconds the server allows an idle transaction, or the server ends the session and the
write with it. Until the write's transaction ends it holds the row, and a takeover, which would
wait for it, is refused at once instead: `start-lease-held`, naming the old instance, and "start
again". A write whose statements outlast the lease fails at that last statement and writes
nothing; a write whose last statement waited for the row reads the clock once it holds it.

The periods are constants of this version. In this mode the lease decides which instance serves;
several instances serve one database only in the mode of their own ("Several instances on one
database", below; ADR-0031, decision 10;
[ADR-0035](adr/0035-several-instances-on-one-postgresql-database.md), option C).

**Handing over to a new instance** (an upgrade, a move to another host). The new instance is
started before the old one is stopped, and waits for the old one's lease. Its configuration, at
engine version 25, gives the wait in the `storage` member:

```json
"storage": {
  "kind": "postgresql",
  "connection": { "file": "/run/secrets/gateway-store-url" },
  "startWaitSeconds": 300
}
```

`startWaitSeconds`, 1 to 3600, is how long a start that finds another instance's lease live waits
for it; without the member the start is refused at once, as above. Within that time it also reads
the lease again past a failure that is the database's for the moment: a connection that broke or
could not be made (a failover, a reset), a server shutting down, not yet accepting connections or
at its connection limit, a serialization failure or a deadlock. It says each such failure, and once
the database answers it makes the start's checks again on fresh connections, as after any wait;
when the time runs out the start is refused with the last failure, exit 1. Any other failure, and
every failure of a start without the member, ends the start at once. Then:

1. Start the new instance. It listens on its address at once and answers every request, on every
   route, `503` with `Retry-After: 10` and one fixed body,
   `{"error":"this gateway instance is not serving yet: it is waiting for the database's start lease and serves once it holds it; send the request again"}`,
   while it reads the lease's row every renewal interval (10 seconds). It reads the row and takes
   it only where it is not live by the database's clock: while it waits it holds no row, takes no
   lock past one read, and writes nothing. It holds connections all the same, so the server's
   connection budget takes both instances, `connections` + 1 each, for the hand-over. A readiness
   check that wants a `200` holds it not ready until it serves; one that wants a listener finds it
   ready at once.

   Where its address is in use, as it is when the new instance runs on the old one's host with the
   same `listen`, it says so and waits for the lease without listening: nothing answers on its
   behalf, and the old instance goes on answering at that address. Any other failure to bind ends
   the start, exit 1.
2. Stop the old instance with SIGTERM. It drains and releases the lease ("A stop", above); it stops
   listening before it releases the lease.
3. The new instance takes the lease at its next read, within 10 seconds of the release, makes the
   start's checks again (the server's bounds, the run-time login's privileges, the schema's
   version, the registry's walk), and serves. On its own address it serves on the listener it
   bound, which it never closed: a caller who connects meanwhile waits for its answer and is not
   refused. On the old instance's address it binds the address once it holds the lease; from the
   old instance's stop of listening until then a caller's connection is refused. A bind that fails
   then, the address taken by another program meanwhile, ends the start, exit 1, and releases the
   lease.

A caller meets `503`, with `Retry-After`, from the old instance from its signal on and, on an
address of its own, from the new one until it serves, and nothing else; on the old instance's
address, the old instance's `503`s and then, until the new one serves, a refused connection. The
window is the drain (at most `operationSeconds`), at
most one renewal interval, and the start's checks. Give the orchestrator's grace period for a stop
more than `operationSeconds` and 20 seconds, or it may kill the old instance before it released the
lease and the hand-over waits for the lease to expire. The stop's longest run is the drain
(`operationSeconds`), then at most 15 seconds for the requests still open to be answered (a
source's 5-second wait to end and 10 seconds more), then at most 5 seconds for the release.

If the old instance does not release its lease (its host is gone, a kill, a second signal), the
waiting instance takes it once it expired, within 45 seconds of the old instance's last renewal
("The timing", above). If the wait runs out first, the start is refused as one that does not wait:
exit 1, `start-lease-held`, naming the holder; the listener is closed. A stop signal while it
waits ends the start, exit 0, having held nothing. A start that finds the lease held names the
holder: do not remove the row by hand while that instance may be running.

What a hand-over does not do:

- **It does not carry open sessions over.** A session open on the old instance at its stop, or
  at its crash, stays open: the new instance does not continue it (a call into it is refused as a
  session another process left open, SPEC.md §6), and a caller whose session the stop left
  open opens a new one on the new instance. Such a session is sealed after the interruption
  (SPEC.md §3c) by the new instance's start where its configuration sets `sealOpenAtStart`, or
  by `gateway seal-open --config` once the instance's lease has expired ("Sealing the sessions an
  instance left open", below); until then it reads `unregistered-session`, observed `session-open`, to a
  verifier. Seal a session before the stop where it can be: a seal of §3's form says the count
  is the minting instance's own.
- **It does not compare keys or authorities.** In the one-instance mode the start does not hold
  the new instance to the old one's seed or authority: it takes a row only once no other is live,
  and compares nothing with an expired one; the registry's walk holds a key only to the
  registry's rotations. Give both instances one seed and one authority: seals and receipts made
  under another key do not verify under the key a verifier pins.
- **It does not migrate.** When the new version carries a migration, the new binary refuses the
  database's earlier schema at its start, before it waits. Stop the old instance with SIGTERM and
  wait for it to exit, run `gateway store migrate`, then start the new instance: every instance is
  stopped while a migration runs, and the command is refused while any instance's lease is live.
  A start that waited checks the schema again once it holds the lease, and is refused where it is
  no longer its binary's.

## Several instances on one database

Instances serve one database beside one another where each one's configuration, at engine
version 26, says so in the `storage` member
([ADR-0035](adr/0035-several-instances-on-one-postgresql-database.md), option C):

```json
"storage": {
  "kind": "postgresql",
  "connection": { "file": "/run/secrets/gateway-store-url" },
  "instances": "several"
}
```

`instances` is `"one"` (the default: one instance per database, as above) or `"several"`. Each
instance takes its own row of the start lease and renews it, and every write of it is fenced on
its own row, as above. A gateway keeps a session's count and chain in memory, so a session is
served by one instance: **the instance that admitted its first call holds it**. That instance
records itself as the session's holder when it admits the call, before the source runs.

- **Route a session to its instance.** A router, or the caller, sends every call of a session --
  its acquisitions and its seal -- to the instance that answered its first call. The session is a
  member of the request's body, and from v0.42.0 also named in headers a router reads
  ([ADR-0066](adr/0066-a-session-and-its-holding-instance-named-in-headers.md); SPEC.md §6,
  "Session headers"): every answer that opens or continues a session names its id in
  `Gateway-Session`, a request may repeat it there, and one whose header names another session
  than its body is refused `400`. Another instance answers such a call `409`, before
  the source runs, with one fixed sentence that names no instance, and with the holding
  instance's row of `gateway.start_lease` (`instance-` and 32 hexadecimal digits, drawn at its
  start; no host, and no credential) in `Gateway-Instance`, so a router can send the call again to
  that instance; a caller that does not reach the session's scope is answered as before, with no
  such header. The sentence is:
  `session <id> is held by another gateway instance serving this database: a session is served by
  the instance that admitted its first call, so send its calls and its seal to that instance, or
  acquire into a new session`. It is not forwarded.
- **One seed, one authority, one engine version, one set of sources** on every instance. A start in
  this mode is refused, `instance-mismatch`, where an instance whose lease is live signs under
  another key id, names another authority, or reads the session a request names otherwise: by
  label from engine version 39, by id before it ("Session labels"), or answers another version of
  the key history (`"2"` where its configuration sets `keyHistoryVersion: "2"` or the carried
  history is of version `"2"`, `"1"` otherwise; schema version 12,
  [ADR-0062](adr/0062-postgresql-instances-of-one-database-answer-one-key-history-version.md)),
  or runs another `engineVersion`, compared as the configurations spell it, or one its row does not
  record (schema version 17, [ADR-0091](adr/0091-postgresql-instances-of-one-database-run-one-engine-version.md)); it is refused, `start-lease-held`, beside a live instance of the
  one-instance mode, and an instance of the one-instance mode is refused beside one of this mode.
  The comparison is made under the lease's lock, so of two starts at once the second is compared
  with the first. It is with live instances alone: once every instance has stopped and its lease
  has run out, a start is compared with none, as in the one-instance mode. So instances at two
  engine versions never serve one database together: to change `engineVersion`, stop every
  instance, change it in each configuration, and start them all at the one version. Replacing the
  binary one instance at a time at one engine version is admitted. A key changed then is still
  refused, by the start's walk of the registry, unless the registry's rotations end at it
  (`gateway store rotate-key`, "Rotating the signing key"); an authority changed then is not, so keep one authority for the
  database's life. The sources are not compared: give every instance the same ones, or a session's
  later calls may meet a source its holder lacks.
- **Connections:** `connections` + 1 for each instance in the server's connection budget.
- **Delegated runs:** a delegation's credential is bound, and revoked, at the instance that bound
  it; keep a delegated run's calls to that instance. The admission read still refuses a revoked
  delegation at every instance.
- **An instance that stops or dies** leaves its sessions as one instance's stop leaves them. While
  its lease is live, every other instance answers a call into them, or a seal of them, `409`.
  Once it has expired, a session that holds no receipt is taken up by the next instance a call
  reaches -- after every write of each instance named at a turn of it has ended, or failed at
  its fence -- and one
  that holds receipts is refused as one another process left open, `400`, until it is sealed
  after the interruption ("Sealing the sessions an instance left open", below), or, from engine
  version 69 with `handOver`, taken up from its verified chain ("A session left open by an ended
  instance", below). Two instances that
  take up one session at once are not both admitted: the second is answered `409`. A stopping
  instance's `503` says so: another instance serves the call sent again once this one has
  stopped, unless the call's session holds receipts already, which no other instance continues,
  so the caller acquires into a new session. (`drainSeconds`, below, lets a stopping instance
  serve the sessions it holds for a while first.)
- **What a caller does at a roll-out.** A session that spans several calls meets one of two
  refusals when its instance is replaced. `409`, held by another instance: a live instance holds
  the session, and `Gateway-Instance` names it; send the call there, or send it again in a new
  session. `400`, left open by another process: the holder has stopped and the session holds
  receipts; send the call again in a new session, and the old one is sealed after the
  interruption. Both refuse before the source runs: nothing was admitted, minted or run, so the
  call sent again in a new session is safe, whatever it does. Each of the two sessions verifies
  on its own.
  Each refusal carries a `code` beside its sentence, in the answer's body and in the MCP front's
  `tools/call` result: `session_held_elsewhere` and `session_left_open`. A caller matches the
  code; the sentences may change. From engine version 65 the MCP front resends an acquisition of
  its own generated session once in a new session on either refusal, and says so in `resentFrom`
  (docs/design/mcp-server.md, "Sessions").
- **A lost answer** (engine version 69,
  [ADR-0090](adr/0090-a-caller-that-may-acquire-into-a-session-reads-its-head-to-learn-whether-a-lost-call-was-made.md)).
  A call whose connection dropped before its answer may have written its receipt. `POST /head`
  with the session's label and scope, at any instance, answers the store's `count` and the last
  receipt's `signature` as `headSignature`, and `state` `"open"`, `"sealed"` or
  `"held-elsewhere"`. The read is read-only, in one snapshot: it never claims or takes up the
  session, even at an instance that does not hold it. A count one past the one the caller last saw
  means the call was made; the same count and head mean it was not, and the call is sent again.
- **The registry** stays one chain: a seal is judged against the registry in the append's own
  transaction, under its lock, so no session is sealed twice. An instance keeps its walk of the
  registry from its start on, and a seal reads and walks there only what was appended since the
  instance last read it: the transaction and the lock's hold stay short whatever the registry's
  size (the start still reads and walks the whole registry, outside any transaction, as before).
  The registry is append-only to the run-time login (below), so what the instance walked stays as
  it was; its last line is found again in its place before what follows is read, and a registry
  that is not the one the instance read -- a database restored under it, or one that lost its last
  commits to a failover -- is read and walked whole again. A start that finds the registry made by
  another instance since its read goes on with it, and so does one that finds no registry and then
  a session in the store, once a second read finds the registry another instance made meanwhile;
  where that read finds none, the start is refused as ever.
- **A drain at the stop** (`drainSeconds`, engine version 65,
  [ADR-0084](adr/0084-a-stopping-instance-drains-and-hands-its-sessions-over-by-a-signed-registry-record.md)).
  `storage.drainSeconds`, an integer from 0 to 600, is read in this mode alone and refused with
  `"instances": "one"`; 0, or without it, the stop is as described above. With it, the stop signal
  first starts a drain of at most that many seconds. From the signal on, the instance serves a
  call and a seal into a session it holds open as it did, and every other call is answered `503`
  `instance_stopping` with `Retry-After`, nothing admitted: a new session is never recorded as
  held by an instance that drains. The drain ends at the bound, or earlier once the instance holds
  no open session and is serving no seal, the seal's forward to a receipt sink included; a session
  still open then is left open, as at any stop. The stop above follows: the acquisitions admitted
  finish within `operationSeconds`, and the lease is released. A maintenance closure (SIGUSR1) during the drain closes everything, SIGUSR2 does not reopen
  admission while the instance stops, and a second signal ends the process at once. The stop's
  longest run is `drainSeconds`, then `operationSeconds`, then 15 seconds for the requests still
  open and 5 for the release: give the orchestrator's grace period for a stop more than
  `drainSeconds`, `operationSeconds` and 20 seconds. With `handOver` (below) the hand-over
  records take up to `operationSeconds` more before the release: give it more than
  `drainSeconds`, twice `operationSeconds` and 20 seconds. A kill before the records are written
  is a crash: the sessions are left open. From engine version 69 the records of the idle sessions
  are written at the signal ("A stop inside a short grace", below).
- **A hand-over at the stop** (`handOver`, engine version 66,
  [ADR-0084](adr/0084-a-stopping-instance-drains-and-hands-its-sessions-over-by-a-signed-registry-record.md),
  decision 3; docs/design/engine-config.md, "A hand-over record at the stop"). `storage.handOver`,
  `true` or `false`, is read in this mode alone and refused with `"instances": "one"`; without it,
  or `false`, nothing here changes. With it, the stop signal first marks the instance's own row of
  `gateway.start_lease` as stopping (schema version 15, above): `stopping_since` the database's
  now, `stopping_seconds` the stop bound, `drainSeconds` plus twice `operationSeconds`. While
  the row is live and the mark counts -- by the database's clock, from `stopping_since` to
  `stopping_since` plus `stopping_seconds`, read as at most 1,800, plus 30 seconds -- every other
  instance with the member on answers a call into, or a seal of, that instance's sessions `503`
  `session_handing_over` with `Retry-After` 10, naming no instance, instead of `409`. The
  instance never clears its mark; the next take of its row does. Once serving has ended and
  before the lease is released (from engine version 69, from the signal on: "A stop inside a
  short grace", below), the instance writes one signed hand-over record (SPEC.md §3h)
  into the registry for each session it holds open with at least one receipt, nothing in flight,
  no seal held, and every receipt acknowledged by the receipt sink, where one is named; with
  `receiptSink.seals` each record is acknowledged by the sink before it is appended. The records
  are appended under the registry's lock, fenced on the instance's row, within
  `operationSeconds`. A crash or a kill, a second signal, a stop with requests still open, a lost
  lease, a signer that does not sign the record within the bound, a sink that does not
  acknowledge it, or a failed append writes no record for the session, which is left open as at
  any stop; stderr names each session left open so, and why.

  **The take-up.** Another instance with the member on takes a handed-over session up at a call
  into it or a seal of it, once the holder's row has ended, in ADR-0084's order (decision 4; the
  steps are in docs/design/engine-config.md, "A hand-over record at the stop"): the holder's row
  settled; its own registry walk found again, and no renewal of its own row reading a `renewed`
  earlier than one it acknowledged; the record the session's latest loadable line, with no
  take-up line naming it; the record's holder the series' latest in `gateway.series_holders`; the
  session's rows whole at exactly the record's count, head and scope digest; then the signed
  take-up line appended under the registry's lock with those registry checks held again in that
  append, and only after it commits the series' next turn. It signs no receipt before both, and
  none in a session whose take-up line's append outcome it does not know. Two instances that take
  up one record append one take-up line between them. A session handed over and never taken up is
  sealed after the interruption ("Sealing the sessions an instance left open", below), whose
  sealer records its turn at the series' next turn first, and verifies `ok` with the
  observations `handed-over` and `sealed-after-interruption`. The sealer records that turn for
  each session a hand-over record names in the registry as it first reads it, and, where its own
  configuration sets `handOver`, for each series another instance held whose row has ended and
  that holds a receipt, so a record appended after that first read meets the turn too: one more
  row of `gateway.series_holders` for each such session it judges, sealed or not. A session it
  then does not seal (its receipts are not whole, the sink does not acknowledge, its lines
  changed) keeps that turn: while the sealer's row of the start lease lives, other instances
  answer the session `409` and do not take it up, and another `gateway seal-open` refuses it as
  held elsewhere. A command's row ends when the command exits. An instance started with
  `sealOpenAtStart` is a sealer that goes on serving: stop or restart that instance before the
  session is sealed by another run. Once its turn is recorded, the
  sealer reads the session's latest registry lines: where the latest is a take-up line, and the
  instance it names holds a turn of the session, the session is sealed only once that
  instance's row of the start lease has ended. A later row of `gateway.series_holders` does not
  make it the sealer's. The seal's append, under the registry's lock, is refused where the
  session's hand-over records and take-up lines are not those the sealer read: a record or a
  take-up line appended since may be a take-up the sealer did not judge, so the session is left
  open and named, `session <id> is named by a hand-over record or a take-up line appended to the
  registry since it was judged; it is not sealed, and the next gateway seal-open judges it
  again`, and the next run judges it with those lines.

  **A session left open by an ended instance** (engine version 69,
  [ADR-0088](adr/0088-a-session-left-open-by-an-ended-instance-is-taken-up-from-its-whole-chain-by-a-signed-line-of-its-own.md);
  docs/design/engine-config.md, "Taking up a session left open"). An instance that crashed, was
  killed or lost its lease wrote no hand-over record. At version 69 with `handOver`, another
  instance takes such a session up at a call into it or a seal of it, once the holder's row has
  ended, from what the store holds; nothing the ended instance signed says where it stopped, so
  the taking instance checks the whole chain itself:
  - it reads every receipt of the session in one snapshot and verifies them all: each signature,
    the indexes from 0 to the last with none missing, each receipt chained to the one before, one
    scope and one salt, and that scope the call's;
  - it appends its own signed take-up line (SPEC.md §3h, "The take-up line of a session left
    open"), which names the count and the head it verified and no hand-over record, under the
    registry's lock, in an append that finds no line naming the session still;
  - holding the ended holder's row, it reads the count and the head again, and records itself at
    the series' next turn. Its first receipt is at that count, chained from that head.

  It is answered `400` `session_left_open`, as at version 68, and nothing more is written, where the
  session is of no scope (only a hand-over record takes one up), where a receipt is altered or
  missing, where the count or head changed between the read and the turn, where a take-up line of
  either kind already names the session, and where the read and the verification together take
  longer than `operationSeconds`; a chain refused so is not read again for a minute. One of these refusals leaves a line behind:
  where the count or head changed, or the store could not be reached, after the line was appended,
  the line stays, the session is refused from then on as one a take-up line names, and
  `gateway seal-open` closes it. `409` while the
  holder's row is live, and to the second of two instances that take up one session at once. The
  receipt sink's acknowledgment is not a condition: receipts the ended instance signed that the
  sink never acknowledged are not sent again. From version 69 every receipt write in a session
  reads the series' latest turn first, so an ended instance whose row is live again (a database
  that lost commits, or a row its owner wrote) writes nothing in a session another instance took
  up: its call is answered `request_refused`, the session stops there, and its next call is refused
  `session_left_open`. The export verifies `ok`, with the observation `taken-up-left-open` on the
  receipt at the line's count less one. Run every instance of a database at version 69 before
  relying on this: an instance of version 68 does not take such a session up and does not read the
  turn. Not covered: the filesystem kind, `/act`, and receipts lost before the take-up, which leave
  a shorter chain that verifies whole and is taken up from there, so the duty below stands.

  **What `handOver` asks of the database.** Set it only where both of these hold; without them a
  failover alone can fork a session once records are taken up:
  - **The database loses no acknowledged commit at a failover.** Every transaction of the gateway
    commits with `synchronous_commit` `on`, so a commit is acknowledged only once the standbys
    named in `synchronous_standby_names` hold it. A commit the server answers with a warning --
    its wait for the standbys cancelled, by `pg_cancel_backend` for one, after it committed
    locally -- is not taken as acknowledged, on every server version: the gateway reads it as a
    commit whose answer never came, and sets `client_min_messages` to `warning` on its sessions
    so that a role's or a database's setting does not hide the warning. Name a synchronous
    standby and fail over only to one, or use a service whose failover loses no acknowledged
    commit.
  - **After a failover that may have lost commits, every instance stops, and the open sessions
    are sealed after the interruption** (`gateway seal-open`, or a start with `sealOpenAtStart`)
    before any instance serves again. A restart alone is not enough: a restarted instance could
    act on a record written before the loss. An instance that sees a loss stops taking sessions
    up on its own -- the registry line it last walked not found again, or a renewal of its own
    lease row reading an earlier `renewed` than one the database acknowledged, which stops the
    instance too ("A database that went back", above) -- and its diagnostics say so once; that
    is a refusal of the instance, not a check that a loss was seen, and the duty stands.
- **A stop inside a short grace** (engine version 69,
  [ADR-0089](adr/0089-a-stopping-instance-hands-over-its-idle-sessions-first-and-each-busy-one-once-idle.md);
  docs/design/engine-config.md, "The idle sessions handed over first at the stop"). With
  `handOver` on and `engineVersion` `"69"`, the stop hands over what it can from its signal on.
  A grace shorter than the stop's longest run then still keeps the sessions that were idle. In
  order:
  1. The stopping mark: one fenced write on the lease's own connection, bounded by 5 seconds.
  2. The gate closes for the stop, or the drain begins.
  3. The first pass. It writes one record for each session that is idle (nothing in flight, no
     receipt step running) and whose receipts the receipt sink has acknowledged, where one is
     named. The session must also hold a receipt, have no failed write and hold no seal. Records
     are appended 64 to a transaction, the lowest session ids first; a batch is written whole or
     not at all. Signing with the configuration's seed takes well under a millisecond a record,
     so a pass costs about one database round trip per 64 sessions. With a key service that signs
     seals, each record is one signing request, bounded by 5 seconds. With `receiptSink.seals`,
     each record first waits for the sink's acknowledgment: at most three attempts of 5 seconds
     each, 0.25 and 0.5 seconds apart. The records are signed and acknowledged before the
     registry's append hold is taken, so a seal at the stopping instance waits for the append
     alone. The pass ends by `operationSeconds` (30 by default) from its start, and by the end of
     the drain or of the wait for the calls in flight it runs in.
  4. The calls in flight. Every 50 ms, each session whose calls have ended, or whose receipts the
     sink has acknowledged since, is handed over the same way. A pass with less than 1 second
     left to the end of the drain or wait chooses nothing; its sessions wait for a later pass, the
     last one at the latest. A session whose record such a pass had not signed by its end is not
     left open: the next pass may hand it over. An append that ran out of its pass's time, nothing
     of it committed, ends nothing either: its sessions are left open, and the later passes go on.
  5. Once serving has ended, a last pass, then the release.

  With a grace of 10 seconds, `drainSeconds` 0 and the other defaults, the stop completes:
  - the mark and the first pass, for every session idle at the signal, when the pass ends within
    the grace. With seed signing and no seal sink, hundreds of sessions take a few round trips;
  - each busy session whose calls in flight end within the grace, handed over within 50 ms of the
    last one ending;
  - the release, when every call in flight has ended in time. The lease is released at once, and
    another instance takes the sessions up at their next call or seal.

  It does not complete:
  - a call in flight longer than the grace. Its session is left open and sealed after the
    interruption ("Sealing the sessions an instance left open", below);
  - a session whose receipts the sink has not acknowledged by the kill. It is left open;
  - a pass that its signer or its sink slows past the grace. The sessions whose records it
    signed and has not appended are left open;
  - the release, when the process is killed first. Its row stays live until it expires, within 30
    seconds of its last renewal (the lease renews every 10 seconds). Until then other instances
    answer the sessions it handed over `503` `session_handing_over` with `Retry-After` 10, and
    after that they take them up.

  A session with no receipt needs no record: once the row has ended, another instance serves it,
  as before. From the moment its session is chosen, the stopping instance answers a call into it
  or a seal of it as the stop answers, `503` `instance_stopping` with `Retry-After`, during a
  drain too. A drain therefore ends once every session it holds is handed over. stderr says how
  many sessions the first pass handed over, how many each later pass did, and at the end how
  many were handed over and how many left open. A file of version 68 or earlier writes the
  records only once serving has ended, as above.
- **`GET /ready`** (engine version 65) answers a router's probe, with no token and no body read,
  and names no session, scope, caller or key: `200` `{"ready":true}` while the instance serves with
  admission open; `503` with `Retry-After` and `{"code":"instance_stopping","error":…}` from the
  stop signal on, drain or not; `503` `{"code":"admission_closed","error":…}` with no
  `Retry-After` while admission is closed for maintenance (SIGUSR1); `503` `not_serving` from an
  instance that waits for the start lease, as every route answers then. It is served on `listen`
  and, where `mcp.signer.listen` is bound, on that listener too, with no front token, and
  outside the request limits. The operator's router should send new sessions only to instances
  whose `/ready` answers `200`; send a session's calls to the instance `Gateway-Instance` names,
  even while that instance is not ready, where it serves them while it drains; send a call
  answered `503` `instance_stopping` again after `Retry-After`: with `handOver`, to another
  instance, which continues a session the stopping one handed over; without it, as a new session
  at another instance, since no instance continues a session that holds receipts once its holder
  has stopped; and give the old instance a termination grace above the stop's longest run. A
  platform that moves all traffic by revision should leave `drainSeconds` at 0.
- **A migration** runs with every instance stopped: it holds the start lease's lock and every row
  of it, and is refused while any instance's lease is live. `gateway store remove-scope` runs
  beside the instances and records the ones live at its commit ("Removing a scope beside serving
  instances").
- **No instance older than v0.31.0 runs beside one of v0.31.0, or after it.** v0.31.0 seals a
  session of a scope identifier with a seal of version 2 (SPEC.md §3, "A seal of version 2"),
  which a gateway of v0.30.0 or earlier does not read: to it the session is still open, and its
  `gateway seal-open`, or its start with `sealOpenAtStart`, seals the session again in the earlier
  form, after which a v0.31.0 verifier reports the session `seal-conflict`, and keeps reporting
  it. Nothing refuses the older instance: the schema is the same, and no start of those
  releases compares versions. So stop every instance of v0.30.0 or earlier, and wait for each to
  exit, before the first v0.31.0 instance serves; once a seal of version 2 is in the registry,
  never start an older instance on the database, nor run an older `gateway seal-open` against it.
  The upgrade is one-way. The same holds again for the seal of version 3 (SPEC.md §3, "A seal of
  version 3"; ADR-0042), which v0.31.0 and v0.32.0 do not read: stop every instance of them before
  the first instance of the release that brings it serves, and never start them on the database
  afterwards.
- **Throughput:** acquisitions scale with instances across sessions; one session's calls serialise
  in its instance; seals serialise on the registry's append. A take-up stalls its instance: it
  waits for every write of the stopped instance that still holds that instance's row -- at most
  the 10 seconds the server allows an idle transaction, and never past `operationSeconds` -- and
  the instance judges a session it does not hold under the lock every admission and seal of it
  takes, so its other admissions and seals wait behind the take-up for that time. The read and
  the verification of the session's rows are made with the lock let go (#792): the instance's
  other calls go on meanwhile, and one take-up at a time reads a session. A second call into it
  waits for that read, then is judged under the lock again from its start: it finds the session
  held, or is refused as the first was, or goes on from the chain the first read. A chain left open (no record) is read and verified within
  `operationSeconds`, cut off at that bound. A refusal of
  the session's rows is remembered for the record, by its digest and its line: a call into the
  same record is refused before the rows are read and verified again, while a new record, a
  take-up line or a seal of the session is read afresh. An instance remembers at most 128 such
  refusals. One of rows not whole by the verifier's ladder, or of a chain left open whose read
  passed its bound, is remembered for one minute; one of rows whole but refused, such as a chain
  left open of another scope or salt, for as long as it is kept. The lock is
  kept for the rest so that no two calls of one instance judge one session at once: released for
  the wait, a second call into the session could find the first's take-up or receipt and be
  refused `409` or `400` for a session its own instance holds.

- **Request limits counted together** (`limits.shared`, engine version 51; ADR-0061). Without the
  member each instance counts its own limits (ADR-0057). With it, each scope's rate is leased from
  its row of `gateway.limit_rates` in batches of b = ceil(rpm/600), 1 to 64 and at most the burst,
  by one statement on a connection of the instance's own, never the pool's, at a low-water mark
  of b/2. The lease takes the row `NOWAIT`: a held row fails at once, and that scope alone is tried
  again after 50 ms. No request sends a statement or waits for a row. Over any window W the
  instances admit at most B + ceil(W/T) + N·b (B the burst, T the interval, N the instances), and
  never more than the rate over time: at 6000 a minute (T = 10 ms, b = 10) with a burst of 50 on
  three instances, at most 50 + 100 + 30 = 180 in any one second. In flight
  and per caller (one share for each identity in a scope, held in the instance's memory and in no
  row) each instance holds ceil(limit/N), with N the live rows of `gateway.start_lease`
  counted by the start beside its lease (a count that fails fails the start) and every 10 seconds
  after (a later count that fails keeps the last N), at most cap + N − 1 in all. Where a refill
  fails other than by a held row, or
  gets no answer within 2 seconds, or a scope's refill waits more than 4 seconds with its batch
  spent, each instance counts the rate alone at ceil(limit/N), from its own bucket carried over from
  its last spell alone, until a probe, tried every second, leases every limited scope's batch, one
  scope after another, all within 4 seconds, and `/posture` says the shared count is unavailable
  and why. With many limited scopes that sum can keep an instance alone (at 25 ms a lease, about
  160 scopes). From schema version 26 an instance counting alone marks its row of
  `gateway.start_lease` with its N, and the instances still sharing, at their next count, lease
  each scope at rpm − Σ ceil(rpm/n) and B − Σ ceil(B/n) over the marks, each never below a floor,
  one instance's share, ceil(rpm/N) and ceil(B/N), held so that it and the alone shares come to at
  most N shares and never below 1, the room held to B·T or to the floor's burst, and to the
  interval plus (B − 1)·T. Once
  every sharing instance has counted the marks, within 22 seconds of a move whose own write succeeds
  and 27 at most, a window W admits at most B + ceil(W/T) + N·b + k with k of N alone: at 6000 a
  minute, a burst of 50 and one of three alone, 1081 in 10 seconds against 1080 shared. Where the
  shares leave less than one share of the burst or the rate, up to max(N·ceil(limit/N), S + 1) of
  it, S the alone shares: N·ceil(limit/N) with every mark at least N, and the alone shares plus one
  beside a stale mark (n below N) whose shares by themselves reach N shares, until that instance's
  count succeeds or its row expires. Not
  accounted: a spell alone shorter than that, an instance that cannot reach the database (it stops
  serving 25 seconds after its last renewal that took effect), and a sharing instance whose counts
  fail; for them a window admits up to ceil(B/n) + ceil(W/T_n) more for each alone instance, at the
  n it counts by (its mark), T_n the interval of ceil(rpm/n), as before. A lasting fallback is still worth an alert, on any instance's
  `/posture`. The gateway-wide cap
  (`beforeScope`) stays each instance's own. A refill is a write fenced on the instance's start
  lease. Enabling `limits.shared`, or changing a limit value, is a stop-all change, and from schema
  version 24 the start holds it (ADR-0100): each row of the start lease records whether its instance
  counts together and, under `limits.shared`, the values of each scope its platforms serve, and a
  start is refused, `instance-mismatch`, beside a live instance of the other `limits.shared`, beside
  one that counts a scope both serve by other values, and beside a row that records neither. The
  refusal names the instance and the scope, never a value. Stop every instance, change the
  configuration, and start them. A re-read refuses such a change, but for the gateway-wide cap
  (`beforeScope`), each instance's own, which from engine version 68 a re-read may change. A
  re-read under `limits.shared` that adds a scope writes the instance's row before its journal
  entry, and is refused (`an added scope could not be set up`, stderr naming the scope and the
  instance) where another live instance counts that scope by other values. A scope removed stays
  on the row until the instance stops, so removing a scope from every instance and adding it back
  with other values is refused too: that stays a stop-all change.
- **Platforms added and removed at a re-read** (engine version 53; ADR-0064). Each instance reads
  its own configuration file again, at `SIGHUP` and when the file's SHA-256 changes, with no
  coordination between instances. Roll every change to every instance: change each instance's
  file, or signal each one. While the instances disagree, a scope is served only by the instances
  that name it; elsewhere a call to its tools is answered as for a source never configured. Under
  `limits.shared`, N stays the live lease count, so while only some instances name a scope its
  in-flight and per-caller limits under-admit by the share of the instances that do not: at most
  ceil(limit/N) per instance that names it. The rate is unaffected. This under-admission is
  accepted. The start does not compare platform sets, so an instance started from the new file is
  admitted beside instances on the old one, where every scope both serve is counted by one set of
  values (ADR-0100). An added scope's identifier is recorded in
  `gateway.scope_identifiers` and its rate row made in `gateway.limit_rates` as at a start; a
  removal deletes no row, and `gateway remove-scope` stays the stopped-gateway step. The re-read's
  operator journal entry is inserted as seal-open's is, by the run-time login in a write
  transaction of its own fenced on the start lease.

The filesystem kind stays one instance per store and registry.

## Actions on this kind

From engine version `69` ([ADR-0086](adr/0086-the-action-journal-on-the-postgresql-kind-is-insert-only-tables-behind-a-contract.md), decision 6) a
platform's `write: true` loads on this kind and `/act` is served, with the filesystem kind's
ladder, refusals and receipts; `write: true` stays the opt-in, per platform. A configuration of
version 68 or earlier that gives a platform `write: true` is refused at the load, and its instance
answers `/act` `501`, byte for byte as before ("Not available with this kind yet"). The filesystem
kind is unchanged. The rows an action writes, how they grow and how a key is held against the
other instances are under schema version 16 ("Not available with this kind yet", below the table);
the store commands over them are in "Removing one scope identifier's rows" and "Rotating the
store". Every citation resolves in this database, before the key is read: an action cites at least
one receipt, and the receipts of a database rotated from are not here.

**What a write platform asks of the database** (ADR-0086, decision 7). Give a platform
`write: true` only where the database loses no acknowledged commit at a failover. Every
transaction of the gateway commits with `synchronous_commit` `on`, so a commit is acknowledged
only once the standbys named in `synchronous_standby_names` hold it: name a synchronous standby
and fail over only to one, or use a service whose failover loses no acknowledged commit. It is
the duty `handOver` asks ("What `handOver` asks of the database"). Where it is not met, a failover
that loses acknowledged commits can lose:

- a dispatch claim: the next request under the key finds the attempt unclaimed, claims it and
  sends the write again, where the design would read it back;
- a take of a single-use record: another action key acts on the record;
- an answer, its claim kept: the key reads as dispatched without an answer, and its retry reads
  it back.

A commit whose wait for the standbys was cancelled after it committed locally is answered by the
server as done, with a warning. The gateway reads it as a commit whose answer never came, not as
acknowledged ("What `handOver` asks of the database"). The operation's bound does not end that
wait: while a synchronous standby does not answer, a commit, and the locks it holds, wait past
the bound until the standby answers or the backend is cancelled or ended.

An instance finds that the database went back only after the fact ("A database that went back"),
and from then admits nothing, `/act` among it; a request served between the failover and that
finding is not held by it. After a failover that may have lost commits, stop every instance and
seal the open sessions before any serves again, as above.

**Several instances, and the upgrade from version 68.** A start compares, beside live instances,
the mode, the key id, the authority, the reading of sessions, the key history's version and, from
schema version 17, the engine version ("Several instances on one database";
[ADR-0091](adr/0091-postgresql-instances-of-one-database-run-one-engine-version.md)). An instance at 69 is refused beside a
live one at 68, and one at 68 beside a live one at 69, so instances at 68 and at 69 never serve one
database together, and no request is routed to an instance at 68 that answers `/act` `501` while
another serves it. The platforms are not compared. To move a database's instances to a write
platform:

1. stop every instance, back the database up, and run `gateway store migrate` of this release
   once (schema version 17, above);
2. start every instance of this release at the engine version it ran;
3. to move to `"69"`, stop every instance, set `engineVersion` to `"69"` in each file with no
   write platform, and start them all; a re-read does not change `engineVersion`, and an instance
   started at `"69"` while one at 68 is live is refused, naming it;
4. give every instance the same write platform, and only then send `/act` to them.

Run `gateway store rotate` and `gateway store remove-scope` on a database acted on at 69 with this
release or a later one alone. v0.54.0 and v0.55.0 read none of a database's action rows, and they
refuse a database at schema version 17, which a database acted on at 69 is.

**Limits.**

- No action row is signed (gateway #759). Whoever holds the run-time login's password can insert
  rows the gateway reads as its own: hold a key from ever dispatching, release an attempt in
  flight so that the next request sends again, or answer a key with a result it never had
  (SECURITY.md, "Durable action identity"). Hold that password as the filesystem kind's store
  directory is held: by the gateway's instances alone.
- Decision and approval records stay directories on each instance's disk (decision 5; approval
  records in the store are gateway #756). Give every instance the same ones: an instance that
  lacks a record refuses the action at `decision` or `approvals`, and nothing is sent.
- A dispatch claim's age is the answering instance's clock against the time the holder's clock
  wrote, with a margin of five minutes (schema version 16, above). Instances whose clocks differ by
  more read a key back while its write may still be running, the read-back then preceding the
  write; nothing is sent twice. Keep the instances' clocks synchronized.
- A database failure in the steps that hold the key is answered as the filesystem kind answers a
  disk failure there: `400` at `action-key`, `action-journal-unavailable: …`, not `503`
  `store_unavailable` with `Retry-After` as at the session step. The same request sent again is
  answered from what the key's journal holds. From engine version 71 (gateway #822) three of these
  steps are answered `503` `store_unavailable` with `Retry-After: 1` and the sentence the `400`
  had: the read of the session's series and its admission (`400` at `session` below 71), and the
  read of who holds the key's dispatch marker (`400` at `action-key` below 71). A failed read of
  the holder is never taken for a holder that ended, so nothing is sent; the request leaves the
  rows the `400` left, and the call sent again is answered as before. The other steps that hold the
  key keep their `400` (docs/design/engine-config.md, "A database failure at /act answered as
  unavailable"). To move to `"71"`, stop every instance, set it in each file, and start them all at
  the one version
  ([ADR-0091](adr/0091-postgresql-instances-of-one-database-run-one-engine-version.md)); a
  re-read does not change `engineVersion`.
- A session with an action in flight is not handed over (decision 9), and the sealer reads no
  action row. An export leaves the action journal out, as the filesystem kind's does, and
  compaction is deferred: the rows grow as schema version 16 states.

## Sealing the sessions an instance left open

A session an instance minted into and did not seal before it stopped -- at a hand-over, by a
second signal, or at a crash -- is sealed with the seal made after an interruption (SPEC.md §3c;
ADR-0035, the third step), as on the filesystem kind: no new record, its `finalCount` the
receipts the store holds in the session, its `headSignature` the last one's signature, and a
verifier observes it `sealed-after-interruption` (or, with `--ordinary-seals-only`, finds it).

- **At the start**, with `sealOpenAtStart: true` (engine version 17 or later; with `storage`,
  24 or later): once the start holds the start lease and has walked the registry, and before it
  serves -- a start that waits for the lease answers `503` until then -- it seals each such
  session, `sealedVia: "start"`, and writes each seal on stderr as `start: sealed after an
  interruption: <registry line>`.
- **By the command**, `gateway seal-open --config <engine.json> (--session <id> | --all)`,
  `sealedVia: "command"`, each seal printed as its registry line. It connects as the run-time
  login, as `serve` does, and takes the start lease as a start of its configuration's mode does:
  in the one-instance mode, while an instance's lease is live, it is refused at once, exit 1,
  `start-lease-held` and `stop the gateway, then seal`; it does not wait, whatever
  `startWaitSeconds` says. It renews the lease while it runs, every seal
  it appends is fenced on it as an instance's writes are, and it releases the lease at its end.
  A second run finds nothing to seal: `seal-open: no session in the store is left open; nothing
  was sealed`, exit 0.

An export by scope refuses an open session of its scope until one of these seals it, unless it is
given `--sealed-only`, which leaves out such a session where it could be sealed as it stands and
names it in the manifest (SPEC.md §5a; ADR-0098). An open session it cannot leave out -- a hole in
its call indexes, a broken chain, a seal line that does not load, a removal record, or a hand-over
record that does not hold against its receipts -- is refused, `open-not-whole`, with the option
as without it; seal it, and the export carries it, or refuses it, as a sealed session.

Each session records the instance that holds it, and only a session whose holder's lease has
expired is sealed (ADR-0035, question 11). Where instances serve beside one another, the start and
the command pass over, with `--all`, every session a live instance holds, and refuse one named:
`session <id> is held by another gateway instance serving this database, whose start lease is
live; it is not sealed`. Before a session is read, the expired row of each instance that held one
is held `FOR UPDATE`, so no write of that instance commits after the read, and the read sees who
holds the session again in its own snapshot. In the one-instance mode no instance but the start
or the command is live.

What is read, and where. Nothing read is written anywhere, and no file is made. The scope
identifiers recorded and the removal records are read in a transaction of no scope; each scope's
series names -- of no scope first, then of each identifier in byte order -- in a transaction of
that scope alone ("Scope identifiers"). A series' name is the key of its table, so no two scopes
hold one session. A session a seal closes already is not read past its name; nor is a series whose
name no session id is (SPEC.md §3a), which is named, `the store's series "<name>" is not named as
a session is (SPEC.md §3a); it is not sealed`, and the rest judged, as the filesystem kind names
such a directory. Each other session is read in one transaction of its own scope: its receipts,
held in the process's memory, and, for each payload a receipt names, whether that scope holds
bytes under the name and the SHA-256 of those bytes, which the database computes -- the payload's
bytes do not leave it. A session of no receipt is read so, and found to hold none. Each session is
then judged by the verifier's own ladder, as `gateway seal-open` judges a store on disk: what is
sealed is what `gateway verify` of an export observes `session-open` -- receipts every one of
which has ladder status `ok`, in sequence and chained. The payload step reads what the session's
own scope holds and nothing else: a payload another scope holds under the same name does not stand
in for one this scope lacks (`artifact-missing`) or holds with other bytes (`artifact-mismatch`).
A receipt that names descriptor provenance is judged against the capture in the session's own
scope's rows ("Descriptor captures"): one missing there, or not verifying, is not whole. A
session that is not whole is named with what verification finds of it and left open, and the rest
are sealed (exit 1 for the command); a session that cannot be read stops the command, and the
start, with nothing sealed. Seals are appended to the registry by its one serialised append, each
judged in the append's transaction and refused where the registry holds a seal for its session
already; a session another instance's start sealed since it was judged is passed over by `--all`.
A seal is also refused, and its session named and left open, where that append finds a hand-over
record or a take-up line of the session the sealer did not judge ("A hand-over at the stop",
above); without `handOver` on any instance no such line is written, and nothing changes.

## Upgrading from v0.29.0

v0.30.0 carries schema version 6. The step to it is made with every instance stopped; the orderly
hand-over ("Handing over to a new instance") does not carry it, since `gateway store migrate` is
refused while any instance's lease is live and a v0.30.0 instance refuses a database at schema
version 5. In this order:

1. Stop every instance and wait for each to exit.
2. Back the database up. Migration 6 is one-way: it drops `gateway.start_lease` and makes it again,
   empty, in its new form (a row for each instance), and records from then on the instance that
   holds each session.
   A v0.29.0 binary refuses a database at schema version 6, by its start and by its
   `gateway store migrate` alike: "a gateway older than its schema does not run on it". Going back
   to v0.29.0 means restoring that backup.
3. Run `gateway store migrate` as the migration login (`{"applied":[6],…,"schemaVersion":6}`).
4. Start the v0.30.0 instances.

A configuration of engine version 25 or earlier keeps the one-instance mode: one instance per
database, as before. To go from one instance to several, give every instance v0.30.0 and a
configuration of engine version 26 with `"instances": "several"` ("Several instances on one
database"), each with the same seed and authority. The two modes refuse each other on one
database: an instance of the several-instances mode is refused, `start-lease-held`, while an
instance of the one-instance mode serves it, and the other way round. So stop the instance of the
one-instance mode before the first instance of the several-instances mode serves, and stop every
instance of that mode before going back to one.

## The migration command

```text
gateway store migrate (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> [--timeout <seconds>]
```

The command takes the **migration login's** connection string, by one reference, held as the
configuration's is; `--owner` and `--runtime` name the owner role and the run-time role. It is the
only way the schema changes: the gateway's start checks the schema and changes nothing. The
run-time login cannot migrate: the command refuses it, as it refuses any login that is the owner or
the run-time role, before anything is applied. It prints, as canonical JSON, what it did, and no
part of the connection string:

```json
{"applied":[1,2,3,4,5,6,7,8],"migrations":"sha256:…","schemaVersion":8}
```

A second run applies nothing (`"applied":[]`). A schema newer than the binary's migrations is
refused, by the command and by the start alike. `--timeout` bounds the run, connection included:
1 to 3600 seconds, 300 without it. Exit 0 on success, 1 on a refusal or failure, 2 on a usage
error. Run it with every instance stopped: migration 4 locks and rewrites `gateway.log_records`
("The migration"), and migration 6 makes `gateway.start_lease` again; a running instance does not
check the schema again, and an instance of a binary older than the schema refuses the store at its
next start. A store that holds a start lease (schema version 2 or later) is migrated only with
every row of the lease held and none live: the command is refused, `start-lease-held`, while any
instance's lease is live.

## The migration

The schema is plain SQL that the binary carries: `go/store_pg/migrations/NNNN_name.sql`, numbered
from 1 with no gap, and `go/store_pg/grants.sql`, each recorded by digest in
`go/store_pg/SHA256SUMS`. The migration runs as the migration login, in one transaction, under a
transaction advisory lock, so one migration runs at a time:

1. SET ROLE to the owner, for the transaction alone;
2. refuse a schema the owner does not own, a version recorded with a digest other than its file's
   (a migration is never changed once applied: a change is a new file), and a version this binary
   does not carry;
3. apply every version not applied yet and record each with its digest in
   `gateway.schema_migrations`;
4. run the grants, which take back what the owner gave the run-time login and grant exactly what
   is listed below.

A second run applies nothing and changes nothing. The migration's transaction sets `row_security`
off: row security is forced on the owner too, and a migration sets no scope, so a statement that
reads or changes rows of a scoped table would otherwise see none and change none, without an
error. With it off, such a statement fails and the migration with it. A migration that changes rows
lifts the forcing for the tables it changes and restores it in its own transaction, and the kind's
start refuses a table it was not restored on.

## What the run-time login may do

| Table | Privileges | Rows a transaction sees and writes |
|---|---|---|
| `gateway.blobs` (the retained artifacts) | SELECT, INSERT | its scope's |
| `gateway.series` (the sessions; from schema version 6, the instance that made each; schema version 23: the time each was made) | SELECT, and INSERT of the columns `scope`, `name` and `holder` alone (schema version 23; INSERT of every column before) | its scope's |
| `gateway.series_holders` (schema version 6: the instance that took up a session) | SELECT, INSERT | its scope's |
| `gateway.entries` (the receipts) | SELECT, INSERT | its scope's |
| `gateway.documents` (documents and leases) | SELECT, INSERT, UPDATE, DELETE | its scope's |
| `gateway.logs`, `gateway.log_records` (the seal registry) | SELECT, INSERT | every one: the registry is one chain |
| `gateway.secrets` | SELECT, INSERT | every one |
| `gateway.schema_migrations` | SELECT | every one |
| `gateway.start_lease` (a row for each instance) | SELECT, INSERT, UPDATE | every one: it carries no scope |
| `gateway.scope_identifiers` (schema version 3: the scope identifiers recorded; schema version 22: each one's state) | SELECT, and INSERT of the columns `scope` and `identifier` alone (schema version 22; INSERT of every column before) | no scope's: every row is of no scope |
| `gateway.scope_rows` (schema version 22: the row of each scope identifier recorded live, which every row of the scope refers to, ADR-0095) | SELECT, INSERT | no scope's: every row is of no scope |
| `gateway.scope_removal_holders` (schema version 22: written by no command of this release, and deleted by `gateway store release-scope`, ADR-0095) | SELECT | no scope's: every row is of no scope |
| `gateway.removal_records` (schema version 5: the removal records) | SELECT | no scope's: every row is of no scope |
| `gateway.action_abandonments` (schema version 21: the action keys an operator abandoned, ADR-0097) | SELECT | its scope's; the migration login, acting as the owner, writes them |
| `gateway.rotated` (schema version 7: the mark of a store rotated away from) | SELECT, INSERT | every one: it carries no scope, and holds one row at most |
| `gateway.key_history` (schema version 8: the key history a store rotation carried into the database) | SELECT | every one: it carries no scope, and holds one row at most |
| `gateway.session_labels` (schema version 9: each session label and the session id minted for it) | SELECT, INSERT | its namespace's: the scope it is of, or none |
| `gateway.journal_records` (schema version 10: the journals' entries, a row each) | SELECT, INSERT | every one: it carries no scope, and a row is admitted only at the end of its journal's chain |
| `gateway.limit_rates` (schema version 11: a scope's shared request rate, ADR-0061) | SELECT, INSERT, UPDATE | its scope's |
| `gateway.entry_citations` (schema version 13: the sessions each receipt cites, ADR-0072) | SELECT, INSERT | its scope's |
| `gateway.capture_pins` (schema version 13: the blobs of each descriptor capture, ADR-0072) | SELECT, INSERT | its scope's |
| `gateway.action_entries`, `gateway.action_records`, `gateway.action_attempts`, `gateway.action_key_index` (schema version 16: the action journal, ADR-0086) | SELECT, INSERT | its scope's |
| `gateway.record_takes` (schema version 16: a single-use record's take, ADR-0085) | SELECT, INSERT | every one: it carries no scope |
| `gateway.references_recorded` (schema version 19: the mark that the store records its references complete, ADR-0094) | none | none: the migration login, acting as the owner, writes it |

Append-only by privilege: nothing but a document, the start lease's rows and a scope's shared rate are changed once written,
and nothing but a document is removed; a scope identifier, once recorded, stays, with its state and
its row of `gateway.scope_rows`, and a removal
record is the run-time login's to read alone. Rows leave otherwise only by `gateway store
remove-scope`, as the migration login acting as the owner ("Removing one scope identifier's
rows"), which changes none of these privileges. The login holds no
TRUNCATE, REFERENCES or TRIGGER (nor, from PostgreSQL 17, MAINTAIN), and makes, changes and drops
no table, schema, policy or other object in a schema. No function is defined in the schema. An
append to the registry takes a transaction advisory lock (`pg_advisory_xact_lock`, which every role
may call unless the operator took it back); the migration takes another. Both keys are constants of
the schema, so leave them to the gateway in this database.

The registry's records are one chain by the schema too (schema version 4): no two records start or
stop at one offset, and each starts where another stops, or at 0. A record inserted without the
lock, by the run-time login or any other writer, is refused unless it is at the log's end, so the
log is never left with a record over committed bytes or past a gap. The migration to version 4
checks the records already there: a store whose log is not one chain is refused it, with nothing
changed, and the kind's start then refuses the store as behind its migrations.

Migration 4 rewrites the table `gateway.log_records` (it adds a stored column) and builds an index
on it, under a lock that admits no other reader or writer of the table until it commits. A serving
instance's reads and appends of the registry wait for it, and are refused once they have waited
the operation's bound. Run it with every instance stopped.

When migration 4 is refused because the log is not one chain, the kind never wrote such a log (it
appends at the log's end alone, under the lock), so something else changed `gateway.log_records`.
These two queries, as the owner, name the records where the chain breaks: a record that starts
where no record stops (a gap), and an offset where two records stop (an overlap).

```sql
SELECT log, start, stop FROM gateway.log_records r WHERE start <> 0
  AND NOT EXISTS (SELECT 1 FROM gateway.log_records p WHERE p.log = r.log AND p.stop = r.start);
SELECT log, stop, count(*) FROM gateway.log_records GROUP BY log, stop HAVING count(*) > 1;
```

Do not change the records by hand to make the chain: the registry is what a verifier holds every
session's seal to. Find what wrote them, and restore the database from a copy made before.

The kind's start refuses a database where any of this differs: a privilege more or less, by table
or by column; a table, view, sequence, function, trigger, rule or type beside the store's; row
security not enabled and forced on a scoped table, or a policy other than the scope's; a column,
constraint or index of the store's tables other than the migrations made it, or one beside them;
a trigger by which the server checks a foreign key of a table of the schema not enabled, as
`ALTER TABLE ... DISABLE TRIGGER ALL` (a superuser's) leaves it, which turns the key's checks off
while its definition reads the same: the refusal names the table, and a superuser enables them
again with `ALTER TABLE gateway.<table> ENABLE TRIGGER ALL`. The start reads each column (its type, collation, NOT NULL, default or generation), constraint and
index as the server prints its definition, and compares it with the list the binary carries for
its schema (`go/store_pg_definitions.go`), which the CI job holds to what the pinned server prints
for a database the migrations made. A table's storage parameters, and whether it is logged, are
not compared. `gateway store migrate` compares the same definitions, and holds the same triggers
enabled, before it commits: a server
that prints one otherwise (the list is read from PostgreSQL 16) rolls the migration back, and the
store stays at the version it was, rather than migrated and refused by every start.

What every role may do in a database it connects to, the run-time login may do too, and the
gateway does none of it: create a large object, which stays in the database until it is unlinked;
`LISTEN` and `NOTIFY`; take a session advisory lock, which a session holds until it ends, so one
held on the registry's key makes every append wait and fail at the lock timeout; and set
`row_security` off for its own session, after which its statements on a scoped table fail rather
than read past the policy. Whoever holds the run-time login's password can do these; keep it to the
gateway.

A row of `gateway.series_holders` the gateway did not write, such as one naming at a session's
next turn an instance with no live row of the start lease, or a live instance that never took the
session up, moves no session from its live holder. Of the instances named at a turn of a session,
one whose row of the start lease is live holds it, whatever a later turn names: every other
instance answers a call into it or a seal of it `409` and takes it up only once that row has
ended, `gateway seal-open` refuses it as held elsewhere, and a take-up holds the row of each
instance named at a turn `FOR UPDATE` before it reads the session again, as seal-open does before
its sealer's turn and its reading. Such a row
can refuse: from engine version 69 the holder's next receipt write in the session reads a latest
turn not its own and is answered `request_refused`, its next call `session_left_open`, as an
entry inserted at the session's next index refuses that write at any version. Once the holder's
row has ended, the session is taken up, or sealed after the interruption, as without the row
([ADR-0084](adr/0084-a-stopping-instance-drains-and-hands-its-sessions-over-by-a-signed-registry-record.md),
amendment of 2026-12-23).

## Descriptor captures

A bindingVersion 2 or 3 MCP binding connected with its descriptors (SPEC.md §9) is served from the
snapshot `gateway connect` captured, which a statement the gateway signs pins (ADR-0071). On this
kind `gateway connect` retains the snapshot and the statement in the kind's blobs, under the names
the filesystem kind gives its artifact files (`sha256:<hex>`), in the rows of the platform's scope:
`scope:<id>` for a platform with `scope`, `none` for one without. The scope identifier is recorded
first, as for any row of a scope. The run-time role cannot change or remove a blob row; the
configuration names the pair by `operationDescriptors` and `descriptorStatements`, as on the
filesystem kind. `gateway connect --no-descriptors` still connects a platform without one.

- **At the start** every source with descriptor provenance is read from its scope's rows and
  checked under the keys the registry's walk reached, before the gateway serves. The start is
  refused, naming the source, with `descriptor-provenance-missing` where the snapshot or the
  statement is not in those rows (one held in another scope's rows is not read) and with
  `descriptor-provenance-mismatch` where the bytes are not their digest's or the statement is not
  one this gateway signed for the source, its binding and its endpoint; each message names the
  recapture, `gateway connect --replace` of the platform. A re-read that adds a platform is held
  to the same check.
- **Each acquisition** reads the capture again from the scope's rows, under the bounds the
  filesystem kind reads it under, and is refused before the source runs where it is missing or
  does not verify. The receipt names it in `descriptorProvenance`.
- **`gateway seal-open`** judges a receipt's provenance in the session's scope's rows.
- **An export** of the whole store carries the capture as `store/artifacts/`. An export by scope
  carries only the artifacts its scope's receipts name: the capture once an acquisition's receipt
  names it, and no other scope's. `gateway export --check` verifies the provenance from the
  export. The export manifest is unchanged.
- **`gateway store retain`** removes acknowledged sessions' result payloads, and keeps a capture
  (ADR-0072, #689): `gateway connect` pins the snapshot and the statement by rows of
  `gateway.capture_pins` (schema version 13), in the transaction that retains them, and a start
  that has checked a capture pins it where no row does, so a capture from before version 13 is
  pinned by the first start after the migration. A payload whose bytes are a pinned blob's stays;
  until the first start pins a capture, so does one the configuration retain is given names by
  `operationDescriptors` or `descriptorStatements`. A pin is removed only with its scope.
  **`gateway store remove-scope`** removes it with the scope's other rows. **`gateway store
  rotate`** begins an empty store, as on the filesystem kind, so a platform with descriptor
  provenance is captured again (`gateway connect --replace`) before the next start.
  **`gateway store rotate-key`** leaves it: the key that signed the statement stays reached by the
  walk. **`gateway journal reset`** does not touch it.
- **A capture beside serving instances.** `gateway connect` inserts the capture's rows and never
  updates or removes one (`ON CONFLICT DO NOTHING`), takes no start lease and holds no instance: it
  runs beside instances serving the database, in either `instances` mode, and changes nothing a
  served platform pins. From engine version 55 a re-read repins a staying platform to a new capture
  (engine-config.md, "A repin of a staying platform's live descriptors"), and the new pair is held
  to the same check in its scope's rows before it is served. `gateway connect --replace` on the file
  an instance serves is then a live change: to review first, connect on a copy of the configuration
  naming the same database, and put the reviewed entry in place after. Each instance re-reads its own
  file and counts its own overlap.
- **`gateway verify-capture`** checks a capture kept as two files, a snapshot and a statement
  (exported, or about to be pinned), as the start checks the retained one, without starting the
  gateway (SPEC.md §9, "As a command"; #691): the digests the configuration pins for the source,
  then the statement under the keys the walk of the registry's rows reaches. On this kind it reads
  the registry's rows alone, after the kind's check of its conditions, each in a read-only
  transaction (`BEGIN ... READ ONLY`); it holds no lease and no lock, writes no row and adds no
  journal entry, so it runs beside live instances. It reads no blob: the capture is the files given.
  `--registry <file>`, an export's `registry`, reads the keys from that file and opens no connection.

A platform with `operationDescriptors` and no `descriptorStatements`, as written before engine
version 12, stays a historical state on this kind as on the other: it serves its snapshot, and its
receipts name no descriptor provenance. No engine version is added for this section.

## Scope identifiers

A platform fixed to a scope identifier (its `scope`, engine configuration version 20,
[ADR-0026](adr/0026-a-scope-identifier-fixed-on-a-platform.md)) is served by this kind as by the
filesystem kind: each `/acquire` repeats the identifier, and the receipt carries it in its `scope`
member. What this kind adds is where the rows are kept
([ADR-0033](adr/0033-a-platform-fixed-to-a-scope-identifier-on-the-postgresql-kind.md)).

**How the scope is set.** Rows of the scoped tables hold their scope as `scope:` and the scope
identifier, or `none` for no scope. Each scoped table has row security enabled and forced and one
policy, for every command and role: `scope = current_setting('gateway.scope', true)`. The start,
once it holds the start lease, opens the kind's view of each scope identifier a platform is fixed
to; a source of that platform keeps its payloads and receipts through that view, and a source of
no scope through the view of no scope. Every transaction of a view sets `gateway.scope` to the
view's form for itself alone (`set_config(…, true)`), and names its scope in every statement
besides.

**Whose scope it is.** The view an acquisition opens is the source's scope identifier, taken
only once the request names it and the caller's verified identity reaches it (engine
configuration version 27, `identity.callerScopes`;
[ADR-0037](adr/0037-a-caller-is-held-to-the-scope-identifiers-its-token-and-the-configuration-allow.md)):
a caller of one scope identifier that names another is refused before any transaction of that
scope opens, and leaves no row in its view, and a seal of a session of a scope the caller does
not reach is answered as one the gateway does not hold. Where `callerScopes` is `"unchecked"`,
or no `identity` is configured, the view is the one the request names, as before; the start and
`/posture` say so.

**How it maps to records.** For a source fixed to the scope identifier `scope-a`:

| Record | Where | Row's `scope` |
|---|---|---|
| the payload (a retained artifact) | `gateway.blobs` | `scope:scope-a` |
| the session | `gateway.series` | `scope:scope-a` |
| an instance's take-up of the session (several instances) | `gateway.series_holders` | `scope:scope-a` |
| each receipt, whose `scope` member is `scope-a` | `gateway.entries` | `scope:scope-a` |
| the identifier itself | `gateway.scope_identifiers`, `identifier` | `none` |
| a seal of the session | `gateway.log_records` | none: the registry carries no scope |

A source of no scope writes rows of `none`, and its receipts carry no `scope` member, as before.
The kind keeps the removal records of `gateway store remove-scope` alone, as rows of no scope
("Removing one scope identifier's rows"): `gateway remove-artifact` is refused with it ("Not
available with this kind yet").

- **Rows of no scope** are reached by the value `none`, which a transaction sets as a scope's
  transaction sets its own: a transaction of a scope identifier never sees one, and a transaction
  of no scope sees no scope's row.
- **A transaction that sets no scope** sees no row and writes none, whether the setting was never
  set on its connection or was set by an earlier transaction for itself: a pooled connection
  carries no scope from one transaction to the next.
- **A session's receipts are of one scope.** A session's name is one across scopes: a scope
  cannot make a session another scope holds, and learns that the name is taken. An acquisition
  into a session that holds the receipts of another scope, or of none, is refused `400` before its
  source runs: `session <id> holds the receipts of a scope other than this source's (another
  scope identifier, or none): a session's receipts are of one scope, so acquire into a new
  session`. The refusal names neither scope. The filesystem kind refuses such an acquisition
  alike (ADR-0036), and an `/act` into a scoped session is refused on either kind.
- **The record of the scope identifiers** (`gateway.scope_identifiers`, schema version 3) holds each
  scope identifier a start has opened a view for, written by that start before the view writes
  anything, never changed, and removed only with the scope's rows by `gateway store
  remove-scope`. Its rows are of no scope, so no scope's transaction reads
  another's identifier from it. What must reach every scope's rows reads it and then each scope in
  its turn, in one transaction whose every statement is of one scope, the setting changed between
  statements for the transaction alone: the export, the start's question whether the store holds a
  session before it makes an empty registry, and an acquisition's or a seal's question whether a
  session of its name is held in some scope, which asks its own scope first (below). No statement is
  admitted to the rows of two scopes at once, and no login, policy or function admits every scope.
- **What a session this process does not hold costs.** An acquisition into such a session asks the
  scope of the source first, in one transaction: a session of that scope, with receipts or none, is
  answered there, in four statements, its begin and its end among them, however many scope
  identifiers are recorded. A name that scope does not hold, which is every new session's, is then
  offered to the key of `gateway.series` in the same transaction (`INSERT … ON CONFLICT (name) DO
  NOTHING RETURNING name`, rolled back, never committed). The key is the name alone, one across
  scopes, and a unique index is checked whatever row security admits: where it admits the row, no
  scope holds the name, and the acquisition is answered in six statements, reading no other scope's
  rows. In the several-instances mode the claim makes the new session's series in the source's scope
  by the same key, and commits it. A label of the nonce form is offered to the keys of
  `gateway.session_labels` the same way, in the namespace of no scope, before its first use. Only a
  name a key refuses, one another scope or no scope holds, is looked for in no scope and in every
  other identifier recorded, two statements each, so that its refusal is the one it was: that walk
  is a refused acquisition's, never a new session's. A probe's insert waits on a row of the name
  that another transaction has changed and not yet ended (`gateway store retain` deletes sessions'
  series and labels beside the instances) for at most 100 ms, a `lock_timeout` local to the probe's
  own transaction, not the operation's bound; past it (SQLSTATE 55P03) the key has answered nothing,
  and the name is looked for in every scope in a new transaction, by plain reads that wait on no row
  lock and answer from what is committed. A seal of a session this process does not hold, in the
  several-instances mode, asks every scope who holds it, two statements per identifier; in the
  one-instance mode it asks the acquisition's question of no scope, so a name no scope holds is
  answered by the key there too. In either mode a seal by a caller held to scope identifiers first
  asks every scope for the scope the session is of. These questions are asked under the service's
  lock, so other acquisitions, releases and seals wait for them, and an identifier leaves the record
  only by a removal, which no instance serves beside. `go/store_pg_new_session_test.go` counts a new
  session's admission, up to its source's start, at one identifier and at fifty, and holds them
  equal: in the one-instance mode 11 statements for a session id, 27 for a label minted an id and 39
  for a label of the nonce form; in the several-instances mode 10, 27 and 39. Before #766 the
  one-instance mode's grew to 110, 126 and 338 at fifty identifiers, and a nonce label's to 239 in
  the several-instances mode. Measured then on the test container (PostgreSQL 16 on loopback, one
  connection, 31 admissions each), a walk took a median of about 100 ms with 100 identifiers
  recorded (205 statements) and about 1 s with 1,000 (2,005 statements), which is now the cost of a
  refusal of another scope's name and of a seal that walks every scope; an admission into a session
  of the source's own scope took about 2 ms at either.
- **Whether the registry seals it.** An acquisition into a session this process does not hold also
  asks whether the registry seals it, outside the service's lock. The instance keeps its own
  reading of the registry from one question to the next (#771): the first question reads and walks
  the registry whole, and each later one reads, in one statement after the log's head, only what was
  appended past where the last read stopped, the line that ended there with it, and walks that on
  from the walk kept, as a seal's append does ("Several instances on one database"). A new
  session's admission so reads as much of `gateway.log_records` whatever the registry holds:
  `go/registry_reading_pg_test.go` counts 6 rows and 506 bytes read, in 11 statements, with 3 seals
  and with 3,003, where reading the registry whole read 3,008 rows and 865,082 bytes with 3,003 (8
  rows and 1,082 bytes with 3). The start's check of the walk, the seals the start compares the
  store's sessions with, and the keys an action's citations are held to are read the same way. The
  reading's first read is the start's own read of the registry, which walked it whole for its key
  (#785): the reading is seeded with a copy of that walk, at the end of the last line it read, and
  the start's first question reads only what was appended past it, as a later question does; a
  walk that refused seeds nothing, since the start then stops, and bytes that end no line seed
  nothing either, so that question reads whole ("What a start reads"). A seal
  another instance appended is read at the next question: no question is answered from a read that
  began before it was asked, and questions asked at once share one that began after each. The answer
  is the walk of the whole registry's, refusals included: a record appended that the walk refuses
  (a forged rotation, a rotation with no continuation) refuses every question after it, in the
  walk's words; a key-continuation appended that names another first key than the one walked from,
  a registry cut shorter than where the last read stopped, and one whose last line read is not found
  in its place are read and walked whole again, and answered as they now are; a registry that cannot
  be read is refused, never taken for one that seals nothing. The registry is append-only to the
  run-time login, so a record before the last line read that the database's owner changes in place,
  its length kept, is read again only at the instance's next start, where a whole read at every
  question, as before, read it at the next. The filesystem kind reads its registry file whole at
  every question, as before.
- **The registry** is one chain across scopes: its tables carry no scope column, and every view
  reads the whole registry. Its lines are seals (SPEC.md §3, §3c): a session's id, its count of
  receipts, its time, the key's identifier and a signature, and, for a session of a scope
  identifier, `sealVersion` `"3"` and `scopeDigest`, the identifier's SHA-256 digest over the
  session's scope salt, which its receipts carry and no registry row does (ADR-0042; SPEC.md §3,
  "A seal of version 3"), or, for a seal an earlier release wrote, `sealVersion` `"2"` and the
  identifier's digest in the session (ADR-0036, decision 9), never the identifier. None
  carries a receipt, a payload, an argument or a scope identifier, so a gateway of one scope reads
  the ids, counts and digests of every scope's sealed sessions and no other scope's identifier,
  which `gateway.scope_identifiers` keeps from it. A digest of version 3 tests no guessed
  identifier without the salt; one of version 2 is not a secret: one who guesses an identifier
  can digest it in a session's id and test it. When a scope's rows are removed its
  seals stay, digests of rows no longer held: the chain needs every line. `gateway verify` reads
  the chain from an export, which holds every line. `gateway export --scope` holds the rotation
  statements and the scope's lines alone, which walk from the pinned key as the whole chain does,
  and `gateway verify --scope` cuts a verdict by one scope (SPEC.md §4, §5a).
- **The export** of the whole store reads every scope recorded, whichever scopes the
  configuration names now, and writes the layout of SPEC.md §1.3 the filesystem kind writes: a
  session once, under its name; a payload two scopes hold alike once, its bytes read from each and
  compared, and refused where they differ; documents of no scope alone, since an export writes
  none. An export by scope reads the series, entries and blobs of the scope's rows and of the rows
  of no scope, and no other scope's (ADR-0093): the registry, the removal records, the journals and
  the documents of no scope whole, as the whole export does, and of each other scope recorded one
  statement under that scope's row security, the names alone of the series the registry seals that
  those two row scopes do not hold. A sealed session whose series another scope's rows hold is of
  another scope by them, none of its receipts read, and refuses the export by name where its seal
  names the scope by a digest of version 2; a payload is read from the scope's row, or from the
  row of no scope where only it holds one, and another scope's row of the same name is neither read
  nor compared. So an export by scope no longer refuses over another scope's unattributed session:
  that scope's own export does, and `gateway verify --scope` names it. An export by scope passes
  over a series holding no entry that nothing in the registry or the removal records of its
  snapshot names: one a call refused after its admission left (above, "How the rows grow"), named
  in its summary where the series is of the scope's row and counted where it is of no scope's.
  Of every other recorded scope it asks whether its rows hold a series of each sealed session's
  name (those the store no longer holds among them), so the probe's cost grows with the scopes
  times those names, and the names of one ask go in one value, which the kind bounds at 64 MiB: on
  a store whose names come past it every export by scope is refused, and `gateway verify --scope`
  over an export of the whole store gives the verdict by scope instead.
  With `--sealed-only` (ADR-0098) it leaves out an open session of the scope that could be sealed
  as it stands, reading no payload of it, and names it in the manifest's unsigned `leftOpen`; a
  whole open session whose series is of the row of no scope is left out and counted in
  `leftOpenOfNoScope`, and one whose series is of the scope's row while its receipts carry no
  scope is refused, `open-of-no-scope`. Its cut is one snapshot: a receipt committed after it is
  not counted, and a seal committed after it leaves the session named, to be carried by the next
  export. Every refusal of a session is one line on standard error, counts first and then at most
  ten session ids for each reason; the id stands where an earlier release named a receipt file of
  the session, and `--dry-run`, which writes nothing, lists every one (SPEC.md §5a). The dry run
  reads the snapshot and attributes it as the export does, and refuses where the export would on
  attribution; it reads no descriptor snapshot the configuration pins, and judges no `--out`.
- Row security keeps apart what the gateway does. It is not a boundary against the run-time login
  itself, which may set `gateway.scope` as it likes in a transaction of its own; a login per scope
  identifier is an open decision (ADR-0031).

## Removing one scope identifier's rows

```text
gateway store remove-scope (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> (--seed <file> | --config <engine.json>) --scope <identifier> --by <label> [--timeout <seconds>]
```

The command removes every row of one scope identifier, its sessions (`gateway.series`, and their
take-ups, `gateway.series_holders`), receipts
(`gateway.entries`), payloads (`gateway.blobs`), documents, shared request rate
(`gateway.limit_rates`, schema version 11) and action journal (schema version 16), and its row of
`gateway.scope_rows`; marks its row of `gateway.scope_identifiers` removed, with the database's
time (ADR-0095 §3); and records the removal, in one transaction
([ADR-0034](adr/0034-removing-one-scope-identifiers-records.md)). It takes the migration login's
connection string as `gateway store migrate` does, never printed. The records are signed by the
key in force. Given `--config`, that is the key service's key version the configuration names,
held to `signingPublicKey`, or else the configuration's seed (ADR-0050). Given `--seed`, it is that
seed's key, and a registry under a key service's key is refused.

- **Who removes.** The migration login, by SET ROLE to the owner for the transaction alone: the
  owner holds DELETE as the tables' owner. No role, grant or function is added for it; the
  run-time login's privileges do not change, and it holds no DELETE on a table but
  `gateway.documents` (a test pins its grants before and after a removal).
- **What it holds.** The migration's advisory lock, so no migration and no other owner command
  runs beside it; then, beside the instances, the scope's own locks in the order below ("Removing a
  scope beside serving instances"). It holds no row of the start lease: instances serve while it
  runs, and the ones live at its commit are recorded as its holders. Every lock it waits for is
  bounded by `--timeout`, on the server too (`lock_timeout`). A schema not at the binary's version
  is refused (migrate first), and so is a store with no registry yet.
- **Row security stays forced.** The scope's rows are read and removed with `gateway.scope` set
  to the scope's form, and the scope named in every DELETE besides; each DELETE's count is held
  to the count read, and the transaction rolls back where one differs. Every session label of
  the scope's namespace goes (schema version 9), first, before the receipts, and where the scope
  holds labels and no session, as a label minted for a source that failed leaves, the labels go
  alone, with no record, since no session is removed. The records and the
  identifier's row are written with it set to `none`.
- **The records.** Those of the filesystem kind's `gateway remove-scope` (SPEC.md §1.3a, §6): a
  `session-removal` record for each sealed session of the scope and one `scope-removal` record
  for the call, signed by the seed's key, which is to be the key the registry's walk ends at, and
  each read back as a verifier reads it before it is kept. They are rows of
  `gateway.removal_records` (schema version 5), of no scope, one for each line of the removal
  file, which the run-time role may read and not write. `gateway export --config` writes them as
  the export's `store/artifact-removals.jsonl`, and the export verifies, each removed sealed
  session observed `session-removed`. The command prints each record kept, as its line, and on
  stderr what it removed, by counts.
- **An export beside it.** An export of the scope while the removal holds the scope's key is
  refused at once, nothing written (*the scope is being removed from the store*), exit 1; an
  export of another scope, or of every scope's sealed sessions, goes on. An export that read the
  scope before the key reads each receipt's and payload's bytes afterwards: one the cut listed and
  the read finds gone was removed after the snapshot, and the export stops with an error and exit
  status 1, before its manifest, so nothing is left as a finished export. Export again once the
  removal is done.
- **The action journal.** The scope's entries, records, dispatch claims and first scopes go
  after its sessions, each `DELETE` held to its count; the takes of single-use records are of no
  scope and stay. The journal is read in the transaction after the rows are counted, and the
  call is refused, naming each key, while one is pending: dispatched without an answer, or
  answered uncertain with no read-back of the scope that resolves it (each such receipt judged as
  a verifier judges it, in the transaction); nothing is removed. Settle the key first: a request
  under it again reads it back. A key no read-back can settle any more, because its action's
  session was removed under a removal record, is retired instead
  ([ADR-0097](adr/0097-retain-holds-back-a-session-whose-uncertain-action-key-is-not-settled.md)
  §7): where a session-removal record of the scope identifier that verifies under the walk's keys
  names the session of the key's action receipt, or, where records under a removal key name it,
  every one of them holds as `gateway store retain` reads them, against the operator journal,
  and no row of `gateway.series` holds that session, the key does not hold the call back and is named in a note (*store remove-scope:
  action key K in the scope identifier's action journal can no longer be read back: its action's
  session S was removed under a removal record; it does not hold back this command; before the
  scope identifier is used again, check the key's target, ...*). A session recorded as removed
  whose rows a run cut off left still holds its receipts, so its keys are judged as before until
  `gateway store retain` removes the rows; a key whose session is gone with no record that
  verifies, or with a record under a removal key that is refused, stays pending. The scope identifier re-created starts with no keys, so a caller that
  sends a retired key again meets no entry, and the write may be sent a second time: **before the
  scope identifier is used again, check the target of each key so named, through the write source
  itself, for whether its write took effect.** stderr says `removed the scope identifier's action
  journal`; no record names it, as on the filesystem kind. A scope holding a journal and no session loses the
  journal, and its identifier is marked removed, with no record. An empty series a request
  refused after its admission left is one of the scope's sessions, counted open in the
  `scope-removal` record.
- **All or nothing.** The rows, the mark and the records commit together or not at all. A scope
  identifier recorded with no row is marked, and no record is kept. A second run finds the mark,
  says *the scope identifier was removed from this store at <time> and is not released; nothing
  was removed*, exits 0 and changes nothing: the mark, its time, its holders and the journal stay.
  An identifier never recorded is not marked: a removal of a name no start recorded reserves
  nothing.
- **What cannot arise here.** A session's receipts are of one scope on this kind, a descriptor
  capture is in its platform's scope's rows and goes with them, and an action cites only receipts
  of its own scope, so the filesystem kind's refusals of a session of mixed scopes and of a receipt
  that cites a removed one do not arise; a citation row naming a removed session would refuse the
  removal by its foreign key. A dispatch claim inserted by the run-time login under another
  scope with one of this scope's namespaces is that scope's row and stays (SECURITY.md).
- **What remains** is stated in README.md, "What a removal of a scope identifier leaves": on this
  kind, besides, the removed rows' bytes in the database's own files until the server's vacuum
  reuses their space, and in its write-ahead log and the base backups the operator keeps.

Exit 0 on success, 1 on a refusal or failure, 2 on a usage error. A gateway started again on the
store serves as before, so long as no platform names the removed scope identifier: a start naming
it is refused whole, before it writes a row of any scope, and ends (exit 1):

```text
serve: scope-removed: the scope identifier <id> was removed from this store at <time> and is not released; take its platforms out of the configuration, or release it with gateway store release-scope --scope <id> (as the migration login) once no instance live at its removal still runs
```

The sentence is the operator's, on the start's stderr; no caller sees it, as the start serves
nothing. A platform re-read adding a platform of the identifier is refused (`the added scope
identifiers could not be recorded`), its stderr naming the platform entry and its `scope` or
`scopes` member, never the identifier, and draws no refusal journal key into the store. A
descriptor capture naming it is refused with the start's sentence: let a capture end before a
release. A restart, a retention run, `gateway seal-open`, `gateway store rotate-key` and
`gateway store rotate` release nothing; a rotation carries each mark with its time to the new
database, and no holder of it.

An identifier removed by v0.58.0 or earlier has no record and no mark: those versions deleted the
record. A start or re-read whose configuration names it records it anew and begins the scope with
no session, label, action key or abandonment of it, as before. Such an identifier has a
`remove-scope` entry in the operator journal and no mark: `gateway store release-scope` of it says
it is not marked. Check the key of an action the removal retired or abandoned, through the write
source itself, before naming the identifier again.

An export by a marked scope identifier writes what the store holds of it (its removal records),
and its stderr adds *the scope identifier is marked removed since <time> and is not released*;
the manifest is unchanged, and `--sealed-only` leaves nothing open. `gateway export --check`
reads an export as before, and `gateway store retain --scope` of a marked identifier reads no row
of it.

### Removing a scope beside serving instances

The removal runs while instances serve the database
([ADR-0095](adr/0095-store-remove-scope-runs-beside-live-instances-and-a-removed-identifier-waits-for-an-explicit-release.md)
§3). The operator's order:

1. Take the scope's platforms out of every instance's configuration and re-read it, or leave
   them: an instance that serves the scope stops serving it once it meets the removal.
2. Let descriptor captures of the scope end.
3. Run `gateway store remove-scope`. It prints the instances live at its commit, its holders.
4. Before naming the identifier again, stop or restart each holder, then run `gateway store
   release-scope` ("Releasing a removed scope identifier").

What callers meet:

- **Before the removal asks for the scope's key.** Calls are answered as before.
- **From its request of the key** (its second step) **to its commit.** A transaction of the scope
  already running -- a call, a seal, an export, a platform re-read adding the scope, or any login
  holding the key -- ends first: the removal waits for it, for as long as `--timeout`, and a run
  that times out removes nothing. The scope is out of service for all that wait as well as for the
  removal itself, since the database answers a call's try of the key with a refusal while the
  removal's request waits. Every call of the scope, a
  new session's included, is answered 503 with `Retry-After` and *the scope is being removed from
  the store; nothing was written*, at once, before its source runs where the call is refused at
  its admission; a seal of a session of the scope is answered the same, and the session stays
  open. A call whose source ran before the hold has its receipt refused the same way, and is
  answered that the scope was removed while the call ran once the removal commits.
- **After the commit.** The first call of the scope an instance makes is answered *the scope
  identifier was removed from the store while the call ran*; the instance then drops the scope's
  sessions and tears down its limiter, its share of the shared rate, its refusal journal (entries
  not yet written are dropped, none written after) and the tokens of its sources. Later calls are
  answered as for a scope the instance does not serve. Nothing of the scope is written after the
  instance learns of the removal. The removal takes the scope's refusal key with its journal even
  where the journal holds no entry; a refusal of the scope handed to the journal after the commit
  writes nothing, and its write tells the instance of the removal as a call does.
- **Other scopes** see nothing: their calls take none of the removal's locks but the log's, which
  a seal takes, and the start lease's, which a start takes. The removal takes the start lease's
  lock first and the log's last, at its eighth step, and holds both to its commit; from its
  seventh step no one lock wait lasts longer than 2 seconds. Past that it gives up, exit 1: *the
  start lease's lock* (or *the log's lock*, or *a row another transaction writes*) *was held by
  another transaction for 2s, and other scopes' writers would wait behind this removal; run it
  again; nothing was removed*. So a seal or a start of another scope waits for the removal only
  through its last statements: the registry read again, the operator journal's entry inserted, the
  holders, the scope's row and its identifier. The entry is signed before either lock is taken, so
  a signer that is a key service makes its call (up to its 5-second deadline) with neither held.
  The 2-second bound is per wait, not a total: holding the start lease's lock the removal can wait
  for the log's, and holding both for the operator journal's next row (a seal's or a re-read's
  entry inserted at the same ordinal, which then runs the removal again); the scope's own rows are
  held since its second step, and no other writer locks the rest. So a start waits behind a
  removal for at most about 4 seconds of such waits, and a seal for at most about 2, beside the
  statements' own time, which grows with the registry, read again, not with the scope's records,
  written before; and the run as a whole stops at `--timeout`. Measured in the tests, with the
  seed's in-process signer on a small store, the removal held the log's lock about 6 milliseconds,
  and a call of another scope beside a removal under load took no longer than the same call alone,
  within a few tens of milliseconds.

The order of the removal's transaction, and what a failure at each step leaves (every step is in
the one transaction; a failure or a dropped connection at any of them rolls back the whole, the
server releasing its locks, and nothing is removed; a run after it starts again from the first
step):

| Step | What it takes or does | A change met here |
|---|---|---|
| 1 | the migration's lock, the schema, the registry's first read, the operator journal | — |
| 2 | the scope's advisory key, exclusive (waited for); the scope's row of `gateway.scope_rows` `FOR UPDATE`; the identifier's state, read after both | recorded after the row was read: the run goes again |
| 3 | the scope's sessions' rows, `FOR UPDATE`, in name order | — |
| 4 | the counts and the action journal | the scope's row recorded meanwhile: the run goes again |
| 5 | the rows deleted, each held to its count | — |
| 6 | the refusal journal, under its lock | — |
| 7 | the records; the operator journal's entry signed; from here each lock wait is at most 2 seconds | — |
| 8 | the start lease's lock, then the log's, both to the commit; the registry read again; the operator journal's end read again and the entry inserted | a line naming one of the scope's sessions, or the journal's end moved: the run goes again |
| 9 | the live instances recorded as holders | — |
| 10 | the scope's row deleted; the identifier marked | — |
| 11 | the commit | — |

A run that goes again three times ends with *the registry or the operator journal changed in each
of three runs; nothing was removed; run it again*, exit 1. A deadlock the database finds runs it
again too; none is possible between the gateway's own writers (below).

Lock order, beside each other writer:

| Beside | The other takes | Who waits | Deadlock |
|---|---|---|---|
| a write of the scope | the scope's key shared, by a try; the scope's row by its key | the removal, at step 2, for a write already running; a later write is refused at once | none: the write never waits on the key |
| a write of another scope | that scope's key and row | nobody | none |
| a seal or hand-over of the scope | the log's lock, then the scope's key by a try | a seal before step 2 is waited for; after it the try is refused | none |
| a seal or hand-over of another scope | the log's lock | the seal, from step 8 to the commit | none: the removal takes the log's lock last |
| a start | the start lease's lock in its own transaction, then the record of its scopes | the start, from step 8 to the commit; its record of the scope, at step 10 (then refused by name) | none: the start's lease transaction waits on no lock of the removal |
| a platform re-read adding the scope | the scope's key shared across its two reads of the state | the removal, at step 2; or the re-read is refused before its entry | none |
| retain, rotate, release-scope, abandon-action-key | the migration's lock, tried | refused at once, nothing changed: release-scope and abandon-action-key exit 3, rotate exit 1; retain exit 1 at its own checks where they stop it first | none |
| migrate, rotate-key, a second removal | the migration's lock, waited for | the other command, to the commit | none |
| seal-open | reads every scope's sessions | refused while any scope's key is held, nothing sealed | none |
| an export of the scope | the scope's key by a try | refused at once, exit 1 | none |

`--timeout` is the longest the scope is out of service for a run that cannot go in: a few seconds
more than the scope's longest write (a call's store write, a seal) is enough, 10 to 30 in most
stores. Run an export of the scope before the removal, not beside it. A run that times out removes
nothing; run it again.

Any login that can connect to the database, the run-time login among them, can hold any advisory
key (the database checks no privilege for them) or leave a transaction of the scope open: the
removal waits for it no longer than `--timeout`, and ends with nothing removed. Holding the start
lease's lock or the log's, it makes the removal give up after 2 seconds. Where a run keeps ending
so, find the holder and end it, then run again:

```sql
SELECT l.pid, a.usename, a.application_name, a.state, a.xact_start
FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_stat_activity a USING (pid)
WHERE l.locktype = 'advisory' OR a.state = 'idle in transaction';
SELECT pg_catalog.pg_terminate_backend(<pid>);  -- as a login granted pg_signal_backend
```

A holder that is not one of the gateway's instances means the login's secret is held by someone it
should not be: rotate the run-time login's password, then restart the instances with the new one.
It cannot make the removal remove another scope's rows or keep one of the scope's rows past the
commit. An instance whose start lease expired while its process was frozen is not a holder: its
writes fail at the lease's fence, and it stops within its keep window.

### Releasing a removed scope identifier

```sh
gateway store release-scope --connection-env GATEWAY_MIGRATE_URL \
  --owner gateway_owner --runtime gateway_runtime --config engine.json \
  --scope tenant-a --by operator-1
```

The command deletes a marked identifier's record, so the next start or re-read that names it
records it anew, with no session, label, action key or abandonment of the scope removed
([ADR-0095](adr/0095-store-remove-scope-runs-beside-live-instances-and-a-removed-identifier-waits-for-an-explicit-release.md)
§8, §9). It runs as the migration login acting as the owner role, under the migration's lock,
tried: exit 3 while another owner command holds it. A schema not at the binary's version and a
rotated database are refused. It is refused, writing nothing (exit 1):

- where the identifier is not marked: *the scope identifier <id> is not marked removed in this
  store; nothing was released*, a second release among them;
- while an instance whose row of the start lease was live at the removal still runs, each named:
  *gateway instance <holder>, live when the scope identifier was removed, still runs; stop it
  first: it may hold the scope's old sessions in memory; nothing was released*. A holder that
  stopped, or whose row ran out after a crash, refuses nothing;
- as `gateway store remove-scope` refuses an operator journal it cannot extend;
- where another transaction holds the start lease's lock for 2 seconds: *the start lease's lock
  was held by another transaction for 2s, and starts and re-reads would wait behind this release;
  run it again; nothing was released*. It signs its entry before it takes that lock, so a signer
  that is a key service is called with no start or re-read waiting behind it.

It deletes the identifier's rows of `gateway.scope_removal_holders`, then the mark, and inserts the
operator journal's `release-scope` entry (`by`, `scope`; SPEC.md §3f) in the same transaction,
signed by the key in force; the row is the authority and the entry its trail. It prints the entry
as its line, and says: *the scope identifier <id> is released; the next start or re-read that
names it begins it with no session, label, action key or abandonment. An action key the removal
named as retired or abandoned may be sent again by its caller: check its target, through the
write source itself, first*. A verifier of v0.58.0 or earlier finds the entry
`journal-entry-forged` and fails the store.

Let a descriptor capture of the scope end before a release: a capture holds no row of the start
lease, so the release does not see one that recorded the scope before the removal and writes on,
and after the release and a later start's record it would write into the scope begun anew. An
instance that found the scope removed, by a write of it refused, keeps refusing every write of it,
and every re-read or capture naming it, until it restarts: the release does not reach its memory.
Restart such an instance to serve the scope again.

On the filesystem kind nothing is marked: a start there begins a removed scope anew, and `gateway
store release-scope --config` of a configuration of that kind is refused, saying so (#852).

## Rotating the store

```text
gateway store rotate --config <engine.json> (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> [--timeout <seconds>]
```

A rotation lets the store go by starting another
([ADR-0048](adr/0048-retention-by-acknowledgment-and-store-rotation.md), decision 3; SPEC.md §3d).
On this kind the new store is **a new database**, which the operator makes as in "Before the first
start", for the same roles. It is never a new instance on the same database: every instance on one
database shares one registry chain ("Several instances on one database"). `--config` names the old
store, the seed and the authority, as `gateway seal-open --config` takes them. The connection flags
name the migration login on the new database, as `gateway store migrate` takes them, never printed.
`--timeout` bounds each of the command's two transactions there (default 300 seconds).

- **The old database.** The command reaches it by the configuration's run-time login alone. It
  takes the start lease first, in the one-instance mode whatever `storage.instances` says, and
  holds it to its end. It seals every session left open, as `gateway seal-open --all` does
  ("Sealing the sessions an instance left open"), each seal fenced on the lease. Nothing else is
  written there.
- **The new database.** Before anything is sealed, the migrations are run there in a transaction
  that is rolled back at its end, and the database is held to hold no store. Once the seals are
  appended, the migrations run again. In the same transaction, under the migration's lock, the
  command checks the database again, reads the old registry again under the lease, and makes the
  registry holding the store continuation alone, with the key history it names in
  `gateway.key_history`. The migration, the registry and the history commit together or not at
  all.
- **The key history.** SPEC.md §3e's history of the old database, as its instances answer
  `GET /publickey/history`: its registry's, with what was carried into it in its turn, so a second
  rotation carries the whole history on. The continuation names its bytes by `keyHistoryDigest`.
  It is the one row of `gateway.key_history` (schema version 8), which the owner writes and the
  run-time role reads alone, and every instance on the new database answers it with the walk of
  the registry they share. A row missing or changed by the owner is answered `500`, never as a
  shorter history. The row holds a history of either version (SPEC.md §3e; ADR-0055) with no
  schema change: a row of version `"2"` is answered as version `"2"` by every instance, whatever
  its configuration says, and the rotation writes version `"2"` where its `--config` holds
  `keyHistoryVersion: "2"` or the old row is of version `"2"`. `gateway export --config` does not write it beside the exported registry.
- **The action journal.** Every take of a single-use record (`gateway.record_takes`) and every
  scope's first scopes -- each key's first-scope record (`gateway.action_key_index`) and each
  delegated subject's (an entry of `gateway.action_entries` that records no reservation) -- are
  carried (ADR-0086, decision 8). They are read from the old database under the lease and the
  migration's lock, each scope in its own transaction, and written in the transaction that makes
  the registry, each under its own scope, with the identifier of each scope holding one in
  `gateway.scope_identifiers`. Every action row the new database then holds is held to them, byte
  for byte: a row of other bytes, one more or one missing refuses the rotation, nothing committed.
  A record taken in the old database is refused as taken in the new one, and a key's first scope
  refuses another there as it did. The command says on stderr how many it carried (*store rotate:
  the new database holds the old one's N take(s) of single-use records and M first scope(s) of
  action keys and delegated subjects, of J journal(s); no key's entry, attempt or answer is
  carried*). A key's entry, its dispatch claims and its records stay in the old database
  (ADR-0086, decision 8). A retry of a key in the new database cites receipts of the old one,
  which the new one does not hold, and is refused at its citations before its key is read, nothing
  sent; a request under the key citing receipts of the new database is a first reservation there.
  So a key still unsettled could never be read back after the rotation, and the rotation is
  refused while one is (below).
- **The grants.** The run-time role holds on the new database what `grants.sql` gives it on every
  migration, and nothing more (a test compares them with the old database's).
- **The line.** SPEC.md §3d's `store-continuation`, signed by the seed's key, naming the old
  registry's line count and the SHA-256 of its bytes, whole, as the registry stands after the seals.
  The command prints each seal appended, then that line.
- **Verifying the pair.** Export each database with `gateway export --config` and verify the new
  export with `gateway verify --previous <old export>/registry`. The old export is to be taken
  after the rotation, before any instance serves the old database again. An instance started there
  later appends to its registry, and the link to that registry no longer holds (a test).

It is refused, with exit status 1, by name:

- while any instance's start lease on the old database is live (`start-lease-held: …; stop the
  gateway, then rotate`). Nothing is sealed, and the new database is not migrated.
- while another command holds the migration's lock on the old database (*the migration's lock on
  the database is held: gateway store migrate, retain, remove-scope or rotate-key is running
  there; wait for it to end, then rotate*; `gateway store record-references` takes it too).
  `gateway store retain` runs beside the instances and
  holds no lease, so the rotation takes that lock, at session level on a connection of its own,
  before it reads the old registry and journal, and holds it until its mark is committed on that
  connection: a removal then commits before the rotation reads, and the continuation and the
  `store-continued` entry name it, or, started while the rotation holds the lock, exits 3 at
  once with nothing done, and a run after the mark is refused as rotated. Nothing is
  sealed, and the new database is not migrated.
- when the new database cannot be migrated, or holds a store: a registry (`it holds a registry`),
  a key history carried, a row of the start lease, a secret, or a row of no scope, the scope identifiers recorded and
  the action rows among them (`it holds rows of a store`). The old database itself, or a database a rotation already
  made, is refused so. Nothing is changed. The check reads the scoped tables as rows of no scope
  only, and every store a gateway made holds a registry and rows of the start lease, which are of no
  scope: only a database built by hand, holding scoped rows alone, gets past it.
- while an action key of the old database is unsettled: dispatched without an answer, as an
  instance that ended mid-dispatch leaves it, or answered uncertain with no read-back in the store
  that resolves it, in the journal of no scope or of any scope identifier recorded, read by the
  rule `gateway store remove-scope` holds a scope to. Each key is named on its own line, with its
  journal (*store rotate: action key K is pending in the action journal of scope identifier S:
  it was dispatched without an answer, or its dispatch record does not read; settle it before
  the store is rotated*), and a last line says why and what to do. The check is made under the
  lease and the migration's lock, before anything is sealed, so no instance can leave a key
  unsettled after it. Nothing is sealed or written, and the new database is not migrated. Start
  an instance on the old database, retry each key named there, under the same key and content,
  so that it is read back, stop every instance again, and rotate. A rerun of a rotation cut off
  before its mark is refused alike. A key whose action's session was removed under a removal
  record, its rows gone, is retired by the rule `gateway store remove-scope` retires one by
  ("Removing one scope identifier's rows"), and refuses nothing: it is named on its own line
  first (*store rotate: action key K in the action journal of scope identifier S can no longer be
  read back: ...; before the new database serves, check the key's target, ...*). The new
  database holds no entry of the key, so a request under it citing receipts the new store holds
  may send the write a second time: **before the new database serves, check the target of each
  key so named, through the write source itself, for whether its write took effect.**
- when a session left open cannot be sealed, or the old registry is not there. The new database
  is not migrated.
- when the old registry changed after it was read under the lease, when the lease is lost or is
  held for no more than a write's margin by the time the new database's transaction is to commit,
  or when that transaction fails. The seals appended stay in the old registry, and a run again into
  an empty database rotates the store. When the COMMIT itself does not answer, the command says the
  store *may have rotated; rerun to check*: a run again into a new database that holds more than
  a registry is refused (`it holds a registry`), into one that holds the continuation of the old
  registry alone writes the mark below and nothing else, and into an empty one rotates the store.
  The run into one holding the continuation alone holds its key history first: a row there that
  is not the bytes the continuation names is refused, and nothing is changed or marked; a row
  missing is written, in a transaction of the migration login, only where the history made is the
  one named. It carries the action rows again in that transaction: a row missing is written, and
  a row there that is not the old database's carried one, or one the old database does not hold,
  refuses the run, nothing changed or marked (*the new database: it holds action rows that are
  not the old database's carried ones: gateway.record_takes of none; nothing was changed in it,
  and the old one is not marked rotated*). A row of a scope the new database records no
  identifier of refuses it too, read across every scope as the owner. Such a refusal holds for
  every rerun where the old database changed after the run was cut off: a scope identifier
  removed there (`gateway store remove-scope`) leaves the new database holding first scopes the
  old one no longer carries. The way out is to drop the new database, make it again empty with the
  same roles, and rotate again into it; the old database is not marked, and still serves.

The mark (SPEC.md §3d) is the one row of `gateway.rotated` (schema version 7): the hexadecimal
SHA-256 of the continuation line and the time it was written. The command writes it last, as the
run-time login, under the start lease and fenced as every write is, once the new database's
transaction is committed; a mark that fails to write is said so, and a run again writes it.
Until it is written the old database is not marked, so keep every instance stopped until the run
again has marked it. The mark fails to write when the lease is lost first. If an instance starts on
the old database before the run again, its registry grows past the one the continuation names. The
run again is then refused (`it holds a registry`), and the new database must be dropped by the
operator and made again empty before a rotation into it.

**A rotation cut off before its mark.** A run stopped after the new database's transaction
committed and before the mark leaves the old database unmarked: it still serves, and any command
may write there. Rerun the rotation, into the same database, before anything else writes to the
old one, and pause scheduled `gateway store retain` runs for the length of a rotation: a retain
started while a rotation runs exits 3 at once, but nothing holds the lock between a run cut off
and its rerun.
Where something wrote there in between, the rerun is refused, nothing is changed in the new
database and the old one is left unmarked, and every rerun into that database is refused alike:

- an instance's seal grows the old registry past the one the continuation names (*the new
  database: it holds a registry; its continuation names another registry; rotate into another
  database, one that holds no registry; ...*);
- a removal, a seal or a platform re-read appends an entry to the old operator journal past the
  one the new database's `store-continued` entry names (*the old database's operator journal
  changed after this rotation was cut off before its mark: ...*). A `store-continued` entry that
  is wrong otherwise is refused as before, *its operator journal is not the store-continued entry
  of this rotation*.

To recover, rotate into another database that holds no registry, or drop the new one and make it
again empty: the continuation and the `store-continued` entry then name the registry and the
journal as they are, the removal's entry among them. Where the store is not journaled, a removal in
between leaves no journal entry, and the rerun writes the mark; its removal records stay in the old
database, and nothing in the new store names them. Nothing in a new store names an old store's
removal records where neither is journaled, whether the rotation was cut off or not.

A start on the old database reads the row before the start lease's rows and is refused by name,
*the store was rotated away from (store-rotated:...)*; so is every command that takes the lease,
`seal-open` and a second `store rotate` among them. `gateway store remove-scope`, which holds the
lease's rows without taking a row, is refused by the same sentence, since a removal appended to
the old registry would break the link the new store names. `grants.sql`
gives the run-time role SELECT and INSERT on the table and nothing else, and the key admits one
row: a run-time login can only mark its own store rotated, which it could already cause by
holding the lease. Removing the mark is the owner's alone. A database at an older schema version
is refused by this release's open until it is migrated (`apply the store's migrations`).

A rotation shuts the old store for good, so what it holds for a receipt sink is delivered first.
With a `receiptSink` in the configuration, the receipts of each session left open are delivered
before it is sealed, as `seal-open --config` delivers them; with `receiptSink.seals`, each seal
held for the sink, pending forwarding, is delivered first too, and each seal the rotation appends
after it. A session the sink does not acknowledge, or a seal it does not, refuses the rotation:
*a session left open was not sealed, or its seal is held for the receipt sink, so the store is
not rotated*. A seal held whose marker the rotation would not deliver, the configuration's sink
taking no seals, refuses it before anything is sealed: *a seal is held for the receipt sink,
pending forwarding, of session ...; deliver it first with gateway seal-open --config, or by the
gateway's start, then rotate*, and nothing is sealed. Neither refusal migrates the new database or
marks the old one.

Exit 2 on a usage error: `--new-store` and `--new-registry` are the filesystem kind's, and the
migration login's flags are refused beside a configuration of that kind, as `--no-sink` is. Dropping the old database
once it is past retention is the operator's, with PostgreSQL's own tools. Its rows stay in the
write-ahead log, base backups and replicas under the operator's own retention.

## Rotating the signing key

```text
gateway store rotate-key --config <engine.json> (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> [--from-key-version <name> --from-public-key <hex> [--from-key-algorithm ES256]] [--timeout <seconds>]
```

On this kind the gateway's signing key is rotated with every instance stopped
([ADR-0050](adr/0050-an-external-signer-in-a-key-service.md), decision 3(a); SPEC.md §3b). SIGHUP
rotation is refused here, and `gateway rotate-key` needs a file registry. The command moves a store
from the seed to a key service's key version, or from one key version to the next:

1. Stop every instance.
2. Seal every session left open, under the key in force: `gateway seal-open --config <the
   configuration naming it> --all` ("Sealing the sessions an instance left open"). A session that
   holds a receipt is never continued by a later instance, and its seal under the key rotated from
   bounds what that key signed in it.
3. Write the next key version into `signingKeyVersion` and its public key into `signingPublicKey`
   (engine version 36).
4. Run the command with that configuration.
5. Start every instance under it.

- **The keys.** The next key is the configuration's `signingKeyVersion`, held to
  `signingPublicKey` and read as at the start. The key rotated from is named apart, since the
  configuration now names the next one. With neither `--from-key-version` nor `--from-public-key`
  it is the seed's key, from the configuration's `seed`. With both it is that key version, held to
  that public key. The pair is given together or not at all, as `signingKeyVersion` and
  `signingPublicKey` are. A configuration naming no `signingKeyVersion` is refused: a rotation on
  this kind is to a key service.
- **Across algorithms** (engine version 40, ADR-0053). The next key's algorithm is the
  configuration's `signingKeyAlgorithm`. A key rotated from that is a P-256 key version is named
  with `--from-key-algorithm ES256` beside `--from-key-version`, and its `--from-public-key` is then
  the 66-character compressed point; without the option the key rotated from is Ed25519. Ed25519 to
  P-256, P-256 to P-256 and P-256 back to Ed25519 are each one rotation: the `key-rotation` names
  the next key's algorithm in `nextAlg`, the `key-continuation` the previous key's in `previousAlg`,
  and each statement a P-256 key signs carries `alg`. A move from the HSM key back to an Ed25519 key
  is allowed, so that a rollback of the key is never blocked, and is named on one line of the
  standard error; the key history records it as any rotation. It rolls back the key, to an Ed25519
  key version of the key service, not to the seed, and it needs v0.38.0: it does not roll back the
  binary. Once the registry holds a rotation into P-256, a v0.37.0 gateway refuses the store
  (`rotation-break`) and never starts on it again, even after this rotation back (docs/releases/v0.38.0.md,
  "Rollback").
- **How it runs.** The connection is the migration login's. The command acts as the owner, in one
  transaction that holds the migration's lock and every row of the start lease, as `gateway store
  remove-scope` does. In that transaction it reads the registry under the log's append lock, as every
  append reads it, and walks it. It appends SPEC.md §3b's `key-rotation`, signed by the key rotated
  from and naming the next key, and the `key-continuation`, signed by the next key and naming the
  previous one. Each signature is verified before anything is written. It then reads the registry
  back and walks it to the next key, and only then commits. It prints the two statements, and
  names the rotation on the standard error.
- **After it.** Every instance starts under the next key and is admitted beside the others: the
  rows of the start lease are compared only while they are live. `GET /publickey/history` lists
  every key the walk reaches. The store's earlier receipts and seals verify under the key they
  name, from the seed's key, as `gateway verify` follows the rotation. A start under the key
  rotated from is refused by the registry's walk. No action row carries a signature or is
  encrypted, and none is changed: an action key answered before the rotation is answered after it
  as before, and one whose instance ended before its answer is read back under the next key.
- **A COMMIT that did not answer.** The record commits whole or not at all, so no part of it is
  left in the registry. The command says *the key may have rotated: rerun to check*. Run it again
  with the same keys. Where the record is whole, the walk ending at the next key by a rotation from
  the key rotated from, it says *the registry's walk already ends at this rotation, ... which may be an earlier run's: nothing
  was changed* (exit 0). Where nothing
  was kept, it rotates.

It is refused, with exit status 1 and nothing changed:

- while an instance serves, by the start lease's sentence: *stop the gateway, then rotate-key*;
- on a database rotated away from, by the store rotation's sentence;
- when the next key is the key in force: *the next key, key id ..., is the key in force already*;
- when the walk ends at another key than the key rotated from, or the registry or a session's first
  receipt is under a key the walk did not reach;
- while a session that holds a receipt is open: *session ... holds a receipt and is not sealed*;
- when a signature does not verify, or the record would not walk to the next key: a rotation back
  to a key the registry rotated from is refused so.
- when this host's clock stamps the rotation before the key history's last rotation, the
  registry's or the one a store rotation carried in: *the rotation's rotatedAt ... is before the key
  history's last rotation ...; correct this host's clock and run again*. The registry is
  append-only, so such a record would leave `/publickey/history` refusing the history for good
  (SPEC.md §3e). A rotation in the same second as the last one is taken.

Exit 2 on a usage error. A configuration of the filesystem kind is one: its key is rotated by
`gateway rotate-key` (the seed) or by SIGHUP (a key service). A coordinated rotation while
instances serve is #537.

## Retention by acknowledgment

`gateway store retain (--connection-file <path> | --connection-env <NAME>) --owner <role>
--runtime <role> --config <engine.json> --acknowledgments <file> [--permits <file>] [--scope <identifier>] --by
<label> [--limit <sessions>] [--timeout <seconds>] [--dry-run]` is `gateway retain` on this kind (docs/design/engine-config.md,
"Retention by acknowledgment"). The connection is the migration login's; the configuration
gives the `retention` member and the seed. It runs as the migration login acting as the owner,
in one transaction that holds the migration's lock, tried without waiting: held by another
command, the run exits 3 at once ("A scheduled run", below). From schema version 13 it runs beside the
instances serving the database (ADR-0072): it takes neither the start lease's lock nor its rows,
in either `instances` mode, and a start is not kept waiting by it. What an instance's write names
is held by the schema's foreign keys, and retain takes the rows it removes in the order those
writes take them:

- **The sessions first.** It holds the `gateway.series` row of each session it removes, in name
  order, before it reads the receipts that may cite one. A write citing one of them, or appending
  to one, waits from then on, and fails once the removal commits: an action citing a session
  removed while the call ran fails after its source ran, *the cited session ... was removed while
  the call ran*, and its receipt is not written. A write that held the session first commits
  before retain's hold is granted, and retain reads its receipt, and its `gateway.entry_citations`
  rows, and refuses by name, as before.
- **Then the rows.** For each session it deletes the session's label (schema version 9), first,
  then its citation rows; once every removed session's citations are gone, its receipts, its
  holders and its row, so a removed session may cite another removed with it. It removes no
  action row (ADR-0086, decision 8), so every action key of the scope is answered after it as
  before, and it reads them only to hold back a session whose key is not settled (*Sessions held
  back for an action key*, below); a key whose answer cites a receipt it removed is refused on a
  retry, nothing sent. An
  empty series a refused request left holds no receipt and is never sealed, so it is never removed
  here.
- **The payloads last.** Immediately before its journal entry and its commit, in two passes. The
  first, run only where the store does not record its references complete (below), holds nothing,
  and keeps each payload a removed receipt named whose name the bytes of a receipt left in its
  scope spell. The second, in (scope, name) order, holds the row of each
  payload left and removes it only where nothing names it still: no receipt left in its scope by
  `gateway.entries.payload`, no `gateway.capture_pins` row, no document of its scope, and, for a
  capture from before version 13, neither `operationDescriptors` nor `descriptorStatements` of the
  configuration it was given ("Descriptor captures"). A row from before version 13 does not
  change, and every write since that retains a payload names it in `gateway.entries.payload`, so
  the byte scan holds no row while it reads. A receipt write naming a payload a removal took fails
  its key's check, retains the payload again and is written again, twice at most.
- **A run that lost a race** -- a deadlock, the journal's next ordinal taken, *the operator
  journal changed while the call ran*, or *the store changed between the run's choice and its
  transaction* -- rolls back with nothing removed and runs again, three times in all, each run
  reading the journal, then the registry and the removal records, afresh, and signing afresh.

It keeps a `session-removal` record for each session in the same transaction, signed before it
("A scheduled run", *Signing before the lock*). A session is
removed only where the registry it read holds its seal; one sealed after is open to this run, and
refused by name. A session of no scope identifier is refused: it goes only with its whole
database. A database rotated away from is refused by the rotation's sentence, *the store was
rotated away from (store-rotated:...)*, since a removal appended to its registry would break the
link the new store names. A rotation holds the migration's lock on the old database for its
run, so a removal commits before the rotation reads the old database, or exits 3 while the
rotation runs and is refused as rotated after it ("Rotating the store"). The run-time role's
privileges do not change.

**What a run reads** (ADR-0094). Each of its two phases reads the mark of schema version 19,
`gateway.references_recorded`:

- **Where the store records its references complete** (`read=bounded` in the summary), it reads,
  for the sessions it would remove, the `gateway.entry_citations` rows that cite them, in every
  row scope, by the index on the cited session: that read alone refuses a receipt left that cites
  one, by name, and gives the citations that close the cut among the sessions due. It reads the
  removed sessions' own receipts, for their records and the payload names they hold in
  `gateway.entries.payload`, and skips the payloads' first pass. Phase two reads the citations
  only after it holds the removed sessions' series rows, so a write citing one that committed
  first is read there and refuses the run, and one after fails at its key. It reads the bytes of
  no receipt it does not remove; the registry, the removal records and the journals are still read
  whole. A receipt's bytes that spell another payload of its scope no longer keep it: `gateway
  store record-references` counts such receipts.
- **Where it does not**, a store holding receipts from before schema version 19 that the command
  has not completed on, the run reads as before, the bytes of every receipt of every scope, in
  both phases, and says so on stderr before its summary: *store retain: the store does not record
  its references complete; this run read the receipts of every scope; gateway store
  record-references records them*. The summary carries `read=whole`. That read is what keeps, on
  such a store, a read-back's reference to its action, which no row held before version 19: a
  receipt left that names a removed session in its `reconciliation.action` refuses the run.

**Sessions held back for an action key** (ADR-0097). A key answered uncertain is settled only by a
read-back in the store that resolves it, and a read-back needs the action's receipt: a session
removed while it holds such a key leaves the key unsettleable, its retry refused at its evidence.
So each phase, for each scope identifier that holds a session it would remove, first probes
whether the scope's action journal holds any entry, which ends the check for most scopes, and
otherwise reads the journal as `gateway store remove-scope` reads it, one answer held at a time,
by the scope's indexes (schema version 20). Then, before `--limit` takes its cut:

- **A key answered uncertain** holds back the session its action receipt is in, unless a read-back
  in the store resolves it, judged in the run's transaction as `gateway verify` judges it, where it
  is the action's own session or another session: a read-back that names the action and does not
  resolve it -- another key, contract or scope, or one that does not verify -- settles nothing. The
  read-backs read are, under `read=bounded`, the session's own receipts that carry a
  reconciliation and the receipts whose citation rows cite the session, and under `read=whole`
  those the walk of every receipt finds naming it.
- **An answer that does not read** -- bytes that do not parse, no `receipt`, `action` or
  `delivery` object, a place with no `sessionId` or `callIndex`, or a `sessionId` that is not a
  session's -- names no session it can be held to, so it holds back every session of its scope
  identifier the run would remove. A journal that cannot be read fails the run, exit 1, nothing
  removed.
- **A key dispatched without an answer** is named, and holds nothing back: its retry answers it.
- **The sessions a held session cites**, directly or through another, are held back with it.

A held session leaves the order before the cut, so the oldest held sessions never fill a run, and
`group` names a `--limit` that takes a session; it is named in a note, in the words `gateway store
remove-scope` refuses with, the session in place of what the key is settled before; it is counted
in `unsettled`, and not in `kept`, `due` or `deferred` ("A scheduled run", below); and the next run
takes it once its key is settled. Phase two reads the journal again only after it holds the cut's
series rows: a session of the cut it finds held means the store changed between the phases,
nothing is written, and the run is run again; a session phase one held and phase two finds settled
stays for the next run. A session of no scope identifier is never removed, so the journal of no
scope is never read. The run's read of the journals grows with every key ever answered in each
scope holding a session it would remove ("What one scope's reads grow with"); a deployment with one
scope of very many keys runs that scope apart (`--scope`).

The limit it states (ADR-0097 §2): an answer's insert checks its session with no lock, so an answer
that commits after phase two read the journal can name a session the run then removes. That needs
a request stalled between its action receipt's write and its answer's insert for longer than its
session's seal, acknowledgment and window together; its retry is then refused at its evidence.
`gateway store remove-scope` and `gateway store rotate` name such a key, and a key settled by a
read-back in another session before both sessions went, as retired, and are not held back by it
("Removing one scope identifier's rows").

### Recording the references

`gateway store record-references (--connection-file <path> | --connection-env <NAME>) --owner
<role> --runtime <role> [--config <engine.json>] [--timeout <seconds>]` records, in the rows that
hold them, the references the receipts of a store written before schema version 19 make, then
marks the store as recording its references complete (ADR-0094 §3). It runs as the migration
login acting as the owner, as `gateway store retain` does, and beside the instances serving the
database. `--config` holds the login to the configuration's storage member, as for `store
migrate`. For each receipt it reads it writes:

- a `gateway.entry_citations` row, on conflict nothing, for each session the receipt names in a
  member `sessionId` at any depth, other than its own, that a series of the store holds: the
  cites of an action and the action a read-back reconciles alike, the set retain's read of the
  bytes matches. A name no series holds needs no hold; it is counted on stderr;
- its payload in `gateway.entries.payload`, only where none is recorded, the receipt does not say
  `artifact` `not-retained`, and its scope's `gateway.blobs` holds the name its `resultDigest`
  gives;
- a `gateway.capture_pins` row, on conflict nothing, for each capture its `descriptorProvenance`
  names that its scope's blobs hold.

It reads the row of no scope and then each recorded scope identifier, each under its own row
security, in pages of 256 receipts in `(scope, series, name)` order, the order of the index of
schema version 18. Each page is one transaction, `READ COMMITTED`, in which the migration's lock
is tried, never waited for, and which advances the mark's key to the page's last receipt; the
transaction after the last page sets the mark complete. A page that loses a deadlock is run again.
A run starts from the mark's key, so a run cut off is started again and reads on from the last
page it committed; every change is conditional, so a page run twice changes nothing the second
time. A receipt an instance writes at schema version 19 records its references itself, so one
written after the key passed its place needs nothing from the command. Setting a payload changes
no key column, so it does not conflict with the lock a citation's foreign-key check takes on the
receipt; inserting a citation holds the cited series as a write does; and retain, remove-scope,
rotate-key, a rotation and migrate take the same lock, so none runs between a page's reads and its
commit. The run-time login cannot run it: it holds no
`UPDATE` on `gateway.entries` and nothing on the mark.

A store created at schema version 13 or later that holds receipts runs it once too, since its rows
do not say when they were written: there it sets no payload and records no action's citation,
which every write since 13 recorded, and records the read-backs' citations of their actions. A
store whose receipts are all of no scope never needs it, since retain removes no session of no
scope.

**Exit status and output.** Everything is said on stderr, prefixed `store record-references:`;
stdout stays empty.

| Status | When |
|---|---|
| 0 | the mark completed: *the store records its references complete*; or it was complete already: *the store records its references complete already; nothing was read* |
| 1 | refused or failed, and the store not marked: the schema below version 19 (*gateway store migrate raises it first*); a database rotated away from (*the store was rotated away from*); a receipt that does not read as a receipt object, named by its session and index (*gateway verify names what it is*), its page rolled back. The pages committed before stay, and the next run starts after them |
| 2 | a usage error |
| 3 | another command holds the migration's lock: `gateway store migrate`, `retain`, `remove-scope`, `rotate-key`, a rotation, or another `record-references`. Nothing more is done; the next run starts from the last page committed |

A run that read receipts says how many, in how many pages committed, and how many citations,
payloads and capture pins it recorded. It counts, by scope, the receipts whose bytes spell another
payload of their scope than the one they retain and the captures they pin: such a payload is kept
by retain's read of the bytes, and not by the read of the rows the mark turns on. They are
counted, not refused.

### Clearing the empty sessions

A first call of a session is admitted before its source runs, and in the several-instances mode
the admission makes the session's row of `gateway.series`; a keyed write of `/act` makes it in
either mode. Where the call is then refused -- the source fails, the write is not dispatched --
the row stays, holding no receipt, and no instance removes it. An export by scope and a verdict by
scope pass such a session over and count it (`passedOverUnnamed`).

From schema version 23, a run of `gateway store retain` whose removal committed, or that found
nothing due, then clears each such row
([ADR-0099](adr/0099-store-retain-clears-the-empty-series-rows-a-refused-first-call-leaves.md)):
a row of the run's scope identifier (`--scope`), or of every live one and of no scope, that holds
no receipt, that no seal closes, made longer ago than `retention.window` by the database's clock,
whose instance's row of the start lease is not live, and that nothing names: no take-up of the
session, no citation of it and no label naming it in any scope, no action row of its scope or of
no scope that spells its id, no kept acknowledgment of it and none the run was given, and no line
of the registry, removal record or journal line that spells it. A row made before schema version
23 has no known age and is never cleared. Nothing is signed for a cleared row and the operator
journal takes no entry: the count is the summary line's `cleared` alone.

The run holds the migration's lock for the sweep, tried without waiting. It clears at most 64 rows
a transaction. Each reads what names its rows holding no lock, then holds the registry's append
lock -- which every seal and hand-over waits for -- only while it reads the signed lines appended
since, each by its key, holds its rows, reads them again and removes them, each wait for a lock
there bounded at 100 ms; it skips any row an instance holds at that moment. A transaction that
waits longer, or whose removal a citation committed meanwhile refuses, is rolled back and its
rows kept, and the run says `store retain: the empty series of <n> page(s) were kept: ...`, its
exit unchanged. A row that stays named (a sealed empty session, a labelled one, one an action row
names) is read again by every run. Where the lock is
held by another command when the sweep tries it, the run says `store retain: the empty series were
not cleared: the migration's lock is held; a later run clears them`, its summary says `cleared=0`
and its exit is unchanged. Where a statement fails, the transaction that failed removes nothing,
the run says `store retain: the empty series were not cleared:` and the error, its summary counts
the rows the transactions before it cleared, and it exits 1 -- or 4, where a session was kept for
a person; the next run starts over.

An instance whose first receipt finds its session's row gone -- cleared while the source ran --
makes the row again and writes the receipt into it, so no receipt is refused for a row a sweep
cleared. In the several-instances mode a take-up that meets a row a sweep's transaction holds,
and that the transaction then clears, is answered as a store failure before its source runs; the
call may be sent again. After a sweep, an export by scope and a verdict by scope count fewer sessions passed over
and export the same sessions; `gateway store remove-scope` has fewer rows to remove. The
filesystem kind clears nothing, and its summary says `cleared=0`. A dry run counts the rows this
sweep would clear, and clears none ("A dry run", below).

### A scheduled run

`gateway store retain` is made to be run by a scheduler
([ADR-0048](adr/0048-retention-by-acknowledgment-and-store-rotation.md), amendment of
2026-12-22, §3). The gateway runs nothing on a timer, and the run-time login gains nothing for
it: no grant, policy or migration is added.

**Exit status.** These are `retain`'s own meanings: another command may answer 3 or 4 for
something else (`publishers` answers 3).

| Status | When | For the scheduler |
|---|---|---|
| 0 | the run removed what it chose, or found nothing to remove; also a run `--limit` stopped, and a run that held sessions back for action keys not settled, each within 7 days of its due date | healthy |
| 1 | refused, with nothing removed; or failed, the reason on stderr. A failure before the commit removed nothing; one whose commit answer was lost may have committed, and says so. A second run with the same acknowledgments finishes it: a session recorded as removed whose rows are left is removed with no record signed again, and one not recorded is judged anew | an alert |
| 2 | a usage error | an alert: the job is wrong |
| 3 | another command holds the migration's lock: `gateway store migrate`, another `retain`, `record-references`, `remove-scope`, `rotate-key`, or a rotation. The lock is tried, never waited for; nothing is done | healthy: the next run tries again |
| 4 | committed, and at least one session kept for a person to look at, each named on stderr; or nothing removed because `--limit` is smaller than every citation group (`group` in the summary); or a session held back for an action key more than 7 days past its due date, or for an answer that does not read (`overdue` in the summary) | a warning. The first comes only with `--acknowledgments-kept`: a session whose kept line cannot be used is kept and named, and the run removes the rest; with a file, every fault of the file refuses the whole call (1). The second asks for a run with `--limit` at least `group`, or `--limit 0`. The third asks a person to settle the key the notes name. A job tells the three apart by `operator`, `group` and `overdue`, not by the notes, which are capped |

**Output.** Stdout is the records appended, one canonical line each, as before: keep it. Stderr
names each refusal; each session kept, up to 20 for each reason, then one line counting the rest;
and the SHA-256 of the acknowledgments with the acknowledging keys: of the file, or, with
`--acknowledgments-kept`, of the file's bytes and then the kept lines', in session-id order. A run that exits 0 or 4
says last, on stderr, one line of this fixed form, every field always there and no session
named:

```
store retain: summary removed=<n> receipts=<n> payloads=<n> kept=<n> unacknowledged=<n> window=<n> scope=<n> empty=<n> operator=<n> limit=<n> due=<n> deferred=<n> group=<n> read=<bounded|whole> unsettled=<n> overdue=<n> cleared=<n>
```

`read` is the read the run made ("What a run reads", above): `bounded` where the store records its
references complete, `whole` where it read every receipt.

`unsettled` counts the sessions held back for action keys not settled (*Sessions held back for an
action key*, above): those holding the receipt of such a key, and the sessions past retention
they cite. `overdue` counts those of them that make the run exit 4: held more than 7 days past
their due date, the later of the seal's time and the acknowledgment's plus the window, each named
with that date; and held for an answer that does not read. It is never more than `unsettled`.
From this release the line is the one before it, byte for byte, up to the end of `read=`, with
` unsettled=<n> overdue=<n>` after it: a job that reads `name=value` pairs gains two members, and
one that matches the whole line, or anchors after `read=`, must accept them.

`cleared` counts the empty sessions' rows the run cleared ("Clearing the empty sessions", below).
From schema version 23 the line is the one before it, byte for byte, up to the end of `overdue=`,
with ` cleared=<n>` after it: a job that matches the whole line, or anchors after `overdue=`, must
accept it.

`kept` is the sum of the four reasons after it: named by no acknowledgment, within the window, of
another scope identifier than `--scope` names or, under a kept line, of none (`scope`), and kept for
a person (`operator`: a session whose kept line cannot be used). A session of no scope identifier
goes only with its whole store, so its kept line, which the sink signs for every seal, is no
fault: the session is kept, counted under `scope`, and a scheduled run still exits 0. `due` above 0 is a run `--limit` stopped: so many sessions past retention under an
acknowledgment are left for the next run. `deferred` above 0 counts sessions the limit took and
left again because a session past retention it left cites them (below); `group` above 0 is a run
that removed nothing for that reason, and the least `--limit` that takes a whole group. A run that
exits 1, 2 or 3 says no summary.

**`--limit <sessions>`**, 1000 by default, 1 to 10000, or 0 for no limit: the run as before the
flag, the escape for a one-off run. A run removes at most so many sessions:
first any session recorded as removed already whose rows a run cut off left, by session id; then
the oldest by the later of the seal's time and the acknowledgment's, then by session id. The rest
stay whole, and the next run takes up where this one stopped: runs together remove what one run
without the bound removes. It bounds the rows a run holds and removes, and the records it signs.
**It does not bound what a run reads**, which grows with the store (#762): the registry, the
removal records and the operator journal, each read whole; the sessions of every scope; and, where
the store does not record its references complete (`read=whole`), the receipts of every scope, a
page at a time, for citations of the sessions it removes, and, of the payloads the removed
receipts named, which ones each scope holds, by their names, then one scan of the scope's receipts
for all it holds, none where it holds none, as with a source that keeps no payload. Where it does
(`read=bounded`), the receipts read are the removed sessions' alone, and the citations those of
the sessions it removes, by their rows. A session a run removes must
still not be cited by a receipt the run leaves, so the cut is closed under citation: a session it
takes that a session past retention in the same call cites, where the cut leaves that citer --
directly, or through another so left -- is left too (`deferred`), for the run that takes its
citer, and the two go together, as in one run without the bound. The citations are the ones the
check reads: `gateway.entry_citations`, and, under `read=whole`, the bytes of every entry. A receipt of a session not
past retention in the call (open, unacknowledged, within the window, or outside `--scope`) that
cites a session the cut takes refuses the run by name, as before. Where every session the cut
takes is deferred, the run rolls back, removes nothing and exits 4 with `group`, the least
`--limit` that takes a whole group; give it, or `--limit 0`.

**Signing before the lock** (#809). A run asks for no signature while it holds the migration's
lock or a row: under a key service each is a call over the network. It runs in two phases. The
first tries the lock and lets it go at once -- held, the run exits 3, having read and signed
nothing -- then reads, in one read-only snapshot that holds nothing, all the choice above needs,
and chooses; where it refuses, finds nothing to remove or stops at a `group`, that is the run's
answer, and nothing is signed. With no transaction open, it signs a record for each session it
takes, then the operator journal's entry naming them, at the journal's end it read, each stamped
as it is signed: the bytes a run signed inside its transaction before, given the same stamps. The
second phase is the transaction described above: it takes the lock, reads and chooses again,
holds the sessions' rows, reads the citations under the hold, and writes the signed lines only
where it chose the same sessions, each of the same scope, seal and salt, under the same keys,
after the same removal records and journal end, on the same acknowledgments. Any difference
writes nothing: the run lost a race, *the store changed between the run's choice and its
transaction*, and is run again, three times in all, then exits 1; no session is dropped from
what was signed on its own. A refusal, a `group` or nothing to remove in the second phase writes
nothing, as before. A record signed and not written is no record: it is in no row and on no
output, stderr says how many were not written, and a key service's log may show their
signatures. The one value the entry takes from the first phase that a seal between the phases
moves is the registry's length (`registryFrom`); the first phase's is one a verifier accepts, as
it accepted a run that read the registry statements before its commit. A record's `removedAt`
may precede the commit by the time the signing and the second phase take, within `--timeout`;
nothing compares it with the database's clock. `--timeout` bounds the signing too: a key service
that does not answer ends the run at it, exit 1, nothing written. A run so reads what it reads
twice. `gateway retain` on the filesystem kind is unchanged: it signs under the registry's lock,
which a serving gateway holds, so no instance waits on its signatures.

**The clock and the configuration.** The window is judged by the clock of the host the run is on:
a host a day ahead, with a 1-day window, removes every acknowledged session at once, so keep its
time with the instances'. The run reads the configuration it is given, which should be the
serving instances': their `retention` member and store.

**The job.** Daily, as the migration login, never as the run-time login, beside the instances:

```
# daily at 03:17, as the migration login, never the run-time login
17 3 * * *  gateway store retain --connection-file <migration-login file> \
  --owner gateway_owner --runtime gateway_runtime --config <engine.json> \
  --acknowledgments <acknowledgment file> --by retention-job --limit 1000 --timeout 600 \
  >>"<records log>" 2>>"<retain log>"
```

A container scheduler runs the same command as a job:

```
job: gateway-retain
  schedule:    daily, 03:17
  concurrency: one run at a time; none started while one runs (one that is exits 3)
  restart:     never; the next scheduled run is the retry
  secret:      the migration login's connection file, mounted for this job alone,
               never by the serving instances
  command:     gateway store retain --connection-file <mounted file> --owner gateway_owner
               --runtime gateway_runtime --config <engine.json> --acknowledgments <file>
               --by retention-job --limit 1000 --timeout 600
  stdout:      kept, as the records
  exit status: 0 and 3 healthy; 4 a warning; 1 and 2 an alert
```

**With the sink's signed lines.** Where the sink signs (`receiptSink.retentionAcks`, engine
version 68; docs/design/engine-config.md, "The sink's signed line"), the job needs no file:

```
17 3 * * *  gateway store retain --connection-file <migration-login file> \
  --owner gateway_owner --runtime gateway_runtime --config <engine.json> \
  --acknowledgments-kept --by retention-job --limit 1000 --timeout 600 \
  >>"<records log>" 2>>"<retain log>"
```

The run reads the kept lines in its transaction, before the registry, and checks each again under
the keys `retention.acknowledgedBy` pins when it runs; what the serving instances checked is not
taken on their word. A line that cannot be used (not one line, not verifying, a key no longer
pinned, kept under another session's name, for another seal) keeps its session, named on stderr
as `the acknowledgment kept for session <id> ...; the session is kept`, and the run removes the
rest and exits 4. A kept line goes with its session, in the same transaction, and with `store
remove-scope`. `--acknowledgments <file>` may be given beside it: a session the file names is
taken from the file.

**What the sink must do.** Hold the signing key apart from the gateway's hosts (a key
`retention.acknowledgedBy` lists that the gateway signs with -- its seed's, its key service's, or
one of its signing-key history -- refuses the start under the member, and refuses `store retain
--acknowledgments-kept` whole), list its public
key in `retention.acknowledgedBy`, and answer each seal's delivery that carries
`"retentionAck":"requested"` with a `200` whose body is exactly, in canonical JSON (members
sorted, no whitespace), optionally followed by one line feed, at most 4096 bytes:

```
{"acknowledged":"<the delivery's digest>","retentionAck":{"acknowledgedAt":"2026-11-20T10:00:00Z","finalCount":3,"keyId":"fe812c12f3ab4ce6ac5db69ac352f906","kind":"retention-ack","sealSignature":"<the seal's signature>","sessionId":"<the seal's sessionId>","signature":"<128 lowercase hexadecimal characters>"}}
```

`finalCount`, `sealSignature` and `sessionId` are copied from the seal the delivery carries;
`acknowledgedAt` is when the sink stored it, UTC to the second, no earlier than the seal's
`sealedAt` and no more than 300 seconds past the gateway's clock. `store retain
--acknowledgments-kept` reads a kept line stamped up to 300 seconds past its own clock as not yet
due, its session kept within the window and not counted for a person; one stamped later keeps
its session for a person and exits 4. `signature` is Ed25519 over these
bytes, the prefix and then the canonical JSON of the line without `signature`:

```
judgment-pack-gateway/retention-ack/1:{"acknowledgedAt":"2026-11-20T10:00:00Z","finalCount":3,"keyId":"fe812c12f3ab4ce6ac5db69ac352f906","kind":"retention-ack","sealSignature":"<the seal's signature>","sessionId":"<the seal's sessionId>"}
```

Under a P-256 key, the line carries `"alg":"ES256"` inside what it signs (docs/design/engine-config.md,
"An acknowledgment line"; vectors in `corpus/retention-ack/`). Any other answer holds the seal,
named on the control stream with its reason, and `/seal` answers `503` as for a sink that does not
answer; a sink that never signs leaves every seal held and nothing removed.

**What grows.** Each removed session leaves, for as long as its store is kept: its seal in the
registry, about 390 bytes, and its `session-removal` record, about 590 bytes with a short label and
scope identifier (canonical lines, a 32-character session id, Ed25519): about 1 KB a session,
about 1 GB a million sessions. Beside them, one operator journal entry for each run that removes
something, and one `gateway.scope_identifiers` row for each identifier ever used. Nothing bounds
these short of a store rotation ("Rotating the store"): rotate by size, or yearly. Every run of
`retain` reads them whole; a start reads the registry whole, and the removal records too with
`sealOpenAtStart` ("What a start reads").

### A dry run

**`gateway store retain ... --dry-run`** answers what the same call would do now, and does none of
it ([ADR-0094](adr/0094-store-retain-reads-only-what-it-removes-where-the-store-records-its-references.md),
amendment of 2026-12-27). It runs the run's first phase alone, in one read-only snapshot: the same
choice, the kept lines and their faults, the sessions held back for action keys not settled and
their due dates, the citations and the `--limit` cut, with the same refusals and notes. In that
snapshot it counts the receipts the chosen sessions hold and the payloads that would go with them,
judged as the run judges them, the chosen sessions' own receipts read as gone. Then it counts the
empty sessions' rows the sweep would clear, page by page, each page its own read-only transaction,
a citation made by a chosen session's receipt read as gone.

It writes nothing: no removal record, no operator journal entry, no row deleted, and no kept line
removed, the stale ones among them. It signs nothing and calls no key service: the key in force is
read from `signingPublicKey` beside `signingKeyVersion`, which a dry run requires, or from the
seed; a removal key the registry states is read as stated. Stdout is empty.

**The locks it takes.** Only those every read takes: each statement's shared lock on the tables it
reads, held to the end of its transaction, which no instance's write waits for, and the snapshot.
It neither tries nor takes the migration's lock, so it never exits 3 and never keeps `migrate`,
another `retain` or `remove-scope` from starting; it does not take the registry's append lock, and
it holds no row (no `FOR UPDATE`), so an instance's seal or receipt beside it is answered at once.

**The summary and the exit.** The last line on stderr is the run's summary with ` dryRun=true`
after `cleared`, each count what the run would remove, keep and clear:

```
store retain: summary removed=<n> receipts=<n> payloads=<n> kept=<n> unacknowledged=<n> window=<n> scope=<n> empty=<n> operator=<n> limit=<n> due=<n> deferred=<n> group=<n> read=<bounded|whole> unsettled=<n> overdue=<n> cleared=<n> dryRun=true
```

A run that writes prints no `dryRun` member. A dry run exits 0, 1, 2 or 4 as the run would on the
same store: 1 for a refusal of the acknowledgments or the store, 4 for a session kept for a person,
a `--limit` smaller than every citation group, or a session overdue. These it cannot know, and
answers 0 where the run might not: 3 (another command holding the lock: it tries none); a failure
to sign, of the seed or the key service; the run's second phase finding the store changed since
its first and running again; and a removal key's read-back refused after the commit.

**What it cannot promise.** The store moves between the dry run and the run: an instance seals,
an acknowledgment's window passes, a key is settled, a page of the sweep is written into. The run
reads and chooses again, and its counts are its own; on a store no one wrote to in between, they
are the dry run's.

### A removal key the registry states

`gateway store removal-key` (ADR-0092; engine version 70) states a removal key in the registry, or
withdraws it with `--none`: one line of kind `removal-key` and the operator journal's
`removal-key` entry naming it, both signed by the signing key in force, the line copying the file's
`retention.acknowledgedBy` and `retention.window` (docs/design/engine-config.md, "A removal key
the registry states (ADR-0092; engine version 70)"). It runs as `gateway store retain` runs, as the
migration login acting as the owner role, beside the serving instances, once each time the key,
its acknowledging keys or its window change:

```
gateway store removal-key --connection-file <migration-login file> --owner gateway_owner \
  --runtime gateway_runtime --config <engine.json> --public-key <hex> --by operator-1 --timeout 60
```

It runs in two phases, as a retention run does (#809, "Signing before the lock", above). The first
tries the migration's lock and lets it go at once -- held, the run exits 3, having read and signed
nothing -- then reads, in one read-only snapshot, the operator journal first, the registry, the
removal records and the key admissions, walks the registry to the key in force and judges the
statement; a refusal is the run's answer, and nothing is signed. With no transaction open it signs
the line and then the entry, at the journal's end and the registry's end it read. The second phase
takes the migration's lock in its transaction, reads the journal, then takes the registry's append
lock and reads the registry, the removal records and the admissions, and writes only where each is
byte for byte what the first phase read and the judgment is the same: the line by the log's append
statement at the end it read, the entry at the journal's end. It reads both back as `gateway verify`
reads them before the COMMIT. Any difference -- a seal or an entry an instance wrote between the
phases -- writes nothing: the run is run again, three times in all, then exits 1. A line and entry
signed and not written are none; a key service's log may show their signatures. `--timeout`
bounds the signing too.

**Retention under the removal key.** `gateway store retain` holds the run table of
docs/design/engine-config.md ("Beside a statement: the run table") in each of its phases: a key in
force and a file without `retention.removalKey`, the member and no key in force, a member or a
file naming another key, window or acknowledging list than the statement's, a statement signed by
an earlier signing key, and a statement finding each refuse the run, writing nothing. With the
member, the job runs, as the migration login acting as the owner role, beside the serving
instances:

```
gateway store retain --connection-file <migration-login file> --owner gateway_owner \
  --runtime gateway_runtime --config <job.json> --acknowledgments <file> \
  --permits <permits file> --by retention-job --limit 1000 --timeout 600
```

The permits file is read whole, before the connection, as `gateway retain` reads it. The first
phase reads the statement in force, judges every permit (docs/design/engine-config.md, "The job
under the removal key"), and, with no transaction open, signs the records and the entry with the
removal key, reading them back as `gateway verify` reads them against the store it read. The
second phase, under the migration's lock, reads the statement in force again and judges no
permit, asks the key service nothing and signs nothing: a statement other than the one the first
phase signed within -- withdrawn, replaced or stated again -- refuses the run, exit 1, and what it
signed is discarded, never written and never run again; any other difference is run again, as
before. The job's file opens neither the top-level seed nor `signingKeyVersion`: its key version,
where it names one, is the removal key's own, held to the member's `publicKey`.

The upgrade's order is docs/design/engine-config.md's ("Upgrading, in this order"): the binary of
this release on every host first, on this kind one instance at a time; the removal key and the
job's file; the acknowledging party writing permits; the statement, once, with the operator's
file; then the job's next run with `--permits`. From the statement on, no command of an earlier
release writes the store: an earlier `gateway store retain`, `store remove-scope`, `seal-open` or
rotation beside it is not refused by anything the store holds, and its readers fail the store.

A withdrawal lets `gateway store retain` sign under the signing key again. The run-time login can append a line
of kind `removal-key` that does not load: that is a statement finding, which stops retention and
the statement command, fails `gateway verify`, and stops no start; a store rotation ends it.

## Session labels

From engine configuration version 39 the `session` a request names is a label in its scope's
namespace, mapped to a session id the gateway mints (docs/design/engine-config.md, "Session
labels"; ADR-0051). On this kind a label is a row of `gateway.session_labels` (migration
`0009_session_labels.sql`, schema version 9):

- **The table.** `scope` (as `gateway.series` holds it: `none`, or `scope:` and the identifier),
  `label` (of the session id form) and `series` (the minted id, 32 lowercase hexadecimal
  characters; from schema version 14 also the label itself where the label is of the nonce form,
  below). The primary key is `(scope, label)`, and `series` is unique. No key references
  `gateway.series`: the row is written before the session's first receipt, so it may name a
  series that is not there yet. Row security is the policy of every scoped table: an instance
  reads and writes a namespace's labels through the view of its scope alone, so no statement
  reads another scope's labels.
- **The first use.** The instance inserts the row `ON CONFLICT (scope, label) DO NOTHING` and,
  where another request or another instance recorded the label first, reads the row there in the
  same transaction. Every instance on one database agrees on one id for a label, without the
  start lease or a lock of its own. An acquisition records a label it minted only once it is
  admitted, immediately before its source starts: a call refused before then leaves no label.
- **The grants.** The run-time role holds SELECT and INSERT ("What the run-time login may do"):
  a label is never changed. `gateway store remove-scope` and `gateway store retain`, as the
  migration login acting as the owner, delete the labels of the sessions they remove, first,
  before the receipts, in their one transaction ("Removing one scope identifier's rows",
  "Retention by acknowledgment"). A removed label is free, and its next use mints a new id.
- **The start lease.** Migration 9 adds the column `labels boolean NOT NULL DEFAULT false` to
  `gateway.start_lease`. Each instance records in its row whether its configuration is of version
  39 or later. An instance with labels on is refused beside one with them off, either way round,
  by name (`instance-mismatch`), as one under another key id is ("Several instances on one
  database"). `gateway seal-open --config` records its configuration's, so it is admitted beside
  the instances of its version.
- **The start at version 39** refuses while the database holds a session open that no label
  names, of any scope, naming `gateway seal-open --all`. A session an instance at version 39 left
  open is named by its label, and does not refuse a start.
- **`gateway sessions --config <engine.json> (--scope <identifier> | --no-scope) [--label
  <label>]`** reads one namespace's labels through the run-time login the configuration names,
  with the gateway running or stopped, and writes nothing.
- **What is not carried.** `gateway export` carries no labels, and `gateway store rotate` starts
  the new database with none.

**Upgrading to version 39.** Every instance moves together:

1. Stop every instance.
2. Run `gateway seal-open --config <engine.json> --all`, which seals each session left open.
3. Run `gateway store migrate` with the migration login, naming the run-time role. It applies
   `0009_session_labels.sql` and the grants, and moves the schema to version 9. A binary that ships
   no migration 9 does not serve a database migrated to it.
4. Raise `engineVersion` to `"39"` in every instance's configuration, and start them all.

Going back needs the same: every instance stopped and every session sealed first. An older engine
on schema version 9 passes `gateway.session_labels` over.

**Nonce labels (engine version 58, schema version 14).** From engine version 58 a label of the form
`^agent-[0-9a-f]{64}$` is its own session's id (docs/design/engine-config.md, "A nonce label is
its session's id"). Its row's `series` is the label, which migration 0014's check admits only for
a self-naming label of that form.
- **Before the record.** A nonce label's first use reads whether its value is a session id
  anywhere in the database: `gateway.series` of every scope, `gateway.session_labels` of every
  scope (one view per scope, under row security), the seals of the registry, and
  `gateway.removal_records`. Any of these refuses it with one answer (`session_refused`) that
  names no scope. The registry log and `gateway.removal_records` are read whole once per
  instance, then from where the last read stopped, by offset and by `ordinal`. The last line or
  row read must be found again, or the whole is read again.
- **At the record.** Where another instance records the value in another namespace between that
  read and the record, `UNIQUE (series)` refuses the insert, and the refusal is the same answer,
  not a failure to store the label. Where the insert meets `UNIQUE (series)` because another
  instance recorded the same value in the same namespace, the label's row now names the value,
  and the use continues that session.
- **Instances at 57 and 58 on one database** are refused beside one another from schema version
  17, which compares the engine version ([ADR-0091](adr/0091-postgresql-instances-of-one-database-run-one-engine-version.md)). On a database at schema version 14 to 16
  they were admitted, since the start lease compared `labels` and not this, and agreed: an
  instance at 57 answers a new nonce label with a minted id.
- **Upgrading.** Stop every instance, back the database up, run `gateway store migrate` (schema
  version 14), raise `engineVersion` to `"58"`, and start. A v0.47.0 gateway refuses the migrated
  database.

## What a start reads

A start on this kind checks the store before it serves, in both modes, and it checks it at every
start: no result of an earlier start is recorded and trusted. A recorded "verified" would be a row
of the database the check is about, carried along by a restore, a failover that lost commits, or an
owner's change in place, which are what the check is there to find; the start judges the store as
it is now. Each of its store operations is bounded by `storage.operationSeconds` (1 to 600, 30
without it), as every operation is: an operation past it fails the start.

What the start reads and writes, and what each grows with (#762):

| What | Grows with | Bounded by retention |
|---|---|---|
| The server, the roles, the migrations, the privileges and the catalog ("What the run-time login may do"); again where the start waited for the lease | nothing | -- |
| The key history a rotation carried | nothing (one row) | -- |
| The start lease, taken; where `limits.shared` is set, the live instances counted | the instances that ever held a lease | no (a row each) |
| The registry, read and walked whole by the start's own check of its key: the one whole read of it at a start (#785) | the registry: seals, rotations, hand-overs | **no** |
| The registry past that read, by the first question to the instance's kept reading, which a copy of the start's walk begins ("Whether the registry seals it"): its last line read again and what was appended since; later questions at the start likewise | what other instances appended meanwhile | -- |
| The scope identifiers: one row recorded for each scope a source names; the whole list read by each read over every scope | the identifiers ever used | no (`gateway store remove-scope` alone) |
| The first entry of each series, of no scope and of each scope a source names (the check that no session is under another key) | the sessions held | yes |
| The admissions of no scope, only where a session's first receipt is under a key the registry's walk did not reach | the keys admitted | no |
| Each scope's refusal journal: its key and one row | the scopes | -- |
| From `engineVersion` 39 (labels): the series that hold an entry, in each scope, and every label of every scope | the sessions held, and those labelled | yes |
| With `sealOpenAtStart`: the registry's walk from the kept reading, not a read of its own; of the removal records one row, whether their ordinals run from 0 with no gap and whether one holds a line feed, and every record only where a session left open names a payload its scope no longer holds, the one receipt a record is asked about; every series and its holder; and, for each session left open, its receipts and their payloads' digests | the removed sessions, only where a record is needed; the sessions held; the open sessions and their receipts | **no** for the removal records where they are read; yes for the series; the open sessions are sealed by the start |
| Without it, with seals forwarded: the registry's walk from the kept reading, and the names of every record of no scope (the seals pending forwarding among them); each pending seal's line is taken from the start's own read, and the registry is read whole once more only for one appended after it | the admissions and the acknowledgment lines kept | partly for the names |

The operator journal and the acknowledgment lines kept are not read at a start; `retain` reads
them. No read of the start is of a session's receipts past its first, but `sealOpenAtStart`'s of a
session left open, which it seals.

The two reads over every series ask of each, by an index of `gateway.entries` that starts with the
series or with its scope (the primary key, or from schema version 18 the scope's index), for one
entry: its first, or whether one is there. Each runs in a transaction that turns bitmap scans and
sorts off for itself alone, so each series is one probe of the key that stops at its first row
whether the table was never analysed, was analysed before a scope's sessions grew, or was analysed
since: the planner's choice no longer follows the statistics. `go/start_size_pg_test.go` reads a
start through a relay and the server's own counts of what it read, on a table never analysed: the
statements (89 in its one-instance configuration, 88 in its several-instances one) and the rows sent
back are the same at 10 and at 100 receipts a session, and the server reads two entries a series
whatever the receipts. The same file starts an instance plain, with `sealOpenAtStart`, with seals
forwarded, and with both, on a registry of 40 seals (10,800 bytes) and a session left open: each
start reads the registry whole once and 1,506 to 1,799 bytes past it, where before #785 it read it
whole two or three times (23,733 to 35,453 bytes); the removal records, at 30 and at 300 of them
that no session needs, are one row of 31 bytes with `sealOpenAtStart` and none without it, where the
start read every record.

On one development machine (PostgreSQL 16.15, row security in force, the run-time role's view;
synthetic data: 14,000 sessions holding 644,000 receipts of 1.9 KB, 161,000 pages, then a new
scope of 1,800 sessions; each statement from empty database buffers), the reads over every series
of the released forms read the whole table, 162,000 to 170,000 pages, with or without
`ANALYZE gateway.entries`; one probe a series read about 7,800 pages a statement for the
14,000-session scope and 609 for the new one.

**When a start nears `operationSeconds`.** What grows with the sessions is bounded by retention:
`gateway store retain` ("Retention by acknowledgment") removes the sessions acknowledged, and with
them their series, entries and labels. The registry, the removal records and the scope identifiers
are bounded by no retention; they go with the store, by a rotation ("Rotating the store"): rotate
by size, or yearly. A longer `storage.operationSeconds` is a bridge to either, not a remedy: it
lengthens every operation's bound, a request's among them.

## What one scope's reads grow with

A read of the receipts of one scope reads, from schema version 18, that scope's rows of
`gateway.entries` by the index that starts with the scope (`entries_scope_series_name_idx`), and no
other scope's (#826). Before it, no index of the table started with the scope: each such read was a
scan of the whole table, or a walk of the primary key through every scope's rows, the rows of other
scopes read and dropped by row security, so one scope's export, or its retention, took longer as
other scopes grew. Whether the index is used is the planner's choice, made from the table's
statistics and its size; where the statistics were taken while one scope held most of the table and
another grew since, the planner left to them still scans the whole table for the first. So each read
below turns off, for its own statements alone and not for the rest of its transaction, the plans
that read other scopes' rows (`set_config(..., true)`, then back to the value the transaction had,
read in the statement that turns them off): what it answers is the same, and only the plan that answers it changes. The start's probes do the same
("What a start reads").

| Read | Statements | Read by | Grows with |
|---|---|---|---|
| An export's cut: the series and names of each scope's receipts, in the snapshot's one transaction | one a scope, with sequential scans off | the scope's index, or a bitmap of it where the scope is most of the table | that scope's receipts, for each scope the export reads (an export of the whole store reads every scope's; an export by scope, the scope's and no scope's) |
| An export by scope, of each other scope recorded: whether its rows hold the series of a session the registry seals that the scope's rows and the rows of no scope do not | one a scope, with sequential scans off, until every such session is found; none where there is none | an index of `gateway.series` that starts with the name or the scope, a probe a name | the sessions other scopes hold sealed, one name each, and not their receipts |
| An export's read of the receipts' bytes | one a page: the receipts the cut lists next in one series, up to 256 a page and up to 32 MiB of their bytes (a receipt larger than that is read in a page of its own), a transaction a page (before #826, a transaction a receipt) | one probe of a key a receipt | the receipts exported; the transactions with the series and the receipts / 256, or their bytes / 32 MiB where they are large |
| An export by scope, its attribution and then its write | as the export's read, for each series it attributes, then again for each it writes: a page read for the attribution is never what is written, so a receipt changed since is refused | as above | the receipts of the scope and of no scope, and the scope's receipts again (before ADR-0093, the receipts of every scope) |
| `gateway store retain`, under `read=bounded` (schema version 19, the references recorded), the citations of the sessions it would remove | one a scope, naming every session the run chose, with sequential scans off | the index on the cited session (`entry_citations_cited_idx`) | the receipts that cite those sessions |
| `gateway store retain`, under `read=whole` only, its walk of every receipt of a scope (whether a receipt cites a session it would remove) | one a page of 256, keyed by `(scope, series, name)` after the last row read, with bitmap scans and sorts off | a scan of the scope's index from the page's start, which stops at its end | that scope's receipts |
| `gateway store retain`, its walk of one session's receipts | one a page of 256, with bitmap scans and sorts off | a scan of an index from the session's first row, which stops at the page's end | the session's receipts |
| `gateway store retain`, under `read=whole` only, which payloads a receipt of the scope spells | one a scope, with sequential scans off | the scope's index, or a bitmap of it | that scope's receipts |
| `gateway store retain`, whether the action journal of a scope holding a session it would remove holds an entry (ADR-0097) | one a scope, in each phase | the entries' primary key, a probe | nothing: one row at most |
| `gateway store retain`, the action journal of such a scope where it holds an entry | the first-scope index, the entries, the dispatch claims with sequential scans off, the not-dispatched answers, then each answer alone; in each phase | the keys that start with the scope; for the dispatch claims, the index by scope (schema version 20) | every key ever answered in the scope, one answer, at most 16 MiB, held at a time |
| `gateway store retain`, for a key answered uncertain in a session it would remove, the action's receipt and the read-backs that may resolve it | one probe for the action's receipt; under `read=bounded`, one for the session's receipts that carry a reconciliation, with sequential scans off, and one a citing series for the receipts whose citation rows cite the session, a page of up to 32 MiB at a time; under `read=whole`, the read-backs are those the walk read, and none is read again | a key, or the session's keys | those receipts |
| A request's read of a receipt, of a session's receipts, or whether one is there | one | a key | the session's receipts at most |

`go/store_retain_holds_pg_test.go` reads the server's own counts of the action tables for a run whose
scope's journal holds no entry, the probe alone, and for one whose scope holds one key beside another
scope's 400 dispatch claims, which reads that scope's claims and none of the other's.
`go/entries_scope_index_pg_test.go` reads the server's own counts of what three of these read (the
cut's names, retention's walk with pages of 16, and its read of the payloads spelled), for a scope
of 200 receipts of 1.9 KB in 10 sessions mixed in key order with another scope's: on a table never
analysed and on one analysed while the first scope held it alone, with session ids of no order and
with ids in the order the sessions were made, each reads 200 rows and 50 pages whether the other
scope holds 200 receipts or 2,000. Keyed by `(series, name)`, the walk read 2,000 rows and 698 pages
beside 2,000 receipts, on the table analysed with ordered ids. The export's pages are held by
`go/export_cut_pages_pg_test.go`: the export is the same byte for byte at pages of 1, 2 and 256,
and with a page's bytes bounded below every receipt's size, each receipt then read in a page of its
own; its statements are one a page, and a receipt removed between two pages, or changed between
the attribution and the write, refuses it as before. `go/store_pg_scope_export_own_rows_pg_test.go`
counts, through a relay in front of the server, what an export by scope reads beside another scope
of three receipts and beside it grown by 24 more: the same statements, rows and bytes, its probe
of the other scope's rows one statement, and the same copy. A page is read whole before the export
writes its first receipt, so the byte bound holds what an export keeps in memory for a page to about 32
MiB, or one receipt larger.

Not changed by #826, and left to the planner's choice: `gateway store remove-scope`'s count of a
scope's receipts and its read of the receipts that name a reconciliation, each one statement for the
scope it removes, which the index serves where the planner picks it. From schema version 25 its
count and delete of the scope's citations, and the check of the citations' key when it deletes the
scope's row, have the index of the citations by scope (`entry_citations_scope_idx`) to read by.

**An export's own bound.** `gateway export --timeout <seconds>`, 1 to 3600, bounds each of the
export's store operations on this kind, the cut's one transaction and each page of receipts read
after it, in place of `storage.operationSeconds`, which bounds them without it (#827). A store whose
cut takes longer than a request may is exported under the export's own bound, and the requests of
the instances serving the database keep `operationSeconds`: the bound is the transaction's own
`statement_timeout`, `lock_timeout` and, from PostgreSQL 17, `transaction_timeout`, and the
connection's deadline, set for each of the export's transactions alone. The kind's opening, its
checks of the server, the logins and the schema, stays under `operationSeconds`: those reads grow
with nothing the store holds. A statement that runs past the bound ends the export, saying `the
operation's deadline passed while a statement ran (storage.operationSeconds, or the command's
--timeout)`, or with the server's refusal where its own bound came first. An export that ends so
has made `--out` and may have written files into it with no manifest: remove the directory before
the export is run again. On the filesystem kind
the flag is refused, exit 2: that kind's export reads files and runs no store operation it bounds.
`go/export_timeout_pg_test.go` holds the cut, its table held by another session, past
`operationSeconds` 1 under `--timeout 30`, and refused without it.

## Sizing the pool

`/posture`'s `timings` member (`docs/design/engine-config.md`, "Durations and gauges:
`timings`"), answered to a caller that reaches every source, carries the pool's lines on this
kind alone, since the start:

- `pool.size` is `storage.connections`, and `pool.inUse` the connections handed out now. A pool
  whose `inUse` stays at its `size` under load is the limit.
- `pool.waiting` is how many transactions wait for a connection now, and
  `pool.longestWaitMicros` the longest wait since the start. A wait includes opening a fresh
  connection where none was idle, so a few milliseconds is a connection's opening, not a full pool.
- `pool.transactions.connectionWait` and `pool.transactions.statements` are every transaction's
  wait and time in statements and commit, the gateway's own (the lease's renewal, the start's
  reads) among them.
- `acquisitions.receiptConnectionWait` and `acquisitions.receiptStatements` are those of each
  acquisition's receipt step. The step holds its session's lock throughout and the gateway's lock
  only to read the session's last receipt before and to record the new one after its
  transactions (ADR-0087), so receipt steps of different sessions run at once, up to the pool:
  under load a full pool shows here, not in `acquisitions.serviceLockWait`. The reads before the
  source are not in them: from engine version 68 they are in
  `acquisitions.admissionConnectionWait` and `acquisitions.admissionStatements`.

The histograms say where time goes in aggregate; they cannot show one slow request. To find one,
set `"acquisitionLog": true` (engine version 68; `docs/design/engine-config.md`, "Acquisition
lines on stderr") and read the `acquisition` lines on stderr: each names its route, status,
configured source and scope, and its durations by the same names. A line whose `total` is mostly
`source` is the source's; one whose `admissionConnectionWait` or `receiptConnectionWait` is most
of it waited for the pool, and one whose `admissionStatements` or `receiptStatements` is, for the
database. Past 300 lines a minute the rest are counted in the minute's `acquisition-summary`
line.

What that changed, on one development machine (a local PostgreSQL 16 server on the same host, a
seed signer, no sink, a small subprocess as the source, 25 acquisitions per session; synthetic
numbers, one run each; `BenchmarkReceiptStepAcrossSessions` repeats it):

| Pool | Sessions at once | Calls/s before / after | Lock wait mean before / after (ms) | Receipt step mean before / after (ms) |
|---|---|---|---|---|
| 4 | 4 | 76.8 / 69.0 | 1.2 / 0.09 | 7.2 / 9.5 |
| 4 | 16 | 93.4 / 112.9 | 85.9 / 2.1 | 9.9 / 31.1 |
| 16 | 4 | 62.5 / 69.1 | 2.9 / 0.07 | 9.1 / 9.3 |
| 16 | 16 | 74.7 / 104.3 | 103.8 / 0.75 | 11.4 / 32.0 |

Before, one receipt step ran at a time per instance, about 1 / (receipt step) receipts a second;
after, the steps overlap and each takes longer as they share the pool and the database. The waits
left for the gateway's lock are a new session's admission and a seal, which still hold it across
their own reads and writes.

A transaction that waits past the operation's bound (`storage.operationSeconds`) fails as before;
its wait is counted. A statement still running when the bound passes ends with `the operation's
deadline passed while a statement ran (storage.operationSeconds, or the command's --timeout)`, and
its connection is closed, not handed out again. Nothing here reads the database's clock (below).

### The pool, the limits and a platform in front

An operator who sizes the pool, sets the request limits and puts a platform in front with a
concurrency cap and a route timeout can hold the three to one another:

- **Connections against requests in flight.** A request holds at most one pooled connection at a
  time, and the gateway's own work (the lease's renewal, the start's reads) takes one beside
  them. The requests the limits let be in flight at once are
  `limits.total` where it is set and lower, else `limits.beforeScope` (1024 where `limits` gives
  none) plus every served scope's `inFlight`; a served scope with no `inFlight`, or no `limits`,
  bounds nothing but `total`. From engine version 68, where that ceiling is above
  `storage.connections` (4 by default, at most 64), the start says so in one line, `start: store:
  ...` ([engine-config.md](design/engine-config.md), "A bounded wait for a pooled connection"), and
  refuses nothing: a request that finds no connection free waits for one up to
  `storage.operationSeconds`, under the service's lock where it is a new session's admission.
- **What a request costs.** A new session's admission, up to its source's start, is 10 statements
  for a session id in the several-instances mode (11 in the one-instance mode), 27 for a label
  minted an id and 39 for a label of the nonce form, whatever the number of scopes recorded
  (`go/store_pg_new_session_test.go`, "A new session's admission" above). A call into a session
  this instance holds skips the admission's reads. The receipt step is three transactions. The
  table above, one development machine's, gives what that is in time: about 9 to 32 ms a receipt
  step and 69 to 113 calls a second per instance at 4 and 16 connections. Measure your own with
  `/posture`'s `timings`.
- **A bound on the wait.** From engine version 68 `storage.connectionWaitSeconds`, 1 to one
  less than `operationSeconds`, answers a request whose first store steps find no connection free within it
  `503` `store_unavailable`, `Retry-After: 1`, before its source runs and before anything of it is
  written; the receipt step's waits keep `operationSeconds`. A registry read it bounds that finds
  the instance's reading of the registry in use by other questions waits for it within the same
  seconds, one deadline for the wait for the reading and the wait for a connection, so a request
  queued behind others is refused at its bound, not after theirs. `timings.acquisitions.connectionWaitRefusals`
  counts them. A platform in front that sends a call again on a `503` then meets a short refusal,
  not a request held for `operationSeconds`. A new session's admission reads or claims its series
  under the service's lock, so while it waits for a connection other admissions, seals and
  re-reads wait behind it: with the member, for at most `connectionWaitSeconds` (before, up to
  `operationSeconds`). A call into a session this instance holds does not take that path.
- **Deadlines.** A source runs for 30 seconds unless `--source-timeout` sets another; an HTTP
  binding's `timeoutSeconds` N, 1 to 45, gives its source max(30, N+15) seconds (`go/engine.go`),
  the margin for the adapter's start and its token step. Each store transaction is bounded by
  `operationSeconds` (30 by default), its wait for a connection among it. A call's answer can
  therefore come up to the source's deadline plus a few `operationSeconds` (its admission, the
  receipt step's three transactions) after it was sent, and more under a full pool. Give a
  platform in front a route timeout above that: one shorter cuts calls the gateway still runs,
  receipts and records, and the client sees a failure for a call that was made.
- **In-flight caps against a platform's concurrency cap.** A platform in front that admits P
  requests at once is not overrun where the served scopes' `inFlight` sum to P or less; with
  `default` alone, that is `default.inFlight` times the scopes it applies to, so each scope added
  lowers the share. From engine version 68 `limits.total` caps every request at once, of every
  scope and of none, whatever the number of scopes: set it to at most P, and to what the pool can
  serve, and each scope's own cap only shares that out. Each instance holds its own total, under
  `limits.shared` too, so N instances behind one platform hold N times it. From engine version 68 a re-read changes `inFlight` values in place: add a
  scope with its entry and lower the others in the same re-read (engine-config.md, "In-flight
  values changed at a re-read"). Under `limits.shared` the scopes' values are a stop-all change
  as before; the gateway-wide cap is each instance's own and may change.

**What a re-read accepts, and what needs a restart.** A re-read (SIGHUP, or the watcher of the
file's SHA-256; ADR-0064) applies, each from the engine version named:

- platforms added and removed, with the `limits.scopes` entry, `identity.callerScopes` grants and
  delegation `scopeIds` of a scope they add or remove (53);
- a scope added to or removed from a platform entry that stays (59, ADR-0077);
- a staying platform's live descriptors and binding digest repinned, alone in its re-read (55);
- a retained HTTP binding's `maxOutputBytes`, `timeoutSeconds` and `responseHeaders` (63);
- the caller identity key file beside the configuration (53, ADR-0064's amendment);
- `limits.beforeScope` and `limits.total`, given, changed or taken away, and the `inFlight` of
  `default` and of each `scopes` entry that gives one, raised or lowered, the last two outside
  `limits.shared` (68). The re-read's journal entry names which of them changed, in its
  `inFlightChanged` member (69; engine-config.md, "The re-read's journal entry names the in-flight
  limits it changed").

Everything else refuses the whole re-read, nothing changed, and needs every instance stopped and
started with the new file: the signing key (a rotation while serving is not made on this kind:
`gateway store rotate-key`), `storage` whole (`connections`, `operationSeconds`,
`connectionWaitSeconds` among it), a limit's rate, burst or `perCaller`, `limits.shared`, an
entry or an `inFlight` added to or taken from `limits` but as above, `engineVersion`, `listen`,
and every other member outside `platforms`.

### Several gateways and the store commands on one server

Several gateway instances, of one database or of several, and the store commands run beside them
share the server's connections. Size them against the server's limit together:

- **The connection budget.** An instance holds up to `storage.connections` pooled connections as
  the run-time login, and beside the pool connections of its own: the start lease's, always; the
  shared request rates', with `limits.shared`; the refusal journal writer's and the refusal
  forwarding's reader, where those run. A pooled connection idle for more than 60 seconds is closed
  when the pool next hands one out, not before, so an instance that once used its whole pool may
  keep every connection of it open while it is quiet: count `storage.connections` for each
  instance, not what it uses now. `gateway export` opens a pool of its own, of `storage.connections`,
  as the run-time login, and takes one connection at a time from it. The store commands log in as the
  migration login, one connection each while they run; `gateway store rotate` takes one more on the
  old database, which holds the migration's lock. The server's limit, less the connections it
  reserves, is to cover the instances' pools and their own connections, an export, and each store
  command that may run at once.
- **A limit for each login.** `ALTER ROLE <role> CONNECTION LIMIT <n>` caps one login's connections
  on the server, all its instances together. A cap on the run-time login, below the server's
  limit, leaves the migration login room for `gateway store retain`, `rotate` or `migrate` while
  the instances are busy; a cap on the migration login keeps the commands from taking the
  instances' room. A login past its cap, or a server past its limit, is refused at login: the
  gateway says `the database has no connection to spare (SQLSTATE 53300)`, and the operation that
  opened it fails.
- **A full pool, and a full server.** `storage.connectionWaitSeconds` ("The pool, the limits and a
  platform in front") bounds a request's wait for one of its instance's pooled connections. It does
  not bound a refusal at login: a pool that opens a connection on a server with none to spare is
  refused at once, not queued.
- **Idle bounds.** The gateway asks, at login, that the server end a session left idle inside a
  transaction for 10 seconds (`idle_in_transaction_session_timeout`), so a client that stopped
  between its statements does not hold its connection, or its locks, past that. A connection idle
  outside a transaction is the gateway's to close (60 seconds, above); the server holds it open
  until then.
- **No pooler between the gateway and the server.** A connection pooler is not supported, and the
  gateway is to reach the server directly. `gateway store retain`, the removal key's statement and
  `gateway store rotate` take the migration's advisory lock at session level and hold it across
  several transactions on one connection; a pooler that hands each transaction a server connection
  of its choosing would take the lock on one and release it, or keep it, on another. The gateway
  also sets `client_min_messages` and the idle-in-transaction bound as parameters of its login, so
  that every warning reaches it and a commit answered with one is read as uncertain; a pooler does
  not carry a client's login parameters to the server connections it hands out. Size the server's
  limit and each login's cap instead.

## Time

Receipt and seal times are the gateway's, never the database's. A lease of the store contract
(`store_leases.go`) expires by the gateway's clock. The start lease alone expires by the
database's clock: its statements read `clock_timestamp()`, and no other statement the gateway
sends, or schema file it carries, reads the database's clock (a test).

The start lease assumes the database host's clock does not step backward: keep it synchronized and
slewed, not stepped. A row is never removed, and the seal of a stopped instance's sessions holds
that instance's expired row without changing it. Were the clock to step back past an expired row's
expiry, that instance's renewal and its fence would pass again, if it had only paused: it could
append receipts to a session sealed after the interruption. Nothing is lost silently: a verifier
reports such a session's receipts past its seal, and the paused instance's own seal of it is refused
as already sealed.

## Backup and restore

The database's backup and restore are the operator's, with PostgreSQL's own tools. Restore into a
database made as above, with the same roles; the kind's start holds a restored database to every
condition on this page. A verifier reads a store of this kind through its export, which writes the
layout it reads; the export of a store holds the same bytes as the filesystem kind's for
the same work, of no scope and of scope identifiers alike (a test).

## Not supported

- what "Not available with this kind yet" lists;
- moving a store from one kind to the other;
- more than one live gateway instance on one database in the one-instance mode, the default: the
  start lease refuses a second ("One instance per database"); instances serve one database beside
  one another in the several-instances mode alone ("Several instances on one database");
- passwords outside printable ASCII;
- a connection pooler between the gateway and the server: the store commands' advisory locks are
  held at session level, and the gateway's login parameters would not reach the server ("Several
  gateways and the store commands on one server");
- a server older than PostgreSQL 16, a schema named other than `gateway`, and any connection
  parameter not named above.

## Testing

The kind's tests take a server from the environment:

- `GATEWAY_TEST_POSTGRES_DSN`: the `postgresql://` URL of a login that may make roles and
  databases. Each test makes its own three roles and database, with names and passwords drawn at
  random, and drops them when it ends. Without it the tests skip and say why.
- `GATEWAY_TEST_POSTGRES_REQUIRED`: when set, a test that would skip fails instead. The CI job
  `postgresql` sets it and runs the tests twice, in two legs side by side, each against the pinned
  image in a service container of its own, with synthetic credentials: as a superuser
  (`postgresql · superuser`), failing if any test skipped, and as a login that may make roles and
  databases and nothing more, CREATEROLE and CREATEDB (`postgresql · non-superuser`). Eight cases need a superuser to
  set up -- BYPASSRLS on the run-time login, for the migration and for the start, a setting of
  `gateway.scope` stored on the run-time role, an index of the store's marked not valid, a table's
  key triggers disabled, and rows the store's keys refuse, written past them -- and the second run
  skips those eight, by one
  message, and fails on any other skip (ADR-0031, "Consequences"); `.github/workflows/ci.yml`
  holds the count.

Locally, one throwaway container from the same image, on loopback, kept for every run and removed
with its volumes at the end. Its data directory is a tmpfs, so the image's data volume is never
made on disk; `-v` on the removal removes any anonymous volume all the same:

```sh
docker run --rm -d --name gateway-pg-test -p 127.0.0.1:55432:5432 \
  --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_USER=gateway_test_admin -e POSTGRES_PASSWORD=synthetic-password \
  -e POSTGRES_DB=gateway_test_admin \
  postgres@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea
cd go
GATEWAY_TEST_POSTGRES_DSN='postgresql://gateway_test_admin:synthetic-password@127.0.0.1:55432/gateway_test_admin?sslmode=disable' \
GATEWAY_TEST_POSTGRES_REQUIRED=1 \
  go test -count=1 -run '^(TestStoreKindsConform|TestPostgres.*|TestAPostgres.*|TestThePostgres.*|TestEveryCorpusStoreExportsFromThePostgresKindByteForByte)$' .
docker rm -f -v gateway-pg-test
```

The CI job also runs `scripts/checks/storage-scenario.sh`: this commit's binary migrates the kind
and exports, checks and verifies what a start on it wrote; the binary's export of the same calls on
the filesystem kind is held to it, the same files, each artifact byte for byte and every other file
byte for byte but for the values each run writes afresh (the times, the salted arguments
commitment, the signatures, and the manifest's digests of the files that hold them); and a store a
configuration without storage wrote is exported by this binary and by main's, byte for byte alike.
