-- The PostgreSQL storage kind, schema version 16: the action journal's
-- tables (ADR-0086, "The tables"; docs/postgresql-store.md, "Schema
-- version 16").
--
-- The rows hold what the filesystem kind keeps under the store directory's
-- actions/: an entry for each key's reservation and each delegated
-- subject's first scope, an entry's named records, each attempt's one
-- dispatch claim, each key's first scope, and each single-use record's
-- take. Every table is insert-only for the run-time role: grants.sql gives
-- it SELECT and INSERT on them and nothing more, so a row once written is
-- never changed or removed by an instance. The migration login, acting as
-- the owner, is the one that removes rows: a scope's, with the scope, once
-- gateway store remove-scope reaches these tables (ADR-0086, slice 5). No
-- row names a receipt, or another row, by a foreign key.
--
-- gateway.action_entries is an entry by its name, in its scope: a
-- reservation records its intent, and the delegated scope it was reserved
-- in where it was reserved under a delegation; a delegated subject's first
-- scope records the scope alone. An entry records one of the two at least.
--
-- gateway.action_records is an entry's records by name: its answer, its
-- single-use record's mark, and each attempt's not-dispatched answer.
--
-- gateway.action_attempts is attempt n's one dispatch claim, a dispatch
-- marker or a close, keyed by the reservation's namespace and the attempt
-- alone: a namespace hashes its scope identifier, so the key is one claim
-- across the store. The row names the instance that wrote it, by its row
-- of the start lease, and the time it was written, by the instance's own
-- clock; under a delegation it records the admission and the digest of the
-- credential that dispatched. A close records neither.
--
-- gateway.action_key_index is a key's first scope, in its scope, by the
-- name the filesystem kind gives its record.
--
-- gateway.record_takes is a single-use record's take, by its name: a take
-- is the store's, one for every scope, and its table carries no scope and
-- no row security, as the journal records do not.
--
-- Each value is bounded by its table's check, as the filesystem kind
-- bounds the file that holds it: an intent and a not-dispatched answer
-- 1 KiB, a mark and a take 4 KiB, a delegated scope, an admission and a
-- first scope 16 KiB, an answer 16 MiB.
--
-- The scoped tables carry a scope under the policy of every scoped table:
-- row security enabled and forced, a transaction reading and writing the
-- rows of the scope it sets alone.
--
-- The migration is one-way: a gateway whose migrations end at version 15
-- refuses a database at this version, at its start and at its gateway
-- store migrate. It runs with every instance stopped, as every migration
-- does.

CREATE TABLE gateway.action_entries (
    scope           text COLLATE "C" NOT NULL CHECK (scope = 'none' OR (substr(scope, 1, 6) = 'scope:' AND octet_length(scope) BETWEEN 7 AND 134)),
    name            text COLLATE "C" NOT NULL CHECK (name ~ '^[0-9a-f]{64}$'),
    intent          bytea CHECK (octet_length(intent) BETWEEN 1 AND 1024),
    delegated_scope bytea CHECK (octet_length(delegated_scope) BETWEEN 1 AND 16384),
    PRIMARY KEY (scope, name),
    CONSTRAINT action_entries_recorded_check CHECK (intent IS NOT NULL OR delegated_scope IS NOT NULL)
);

ALTER TABLE gateway.action_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.action_entries
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));

CREATE TABLE gateway.action_records (
    scope text COLLATE "C" NOT NULL CHECK (scope = 'none' OR (substr(scope, 1, 6) = 'scope:' AND octet_length(scope) BETWEEN 7 AND 134)),
    entry text COLLATE "C" NOT NULL CHECK (entry ~ '^[0-9a-f]{64}$'),
    name  text COLLATE "C" NOT NULL CHECK (name ~ '^(answer|record-use|not-dispatched-([1-9]|1[0-6]))$'),
    data  bytea NOT NULL,
    PRIMARY KEY (scope, entry, name),
    CONSTRAINT action_records_answer_check CHECK (name <> 'answer' OR octet_length(data) BETWEEN 1 AND 16777216),
    CONSTRAINT action_records_mark_check CHECK (name <> 'record-use' OR octet_length(data) BETWEEN 1 AND 4096),
    CONSTRAINT action_records_released_check CHECK (name IN ('answer', 'record-use') OR octet_length(data) BETWEEN 1 AND 1024)
);

ALTER TABLE gateway.action_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_records FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.action_records
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));

CREATE TABLE gateway.action_attempts (
    scope        text COLLATE "C" NOT NULL CHECK (scope = 'none' OR (substr(scope, 1, 6) = 'scope:' AND octet_length(scope) BETWEEN 7 AND 134)),
    namespace    text COLLATE "C" NOT NULL CHECK (namespace ~ '^[0-9a-f]{64}$'),
    attempt      integer NOT NULL CHECK (attempt BETWEEN 1 AND 16),
    closed       boolean NOT NULL,
    holder       text COLLATE "C" NOT NULL CHECK (holder ~ '^instance-[0-9a-f]{32}$'),
    written      timestamptz NOT NULL CHECK (pg_catalog.isfinite(written)),
    delegation   bytea CHECK (octet_length(delegation) BETWEEN 1 AND 16384),
    token_digest text COLLATE "C" CHECK (token_digest ~ '^sha256:[0-9a-f]{64}$'),
    PRIMARY KEY (namespace, attempt),
    CONSTRAINT action_attempts_admission_check CHECK ((delegation IS NULL) = (token_digest IS NULL)),
    CONSTRAINT action_attempts_close_check CHECK (NOT closed OR delegation IS NULL)
);

ALTER TABLE gateway.action_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_attempts FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.action_attempts
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));

CREATE TABLE gateway.action_key_index (
    scope  text COLLATE "C" NOT NULL CHECK (scope = 'none' OR (substr(scope, 1, 6) = 'scope:' AND octet_length(scope) BETWEEN 7 AND 134)),
    key    text COLLATE "C" NOT NULL CHECK (key ~ '^[0-9a-f]{64}$'),
    record bytea NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 16384),
    PRIMARY KEY (scope, key)
);

ALTER TABLE gateway.action_key_index ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_key_index FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.action_key_index
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));

CREATE TABLE gateway.record_takes (
    id   text COLLATE "C" NOT NULL CHECK (id ~ '^[0-9a-f]{64}$'),
    data bytea NOT NULL CHECK (octet_length(data) BETWEEN 1 AND 4096),
    PRIMARY KEY (id)
);
