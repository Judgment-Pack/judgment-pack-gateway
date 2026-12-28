package main

// The definitions the PostgreSQL storage kind's start holds the schema's
// tables to (#440): every column, constraint and index of the store's
// tables, as the server prints each under the search path the kind sets
// (pg_catalog alone), against the list below, which this binary carries
// for the schema its migrations make. A primary key, a check or a foreign
// key dropped or changed, a column changed, or an index or a column made
// beside them refuses the start, as a table beside the store's does.
//
// The list is what PostgreSQL 16 prints for a database the migrations
// made, read from the server at the image the CI job runs, and held to it
// there by TestThePostgresSchemaDefinitionsAreTheOnesTheBinaryCarries,
// which prints the server's list where the two differ. A new migration
// that changes a definition changes this list in the same change.
//
// A column's NOT NULL is read from the column (pg_attribute.attnotnull)
// and not as a constraint: a server from PostgreSQL 18 also records it in
// pg_constraint, of the type 'n', and those rows are left out. The list is
// tested on PostgreSQL 16 alone; a server that prints a definition
// otherwise has its start refused, as a schema changed would.

import (
	"errors"
	"fmt"
)

// pgDefinition is one column, constraint or index of a table of the schema
// and its definition as the server prints it.
type pgDefinition struct {
	table, kind, name, definition string
}

// pgDefinitions are the definitions the schema's migrations make, by
// table, kind and name.
var pgDefinitions = []pgDefinition{
	{"action_abandonments", "column", "answer_digest", `text COLLATE pg_catalog."C"`},
	{"action_abandonments", "column", "attempt", `integer`},
	{"action_abandonments", "column", "entry", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_abandonments", "column", "holder", `text COLLATE pg_catalog."C"`},
	{"action_abandonments", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_abandonments", "column", "written", `timestamp with time zone`},
	{"action_abandonments", "constraint", "action_abandonments_answer_digest_check", `CHECK ((answer_digest ~ '^[0-9a-f]{64}$'::text))`},
	{"action_abandonments", "constraint", "action_abandonments_attempt_check", `CHECK (((attempt >= 1) AND (attempt <= 16)))`},
	{"action_abandonments", "constraint", "action_abandonments_entry_check", `CHECK ((entry ~ '^[0-9a-f]{64}$'::text))`},
	{"action_abandonments", "constraint", "action_abandonments_form_check", `CHECK ((((answer_digest IS NOT NULL) AND (attempt IS NULL) AND (holder IS NULL) AND (written IS NULL)) OR ((answer_digest IS NULL) AND (attempt IS NOT NULL) AND (holder IS NOT NULL) AND (written IS NOT NULL))))`},
	{"action_abandonments", "constraint", "action_abandonments_holder_check", `CHECK ((holder ~ '^instance-[0-9a-f]{32}$'::text))`},
	{"action_abandonments", "constraint", "action_abandonments_scope_check", `CHECK (((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134))))`},
	{"action_abandonments", "constraint", "action_abandonments_state_key", `UNIQUE NULLS NOT DISTINCT (scope, entry, answer_digest, attempt, holder, written)`},
	{"action_abandonments", "constraint", "action_abandonments_written_check", `CHECK (isfinite(written))`},
	{"action_abandonments", "index", "action_abandonments_state_key", `CREATE UNIQUE INDEX action_abandonments_state_key ON gateway.action_abandonments USING btree (scope, entry, answer_digest, attempt, holder, written) NULLS NOT DISTINCT`},
	{"action_attempts", "column", "attempt", `integer NOT NULL`},
	{"action_attempts", "column", "closed", `boolean NOT NULL`},
	{"action_attempts", "column", "delegation", `bytea`},
	{"action_attempts", "column", "holder", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_attempts", "column", "namespace", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_attempts", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_attempts", "column", "token_digest", `text COLLATE pg_catalog."C"`},
	{"action_attempts", "column", "written", `timestamp with time zone NOT NULL`},
	{"action_attempts", "constraint", "action_attempts_admission_check", `CHECK (((delegation IS NULL) = (token_digest IS NULL)))`},
	{"action_attempts", "constraint", "action_attempts_attempt_check", `CHECK (((attempt >= 1) AND (attempt <= 16)))`},
	{"action_attempts", "constraint", "action_attempts_close_check", `CHECK (((NOT closed) OR (delegation IS NULL)))`},
	{"action_attempts", "constraint", "action_attempts_delegation_check", `CHECK (((octet_length(delegation) >= 1) AND (octet_length(delegation) <= 16384)))`},
	{"action_attempts", "constraint", "action_attempts_holder_check", `CHECK ((holder ~ '^instance-[0-9a-f]{32}$'::text))`},
	{"action_attempts", "constraint", "action_attempts_namespace_check", `CHECK ((namespace ~ '^[0-9a-f]{64}$'::text))`},
	{"action_attempts", "constraint", "action_attempts_pkey", `PRIMARY KEY (namespace, attempt)`},
	{"action_attempts", "constraint", "action_attempts_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"action_attempts", "constraint", "action_attempts_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"action_attempts", "constraint", "action_attempts_token_digest_check", `CHECK ((token_digest ~ '^sha256:[0-9a-f]{64}$'::text))`},
	{"action_attempts", "constraint", "action_attempts_written_check", `CHECK (isfinite(written))`},
	{"action_attempts", "index", "action_attempts_pkey", `CREATE UNIQUE INDEX action_attempts_pkey ON gateway.action_attempts USING btree (namespace, attempt)`},
	{"action_attempts", "index", "action_attempts_scope_idx", `CREATE INDEX action_attempts_scope_idx ON gateway.action_attempts USING btree (scope)`},
	{"action_entries", "column", "delegated_scope", `bytea`},
	{"action_entries", "column", "intent", `bytea`},
	{"action_entries", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_entries", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_entries", "constraint", "action_entries_delegated_scope_check", `CHECK (((octet_length(delegated_scope) >= 1) AND (octet_length(delegated_scope) <= 16384)))`},
	{"action_entries", "constraint", "action_entries_intent_check", `CHECK (((octet_length(intent) >= 1) AND (octet_length(intent) <= 1024)))`},
	{"action_entries", "constraint", "action_entries_name_check", `CHECK ((name ~ '^[0-9a-f]{64}$'::text))`},
	{"action_entries", "constraint", "action_entries_pkey", `PRIMARY KEY (scope, name)`},
	{"action_entries", "constraint", "action_entries_recorded_check", `CHECK (((intent IS NOT NULL) OR (delegated_scope IS NOT NULL)))`},
	{"action_entries", "constraint", "action_entries_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"action_entries", "constraint", "action_entries_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"action_entries", "index", "action_entries_pkey", `CREATE UNIQUE INDEX action_entries_pkey ON gateway.action_entries USING btree (scope, name)`},
	{"action_key_index", "column", "key", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_key_index", "column", "record", `bytea NOT NULL`},
	{"action_key_index", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_key_index", "constraint", "action_key_index_key_check", `CHECK ((key ~ '^[0-9a-f]{64}$'::text))`},
	{"action_key_index", "constraint", "action_key_index_pkey", `PRIMARY KEY (scope, key)`},
	{"action_key_index", "constraint", "action_key_index_record_check", `CHECK (((octet_length(record) >= 1) AND (octet_length(record) <= 16384)))`},
	{"action_key_index", "constraint", "action_key_index_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"action_key_index", "constraint", "action_key_index_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"action_key_index", "index", "action_key_index_pkey", `CREATE UNIQUE INDEX action_key_index_pkey ON gateway.action_key_index USING btree (scope, key)`},
	{"action_records", "column", "data", `bytea NOT NULL`},
	{"action_records", "column", "entry", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_records", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_records", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"action_records", "constraint", "action_records_answer_check", `CHECK (((name <> 'answer'::text) OR ((octet_length(data) >= 1) AND (octet_length(data) <= 16777216))))`},
	{"action_records", "constraint", "action_records_entry_check", `CHECK ((entry ~ '^[0-9a-f]{64}$'::text))`},
	{"action_records", "constraint", "action_records_mark_check", `CHECK (((name <> 'record-use'::text) OR ((octet_length(data) >= 1) AND (octet_length(data) <= 4096))))`},
	{"action_records", "constraint", "action_records_name_check", `CHECK ((name ~ '^(answer|record-use|not-dispatched-([1-9]|1[0-6]))$'::text))`},
	{"action_records", "constraint", "action_records_pkey", `PRIMARY KEY (scope, entry, name)`},
	{"action_records", "constraint", "action_records_released_check", `CHECK (((name = ANY (ARRAY['answer'::text, 'record-use'::text])) OR ((octet_length(data) >= 1) AND (octet_length(data) <= 1024))))`},
	{"action_records", "constraint", "action_records_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"action_records", "constraint", "action_records_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"action_records", "index", "action_records_pkey", `CREATE UNIQUE INDEX action_records_pkey ON gateway.action_records USING btree (scope, entry, name)`},
	{"blobs", "column", "data", `bytea NOT NULL`},
	{"blobs", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"blobs", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"blobs", "constraint", "blobs_name_check", `CHECK ((name ~ '^sha256:[0-9a-f]{64}$'::text))`},
	{"blobs", "constraint", "blobs_pkey", `PRIMARY KEY (scope, name)`},
	{"blobs", "constraint", "blobs_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"blobs", "constraint", "blobs_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"blobs", "index", "blobs_pkey", `CREATE UNIQUE INDEX blobs_pkey ON gateway.blobs USING btree (scope, name)`},
	{"capture_pins", "column", "blob", `text COLLATE pg_catalog."C" NOT NULL`},
	{"capture_pins", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"capture_pins", "constraint", "capture_pins_pkey", `PRIMARY KEY (scope, blob)`},
	{"capture_pins", "constraint", "capture_pins_scope_blob_fkey", `FOREIGN KEY (scope, blob) REFERENCES gateway.blobs(scope, name)`},
	{"capture_pins", "constraint", "capture_pins_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"capture_pins", "constraint", "capture_pins_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"capture_pins", "index", "capture_pins_pkey", `CREATE UNIQUE INDEX capture_pins_pkey ON gateway.capture_pins USING btree (scope, blob)`},
	{"documents", "column", "data", `bytea NOT NULL`},
	{"documents", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"documents", "column", "revision", `text COLLATE pg_catalog."C" NOT NULL`},
	{"documents", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"documents", "constraint", "documents_name_check", `CHECK (((octet_length(name) >= 1) AND (octet_length(name) <= 255)))`},
	{"documents", "constraint", "documents_pkey", `PRIMARY KEY (scope, name)`},
	{"documents", "constraint", "documents_revision_check", `CHECK ((revision ~ '^[0-9a-f]{32}$'::text))`},
	{"documents", "constraint", "documents_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"documents", "constraint", "documents_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"documents", "index", "documents_pkey", `CREATE UNIQUE INDEX documents_pkey ON gateway.documents USING btree (scope, name)`},
	{"entries", "column", "data", `bytea NOT NULL`},
	{"entries", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"entries", "column", "payload", `text COLLATE pg_catalog."C"`},
	{"entries", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"entries", "column", "series", `text COLLATE pg_catalog."C" NOT NULL`},
	{"entries", "constraint", "entries_name_check", `CHECK (((octet_length(name) >= 1) AND (octet_length(name) <= 255)))`},
	{"entries", "constraint", "entries_pkey", `PRIMARY KEY (series, name)`},
	{"entries", "constraint", "entries_scope_payload_fkey", `FOREIGN KEY (scope, payload) REFERENCES gateway.blobs(scope, name)`},
	{"entries", "constraint", "entries_scope_series_fkey", `FOREIGN KEY (scope, series) REFERENCES gateway.series(scope, name)`},
	{"entries", "index", "entries_pkey", `CREATE UNIQUE INDEX entries_pkey ON gateway.entries USING btree (series, name)`},
	{"entries", "index", "entries_scope_payload_idx", `CREATE INDEX entries_scope_payload_idx ON gateway.entries USING btree (scope, payload) WHERE (payload IS NOT NULL)`},
	{"entries", "index", "entries_scope_series_name_idx", `CREATE INDEX entries_scope_series_name_idx ON gateway.entries USING btree (scope, series, name)`},
	{"entry_citations", "column", "cited", `text COLLATE pg_catalog."C" NOT NULL`},
	{"entry_citations", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"entry_citations", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"entry_citations", "column", "series", `text COLLATE pg_catalog."C" NOT NULL`},
	{"entry_citations", "constraint", "entry_citations_cited_fkey", `FOREIGN KEY (cited) REFERENCES gateway.series(name)`},
	{"entry_citations", "constraint", "entry_citations_pkey", `PRIMARY KEY (series, name, cited)`},
	{"entry_citations", "constraint", "entry_citations_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"entry_citations", "constraint", "entry_citations_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"entry_citations", "constraint", "entry_citations_series_name_fkey", `FOREIGN KEY (series, name) REFERENCES gateway.entries(series, name) DEFERRABLE INITIALLY DEFERRED`},
	{"entry_citations", "index", "entry_citations_cited_idx", `CREATE INDEX entry_citations_cited_idx ON gateway.entry_citations USING btree (cited)`},
	{"entry_citations", "index", "entry_citations_pkey", `CREATE UNIQUE INDEX entry_citations_pkey ON gateway.entry_citations USING btree (series, name, cited)`},
	{"entry_citations", "index", "entry_citations_scope_idx", `CREATE INDEX entry_citations_scope_idx ON gateway.entry_citations USING btree (scope)`},
	{"journal_records", "column", "follows", `bigint GENERATED ALWAYS AS (NULLIF(ordinal, 0) - 1) STORED`},
	{"journal_records", "column", "journal", `text COLLATE pg_catalog."C" NOT NULL`},
	{"journal_records", "column", "line", `bytea NOT NULL`},
	{"journal_records", "column", "ordinal", `bigint NOT NULL`},
	{"journal_records", "constraint", "journal_records_journal_check", `CHECK ((journal ~ '^[a-z-]{1,32}$'::text))`},
	{"journal_records", "constraint", "journal_records_journal_follows_fkey", `FOREIGN KEY (journal, follows) REFERENCES gateway.journal_records(journal, ordinal)`},
	{"journal_records", "constraint", "journal_records_line_check", `CHECK ((((octet_length(line) >= 1) AND (octet_length(line) <= 4096)) AND (POSITION(('\x0a'::bytea) IN (line)) = 0)))`},
	{"journal_records", "constraint", "journal_records_ordinal_check", `CHECK ((ordinal >= 0))`},
	{"journal_records", "constraint", "journal_records_pkey", `PRIMARY KEY (journal, ordinal)`},
	{"journal_records", "index", "journal_records_pkey", `CREATE UNIQUE INDEX journal_records_pkey ON gateway.journal_records USING btree (journal, ordinal)`},
	{"key_history", "column", "history", `bytea NOT NULL`},
	{"key_history", "column", "singleton", `boolean NOT NULL DEFAULT true`},
	{"key_history", "constraint", "key_history_history_check", `CHECK ((octet_length(history) > 0))`},
	{"key_history", "constraint", "key_history_pkey", `PRIMARY KEY (singleton)`},
	{"key_history", "constraint", "key_history_singleton_check", `CHECK (singleton)`},
	{"key_history", "index", "key_history_pkey", `CREATE UNIQUE INDEX key_history_pkey ON gateway.key_history USING btree (singleton)`},
	{"limit_rates", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"limit_rates", "column", "tat", `bigint NOT NULL`},
	{"limit_rates", "constraint", "limit_rates_pkey", `PRIMARY KEY (scope)`},
	{"limit_rates", "constraint", "limit_rates_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"limit_rates", "constraint", "limit_rates_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"limit_rates", "index", "limit_rates_pkey", `CREATE UNIQUE INDEX limit_rates_pkey ON gateway.limit_rates USING btree (scope)`},
	{"log_records", "column", "data", `bytea NOT NULL`},
	{"log_records", "column", "follows", `bigint GENERATED ALWAYS AS NULLIF(start, 0) STORED`},
	{"log_records", "column", "log", `text COLLATE pg_catalog."C" NOT NULL`},
	{"log_records", "column", "start", `bigint NOT NULL`},
	{"log_records", "column", "stop", `bigint GENERATED ALWAYS AS (start + octet_length(data)) STORED`},
	{"log_records", "constraint", "log_records_data_check", `CHECK ((octet_length(data) > 0))`},
	{"log_records", "constraint", "log_records_log_fkey", `FOREIGN KEY (log) REFERENCES gateway.logs(name)`},
	{"log_records", "constraint", "log_records_log_follows_fkey", `FOREIGN KEY (log, follows) REFERENCES gateway.log_records(log, stop)`},
	{"log_records", "constraint", "log_records_log_stop_key", `UNIQUE (log, stop)`},
	{"log_records", "constraint", "log_records_pkey", `PRIMARY KEY (log, start)`},
	{"log_records", "constraint", "log_records_start_check", `CHECK ((start >= 0))`},
	{"log_records", "index", "log_records_log_stop_key", `CREATE UNIQUE INDEX log_records_log_stop_key ON gateway.log_records USING btree (log, stop)`},
	{"log_records", "index", "log_records_pkey", `CREATE UNIQUE INDEX log_records_pkey ON gateway.log_records USING btree (log, start)`},
	{"logs", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"logs", "constraint", "logs_name_check", `CHECK ((name = 'registry'::text))`},
	{"logs", "constraint", "logs_pkey", `PRIMARY KEY (name)`},
	{"logs", "index", "logs_pkey", `CREATE UNIQUE INDEX logs_pkey ON gateway.logs USING btree (name)`},
	{"record_takes", "column", "data", `bytea NOT NULL`},
	{"record_takes", "column", "id", `text COLLATE pg_catalog."C" NOT NULL`},
	{"record_takes", "constraint", "record_takes_data_check", `CHECK (((octet_length(data) >= 1) AND (octet_length(data) <= 4096)))`},
	{"record_takes", "constraint", "record_takes_id_check", `CHECK ((id ~ '^[0-9a-f]{64}$'::text))`},
	{"record_takes", "constraint", "record_takes_pkey", `PRIMARY KEY (id)`},
	{"record_takes", "index", "record_takes_pkey", `CREATE UNIQUE INDEX record_takes_pkey ON gateway.record_takes USING btree (id)`},
	{"references_recorded", "column", "complete", `boolean NOT NULL`},
	{"references_recorded", "column", "completed_at", `timestamp with time zone`},
	{"references_recorded", "column", "next_name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"references_recorded", "column", "next_scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"references_recorded", "column", "next_series", `text COLLATE pg_catalog."C" NOT NULL`},
	{"references_recorded", "column", "singleton", `boolean NOT NULL DEFAULT true`},
	{"references_recorded", "constraint", "references_recorded_check", `CHECK ((complete OR (completed_at IS NULL)))`},
	{"references_recorded", "constraint", "references_recorded_completed_at_check", `CHECK (isfinite(completed_at))`},
	{"references_recorded", "constraint", "references_recorded_next_scope_check", `CHECK (((next_scope = ''::text) OR (next_scope = 'none'::text) OR ((substr(next_scope, 1, 6) = 'scope:'::text) AND ((octet_length(next_scope) >= 7) AND (octet_length(next_scope) <= 134)))))`},
	{"references_recorded", "constraint", "references_recorded_pkey", `PRIMARY KEY (singleton)`},
	{"references_recorded", "constraint", "references_recorded_singleton_check", `CHECK (singleton)`},
	{"references_recorded", "index", "references_recorded_pkey", `CREATE UNIQUE INDEX references_recorded_pkey ON gateway.references_recorded USING btree (singleton)`},
	{"removal_records", "column", "line", `bytea NOT NULL`},
	{"removal_records", "column", "ordinal", `bigint NOT NULL`},
	{"removal_records", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"removal_records", "constraint", "removal_records_line_check", `CHECK (((octet_length(line) >= 1) AND (octet_length(line) <= 4095)))`},
	{"removal_records", "constraint", "removal_records_ordinal_check", `CHECK ((ordinal >= 0))`},
	{"removal_records", "constraint", "removal_records_pkey", `PRIMARY KEY (ordinal)`},
	{"removal_records", "constraint", "removal_records_scope_check", `CHECK ((scope = 'none'::text))`},
	{"removal_records", "index", "removal_records_pkey", `CREATE UNIQUE INDEX removal_records_pkey ON gateway.removal_records USING btree (ordinal)`},
	{"rotated", "column", "continuation", `text COLLATE pg_catalog."C" NOT NULL`},
	{"rotated", "column", "rotated_at", `timestamp with time zone NOT NULL`},
	{"rotated", "column", "singleton", `boolean NOT NULL DEFAULT true`},
	{"rotated", "constraint", "rotated_continuation_check", `CHECK ((continuation ~ '^[0-9a-f]{64}$'::text))`},
	{"rotated", "constraint", "rotated_pkey", `PRIMARY KEY (singleton)`},
	{"rotated", "constraint", "rotated_rotated_at_check", `CHECK (isfinite(rotated_at))`},
	{"rotated", "constraint", "rotated_singleton_check", `CHECK (singleton)`},
	{"rotated", "index", "rotated_pkey", `CREATE UNIQUE INDEX rotated_pkey ON gateway.rotated USING btree (singleton)`},
	{"schema_migrations", "column", "digest", `text COLLATE pg_catalog."C" NOT NULL`},
	{"schema_migrations", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"schema_migrations", "column", "version", `integer NOT NULL`},
	{"schema_migrations", "constraint", "schema_migrations_digest_check", `CHECK ((digest ~ '^sha256:[0-9a-f]{64}$'::text))`},
	{"schema_migrations", "constraint", "schema_migrations_pkey", `PRIMARY KEY (version)`},
	{"schema_migrations", "constraint", "schema_migrations_version_check", `CHECK ((version >= 1))`},
	{"schema_migrations", "index", "schema_migrations_pkey", `CREATE UNIQUE INDEX schema_migrations_pkey ON gateway.schema_migrations USING btree (version)`},
	{"scope_identifiers", "column", "identifier", `text COLLATE pg_catalog."C" NOT NULL`},
	{"scope_identifiers", "column", "removed_at", `timestamp with time zone`},
	{"scope_identifiers", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"scope_identifiers", "column", "state", `text COLLATE pg_catalog."C" NOT NULL DEFAULT 'live'::text`},
	{"scope_identifiers", "constraint", "scope_identifiers_identifier_check", `CHECK (((substr(identifier, 1, 6) = 'scope:'::text) AND ((octet_length(identifier) >= 7) AND (octet_length(identifier) <= 134))))`},
	{"scope_identifiers", "constraint", "scope_identifiers_identifier_state_key", `UNIQUE (identifier, state)`},
	{"scope_identifiers", "constraint", "scope_identifiers_pkey", `PRIMARY KEY (identifier)`},
	{"scope_identifiers", "constraint", "scope_identifiers_removed_at_check", `CHECK (((state = 'removed'::text) = (removed_at IS NOT NULL)))`},
	{"scope_identifiers", "constraint", "scope_identifiers_scope_check", `CHECK ((scope = 'none'::text))`},
	{"scope_identifiers", "constraint", "scope_identifiers_state_check", `CHECK ((state = ANY (ARRAY['live'::text, 'removed'::text])))`},
	{"scope_identifiers", "index", "scope_identifiers_identifier_state_key", `CREATE UNIQUE INDEX scope_identifiers_identifier_state_key ON gateway.scope_identifiers USING btree (identifier, state)`},
	{"scope_identifiers", "index", "scope_identifiers_pkey", `CREATE UNIQUE INDEX scope_identifiers_pkey ON gateway.scope_identifiers USING btree (identifier)`},
	{"scope_removal_holders", "column", "holder", `text COLLATE pg_catalog."C" NOT NULL`},
	{"scope_removal_holders", "column", "identifier", `text COLLATE pg_catalog."C" NOT NULL`},
	{"scope_removal_holders", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"scope_removal_holders", "constraint", "scope_removal_holders_holder_check", `CHECK ((holder ~ '^instance-[0-9a-f]{32}$'::text))`},
	{"scope_removal_holders", "constraint", "scope_removal_holders_identifier_check", `CHECK (((substr(identifier, 1, 6) = 'scope:'::text) AND ((octet_length(identifier) >= 7) AND (octet_length(identifier) <= 134))))`},
	{"scope_removal_holders", "constraint", "scope_removal_holders_pkey", `PRIMARY KEY (identifier, holder)`},
	{"scope_removal_holders", "constraint", "scope_removal_holders_scope_check", `CHECK ((scope = 'none'::text))`},
	{"scope_removal_holders", "index", "scope_removal_holders_pkey", `CREATE UNIQUE INDEX scope_removal_holders_pkey ON gateway.scope_removal_holders USING btree (identifier, holder)`},
	{"scope_rows", "column", "row", `text COLLATE pg_catalog."C" NOT NULL`},
	{"scope_rows", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"scope_rows", "column", "state", `text COLLATE pg_catalog."C"`},
	{"scope_rows", "constraint", "scope_rows_identifier_fkey", `FOREIGN KEY ("row", state) REFERENCES gateway.scope_identifiers(identifier, state)`},
	{"scope_rows", "constraint", "scope_rows_none_check", `CHECK ((("row" = 'none'::text) = (state IS NULL)))`},
	{"scope_rows", "constraint", "scope_rows_pkey", `PRIMARY KEY ("row")`},
	{"scope_rows", "constraint", "scope_rows_scope_check", `CHECK ((scope = 'none'::text))`},
	{"scope_rows", "constraint", "scope_rows_state_check", `CHECK ((state = 'live'::text))`},
	{"scope_rows", "index", "scope_rows_pkey", `CREATE UNIQUE INDEX scope_rows_pkey ON gateway.scope_rows USING btree ("row")`},
	{"secrets", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"secrets", "column", "value", `bytea NOT NULL`},
	{"secrets", "constraint", "secrets_name_check", `CHECK (((octet_length(name) >= 1) AND (octet_length(name) <= 255)))`},
	{"secrets", "constraint", "secrets_pkey", `PRIMARY KEY (name)`},
	{"secrets", "index", "secrets_pkey", `CREATE UNIQUE INDEX secrets_pkey ON gateway.secrets USING btree (name)`},
	{"series", "column", "holder", `text COLLATE pg_catalog."C"`},
	{"series", "column", "made", `timestamp with time zone DEFAULT clock_timestamp()`},
	{"series", "column", "name", `text COLLATE pg_catalog."C" NOT NULL`},
	{"series", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"series", "constraint", "series_holder_check", `CHECK ((holder ~ '^instance-[0-9a-f]{32}$'::text))`},
	{"series", "constraint", "series_name_check", `CHECK (((octet_length(name) >= 1) AND (octet_length(name) <= 255)))`},
	{"series", "constraint", "series_pkey", `PRIMARY KEY (name)`},
	{"series", "constraint", "series_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"series", "constraint", "series_scope_name_key", `UNIQUE (scope, name)`},
	{"series", "constraint", "series_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"series", "index", "series_made_idx", `CREATE INDEX series_made_idx ON gateway.series USING btree (scope, made, name) WHERE (made IS NOT NULL)`},
	{"series", "index", "series_pkey", `CREATE UNIQUE INDEX series_pkey ON gateway.series USING btree (name)`},
	{"series", "index", "series_scope_name_key", `CREATE UNIQUE INDEX series_scope_name_key ON gateway.series USING btree (scope, name)`},
	{"series_holders", "column", "holder", `text COLLATE pg_catalog."C" NOT NULL`},
	{"series_holders", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"series_holders", "column", "series", `text COLLATE pg_catalog."C" NOT NULL`},
	{"series_holders", "column", "turn", `bigint NOT NULL`},
	{"series_holders", "constraint", "series_holders_holder_check", `CHECK ((holder ~ '^instance-[0-9a-f]{32}$'::text))`},
	{"series_holders", "constraint", "series_holders_pkey", `PRIMARY KEY (series, turn)`},
	{"series_holders", "constraint", "series_holders_scope_series_fkey", `FOREIGN KEY (scope, series) REFERENCES gateway.series(scope, name)`},
	{"series_holders", "constraint", "series_holders_turn_check", `CHECK ((turn >= 1))`},
	{"series_holders", "index", "series_holders_pkey", `CREATE UNIQUE INDEX series_holders_pkey ON gateway.series_holders USING btree (series, turn)`},
	{"session_labels", "column", "label", `text COLLATE pg_catalog."C" NOT NULL`},
	{"session_labels", "column", "scope", `text COLLATE pg_catalog."C" NOT NULL`},
	{"session_labels", "column", "series", `text COLLATE pg_catalog."C" NOT NULL`},
	{"session_labels", "constraint", "session_labels_label_check", `CHECK (((label ~ '^[A-Za-z0-9._-]{1,128}$'::text) AND (label <> '.'::text) AND (label <> '..'::text)))`},
	{"session_labels", "constraint", "session_labels_pkey", `PRIMARY KEY (scope, label)`},
	{"session_labels", "constraint", "session_labels_scope_check", `CHECK (((scope = 'none'::text) OR ((substr(scope, 1, 6) = 'scope:'::text) AND ((octet_length(scope) >= 7) AND (octet_length(scope) <= 134)))))`},
	{"session_labels", "constraint", "session_labels_scope_row_fkey", `FOREIGN KEY (scope) REFERENCES gateway.scope_rows("row")`},
	{"session_labels", "constraint", "session_labels_series_check", `CHECK (((series ~ '^[0-9a-f]{32}$'::text) OR ((series = label) AND (series ~ '^agent-[0-9a-f]{64}$'::text))))`},
	{"session_labels", "constraint", "session_labels_series_key", `UNIQUE (series)`},
	{"session_labels", "index", "session_labels_pkey", `CREATE UNIQUE INDEX session_labels_pkey ON gateway.session_labels USING btree (scope, label)`},
	{"session_labels", "index", "session_labels_series_key", `CREATE UNIQUE INDEX session_labels_series_key ON gateway.session_labels USING btree (series)`},
	{"start_lease", "column", "authority", `text COLLATE pg_catalog."C" NOT NULL`},
	{"start_lease", "column", "engine_version", `text COLLATE pg_catalog."C"`},
	{"start_lease", "column", "expires", `timestamp with time zone NOT NULL`},
	{"start_lease", "column", "holder", `text COLLATE pg_catalog."C" NOT NULL`},
	{"start_lease", "column", "key_history", `text COLLATE pg_catalog."C" NOT NULL DEFAULT '1'::text`},
	{"start_lease", "column", "key_id", `text COLLATE pg_catalog."C" NOT NULL`},
	{"start_lease", "column", "labels", `boolean NOT NULL DEFAULT false`},
	{"start_lease", "column", "limits_alone", `integer`},
	{"start_lease", "column", "renewed", `timestamp with time zone NOT NULL`},
	{"start_lease", "column", "several", `boolean NOT NULL`},
	{"start_lease", "column", "shared_limits", `text COLLATE pg_catalog."C"`},
	{"start_lease", "column", "stopping_seconds", `integer`},
	{"start_lease", "column", "stopping_since", `timestamp with time zone`},
	{"start_lease", "constraint", "start_lease_authority_check", `CHECK ((octet_length(authority) >= 1))`},
	{"start_lease", "constraint", "start_lease_check", `CHECK ((isfinite(renewed) AND isfinite(expires) AND (expires >= renewed) AND (expires <= (renewed + '00:10:00'::interval))))`},
	{"start_lease", "constraint", "start_lease_engine_version_check", `CHECK ((engine_version ~ '^[1-9][0-9]{0,8}$'::text))`},
	{"start_lease", "constraint", "start_lease_holder_check", `CHECK ((holder ~ '^instance-[0-9a-f]{32}$'::text))`},
	{"start_lease", "constraint", "start_lease_key_history_check", `CHECK ((key_history = ANY (ARRAY['1'::text, '2'::text])))`},
	{"start_lease", "constraint", "start_lease_key_id_check", `CHECK ((key_id ~ '^[0-9a-f]{32}$'::text))`},
	{"start_lease", "constraint", "start_lease_limits_alone_check", `CHECK ((limits_alone >= 1))`},
	{"start_lease", "constraint", "start_lease_pkey", `PRIMARY KEY (holder)`},
	{"start_lease", "constraint", "start_lease_shared_limits_check", `CHECK ((shared_limits ~ '^(off|1( [0-9a-f]{32}:[0-9a-f]{32})*)$'::text))`},
	{"start_lease", "constraint", "start_lease_stopping_check", `CHECK (((stopping_since IS NULL) = (stopping_seconds IS NULL)))`},
	{"start_lease", "constraint", "start_lease_stopping_seconds_check", `CHECK ((stopping_seconds >= 0))`},
	{"start_lease", "constraint", "start_lease_stopping_since_check", `CHECK (isfinite(stopping_since))`},
	{"start_lease", "index", "start_lease_pkey", `CREATE UNIQUE INDEX start_lease_pkey ON gateway.start_lease USING btree (holder)`},
}

// pgDefinitionsQuery reads every column, constraint and index of the
// schema's tables, as pgDefinitions lists them. A column is its type, its
// collation named with its schema (a collation of the same name in another
// schema may compare otherwise, and an index prints no collation that is
// its column's), NOT NULL, and its default or generation; an index that is
// not valid, ready and live is marked so.
const pgDefinitionsQuery = `SELECT c.relname, 'column', a.attname,
	pg_catalog.format_type(a.atttypid, a.atttypmod)
	|| CASE WHEN a.attcollation = 0 THEN '' ELSE ' COLLATE ' || pg_catalog.quote_ident(ln.nspname) || '.' || pg_catalog.quote_ident(l.collname) END
	|| CASE WHEN a.attnotnull THEN ' NOT NULL' ELSE '' END
	|| CASE WHEN d.adbin IS NULL THEN ''
		WHEN a.attgenerated = 's' THEN ' GENERATED ALWAYS AS ' || pg_catalog.pg_get_expr(d.adbin, d.adrelid) || ' STORED'
		WHEN a.attgenerated = '' THEN ' DEFAULT ' || pg_catalog.pg_get_expr(d.adbin, d.adrelid)
		ELSE ' GENERATED ' || a.attgenerated::text || ' ' || pg_catalog.pg_get_expr(d.adbin, d.adrelid) END
	|| CASE WHEN a.attidentity = '' THEN '' ELSE ' IDENTITY ' || a.attidentity::text END
	FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
	JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
	LEFT JOIN pg_catalog.pg_collation l ON l.oid = a.attcollation
	LEFT JOIN pg_catalog.pg_namespace ln ON ln.oid = l.collnamespace
	LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
	WHERE n.nspname = 'gateway' AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
UNION ALL
SELECT c.relname, 'constraint', k.conname, pg_catalog.pg_get_constraintdef(k.oid)
	FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid = k.conrelid
	JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
	WHERE n.nspname = 'gateway' AND k.contype <> 'n'
UNION ALL
SELECT c.relname, 'index', i.relname, pg_catalog.pg_get_indexdef(x.indexrelid)
	|| CASE WHEN x.indisvalid AND x.indisready AND x.indislive THEN '' ELSE ' (not valid)' END
	FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
	JOIN pg_catalog.pg_class c ON c.oid = x.indrelid
	JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
	WHERE n.nspname = 'gateway'`

// pgDefinitionsOf reads the schema's definitions in a transaction of the
// kind, whose search path is pg_catalog alone.
func pgDefinitionsOf(tx pgTx) ([]pgDefinition, error) {
	rows, err := tx.exec(pgDefinitionsQuery)
	if err != nil {
		return nil, err
	}
	held := make([]pgDefinition, 0, len(rows.rows))
	for _, row := range rows.rows {
		if len(row) != 4 || row[3] == nil {
			return nil, errors.New("store: the schema's definitions did not read")
		}
		held = append(held, pgDefinition{string(row[0]), string(row[1]), string(row[2]), string(row[3])})
	}
	return held, nil
}

// pgDefinitionsHold holds what the schema holds to pgDefinitions: each of
// them there, as printed, and nothing beside them. A refusal names the
// table, the kind and the name, and quotes the definition this binary
// carries, never the definition the server prints.
func pgDefinitionsHold(held []pgDefinition) error {
	type key struct{ table, kind, name string }
	read := make(map[key]string, len(held))
	for _, d := range held {
		k := key{d.table, d.kind, d.name}
		if _, twice := read[k]; twice {
			return fmt.Errorf("store: gateway.%s holds the %s %s twice", d.table, d.kind, d.name)
		}
		read[k] = d.definition
	}
	made := make(map[key]bool, len(pgDefinitions))
	for _, d := range pgDefinitions {
		k := key{d.table, d.kind, d.name}
		made[k] = true
		got, ok := read[k]
		if !ok {
			return fmt.Errorf("store: gateway.%s holds no %s %s; the store's migrations make it as %s", d.table, d.kind, d.name, d.definition)
		}
		if got != d.definition {
			return fmt.Errorf("store: the %s %s of gateway.%s is not the one the store's migrations make, %s", d.kind, d.name, d.table, d.definition)
		}
	}
	for _, d := range held {
		if !made[key{d.table, d.kind, d.name}] {
			return fmt.Errorf("store: gateway.%s holds the %s %s, which the store's migrations do not make", d.table, d.kind, d.name)
		}
	}
	return nil
}
