-- The run-time role's privileges on the PostgreSQL storage kind's schema
-- (docs/postgresql-store.md, "What the run-time login may do").
--
-- The migration (migratePostgres) runs this file on every run, after the schema's
-- migrations, as the owner role, with the setting gateway.runtime_role
-- naming the run-time role for this transaction alone. It first takes back
-- what the owner granted that role, then grants exactly this, so a second
-- run ends where the first did. It creates no role and defines no function:
-- the block below is anonymous and leaves nothing behind.
--
-- Append-only by privilege: blobs, series, entries, logs, log_records,
-- secrets, the scope identifiers (schema version 3) and the series' holders
-- (schema version 6) are SELECT and INSERT alone. Documents alone are
-- replaced and removed, and the start lease's rows (schema version 2, a row
-- for each instance from version 6) are taken, renewed and released. The
-- removal records (schema version 5) are SELECT alone: the migration login,
-- acting as the owner, appends them, and the run-time role reads them for
-- an export. The key history a store rotation carried into the database
-- (schema version 8) is SELECT alone: the migration login, acting as the
-- owner, writes it with the registry's first line. The session labels
-- (schema version 9) are SELECT and INSERT: the migration login, acting as
-- the owner, removes them with the sessions they name. The start lease's
-- column labels (schema version 9) is written and read under the table's
-- grant. The journals (schema version 10) are SELECT and INSERT: the owner
-- appends the operator journal with the removals, and the run-time role
-- with its seals; no row of one is changed or removed. The shared request
-- rates (schema version 11) are SELECT, INSERT and UPDATE: an instance
-- makes a scope's row and leases batches from it; the migration login,
-- acting as the owner, removes it with the scope's other rows. A receipt's
-- citations and the descriptor captures' pins (schema version 13) are
-- SELECT and INSERT: a write inserts them, and the migration login, acting
-- as the owner, removes them with the receipts and the scope they are of;
-- the foreign keys that hold what they name are checked as the owner, so
-- the role needs no privilege on the tables they name past its own. The
-- action journal's tables (schema version 16) are SELECT and INSERT: an
-- instance writes each entry, record, dispatch claim, first scope and take
-- once and never changes or removes it; the migration login, acting as the
-- owner, removes them. The mark that the references are recorded complete
-- (schema version 19) is granted nothing: the migration login, acting as
-- the owner, writes it, and an instance neither reads nor writes it. The
-- index of the dispatch claims by scope (schema version 20) needs no grant.
-- The abandonments of action keys (schema version 21) are SELECT alone,
-- under the table's row security by scope, as the removal records are: the
-- migration login, acting as the owner, writes them and removes them with
-- their scope, so an instance cannot abandon a key; gateway store rotate
-- reads the old database as the run-time login, and reads them there.
-- From schema version 22 the scope identifiers are SELECT, and INSERT of
-- the columns scope and identifier alone: a row the run-time role inserts
-- takes the state 'live' by its default, and the role neither marks a row
-- removed nor changes one. The rows of the scopes (schema version 22) are
-- SELECT and INSERT: a start, a re-read and a capture insert the row of
-- each identifier they record, which the scoped tables' keys refer to; the
-- migration login, acting as the owner, removes it with its scope. The
-- instances live at a scope's removal (schema version 22) are SELECT alone:
-- the migration login, acting as the owner, writes them.
-- A series row's time made (schema version 23) is written by the column's
-- default alone: the INSERT on gateway.series names the columns scope, name
-- and holder, and the migration login, acting as the owner, removes an
-- empty row no one names (ADR-0099).
-- The index of the citations by scope (schema version 25) needs no grant.
-- The start lease's column limits_alone (schema version 26) is written and
-- read under the table's grant: an instance writes it on its own row.
-- Nothing is TRUNCATE, REFERENCES, TRIGGER or DDL.

DO $grants$
DECLARE
    runtime text := pg_catalog.current_setting('gateway.runtime_role');
BEGIN
    EXECUTE pg_catalog.format('REVOKE ALL ON ALL TABLES IN SCHEMA gateway FROM %I', runtime);
    EXECUTE pg_catalog.format('REVOKE ALL ON SCHEMA gateway FROM %I', runtime);
    EXECUTE pg_catalog.format('GRANT USAGE ON SCHEMA gateway TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.schema_migrations TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT, INSERT ON gateway.blobs, gateway.entries, gateway.logs, gateway.log_records, gateway.secrets, gateway.series_holders, gateway.session_labels, gateway.journal_records, gateway.entry_citations, gateway.capture_pins, gateway.action_entries, gateway.action_records, gateway.action_attempts, gateway.action_key_index, gateway.record_takes TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.series TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT INSERT (scope, name, holder) ON gateway.series TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.scope_identifiers TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT INSERT (scope, identifier) ON gateway.scope_identifiers TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT, INSERT ON gateway.scope_rows TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.scope_removal_holders TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE, DELETE ON gateway.documents TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE ON gateway.start_lease TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.removal_records TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.action_abandonments TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT, INSERT ON gateway.rotated TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.key_history TO %I', runtime);
    EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE ON gateway.limit_rates TO %I', runtime);
END
$grants$;
