-- The PostgreSQL storage kind, schema version 21: the abandonments of
-- action keys that will never settle (docs/postgresql-store.md, "Abandoning
-- an action key"; ADR-0097 §9).
--
-- A key answered uncertain whose read-back never resolves it holds its
-- session back from retention, and refuses gateway store remove-scope and
-- gateway store rotate, for as long as it is pending. gateway store
-- abandon-action-key is an operator's decision that it will never settle:
-- the migration login, acting as the owner, writes a row of this table and
-- the operator journal's entry naming the same in one transaction. From
-- then retention, remove-scope and rotate read the key as abandoned while
-- its state is the one the row names, and name it in a note.
--
-- A row names a key's journal entry, by its scope and its entry name, and
-- the state abandoned, in exactly one of two forms: the SHA-256 digest of
-- its answer's bytes, for a key answered or an answer that does not read;
-- or, for a key dispatched without an answer, its last begun attempt by its
-- number and the holder and the time written of its gateway.action_attempts
-- row. A later answer, or a later attempt, matches no row.
--
-- The row is the authority: the run-time role holds SELECT alone on the
-- table, under its row security by scope (grants.sql), so an instance,
-- which holds the signing key and may insert operator-journal entries,
-- cannot write an abandonment; gateway store rotate, which reads the old
-- database as the run-time login, reads them. The journal entry is its
-- trail. gateway store remove-scope
-- deletes a scope's rows with its journal, and a rotation carries none.
--
-- The table carries a scope under the policy of every scoped table: row
-- security enabled and forced, a transaction reading and writing the rows
-- of the scope it sets alone. A key of the journal of no scope is not
-- abandoned: the command takes a scope identifier.
--
-- The migration is one-way: a gateway whose migrations end at version 20
-- refuses a database at this version, at its start and at its gateway store
-- migrate. It runs with every instance stopped, as every migration does.

CREATE TABLE gateway.action_abandonments (
    scope         text COLLATE "C" NOT NULL CHECK (substr(scope, 1, 6) = 'scope:' AND octet_length(scope) BETWEEN 7 AND 134),
    entry         text COLLATE "C" NOT NULL CHECK (entry ~ '^[0-9a-f]{64}$'),
    answer_digest text COLLATE "C" CHECK (answer_digest ~ '^[0-9a-f]{64}$'),
    attempt       integer CHECK (attempt BETWEEN 1 AND 16),
    holder        text COLLATE "C" CHECK (holder ~ '^instance-[0-9a-f]{32}$'),
    written       timestamptz CHECK (pg_catalog.isfinite(written)),
    CONSTRAINT action_abandonments_form_check CHECK (
        (answer_digest IS NOT NULL AND attempt IS NULL AND holder IS NULL AND written IS NULL)
        OR (answer_digest IS NULL AND attempt IS NOT NULL AND holder IS NOT NULL AND written IS NOT NULL)),
    CONSTRAINT action_abandonments_state_key UNIQUE NULLS NOT DISTINCT (scope, entry, answer_digest, attempt, holder, written)
);

ALTER TABLE gateway.action_abandonments ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_abandonments FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.action_abandonments
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));
