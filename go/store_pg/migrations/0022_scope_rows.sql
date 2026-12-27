-- The PostgreSQL storage kind, schema version 22: every row of a scope is
-- held by a row of its scope, and a scope identifier's row carries a mark
-- (docs/postgresql-store.md, "Schema version 22"; ADR-0095 §1 and §7).
--
-- gateway.scope_rows holds one row for each value a scoped table's column
-- scope may hold: 'none', and the form the scoped tables hold of each scope
-- identifier recorded, 'scope:' and the identifier. A foreign key on the
-- column scope of each of eleven tables -- gateway.series, session_labels,
-- blobs, capture_pins, documents, limit_rates, action_entries,
-- action_records, action_attempts, action_key_index and entry_citations,
-- each named <table>_scope_row_fkey -- refers to it. A write of a row of a
-- scope is then checked against the scope's row, as the table's owner and
-- past row security: the check holds that row FOR KEY SHARE to the write's
-- commit, and refuses the write where the row is not there.
-- gateway.entries and gateway.series_holders are held through their
-- series' key (migrations 0001 and 0006), whose columns name the scope. A
-- citation is not held through its receipt: its key to the receipt (0013)
-- names the series and the receipt, not the scope, so its column scope is
-- checked by nothing but its own key. gateway.action_abandonments has no
-- key: no instance writes it.
--
-- A scope identifier's row of gateway.scope_identifiers gains a state,
-- 'live' (every row recorded so far, and every row the run-time role
-- inserts) or 'removed', and the time of its removal, present exactly
-- where the state is 'removed'. A row of gateway.scope_rows other than
-- 'none' refers to its identifier's row and the state 'live' by a foreign
-- key, so it exists for an identifier only while that identifier's row is
-- live. The key is MATCH SIMPLE, which checks no row with a NULL column:
-- two checks close that gap, the state absent exactly on the row 'none',
-- and 'live' wherever it is present, so no row but 'none' escapes the key.
--
-- gateway.scope_removal_holders names, for a scope identifier removed, each
-- instance whose row of the start lease was live at the removal. The
-- migration login, acting as the owner, writes it.
--
-- The three tables are of no scope: their column scope holds 'none' alone,
-- under the policy of every scoped table, so a transaction of a scope
-- identifier reads none of them. grants.sql gives the run-time role SELECT
-- and INSERT on gateway.scope_rows, SELECT alone on
-- gateway.scope_removal_holders, and narrows its INSERT on
-- gateway.scope_identifiers to the columns scope and identifier, so a row
-- it inserts is always live and it changes no row's state.
--
-- The two columns are added with a constant default or none, so
-- gateway.scope_identifiers is not rewritten. The migration then inserts
-- the row 'none' and one row for each identifier recorded, and adds each
-- key not valid and validates it, which reads the column scope of every
-- row of the eleven tables. Each read is the owner's with row security off,
-- under which a table whose row security is forced refuses it, so the
-- forcing is lifted on each table for its statements and restored in this
-- transaction (docs/postgresql-store.md, "The migration"). A row of a scope
-- no identifier records refuses the migration: gateway store migrate names
-- the table and the scope before this file runs (pgUnrecordedScopeRefusal),
-- and the key's validation refuses it here besides.
--
-- The migration is one-way: a gateway whose migrations end at version 21
-- refuses a database at this version, at its start and at its gateway store
-- migrate. It runs with every instance stopped, as every migration does.

ALTER TABLE gateway.scope_identifiers
    ADD COLUMN state text COLLATE "C" NOT NULL DEFAULT 'live' CHECK (state IN ('live', 'removed')),
    ADD COLUMN removed_at timestamptz,
    ADD CONSTRAINT scope_identifiers_removed_at_check CHECK ((state = 'removed') = (removed_at IS NOT NULL)),
    ADD CONSTRAINT scope_identifiers_identifier_state_key UNIQUE (identifier, state);

CREATE TABLE gateway.scope_rows (
    scope text COLLATE "C" NOT NULL CHECK (scope = 'none'),
    "row" text COLLATE "C" PRIMARY KEY,
    state text COLLATE "C",
    CONSTRAINT scope_rows_none_check CHECK (("row" = 'none') = (state IS NULL)),
    CONSTRAINT scope_rows_state_check CHECK (state = 'live'),
    CONSTRAINT scope_rows_identifier_fkey FOREIGN KEY ("row", state) REFERENCES gateway.scope_identifiers (identifier, state)
);

ALTER TABLE gateway.scope_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.scope_rows FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.scope_rows
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));

CREATE TABLE gateway.scope_removal_holders (
    scope      text COLLATE "C" NOT NULL CHECK (scope = 'none'),
    identifier text COLLATE "C" NOT NULL CHECK (substr(identifier, 1, 6) = 'scope:' AND octet_length(identifier) BETWEEN 7 AND 134),
    holder     text COLLATE "C" NOT NULL CHECK (holder ~ '^instance-[0-9a-f]{32}$'),
    PRIMARY KEY (identifier, holder)
);

ALTER TABLE gateway.scope_removal_holders ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.scope_removal_holders FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.scope_removal_holders
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));

-- the row 'none' and one row for each identifier recorded, every one live
ALTER TABLE gateway.scope_identifiers NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.scope_rows NO FORCE ROW LEVEL SECURITY;
INSERT INTO gateway.scope_rows (scope, "row", state) VALUES ('none', 'none', NULL);
INSERT INTO gateway.scope_rows (scope, "row", state) SELECT 'none', identifier, state FROM gateway.scope_identifiers ORDER BY identifier;
ALTER TABLE gateway.scope_identifiers FORCE ROW LEVEL SECURITY;

-- the eleven keys, each validated against the rows there
ALTER TABLE gateway.series NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.series ADD CONSTRAINT series_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.series VALIDATE CONSTRAINT series_scope_row_fkey;
ALTER TABLE gateway.series FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.session_labels NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.session_labels ADD CONSTRAINT session_labels_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.session_labels VALIDATE CONSTRAINT session_labels_scope_row_fkey;
ALTER TABLE gateway.session_labels FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.blobs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.blobs ADD CONSTRAINT blobs_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.blobs VALIDATE CONSTRAINT blobs_scope_row_fkey;
ALTER TABLE gateway.blobs FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.capture_pins NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.capture_pins ADD CONSTRAINT capture_pins_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.capture_pins VALIDATE CONSTRAINT capture_pins_scope_row_fkey;
ALTER TABLE gateway.capture_pins FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.documents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.documents ADD CONSTRAINT documents_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.documents VALIDATE CONSTRAINT documents_scope_row_fkey;
ALTER TABLE gateway.documents FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.limit_rates NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.limit_rates ADD CONSTRAINT limit_rates_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.limit_rates VALIDATE CONSTRAINT limit_rates_scope_row_fkey;
ALTER TABLE gateway.limit_rates FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.action_entries NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_entries ADD CONSTRAINT action_entries_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.action_entries VALIDATE CONSTRAINT action_entries_scope_row_fkey;
ALTER TABLE gateway.action_entries FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.action_records NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_records ADD CONSTRAINT action_records_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.action_records VALIDATE CONSTRAINT action_records_scope_row_fkey;
ALTER TABLE gateway.action_records FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.action_attempts NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_attempts ADD CONSTRAINT action_attempts_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.action_attempts VALIDATE CONSTRAINT action_attempts_scope_row_fkey;
ALTER TABLE gateway.action_attempts FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.action_key_index NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.action_key_index ADD CONSTRAINT action_key_index_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.action_key_index VALIDATE CONSTRAINT action_key_index_scope_row_fkey;
ALTER TABLE gateway.action_key_index FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.entry_citations NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.entry_citations ADD CONSTRAINT entry_citations_scope_row_fkey FOREIGN KEY (scope) REFERENCES gateway.scope_rows ("row") NOT VALID;
ALTER TABLE gateway.entry_citations VALIDATE CONSTRAINT entry_citations_scope_row_fkey;
ALTER TABLE gateway.entry_citations FORCE ROW LEVEL SECURITY;

ALTER TABLE gateway.scope_rows FORCE ROW LEVEL SECURITY;
