-- The PostgreSQL storage kind, schema version 19: the mark that a store's
-- references are recorded complete (docs/postgresql-store.md, "Recording
-- the references"; issue #829).
--
-- Schema version 13 records the references a write makes: a row of
-- gateway.entry_citations for each session a receipt cites, and
-- gateway.entries.payload for the payload its write retained. Migration 13
-- backfilled nothing, and a row does not say which version wrote it, so no
-- read of the rows tells whether they are complete. gateway store retain
-- therefore reads the bytes of every receipt of every scope to find what
-- they name. This table says where the rows are complete: there, retain
-- reads the citations of the sessions it removes by their index and the
-- receipts of those sessions alone.
--
-- One row at most, of no scope: whether the references are complete; the
-- key, in (row scope, series, name) order, after which gateway store
-- record-references reads its next page of receipts ('' in each where it
-- has read none); and, where the command completed it, when, by the
-- command host's clock (NULL where this migration set it, which reads no
-- clock). It is the owner's: the run-time role holds no privilege on it
-- (grants.sql), so an instance neither reads nor writes it. No command
-- removes its row, and none sets it back to incomplete.
--
-- The row is inserted complete here only where gateway.entries holds no
-- row of any scope: a store with no receipt has every reference recorded,
-- and every write at this version records its own. The table is read with
-- the forcing of row security lifted for this statement alone and restored
-- in this transaction, as migration 13 reads it (docs/postgresql-store.md,
-- "The migration"). A store holding receipts gets no row, and gateway store
-- record-references records what they name and then inserts it. Nothing is
-- backfilled here: the migration runs with every instance stopped, and a
-- backfill of a large store would keep them stopped for its length.
--
-- The migration is one-way: a gateway whose migrations end at version 18
-- refuses a database at this version, at its start and at its gateway store
-- migrate.

CREATE TABLE gateway.references_recorded (
    singleton    boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    complete     boolean NOT NULL,
    next_scope   text COLLATE "C" NOT NULL CHECK (next_scope = '' OR next_scope = 'none' OR (substr(next_scope, 1, 6) = 'scope:' AND octet_length(next_scope) BETWEEN 7 AND 134)),
    next_series  text COLLATE "C" NOT NULL,
    next_name    text COLLATE "C" NOT NULL,
    completed_at timestamptz CHECK (pg_catalog.isfinite(completed_at)),
    CHECK (complete OR completed_at IS NULL)
);

ALTER TABLE gateway.entries NO FORCE ROW LEVEL SECURITY;
INSERT INTO gateway.references_recorded (complete, next_scope, next_series, next_name)
    SELECT true, '', '', '' WHERE NOT EXISTS (SELECT 1 FROM gateway.entries);
ALTER TABLE gateway.entries FORCE ROW LEVEL SECURITY;
