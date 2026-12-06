-- The PostgreSQL storage kind, schema version 13: what a write names is
-- held by a foreign key (ADR-0072; docs/postgresql-store.md, "Retention by
-- acknowledgment" and "Descriptor captures"; issues #690 and #689).
--
-- gateway store retain removes the sessions it removes beside live
-- instances, holding none of them. A reference an instance writes is held
-- by the database instead: the row it names is referenced by a foreign key
-- in the transaction that writes the reference, so the key's check holds
-- that row (FOR KEY SHARE, the lock an insert takes already for an entry's
-- series) until the commit, and refuses the write where the row is gone.
-- The run-time role takes no lock by a statement of its own, and holds no
-- privilege past SELECT and INSERT on any of these tables: a foreign key's
-- check runs as the referenced table's owner, and not under row security.
--
-- gateway.entries.payload is the payload a receipt's write retained, by the
-- name the receipt's resultDigest gives it, in the receipt's scope; NULL
-- where the write retained none (the source keeps no payload), and in every
-- row from before this version, which names its payload by its bytes alone.
-- No row is backfilled. The index serves the key's check when a payload's
-- row is removed, and retain's question of whether a receipt names it.
--
-- gateway.entry_citations holds one row for each session a receipt cites,
-- of the receipt's scope. The reference to the receipt is checked at the
-- commit (DEFERRABLE INITIALLY DEFERRED), so the citation rows are inserted
-- before the receipt they belong to, in the cited sessions' name order. The
-- cited session is named by its name alone, which is one across scopes: a
-- receipt of no scope holds a session of a scope identifier it cites. The
-- index on the cited session serves the key's check when a session's row
-- is removed, and retain's question of whether a receipt cites it.
--
-- gateway.capture_pins holds the snapshot and the statement of each
-- descriptor capture gateway connect retained (ADR-0071), each by its
-- blob's name in its scope: gateway connect puts the two blobs and inserts
-- their rows in one transaction, and a start that has checked a capture
-- inserts its rows where they are missing. A row is removed only with its
-- scope, by gateway store remove-scope.
--
-- The new tables carry a scope, under the policy of every scoped table:
-- row security enabled and forced, a transaction reading and writing the
-- rows of the scope it sets alone. grants.sql gives the run-time role
-- SELECT and INSERT on them and nothing more.
--
-- The migration runs with every instance stopped: gateway store migrate
-- holds every row of the start lease and is refused while one is live. An
-- instance starts only on the schema its binary carries, so on a database
-- at this version every writer writes these references.

-- The key on the payload is checked against the rows there when it is
-- added, by a query of both tables: the forcing of row security on the
-- owner is lifted for that statement alone and restored in this
-- transaction (docs/postgresql-store.md, "The migration"). Every row there
-- holds NULL, which the key does not check.
ALTER TABLE gateway.entries ADD COLUMN payload text COLLATE "C";

ALTER TABLE gateway.entries NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.blobs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.entries
    ADD FOREIGN KEY (scope, payload) REFERENCES gateway.blobs (scope, name);
ALTER TABLE gateway.entries FORCE ROW LEVEL SECURITY;
ALTER TABLE gateway.blobs FORCE ROW LEVEL SECURITY;

CREATE INDEX entries_scope_payload_idx ON gateway.entries (scope, payload) WHERE payload IS NOT NULL;

CREATE TABLE gateway.entry_citations (
    scope  text COLLATE "C" NOT NULL CHECK (scope = 'none' OR (substr(scope, 1, 6) = 'scope:' AND octet_length(scope) BETWEEN 7 AND 134)),
    series text COLLATE "C" NOT NULL,
    name   text COLLATE "C" NOT NULL,
    cited  text COLLATE "C" NOT NULL,
    PRIMARY KEY (series, name, cited),
    FOREIGN KEY (series, name) REFERENCES gateway.entries (series, name) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (cited) REFERENCES gateway.series (name)
);

CREATE INDEX entry_citations_cited_idx ON gateway.entry_citations (cited);

ALTER TABLE gateway.entry_citations ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.entry_citations FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.entry_citations
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));

CREATE TABLE gateway.capture_pins (
    scope text COLLATE "C" NOT NULL CHECK (scope = 'none' OR (substr(scope, 1, 6) = 'scope:' AND octet_length(scope) BETWEEN 7 AND 134)),
    blob  text COLLATE "C" NOT NULL,
    PRIMARY KEY (scope, blob),
    FOREIGN KEY (scope, blob) REFERENCES gateway.blobs (scope, name)
);

ALTER TABLE gateway.capture_pins ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway.capture_pins FORCE ROW LEVEL SECURITY;
CREATE POLICY scope_of_the_transaction ON gateway.capture_pins
    USING (scope = pg_catalog.current_setting('gateway.scope', true))
    WITH CHECK (scope = pg_catalog.current_setting('gateway.scope', true));
