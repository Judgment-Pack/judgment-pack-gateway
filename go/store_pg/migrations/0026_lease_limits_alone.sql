-- The PostgreSQL storage kind, schema version 26: the mark of an instance
-- counting the request limits alone, on its row of the start lease
-- (ADR-0100 §7, amendment of 2026-12-28; docs/postgresql-store.md, "Schema
-- version 26").
--
-- Under limits.shared an instance that cannot lease in time counts each
-- scope's rate alone, at ceil(limit/n), from its own bucket (ADR-0061 §4).
-- It writes n on its own row while it does, and NULL once it counts
-- together again; the instances still sharing read the live rows' marks at
-- each count of the instances and lease each scope's row at the rate and
-- burst left by the alone instances' shares. NULL is an instance counting
-- together, or not under limits.shared. The take of a row writes it NULL,
-- the takeover of an expired row and a new row's take alike, so a row
-- taken over never carries its last holder's mark; each renewal writes it
-- as the instance counts at that moment, and a move to alone or back is
-- written by a renewal sent at once.
--
-- A row from before this version reads NULL, which is a row counting
-- together: the migration runs with every instance stopped, as every
-- migration does, so no row is live, and the next take over a row writes
-- it again. The run-time role holds UPDATE on the table already
-- (grants.sql), and the grants are unchanged. A new column refers to
-- nothing, so it needs no index.
--
-- The migration is one-way: a gateway whose migrations end at version 25
-- refuses a database at this version, at its start and at its gateway store
-- migrate.

ALTER TABLE gateway.start_lease ADD COLUMN limits_alone integer
    CHECK (limits_alone >= 1);
