-- The PostgreSQL storage kind, schema version 15: the stopping mark of a
-- row of the start lease (ADR-0084, decision 3; docs/postgresql-store.md,
-- "Several instances on one database").
--
-- An instance that hands its sessions over marks its own row as stopping
-- at its first stop signal: stopping_since, the database's time when the
-- mark is written, and stopping_seconds, the instance's own stop bound in
-- whole seconds. Both are NULL on a row not marked, and on every row from
-- before this version; the check admits no row that holds one of them
-- without the other. stopping_since is a finite time, as renewed and
-- expires are; stopping_seconds is not negative. Neither has a default.
--
-- A mark is its holder's alone. Rows are reused, so the take of a row --
-- the takeover of an expired one and a new row alike -- writes both NULL:
-- an instance that takes over a stopped instance's row never inherits its
-- mark. The run-time role holds UPDATE on the table already (grants.sql),
-- and the grants are unchanged.

ALTER TABLE gateway.start_lease
    ADD COLUMN stopping_since timestamptz CHECK (pg_catalog.isfinite(stopping_since)),
    ADD COLUMN stopping_seconds integer CHECK (stopping_seconds >= 0);
ALTER TABLE gateway.start_lease
    ADD CONSTRAINT start_lease_stopping_check CHECK ((stopping_since IS NULL) = (stopping_seconds IS NULL));
