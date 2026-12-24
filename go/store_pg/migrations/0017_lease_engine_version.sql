-- The PostgreSQL storage kind, schema version 17: the engine configuration
-- version of each instance of the start lease (ADR-0091;
-- docs/postgresql-store.md, "Several instances on one database").
--
-- Each row of the start lease records the engine configuration version
-- (engineVersion) of the instance that holds it, as its configuration
-- spells it: a decimal integer with no leading zero. The instances serving
-- one database at once run one version: a start is refused beside a live
-- row of another version, either way round, and beside a live row that
-- records none (admitBeside). The take of a row writes it, the takeover of
-- an expired row and a new row's take alike, in either mode: a row taken
-- over carries its taker's version, never its last holder's. A renewal, a
-- release and a stopping mark leave it as it is.
--
-- A row from before this version records none: NULL, and the column has no
-- default, since what version that row's instance ran is not known. The
-- migration runs with every instance stopped, as every migration does, so
-- no such row is live; one that is taken over is written with its taker's
-- version. The run-time role holds INSERT and UPDATE on the table already
-- (grants.sql), and the grants are unchanged.
--
-- The migration is one-way: a gateway whose migrations end at version 16
-- refuses a database at this version, at its start and at its gateway store
-- migrate.

ALTER TABLE gateway.start_lease ADD COLUMN engine_version text COLLATE "C"
    CHECK (engine_version ~ '^[1-9][0-9]{0,8}$');
