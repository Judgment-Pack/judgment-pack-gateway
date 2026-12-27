-- The PostgreSQL storage kind, schema version 23: a series row carries the
-- time the database made it (docs/postgresql-store.md, "Schema version 23";
-- ADR-0099 §2).
--
-- gateway.series gains made, the database's clock_timestamp() at the row's
-- insert, written by the column's default alone: grants.sql narrows the
-- run-time role's INSERT on the table to the columns scope, name and
-- holder, so no instance names it. gateway store retain reads it to clear
-- an empty row no one names once the retention window has passed since it
-- was made (ADR-0099 §1).
--
-- The column is added with no default, so every row there before reads
-- NULL: its age is not known, and no run clears it. The default is set
-- after, and applies to the rows inserted from then on alone. Neither
-- statement rewrites or scans the table: each is a change of the catalog,
-- made under the table's lock for as long as that takes.

ALTER TABLE gateway.series ADD COLUMN made timestamptz;
ALTER TABLE gateway.series ALTER COLUMN made SET DEFAULT pg_catalog.clock_timestamp();
