-- The PostgreSQL storage kind, schema version 14: a session label of the
-- nonce form names itself (ADR-0051, amended 2026-12-06;
-- docs/postgresql-store.md, "Session labels").
--
-- From engine configuration version 58 a label of the nonce form -- one to
-- sixteen lowercase letters, a hyphen and 64 lowercase hexadecimal
-- characters, a value a caller drew at random -- is its own session's id,
-- where the gateway minted one before. Its row of gateway.session_labels
-- then holds the label as its series. The check of series admits that
-- alone beside a minted id: a series of the nonce form equal to its row's
-- own label. UNIQUE (series) is as it was, so one id is one row across
-- every namespace: the same value labelled in a second scope is refused at
-- its record. Every row already there names a minted id, which the check
-- admits as before. The grants are unchanged.

ALTER TABLE gateway.session_labels DROP CONSTRAINT session_labels_series_check;
ALTER TABLE gateway.session_labels ADD CONSTRAINT session_labels_series_check
    CHECK (series ~ '^[0-9a-f]{32}$' OR (series = label AND series ~ '^[a-z]{1,16}-[0-9a-f]{64}$'));
