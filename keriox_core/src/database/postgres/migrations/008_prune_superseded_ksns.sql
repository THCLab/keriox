-- Superseded key state notices used to stay in ksns for good. Keep only the
-- accepted ones; Postgres has no reply escrow holding others.
DELETE FROM ksns
WHERE NOT EXISTS (
    SELECT 1 FROM accepted_ksns WHERE accepted_ksns.digest = ksns.digest
);
