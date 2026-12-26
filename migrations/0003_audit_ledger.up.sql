-- 0003_audit_ledger.up.sql
-- Append-only, hash-chained audit ledger backing the fsynced JSONL mirror.
-- Apply with a dedicated migrator role; runtime services never own these tables.

BEGIN;

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq             BIGINT PRIMARY KEY,
    ledger_id       TEXT NOT NULL,
    occurred_at     TIMESTAMPTZ NOT NULL,
    prev_hash       CHAR(64) NOT NULL,
    hash            CHAR(64) NOT NULL UNIQUE,
    event_type      TEXT NOT NULL,
    actor           TEXT,
    manifest_id     TEXT,
    manifest_hash   TEXT,
    session_id      TEXT,
    decision_id     TEXT,
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT audit_ledger_seq_nonnegative CHECK (seq >= 0),
    CONSTRAINT audit_ledger_prev_hash_hex CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT audit_ledger_hash_hex CHECK (hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE IF NOT EXISTS audit_ledger_checkpoint (
    id              SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    ledger_id       TEXT NOT NULL,
    seq             BIGINT NOT NULL REFERENCES audit_ledger(seq),
    hash            CHAR(64) NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Reject UPDATE/DELETE even for table owners. Append happens only through
-- INSERT inside the single-writer SELECT ... FOR UPDATE transaction.
CREATE OR REPLACE FUNCTION asm_audit_ledger_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_ledger is append-only (% rejected)', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS audit_ledger_no_update_delete ON audit_ledger;
CREATE TRIGGER audit_ledger_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION asm_audit_ledger_immutable();

DROP TRIGGER IF EXISTS audit_ledger_no_truncate ON audit_ledger;
CREATE TRIGGER audit_ledger_no_truncate
    BEFORE TRUNCATE ON audit_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION asm_audit_ledger_immutable();

REVOKE UPDATE, DELETE, TRUNCATE ON audit_ledger FROM PUBLIC;
-- asm_app is provisioned by the deployment's role bootstrap. Keep this
-- migration runnable in clean databases (local tests, first install) while
-- still locking the table down whenever the runtime role exists.
DO $revoke$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'asm_app') THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON audit_ledger FROM asm_app;
        REVOKE ALL ON audit_ledger FROM asm_app;
    END IF;
END
$revoke$;

COMMIT;
