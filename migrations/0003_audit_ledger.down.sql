-- 0003_audit_ledger.down.sql
-- Rollback is destructive and requires an explicit operator decision; the
-- application must be stopped first so no writer can append into a dropped table.

BEGIN;

DROP TRIGGER IF EXISTS audit_ledger_no_truncate ON audit_ledger;
DROP TRIGGER IF EXISTS audit_ledger_no_update_delete ON audit_ledger;
DROP FUNCTION IF EXISTS asm_audit_ledger_immutable();
DROP TABLE IF EXISTS audit_ledger_checkpoint;
DROP TABLE IF EXISTS audit_ledger;

COMMIT;
