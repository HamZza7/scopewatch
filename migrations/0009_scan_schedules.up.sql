-- 0009_scan_schedules.up.sql
-- Recurring scan definitions. Each row describes a target/manifest pair that
-- should be re-probed on a fixed interval without an operator re-submitting
-- POST /v1/scans by hand. The scheduler loop claims due rows with
-- FOR UPDATE SKIP LOCKED and advances next_run_at in the same statement, so
-- multiple asm-core instances sharing one database never double-dispatch
-- the same schedule.

CREATE TABLE IF NOT EXISTS public.scan_schedules (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL CHECK (tenant_id <> ''),
    manifest_id         TEXT NOT NULL CHECK (manifest_id <> ''),
    target              JSONB NOT NULL,
    options             JSONB NOT NULL DEFAULT '{}'::jsonb,
    interval_seconds    BIGINT NOT NULL CHECK (interval_seconds > 0),
    enabled             BOOLEAN NOT NULL DEFAULT true,
    next_run_at         TIMESTAMPTZ NOT NULL,
    last_scan_id        TEXT,
    last_run_at         TIMESTAMPTZ,
    last_error          TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS scan_schedules_due_idx
    ON public.scan_schedules (next_run_at)
    WHERE enabled;

CREATE INDEX IF NOT EXISTS scan_schedules_tenant_idx
    ON public.scan_schedules (tenant_id, created_at DESC);
