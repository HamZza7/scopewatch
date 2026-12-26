-- 0007_scans_findings.up.sql
-- Core service job queue, findings store, and snapshot observation log used
-- to reconstruct diff-engine state after a restart.

CREATE TABLE IF NOT EXISTS public.scans (
    id              TEXT PRIMARY KEY CHECK (id <> ''),
    tenant_id       TEXT NOT NULL CHECK (tenant_id <> ''),
    manifest_id     TEXT NOT NULL CHECK (manifest_id <> ''),
    target          JSONB NOT NULL,
    options         JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          TEXT NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    attempt         INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    not_before      TIMESTAMPTZ NOT NULL DEFAULT now(),
    error_code      TEXT,
    error           TEXT,
    result          JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    CONSTRAINT scans_finished_after_started CHECK (finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at)
);

CREATE INDEX IF NOT EXISTS scans_queue_idx
    ON public.scans (not_before, created_at) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS scans_tenant_created_idx
    ON public.scans (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS scans_status_idx
    ON public.scans (status);

CREATE TABLE IF NOT EXISTS public.findings (
    id              TEXT PRIMARY KEY CHECK (id <> ''),
    scan_id         TEXT REFERENCES public.scans(id) ON DELETE SET NULL,
    tenant_id       TEXT NOT NULL CHECK (tenant_id <> ''),
    asset_id        BIGINT NOT NULL REFERENCES public.assets(id) ON DELETE CASCADE,
    asset_type      TEXT NOT NULL CHECK (asset_type <> ''),
    asset_key       TEXT NOT NULL CHECK (asset_key <> ''),
    kind            TEXT NOT NULL CHECK (kind <> ''),
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title           TEXT NOT NULL CHECK (title <> ''),
    summary         TEXT NOT NULL DEFAULT '',
    evidence        JSONB NOT NULL,
    annotation      JSONB,
    annotation_error TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS findings_tenant_created_idx
    ON public.findings (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS findings_asset_created_idx
    ON public.findings (asset_id, created_at DESC);
CREATE INDEX IF NOT EXISTS findings_scan_idx
    ON public.findings (scan_id);

-- One row per observation (not per distinct snapshot). Diff-engine state is
-- replayed from this log in order when a scan touches an asset for the first
-- time in a process. Rows are removed by ON DELETE CASCADE when retention
-- deletes the referenced snapshot row.
CREATE TABLE IF NOT EXISTS public.snapshot_observations (
    id              BIGSERIAL PRIMARY KEY,
    asset_id        BIGINT NOT NULL REFERENCES public.assets(id) ON DELETE CASCADE,
    snapshot_id     BIGINT NOT NULL REFERENCES public.asset_snapshots(id) ON DELETE CASCADE,
    observed_at     TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS snapshot_observations_asset_id_idx
    ON public.snapshot_observations (asset_id, id);
CREATE INDEX IF NOT EXISTS snapshot_observations_snapshot_idx
    ON public.snapshot_observations (snapshot_id);
