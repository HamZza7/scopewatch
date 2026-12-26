-- 0004_assets_snapshots.up.sql
-- Canonical asset registry, content-hash deduplicated snapshots and retention
-- run history. Snapshots keep one row per (asset_id, content_hash) and count
-- repeated observations instead of storing duplicates.

CREATE TABLE IF NOT EXISTS assets (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       TEXT NOT NULL CHECK (tenant_id <> ''),
    asset_type      TEXT NOT NULL CHECK (asset_type <> ''),
    canonical_key   TEXT NOT NULL CHECK (canonical_key <> ''),
    display_name    TEXT,
    first_seen_at   TIMESTAMPTZ NOT NULL,
    last_seen_at    TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, asset_type, canonical_key),
    CONSTRAINT assets_seen_order CHECK (last_seen_at >= first_seen_at)
);

CREATE INDEX IF NOT EXISTS assets_tenant_type_idx
    ON assets (tenant_id, asset_type);

CREATE TABLE IF NOT EXISTS asset_snapshots (
    id                  BIGSERIAL PRIMARY KEY,
    asset_id            BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    content_hash        CHAR(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    data                JSONB NOT NULL,
    manifest_id         TEXT,
    observation_count   INTEGER NOT NULL DEFAULT 1 CHECK (observation_count >= 1),
    first_observed_at   TIMESTAMPTZ NOT NULL,
    last_observed_at    TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (asset_id, content_hash),
    CONSTRAINT asset_snapshots_seen_order CHECK (last_observed_at >= first_observed_at)
);

CREATE INDEX IF NOT EXISTS asset_snapshots_asset_recent_idx
    ON asset_snapshots (asset_id, last_observed_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS asset_snapshots_last_observed_idx
    ON asset_snapshots (last_observed_at);

CREATE TABLE IF NOT EXISTS retention_runs (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           TEXT,
    asset_type          TEXT,
    max_age_seconds     BIGINT NOT NULL CHECK (max_age_seconds > 0),
    keep_last           INTEGER NOT NULL CHECK (keep_last >= 0),
    cutoff_at           TIMESTAMPTZ NOT NULL,
    started_at          TIMESTAMPTZ NOT NULL,
    finished_at         TIMESTAMPTZ NOT NULL,
    deleted_snapshots   BIGINT NOT NULL DEFAULT 0 CHECK (deleted_snapshots >= 0),
    status              TEXT NOT NULL CHECK (status IN ('completed', 'failed'))
);

CREATE INDEX IF NOT EXISTS retention_runs_started_idx
    ON retention_runs (started_at DESC);
