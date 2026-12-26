-- 0008_alerts.up.sql
-- Downstream alert projection written by the outbox consumer. The findings
-- table remains the synchronous source of truth; alerts are the idempotent
-- delivery effect of finding.created events consumed from Redis Streams.

CREATE TABLE IF NOT EXISTS public.alerts (
    id              BIGSERIAL PRIMARY KEY,
    event_id        TEXT NOT NULL UNIQUE CHECK (event_id <> ''),
    finding_id      TEXT NOT NULL REFERENCES public.findings(id) ON DELETE CASCADE,
    tenant_id       TEXT NOT NULL CHECK (tenant_id <> ''),
    severity        TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title           TEXT NOT NULL CHECK (title <> ''),
    payload         JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS alerts_tenant_created_idx
    ON public.alerts (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS alerts_finding_idx
    ON public.alerts (finding_id);
