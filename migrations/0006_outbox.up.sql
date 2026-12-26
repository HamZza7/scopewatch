-- 0006_outbox.up.sql
-- Transactional outbox for Redis Streams and per-consumer-group idempotency.
-- Events are inserted in the same transaction as the state change; the relay
-- publishes unpublished rows with XADD and marks them, while consumers record
-- (consumer_group, event_id) inside their handler transaction so redelivery
-- and duplicate relays never apply an effect twice.

CREATE TABLE IF NOT EXISTS public.outbox (
    seq             BIGSERIAL NOT NULL UNIQUE,
    id              TEXT PRIMARY KEY CHECK (id <> ''),
    topic           TEXT NOT NULL CHECK (topic <> ''),
    tenant_id       TEXT,
    payload         JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at    TIMESTAMPTZ,
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error      TEXT,
    stream_id       TEXT
);

CREATE INDEX IF NOT EXISTS outbox_unpublished_seq_idx
    ON public.outbox (seq) WHERE published_at IS NULL;

CREATE TABLE IF NOT EXISTS public.stream_consumed (
    consumer_group  TEXT NOT NULL CHECK (consumer_group <> ''),
    event_id        TEXT NOT NULL CHECK (event_id <> ''),
    stream_id       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'processed'
                    CHECK (status IN ('processed', 'dead_lettered')),
    processed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer_group, event_id)
);

CREATE INDEX IF NOT EXISTS stream_consumed_processed_idx
    ON public.stream_consumed (processed_at DESC);
