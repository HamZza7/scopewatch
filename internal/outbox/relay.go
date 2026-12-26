package outbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hamzza7/scopewatch/pkg/canonicaljson"
)

const (
	defaultRelayBatchSize = 100
	maxRelayBatchSize     = 1000
	defaultRelayPoll      = 200 * time.Millisecond
)

// RelayOptions configures a Relay. Zero values select defaults.
type RelayOptions struct {
	Stream    string
	BatchSize int
	Metrics   Metrics
	// PollInterval is used by Run between empty batches (default 200ms).
	PollInterval time.Duration
}

// Relay publishes committed outbox rows to a Redis Stream. Rows are selected
// with FOR UPDATE SKIP LOCKED, published with XADD, and marked in the same
// database transaction. A crash between XADD and COMMIT gives at-least-once
// redelivery; consumers deduplicate by event ID.
type Relay struct {
	db           *sql.DB
	rdb          redis.UniversalClient
	stream       string
	batchSize    int
	pollInterval time.Duration
	metrics      Metrics
}

// NewRelay validates dependencies and builds a Relay.
func NewRelay(db *sql.DB, rdb redis.UniversalClient, opts RelayOptions) (*Relay, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidRelay)
	}
	if rdb == nil {
		return nil, fmt.Errorf("%w: nil redis client", ErrInvalidRelay)
	}
	if opts.BatchSize < 0 || opts.BatchSize > maxRelayBatchSize {
		return nil, fmt.Errorf("%w: batch size must be between 0 and %d", ErrInvalidRelay, maxRelayBatchSize)
	}
	if opts.PollInterval < 0 {
		return nil, fmt.Errorf("%w: poll interval must be >= 0", ErrInvalidRelay)
	}
	batch := opts.BatchSize
	if batch == 0 {
		batch = defaultRelayBatchSize
	}
	poll := opts.PollInterval
	if poll == 0 {
		poll = defaultRelayPoll
	}
	stream := opts.Stream
	if stream == "" {
		stream = DefaultStream
	}
	return &Relay{
		db:           db,
		rdb:          rdb,
		stream:       stream,
		batchSize:    batch,
		pollInterval: poll,
		metrics:      opts.Metrics,
	}, nil
}

// RelayOnce publishes at most one batch of unpublished outbox events and
// returns the number of events successfully published.
func (r *Relay) RelayOnce(ctx context.Context) (int, error) {
	if r == nil || r.db == nil || r.rdb == nil {
		return 0, fmt.Errorf("%w: relay is not configured", ErrInvalidRelay)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		r.recordError()
		return 0, fmt.Errorf("outbox: relay begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `
SELECT id, topic, COALESCE(tenant_id, ''), payload, created_at, attempts
FROM public.outbox
WHERE published_at IS NULL
ORDER BY seq
LIMIT $1
FOR UPDATE SKIP LOCKED`, r.batchSize)
	if err != nil {
		r.recordError()
		return 0, fmt.Errorf("outbox: relay select: %w", err)
	}
	var events []Event
	for rows.Next() {
		var ev Event
		var payload []byte
		var attempts int
		if err := rows.Scan(&ev.ID, &ev.Topic, &ev.TenantID, &payload, &ev.CreatedAt, &attempts); err != nil {
			_ = rows.Close()
			r.recordError()
			return 0, fmt.Errorf("outbox: relay scan: %w", err)
		}
		canon, err := canonicaljson.Canonicalize(payload)
		if err != nil {
			_ = rows.Close()
			r.recordError()
			return 0, fmt.Errorf("outbox: canonicalize payload %s: %w", ev.ID, err)
		}
		ev.Payload = json.RawMessage(canon)
		ev.CreatedAt = ev.CreatedAt.UTC()
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		r.recordError()
		return 0, fmt.Errorf("outbox: relay rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		r.recordError()
		return 0, fmt.Errorf("outbox: relay close rows: %w", err)
	}

	for _, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			r.recordError()
			return 0, fmt.Errorf("outbox: marshal %s: %w", ev.ID, err)
		}
		streamID, err := r.rdb.XAdd(ctx, &redis.XAddArgs{
			Stream: r.stream,
			Values: map[string]any{
				"event_id": ev.ID,
				"topic":    ev.Topic,
				"event":    string(raw),
			},
		}).Result()
		if err != nil {
			_ = tx.Rollback()
			// Events [0,i) were already XADDed but not committed. They will be
			// published again on the next relay attempt (at-least-once); the
			// consumer idempotency table absorbs the duplicates.
			r.recordPublishError(ctx, ev.ID, err)
			r.recordError()
			return 0, fmt.Errorf("outbox: xadd %s: %w", ev.ID, err)
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE public.outbox
SET published_at = now(), attempts = attempts + 1, last_error = NULL, stream_id = $2
WHERE id = $1`, ev.ID, streamID); err != nil {
			r.recordError()
			return 0, fmt.Errorf("outbox: mark %s published: %w", ev.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		r.recordError()
		return 0, fmt.Errorf("outbox: relay commit: %w", err)
	}
	if len(events) > 0 && r.metrics != nil {
		r.metrics.OutboxPublished(len(events))
	}
	return len(events), nil
}

func (r *Relay) recordError() {
	if r.metrics != nil {
		r.metrics.OutboxRelayError()
	}
}

// recordPublishError is a best-effort diagnostic update after the publish
// transaction has rolled back. It never overrides the original Redis error.
func (r *Relay) recordPublishError(ctx context.Context, eventID string, cause error) {
	if r.db == nil {
		return
	}
	_, _ = r.db.ExecContext(ctx, `
UPDATE public.outbox
SET attempts = attempts + 1, last_error = $2
WHERE id = $1 AND published_at IS NULL`, eventID, cause.Error())
}

// Run relays batches until ctx is cancelled. Transient errors are returned so
// the caller can apply its own backoff; ctx cancellation returns nil.
func (r *Relay) Run(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		n, err := r.RelayOnce(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return err
		}
		if n == 0 {
			timer := time.NewTimer(r.pollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
	}
}
