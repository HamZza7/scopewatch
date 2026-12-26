package outbox

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	defaultMaxAttempts  = 3
	defaultRetryBackoff = 50 * time.Millisecond
	defaultBlock        = 2 * time.Second
	defaultCount        = 10
	defaultClaimMinIdle = 30 * time.Second
)

// Handler applies one event. It runs inside a PostgreSQL transaction that
// also contains the (consumer_group, event_id) idempotency record. Returning
// an error rolls the transaction back, so retries and redeliveries never
// observe partial effects. Handlers must not commit or roll back tx
// themselves and must honour ctx cancellation.
type Handler func(ctx context.Context, tx *sql.Tx, event Event) error

// ConsumerOptions configures a Consumer. Zero values select defaults, except
// Group and Handler which are required.
type ConsumerOptions struct {
	Group       string
	Name        string // consumer identity within the group; default host-pid-rand
	Stream      string
	DLQStream   string
	Handler     Handler
	MaxAttempts int
	// RetryBackoff is the delay between inline handler attempts (default 50ms).
	RetryBackoff time.Duration
	// Block is the XREADGROUP block duration. Zero selects 2s; a negative
	// value disables blocking, which is useful for tests and one-shot drains.
	Block time.Duration
	Count int64
	// ClaimMinIdle controls XAUTOCLAIM recovery of pending entries abandoned
	// by other consumers. Zero selects 30s; negative disables claiming.
	ClaimMinIdle time.Duration
	Metrics      Metrics
}

// Consumer reads a Redis Stream as part of a consumer group, executes Handler
// transactionally with idempotency, retries inline, and dead-letters events
// that keep failing.
type Consumer struct {
	db           *sql.DB
	rdb          redis.UniversalClient
	group        string
	name         string
	stream       string
	dlqStream    string
	handler      Handler
	maxAttempts  int
	retryBackoff time.Duration
	block        time.Duration
	count        int64
	claimMinIdle time.Duration
	metrics      Metrics
}

// RunStats summarizes one RunOnce or RecoverPending call.
type RunStats struct {
	Received     int
	Processed    int
	Duplicates   int
	DeadLettered int
}

// DeadLetter is the JSON envelope stored on the DLQ stream when an event
// exhausts its handler attempts.
type DeadLetter struct {
	Event          Event     `json:"event"`
	Error          string    `json:"error"`
	Attempts       int       `json:"attempts"`
	ConsumerGroup  string    `json:"consumer_group"`
	SourceStream   string    `json:"source_stream"`
	SourceStreamID string    `json:"source_stream_id"`
	DeadLetteredAt time.Time `json:"dead_lettered_at"`
}

// NewConsumer validates options and constructs a Consumer.
func NewConsumer(db *sql.DB, rdb redis.UniversalClient, opts ConsumerOptions) (*Consumer, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: nil database", ErrInvalidConsumer)
	}
	if rdb == nil {
		return nil, fmt.Errorf("%w: nil redis client", ErrInvalidConsumer)
	}
	opts.Group = strings.TrimSpace(opts.Group)
	if opts.Group == "" {
		return nil, fmt.Errorf("%w: group is required", ErrInvalidConsumer)
	}
	if opts.Handler == nil {
		return nil, fmt.Errorf("%w: handler is required", ErrInvalidConsumer)
	}
	if opts.MaxAttempts < 0 {
		return nil, fmt.Errorf("%w: max attempts must be >= 0", ErrInvalidConsumer)
	}
	if opts.RetryBackoff < 0 {
		return nil, fmt.Errorf("%w: retry backoff must be >= 0", ErrInvalidConsumer)
	}
	if opts.Count < 0 {
		return nil, fmt.Errorf("%w: count must be >= 0", ErrInvalidConsumer)
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = defaultMaxAttempts
	}
	retryBackoff := opts.RetryBackoff
	if retryBackoff == 0 {
		retryBackoff = defaultRetryBackoff
	}
	block := opts.Block
	if block == 0 {
		block = defaultBlock
	} else if block < 0 {
		block = -1
	}
	count := opts.Count
	if count == 0 {
		count = defaultCount
	}
	claimMinIdle := opts.ClaimMinIdle
	if claimMinIdle == 0 {
		claimMinIdle = defaultClaimMinIdle
	}
	stream := opts.Stream
	if stream == "" {
		stream = DefaultStream
	}
	dlq := opts.DLQStream
	if dlq == "" {
		dlq = DefaultDLQStream
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = defaultConsumerName()
	}
	return &Consumer{
		db:           db,
		rdb:          rdb,
		group:        opts.Group,
		name:         name,
		stream:       stream,
		dlqStream:    dlq,
		handler:      opts.Handler,
		maxAttempts:  maxAttempts,
		retryBackoff: retryBackoff,
		block:        block,
		count:        count,
		claimMinIdle: claimMinIdle,
		metrics:      opts.Metrics,
	}, nil
}

func defaultConsumerName() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "asm"
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	return fmt.Sprintf("%s-%d-%s", host, os.Getpid(), hex.EncodeToString(b[:]))
}

// EnsureGroup creates the stream and consumer group if they do not exist.
// BUSYGROUP (group already present) is treated as success.
func (c *Consumer) EnsureGroup(ctx context.Context) error {
	err := c.rdb.XGroupCreateMkStream(ctx, c.stream, c.group, "0").Err()
	if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		return fmt.Errorf("outbox: create group %s on %s: %w", c.group, c.stream, err)
	}
	return nil
}

// RunOnce performs one XREADGROUP over new (" >") entries. With a negative
// Block option it returns immediately when the stream is empty.
func (c *Consumer) RunOnce(ctx context.Context) (RunStats, error) {
	if c == nil || c.db == nil || c.rdb == nil {
		return RunStats{}, fmt.Errorf("%w: consumer is not configured", ErrInvalidConsumer)
	}
	if err := c.EnsureGroup(ctx); err != nil {
		c.streamError()
		return RunStats{}, err
	}
	streams, err := c.rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group:    c.group,
		Consumer: c.name,
		Streams:  []string{c.stream, ">"},
		Count:    c.count,
		Block:    c.block,
	}).Result()
	if errors.Is(err, redis.Nil) {
		return RunStats{}, nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return RunStats{}, ctx.Err()
		}
		c.streamError()
		return RunStats{}, fmt.Errorf("outbox: xreadgroup %s/%s: %w", c.stream, c.group, err)
	}
	var stats RunStats
	for _, stream := range streams {
		for _, msg := range stream.Messages {
			if err := c.handleMessage(ctx, msg, &stats); err != nil {
				return stats, err
			}
		}
	}
	return stats, nil
}

// RecoverPending claims entries that have been pending longer than
// ClaimMinIdle and processes them. It is safe to call periodically and at
// startup; idempotency makes already-applied events no-ops.
func (c *Consumer) RecoverPending(ctx context.Context) (RunStats, error) {
	if c == nil || c.db == nil || c.rdb == nil {
		return RunStats{}, fmt.Errorf("%w: consumer is not configured", ErrInvalidConsumer)
	}
	if c.claimMinIdle < 0 {
		return RunStats{}, nil
	}
	if err := c.EnsureGroup(ctx); err != nil {
		c.streamError()
		return RunStats{}, err
	}
	var stats RunStats
	start := "0-0"
	for {
		msgs, next, err := c.rdb.XAutoClaim(ctx, &redis.XAutoClaimArgs{
			Stream:   c.stream,
			Group:    c.group,
			Consumer: c.name,
			MinIdle:  c.claimMinIdle,
			Start:    start,
			Count:    c.count,
		}).Result()
		if err != nil {
			if ctx.Err() != nil {
				return stats, ctx.Err()
			}
			c.streamError()
			return stats, fmt.Errorf("outbox: xautoclaim %s/%s: %w", c.stream, c.group, err)
		}
		for _, msg := range msgs {
			if err := c.handleMessage(ctx, msg, &stats); err != nil {
				return stats, err
			}
		}
		if next == "" || next == "0-0" || len(msgs) == 0 {
			return stats, nil
		}
		start = next
	}
}

// Run consumes indefinitely until ctx is cancelled. Pending entries left by a
// crashed consumer are claimed first; transient Redis/DB errors terminate Run
// so a supervisor can restart the process with backoff.
func (c *Consumer) Run(ctx context.Context) error {
	if err := c.EnsureGroup(ctx); err != nil {
		return err
	}
	if _, err := c.RecoverPending(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		if _, err := c.RunOnce(ctx); err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		}
	}
}

// handleMessage decodes, retries and acknowledges one stream entry. It never
// returns an error for poison payloads or repeatedly failing handlers: those
// are dead-lettered and acknowledged. Errors are returned only for
// infrastructure failures or context cancellation, leaving the entry pending
// for redelivery/claim.
func (c *Consumer) handleMessage(ctx context.Context, msg redis.XMessage, stats *RunStats) error {
	stats.Received++
	ev, err := parseStreamMessage(msg)
	if err != nil {
		if dlqErr := c.deadLetterRaw(ctx, msg, err); dlqErr != nil {
			return dlqErr
		}
		if ackErr := c.ack(ctx, msg.ID); ackErr != nil {
			return ackErr
		}
		stats.DeadLettered++
		c.consumed(true)
		return nil
	}

	var lastErr error
	for attempt := 1; attempt <= c.maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		applied, err := c.processOnce(ctx, msg.ID, ev)
		if err == nil {
			if err := c.ack(ctx, msg.ID); err != nil {
				return err
			}
			if applied {
				stats.Processed++
				c.consumed(false)
			} else {
				stats.Duplicates++
			}
			return nil
		}
		lastErr = err
		c.streamError()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt < c.maxAttempts && c.retryBackoff > 0 {
			timer := time.NewTimer(c.retryBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}

	if err := c.deadLetterEvent(ctx, msg, ev, lastErr, c.maxAttempts); err != nil {
		return err
	}
	if err := c.ack(ctx, msg.ID); err != nil {
		return err
	}
	stats.DeadLettered++
	c.consumed(true)
	return nil
}

// processOnce executes the handler and the idempotency marker in one
// transaction. It returns applied=false when the event was already consumed
// or dead-lettered by this group.
func (c *Consumer) processOnce(ctx context.Context, streamID string, ev Event) (bool, error) {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("outbox: begin handler tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
INSERT INTO public.stream_consumed (consumer_group, event_id, stream_id, status)
VALUES ($1, $2, $3, 'processed')
ON CONFLICT (consumer_group, event_id) DO NOTHING`, c.group, ev.ID, streamID)
	if err != nil {
		return false, fmt.Errorf("outbox: record idempotency %s: %w", ev.ID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("outbox: idempotency rows %s: %w", ev.ID, err)
	}
	if affected == 0 {
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("outbox: commit duplicate skip %s: %w", ev.ID, err)
		}
		return false, nil
	}
	if err := c.handler(ctx, tx, ev); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("outbox: commit handler %s: %w", ev.ID, err)
	}
	return true, nil
}

func (c *Consumer) ack(ctx context.Context, streamID string) error {
	if err := c.rdb.XAck(ctx, c.stream, c.group, streamID).Err(); err != nil {
		c.streamError()
		return fmt.Errorf("outbox: xack %s: %w", streamID, err)
	}
	return nil
}

func (c *Consumer) deadLetterEvent(ctx context.Context, msg redis.XMessage, ev Event, cause error, attempts int) error {
	now := time.Now().UTC()
	envelope := DeadLetter{
		Event:          ev,
		Error:          cause.Error(),
		Attempts:       attempts,
		ConsumerGroup:  c.group,
		SourceStream:   c.stream,
		SourceStreamID: msg.ID,
		DeadLetteredAt: now,
	}
	rawEnvelope, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("outbox: marshal dead letter %s: %w", ev.ID, err)
	}
	rawEvent, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("outbox: marshal dead letter event %s: %w", ev.ID, err)
	}
	if _, err := c.rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: c.dlqStream,
		Values: map[string]any{
			"event_id":       ev.ID,
			"topic":          ev.Topic,
			"error":          cause.Error(),
			"attempts":       strconv.Itoa(attempts),
			"consumer_group": c.group,
			"event":          string(rawEvent),
			"dead_letter":    string(rawEnvelope),
		},
	}).Result(); err != nil {
		c.streamError()
		return fmt.Errorf("outbox: xadd dlq %s: %w", ev.ID, err)
	}
	// Mark the event dead-lettered so a redelivery (e.g. crash before XACK)
	// does not execute the handler again.
	if _, err := c.db.ExecContext(ctx, `
INSERT INTO public.stream_consumed (consumer_group, event_id, stream_id, status)
VALUES ($1, $2, $3, 'dead_lettered')
ON CONFLICT (consumer_group, event_id) DO NOTHING`, c.group, ev.ID, msg.ID); err != nil {
		return fmt.Errorf("outbox: record dead letter %s: %w", ev.ID, err)
	}
	return nil
}

func (c *Consumer) deadLetterRaw(ctx context.Context, msg redis.XMessage, parseErr error) error {
	eventID := msg.ID
	if v, ok := msg.Values["event_id"]; ok {
		if s, ok := v.(string); ok && s != "" {
			eventID = s
		}
	}
	fields := map[string]any{
		"event_id":       eventID,
		"error":          parseErr.Error(),
		"attempts":       "0",
		"consumer_group": c.group,
		"source_stream":  c.stream,
		"source_id":      msg.ID,
		"raw":            fmt.Sprint(msg.Values),
	}
	if _, err := c.rdb.XAdd(ctx, &redis.XAddArgs{Stream: c.dlqStream, Values: fields}).Result(); err != nil {
		c.streamError()
		return fmt.Errorf("outbox: xadd raw dlq %s: %w", msg.ID, err)
	}
	return nil
}

func parseStreamMessage(msg redis.XMessage) (Event, error) {
	raw, ok := msg.Values["event"]
	if !ok {
		return Event{}, fmt.Errorf("%w: missing event field", ErrMalformedStreamMsg)
	}
	text, ok := raw.(string)
	if !ok || text == "" {
		return Event{}, fmt.Errorf("%w: event field is not a string", ErrMalformedStreamMsg)
	}
	var ev Event
	if err := json.Unmarshal([]byte(text), &ev); err != nil {
		return Event{}, fmt.Errorf("%w: %v", ErrMalformedStreamMsg, err)
	}
	ev.ID = strings.TrimSpace(ev.ID)
	if ev.ID == "" {
		if v, ok := msg.Values["event_id"].(string); ok {
			ev.ID = strings.TrimSpace(v)
		}
	}
	if ev.ID == "" {
		return Event{}, fmt.Errorf("%w: missing event id", ErrMalformedStreamMsg)
	}
	if len(ev.ID) > MaxEventIDBytes {
		return Event{}, fmt.Errorf("%w: event id too long", ErrMalformedStreamMsg)
	}
	ev.Topic = strings.TrimSpace(ev.Topic)
	if ev.Topic == "" {
		return Event{}, fmt.Errorf("%w: missing topic", ErrMalformedStreamMsg)
	}
	if len(ev.Payload) == 0 {
		ev.Payload = json.RawMessage(`{}`)
	}
	if len(ev.Payload) > MaxEventPayloadSize || !json.Valid(ev.Payload) {
		return Event{}, fmt.Errorf("%w: invalid payload", ErrMalformedStreamMsg)
	}
	return ev, nil
}

func (c *Consumer) consumed(deadLettered bool) {
	if c.metrics != nil {
		c.metrics.StreamEventConsumed(c.group, deadLettered)
	}
}

func (c *Consumer) streamError() {
	if c.metrics != nil {
		c.metrics.StreamEventError(c.group)
	}
}
