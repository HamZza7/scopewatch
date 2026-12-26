// Package outbox implements a PostgreSQL transactional outbox, a Redis
// Streams relay, and idempotent consumer groups with dead-letter handling.
package outbox

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/hamzza7/scopewatch/pkg/canonicaljson"
)

const (
	// DefaultStream is the Redis Stream that carries published outbox events.
	DefaultStream = "asm:events"
	// DefaultDLQStream receives events whose handler exhausted its retries.
	DefaultDLQStream = "asm:events:dlq"

	MaxEventIDBytes     = 128
	MaxEventTopicBytes  = 200
	MaxEventTenantBytes = 128
	MaxEventPayloadSize = 1 << 20 // 1 MiB
)

var (
	ErrInvalidEvent       = errors.New("outbox: invalid event")
	ErrDuplicateEvent     = errors.New("outbox: duplicate event id")
	ErrInvalidRelay       = errors.New("outbox: invalid relay options")
	ErrInvalidConsumer    = errors.New("outbox: invalid consumer options")
	ErrOutboxUnavailable  = errors.New("outbox: outbox is not configured")
	ErrMalformedStreamMsg = errors.New("outbox: malformed stream message")
)

// Event is one outbox message. ID is unique across the outbox; when empty
// Enqueue generates a cryptographically random identifier. Payload is stored
// and published as canonical JSON.
type Event struct {
	ID        string          `json:"id"`
	Topic     string          `json:"topic"`
	TenantID  string          `json:"tenant_id,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

// Metrics is an optional observer implemented by observability.Metrics.
// Implementations must be safe for concurrent use.
type Metrics interface {
	OutboxPublished(count int)
	OutboxRelayError()
	StreamEventConsumed(group string, deadLettered bool)
	StreamEventError(group string)
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// NewEventID returns a random 128-bit hex identifier.
func NewEventID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("outbox: generate event id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func normalizeEvent(ev Event) (Event, error) {
	ev.ID = strings.TrimSpace(ev.ID)
	if ev.ID == "" {
		id, err := NewEventID()
		if err != nil {
			return Event{}, err
		}
		ev.ID = id
	}
	if len(ev.ID) > MaxEventIDBytes {
		return Event{}, fmt.Errorf("%w: id exceeds %d bytes", ErrInvalidEvent, MaxEventIDBytes)
	}
	ev.Topic = strings.TrimSpace(ev.Topic)
	if ev.Topic == "" {
		return Event{}, fmt.Errorf("%w: topic is required", ErrInvalidEvent)
	}
	if len(ev.Topic) > MaxEventTopicBytes {
		return Event{}, fmt.Errorf("%w: topic exceeds %d bytes", ErrInvalidEvent, MaxEventTopicBytes)
	}
	ev.TenantID = strings.TrimSpace(ev.TenantID)
	if len(ev.TenantID) > MaxEventTenantBytes {
		return Event{}, fmt.Errorf("%w: tenant id exceeds %d bytes", ErrInvalidEvent, MaxEventTenantBytes)
	}
	if len(ev.Payload) == 0 {
		ev.Payload = json.RawMessage(`{}`)
	}
	if len(ev.Payload) > MaxEventPayloadSize {
		return Event{}, fmt.Errorf("%w: payload exceeds %d bytes", ErrInvalidEvent, MaxEventPayloadSize)
	}
	canon, err := canonicaljson.Canonicalize(ev.Payload)
	if err != nil {
		return Event{}, fmt.Errorf("%w: payload: %v", ErrInvalidEvent, err)
	}
	ev.Payload = json.RawMessage(canon)
	return ev, nil
}

// EnqueueTx inserts an event using the caller's transaction. The event is
// only visible to the relay after the transaction commits. A duplicate ID is
// reported as ErrDuplicateEvent.
func EnqueueTx(ctx context.Context, tx *sql.Tx, ev Event) (Event, error) {
	if tx == nil {
		return Event{}, fmt.Errorf("%w: nil transaction", ErrOutboxUnavailable)
	}
	return insertEvent(ctx, tx, ev)
}

// Enqueue inserts an event outside an explicit transaction. Prefer EnqueueTx
// when the event must commit atomically with a domain state change.
func Enqueue(ctx context.Context, db *sql.DB, ev Event) (Event, error) {
	if db == nil {
		return Event{}, fmt.Errorf("%w: nil database", ErrOutboxUnavailable)
	}
	return insertEvent(ctx, db, ev)
}

func insertEvent(ctx context.Context, q queryRower, ev Event) (Event, error) {
	norm, err := normalizeEvent(ev)
	if err != nil {
		return Event{}, err
	}
	const query = `
INSERT INTO public.outbox (id, topic, tenant_id, payload)
VALUES ($1, $2, NULLIF($3, ''), $4::jsonb)
RETURNING created_at`
	if err := q.QueryRowContext(ctx, query, norm.ID, norm.Topic, norm.TenantID, string(norm.Payload)).Scan(&norm.CreatedAt); err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return Event{}, fmt.Errorf("%w: %s", ErrDuplicateEvent, norm.ID)
		}
		return Event{}, fmt.Errorf("outbox: enqueue %s: %w", norm.ID, err)
	}
	norm.CreatedAt = norm.CreatedAt.UTC()
	return norm, nil
}
