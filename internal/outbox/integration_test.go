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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hamzza7/scopewatch/internal/pgstore"
)

type fakeMetrics struct {
	mu                sync.Mutex
	published         int
	relayErrors       int
	consumedProcessed int
	consumedDLQ       int
	streamErrors      int
}

func (m *fakeMetrics) OutboxPublished(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.published += n
}

func (m *fakeMetrics) OutboxRelayError() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.relayErrors++
}

func (m *fakeMetrics) StreamEventConsumed(_ string, deadLettered bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if deadLettered {
		m.consumedDLQ++
	} else {
		m.consumedProcessed++
	}
}

func (m *fakeMetrics) StreamEventError(_ string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.streamErrors++
}

type outboxEnv struct {
	store  *pgstore.Store
	rdb    *redis.Client
	suffix string
}

func testSuffix(t *testing.T) string {
	t.Helper()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func newOutboxEnv(t *testing.T) *outboxEnv {
	t.Helper()
	dsn := os.Getenv("ASM_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ASM_TEST_PG_DSN not set; skipping outbox integration test")
	}
	addr := os.Getenv("ASM_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("ASM_TEST_REDIS_ADDR not set; skipping outbox integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	store, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("pgstore.Open: %v", err)
	}
	if err := store.ApplyMigrations(ctx); err != nil {
		_ = store.Close()
		t.Fatalf("ApplyMigrations: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		t.Skipf("Redis at %s unavailable: %v", addr, err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return &outboxEnv{store: store, rdb: rdb, suffix: testSuffix(t)}
}

func (e *outboxEnv) cleanup(t *testing.T, tenant string, streams []string, groups []string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if len(streams) > 0 {
			_ = e.rdb.Del(ctx, streams...).Err()
		}
		db := e.store.DB()
		for _, g := range groups {
			_, _ = db.ExecContext(ctx, `DELETE FROM public.stream_consumed WHERE consumer_group = $1`, g)
		}
		if tenant != "" {
			_, _ = db.ExecContext(ctx, `DELETE FROM public.outbox WHERE tenant_id = $1`, tenant)
			_, _ = db.ExecContext(ctx, `DELETE FROM public.assets WHERE tenant_id = $1`, tenant)
		}
	})
}

func countRows(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count query %q: %v", query, err)
	}
	return n
}

func TestOutboxRelayTransactionalSnapshot(t *testing.T) {
	env := newOutboxEnv(t)
	ctx := context.Background()
	stream := "asm:test:" + env.suffix
	dlq := stream + ":dlq"
	tenant := "obx_" + env.suffix
	env.cleanup(t, tenant, []string{stream, dlq}, nil)
	db := env.store.DB()
	drainUnpublishedOutbox(t, db, env.rdb, env.suffix)

	metrics := &fakeMetrics{}
	relay, err := NewRelay(db, env.rdb, RelayOptions{Stream: stream, Metrics: metrics})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

	// A rollback must remove both the snapshot and its outbox event.
	rollbackErr := errors.New("intentional rollback")
	err = env.store.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := env.store.RecordSnapshotTx(ctx, tx, pgstore.SnapshotInput{
			TenantID: tenant, AssetType: "host", AssetKey: "host:rollback",
			Data: json.RawMessage(`{"x":1}`), ObservedAt: base,
		}); err != nil {
			return err
		}
		if _, err := EnqueueTx(ctx, tx, Event{
			Topic: "snapshot.updated", TenantID: tenant, Payload: json.RawMessage(`{"x": 1}`),
		}); err != nil {
			return err
		}
		return rollbackErr
	})
	if !errors.Is(err, rollbackErr) {
		t.Fatalf("WithTx error = %v, want rollback error", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.outbox WHERE tenant_id = $1`, tenant); n != 0 {
		t.Fatalf("outbox rows after rollback = %d, want 0", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.assets WHERE tenant_id = $1`, tenant); n != 0 {
		t.Fatalf("asset rows after rollback = %d, want 0", n)
	}

	// Commit snapshot + two events atomically. The event payload is
	// canonicalized before storage.
	var ev1, ev2 Event
	err = env.store.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := env.store.RecordSnapshotTx(ctx, tx, pgstore.SnapshotInput{
			TenantID: tenant, AssetType: "host", AssetKey: "host:commit",
			Data: json.RawMessage(`{"b": 2, "a": 1}`), ObservedAt: base,
		}); err != nil {
			return err
		}
		var err error
		ev1, err = EnqueueTx(ctx, tx, Event{
			Topic: "snapshot.updated", TenantID: tenant, Payload: json.RawMessage(`{ "b": 2, "a": 1 }`),
		})
		if err != nil {
			return err
		}
		ev2, err = EnqueueTx(ctx, tx, Event{
			ID: "evt-" + env.suffix, Topic: "snapshot.updated", TenantID: tenant, Payload: json.RawMessage(`{"n":2}`),
		})
		return err
	})
	if err != nil {
		t.Fatalf("commit snapshot+outbox: %v", err)
	}
	if ev1.ID == "" || ev1.ID == ev2.ID || ev1.CreatedAt.IsZero() || string(ev1.Payload) != `{"a":1,"b":2}` {
		t.Fatalf("enqueued event 1 = %+v payload=%s", ev1, ev1.Payload)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.assets WHERE tenant_id = $1`, tenant); n != 1 {
		t.Fatalf("asset rows after commit = %d, want 1", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.asset_snapshots s JOIN public.assets a ON a.id = s.asset_id WHERE a.tenant_id = $1`, tenant); n != 1 {
		t.Fatalf("snapshot rows after commit = %d, want 1", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.outbox WHERE tenant_id = $1 AND published_at IS NULL`, tenant); n != 2 {
		t.Fatalf("unpublished rows = %d, want 2", n)
	}

	// Duplicate event IDs are rejected with a typed error.
	if _, err := Enqueue(ctx, db, Event{ID: ev2.ID, Topic: "snapshot.updated", TenantID: tenant}); !errors.Is(err, ErrDuplicateEvent) {
		t.Fatalf("duplicate enqueue error = %v, want ErrDuplicateEvent", err)
	}

	published, err := relay.RelayOnce(ctx)
	if err != nil {
		t.Fatalf("RelayOnce: %v", err)
	}
	if published != 2 {
		t.Fatalf("RelayOnce published = %d, want 2", published)
	}
	again, err := relay.RelayOnce(ctx)
	if err != nil || again != 0 {
		t.Fatalf("second RelayOnce = (%d, %v), want (0, nil)", again, err)
	}
	if metrics.published != 2 || metrics.relayErrors != 0 {
		t.Fatalf("relay metrics = %+v", metrics)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.outbox WHERE tenant_id = $1 AND published_at IS NOT NULL AND attempts = 1 AND stream_id IS NOT NULL AND last_error IS NULL`, tenant); n != 2 {
		t.Fatalf("published rows with attempts=1/stream_id = %d, want 2", n)
	}

	msgs, err := env.rdb.XRange(ctx, stream, "-", "+").Result()
	if err != nil {
		t.Fatalf("XRange: %v", err)
	}
	if len(msgs) != 2 {
		t.Fatalf("stream length = %d, want 2", len(msgs))
	}
	var got1, got2 Event
	for i, want := range []*Event{&got1, &got2} {
		raw, ok := msgs[i].Values["event"].(string)
		if !ok {
			t.Fatalf("stream msg %d missing event string: %#v", i, msgs[i].Values)
		}
		if err := json.Unmarshal([]byte(raw), want); err != nil {
			t.Fatalf("unmarshal stream msg %d: %v", i, err)
		}
	}
	if got1.ID != ev1.ID || got1.Topic != "snapshot.updated" || got1.TenantID != tenant {
		t.Fatalf("stream event 1 = %+v, want id=%s", got1, ev1.ID)
	}
	if string(got1.Payload) != `{"a":1,"b":2}` {
		t.Fatalf("stream event 1 payload = %s, want canonical", got1.Payload)
	}
	if !got1.CreatedAt.Equal(ev1.CreatedAt) {
		t.Fatalf("stream event 1 created_at = %v, want %v", got1.CreatedAt, ev1.CreatedAt)
	}
	if got2.ID != ev2.ID || string(got2.Payload) != `{"n":2}` || !got2.CreatedAt.Equal(ev2.CreatedAt) {
		t.Fatalf("stream event 2 = %+v, want id=%s", got2, ev2.ID)
	}
	if msgs[0].Values["event_id"] != ev1.ID || msgs[0].Values["topic"] != "snapshot.updated" {
		t.Fatalf("stream message fields = %#v", msgs[0].Values)
	}
}

func TestRelayFailureKeepsEventUnpublished(t *testing.T) {
	env := newOutboxEnv(t)
	ctx := context.Background()
	stream := "asm:test:" + env.suffix
	dlq := stream + ":dlq"
	tenant := "obx_" + env.suffix
	env.cleanup(t, tenant, []string{stream, dlq}, nil)
	db := env.store.DB()
	drainUnpublishedOutbox(t, db, env.rdb, env.suffix)

	ev, err := Enqueue(ctx, db, Event{Topic: "snapshot.updated", TenantID: tenant, Payload: json.RawMessage(`{"x":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	bad := redis.NewClient(&redis.Options{Addr: env.rdb.Options().Addr})
	if err := bad.Close(); err != nil {
		t.Fatal(err)
	}
	badMetrics := &fakeMetrics{}
	badRelay, err := NewRelay(db, bad, RelayOptions{Stream: stream, Metrics: badMetrics})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := badRelay.RelayOnce(ctx); err == nil || n != 0 {
		t.Fatalf("RelayOnce with closed redis = (%d, %v), want error", n, err)
	}
	if badMetrics.relayErrors != 1 {
		t.Fatalf("relay error metric = %d, want 1", badMetrics.relayErrors)
	}
	var attempts int
	var lastErr sql.NullString
	var publishedAt sql.NullTime
	err = db.QueryRowContext(ctx, `SELECT attempts, last_error, published_at FROM public.outbox WHERE id = $1`, ev.ID).Scan(&attempts, &lastErr, &publishedAt)
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || !lastErr.Valid || lastErr.String == "" || publishedAt.Valid {
		t.Fatalf("after failed relay: attempts=%d last_error=%v published_at=%v", attempts, lastErr, publishedAt)
	}

	goodRelay, err := NewRelay(db, env.rdb, RelayOptions{Stream: stream})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := goodRelay.RelayOnce(ctx); err != nil || n != 1 {
		t.Fatalf("good RelayOnce = (%d, %v), want (1, nil)", n, err)
	}
	err = db.QueryRowContext(ctx, `SELECT attempts, last_error, published_at FROM public.outbox WHERE id = $1`, ev.ID).Scan(&attempts, &lastErr, &publishedAt)
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || lastErr.Valid || !publishedAt.Valid {
		t.Fatalf("after successful relay: attempts=%d last_error=%v published_at=%v", attempts, lastErr, publishedAt)
	}
	if n, err := env.rdb.XLen(ctx, stream).Result(); err != nil || n != 1 {
		t.Fatalf("stream len = (%d, %v), want 1", n, err)
	}
}

func publishRaw(t *testing.T, ctx context.Context, rdb *redis.Client, stream string, ev Event) string {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	id, err := rdb.XAdd(ctx, &redis.XAddArgs{
		Stream: stream,
		Values: map[string]any{
			"event_id": ev.ID,
			"topic":    ev.Topic,
			"event":    string(raw),
		},
	}).Result()
	if err != nil {
		t.Fatalf("XAdd test event: %v", err)
	}
	return id
}

type handlerState struct {
	mu            sync.Mutex
	calls         map[string]int
	failRemaining map[string]int // -1 means always fail
}

func newHandlerState() *handlerState {
	return &handlerState{calls: map[string]int{}, failRemaining: map[string]int{}}
}

func (h *handlerState) handle(effectGroup string) Handler {
	return func(ctx context.Context, tx *sql.Tx, ev Event) error {
		h.mu.Lock()
		h.calls[ev.ID]++
		remaining, failing := h.failRemaining[ev.ID]
		if failing && remaining > 0 {
			h.failRemaining[ev.ID] = remaining - 1
		}
		h.mu.Unlock()

		if _, err := tx.ExecContext(ctx, `
INSERT INTO public.stream_consumed (consumer_group, event_id, stream_id, status)
VALUES ($1, $2, 'effect', 'processed')`, effectGroup, ev.ID); err != nil {
			return err
		}
		if failing && (remaining < 0 || remaining > 0) {
			return fmt.Errorf("handler failure for %s", ev.ID)
		}
		return nil
	}
}

func (h *handlerState) callCount(eventID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls[eventID]
}

func pendingCount(t *testing.T, ctx context.Context, rdb *redis.Client, stream, group string) int64 {
	t.Helper()
	p, err := rdb.XPending(ctx, stream, group).Result()
	if err != nil {
		t.Fatalf("XPending: %v", err)
	}
	return p.Count
}

func TestConsumerIdempotencyRetryAndDeadLetter(t *testing.T) {
	env := newOutboxEnv(t)
	ctx := context.Background()
	stream := "asm:test:" + env.suffix
	dlq := stream + ":dlq"
	group := "group-" + env.suffix
	effectGroup := "effect:" + group
	env.cleanup(t, "", []string{stream, dlq}, []string{group, effectGroup})
	db := env.store.DB()
	tenant := "obx_" + env.suffix

	state := newHandlerState()
	metrics := &fakeMetrics{}
	consumer, err := NewConsumer(db, env.rdb, ConsumerOptions{
		Group: group, Name: "consumer-1", Stream: stream, DLQStream: dlq,
		Handler: state.handle(effectGroup), MaxAttempts: 3,
		RetryBackoff: time.Millisecond, Block: -1, Metrics: metrics,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. First delivery succeeds and applies the effect once.
	ev1 := Event{ID: "evt1-" + env.suffix, Topic: "snapshot.updated", TenantID: tenant, Payload: json.RawMessage(`{"v":1}`), CreatedAt: time.Now().UTC()}
	publishRaw(t, ctx, env.rdb, stream, ev1)
	stats, err := consumer.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce ev1: %v", err)
	}
	if stats != (RunStats{Received: 1, Processed: 1}) {
		t.Fatalf("ev1 stats = %+v", stats)
	}
	if n := state.callCount(ev1.ID); n != 1 {
		t.Fatalf("ev1 handler calls = %d, want 1", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND event_id = $2 AND status = 'processed'`, effectGroup, ev1.ID); n != 1 {
		t.Fatalf("ev1 effect rows = %d, want 1", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND event_id = $2 AND status = 'processed'`, group, ev1.ID); n != 1 {
		t.Fatalf("ev1 idempotency rows = %d, want 1", n)
	}
	if p := pendingCount(t, ctx, env.rdb, stream, group); p != 0 {
		t.Fatalf("ev1 pending = %d, want 0", p)
	}

	// 2. Redelivery of the same event is acknowledged as a duplicate and the
	// handler is not invoked again.
	publishRaw(t, ctx, env.rdb, stream, ev1)
	stats, err = consumer.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce duplicate: %v", err)
	}
	if stats != (RunStats{Received: 1, Duplicates: 1}) {
		t.Fatalf("duplicate stats = %+v", stats)
	}
	if n := state.callCount(ev1.ID); n != 1 {
		t.Fatalf("ev1 handler calls after duplicate = %d, want 1", n)
	}
	if p := pendingCount(t, ctx, env.rdb, stream, group); p != 0 {
		t.Fatalf("duplicate pending = %d, want 0", p)
	}

	// 3. Transient handler failure: first attempt rolls back, second commits.
	ev2 := Event{ID: "evt2-" + env.suffix, Topic: "snapshot.updated", TenantID: tenant, Payload: json.RawMessage(`{"v":2}`), CreatedAt: time.Now().UTC()}
	state.failRemaining[ev2.ID] = 1
	publishRaw(t, ctx, env.rdb, stream, ev2)
	stats, err = consumer.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce ev2: %v", err)
	}
	if stats != (RunStats{Received: 1, Processed: 1}) {
		t.Fatalf("ev2 stats = %+v", stats)
	}
	if n := state.callCount(ev2.ID); n != 2 {
		t.Fatalf("ev2 handler calls = %d, want 2", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND event_id = $2`, effectGroup, ev2.ID); n != 1 {
		t.Fatalf("ev2 effect rows = %d, want 1", n)
	}
	if p := pendingCount(t, ctx, env.rdb, stream, group); p != 0 {
		t.Fatalf("ev2 pending = %d, want 0", p)
	}

	// 4. Permanent failure: handler runs MaxAttempts times, effect rolls back,
	// event goes to the DLQ, idempotency row marks dead_lettered, and XACK
	// clears the pending list.
	ev3 := Event{ID: "evt3-" + env.suffix, Topic: "snapshot.updated", TenantID: tenant, Payload: json.RawMessage(`{"v":3}`), CreatedAt: time.Now().UTC()}
	state.failRemaining[ev3.ID] = -1
	publishRaw(t, ctx, env.rdb, stream, ev3)
	stats, err = consumer.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce ev3: %v", err)
	}
	if stats != (RunStats{Received: 1, DeadLettered: 1}) {
		t.Fatalf("ev3 stats = %+v", stats)
	}
	if n := state.callCount(ev3.ID); n != 3 {
		t.Fatalf("ev3 handler calls = %d, want 3", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND event_id = $2`, effectGroup, ev3.ID); n != 0 {
		t.Fatalf("ev3 effect rows = %d, want 0 (rolled back)", n)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND event_id = $2 AND status = 'dead_lettered'`, group, ev3.ID); n != 1 {
		t.Fatalf("ev3 dead_lettered marker = %d, want 1", n)
	}
	if p := pendingCount(t, ctx, env.rdb, stream, group); p != 0 {
		t.Fatalf("ev3 pending = %d, want 0", p)
	}
	dlqMsgs, err := env.rdb.XRange(ctx, dlq, "-", "+").Result()
	if err != nil {
		t.Fatal(err)
	}
	if len(dlqMsgs) != 1 {
		t.Fatalf("DLQ length = %d, want 1", len(dlqMsgs))
	}
	dlqRaw, ok := dlqMsgs[0].Values["dead_letter"].(string)
	if !ok {
		t.Fatalf("DLQ entry missing dead_letter: %#v", dlqMsgs[0].Values)
	}
	var dl DeadLetter
	if err := json.Unmarshal([]byte(dlqRaw), &dl); err != nil {
		t.Fatalf("unmarshal dead letter: %v (raw=%s)", err, dlqRaw)
	}
	if dl.Event.ID != ev3.ID || dl.Event.Topic != "snapshot.updated" || string(dl.Event.Payload) != `{"v":3}` {
		t.Fatalf("dead letter event = %+v", dl.Event)
	}
	if dl.Attempts != 3 || dl.ConsumerGroup != group || dl.SourceStream != stream || dl.SourceStreamID == "" ||
		!strings.Contains(dl.Error, "handler failure") || dl.DeadLetteredAt.IsZero() {
		t.Fatalf("dead letter envelope = %+v", dl)
	}
	if dlqMsgs[0].Values["event_id"] != ev3.ID || dlqMsgs[0].Values["attempts"] != "3" || dlqMsgs[0].Values["error"] == "" {
		t.Fatalf("dead letter stream fields = %#v", dlqMsgs[0].Values)
	}

	// 5. Malformed stream entries are dead-lettered without calling the handler
	// and without poisoning the group.
	if _, err := env.rdb.XAdd(ctx, &redis.XAddArgs{Stream: stream, Values: map[string]any{"event": "{bad"}}).Result(); err != nil {
		t.Fatal(err)
	}
	stats, err = consumer.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce malformed: %v", err)
	}
	if stats != (RunStats{Received: 1, DeadLettered: 1}) {
		t.Fatalf("malformed stats = %+v", stats)
	}
	if n := countRows(t, db, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND stream_id = 'effect'`, group); n != 0 {
		t.Fatalf("unexpected consumed marker for malformed event: %d", n)
	}
	if p := pendingCount(t, ctx, env.rdb, stream, group); p != 0 {
		t.Fatalf("malformed pending = %d, want 0", p)
	}
	if n, err := env.rdb.XLen(ctx, dlq).Result(); err != nil || n != 2 {
		t.Fatalf("DLQ length after malformed = (%d, %v), want 2", n, err)
	}

	if metrics.consumedProcessed != 2 || metrics.consumedDLQ != 2 || metrics.streamErrors == 0 {
		t.Fatalf("consumer metrics = %+v", metrics)
	}

	// A later, valid event still processes normally.
	ev4 := Event{ID: "evt4-" + env.suffix, Topic: "snapshot.updated", TenantID: tenant, Payload: json.RawMessage(`{"v":4}`), CreatedAt: time.Now().UTC()}
	publishRaw(t, ctx, env.rdb, stream, ev4)
	stats, err = consumer.RunOnce(ctx)
	if err != nil || stats != (RunStats{Received: 1, Processed: 1}) {
		t.Fatalf("RunOnce ev4 = (%+v, %v)", stats, err)
	}
}

func TestConsumerRecoverPendingAfterCrash(t *testing.T) {
	env := newOutboxEnv(t)
	ctx := context.Background()
	stream := "asm:test:" + env.suffix
	dlq := stream + ":dlq"
	group := "group-" + env.suffix
	effectGroup := "effect:" + group
	env.cleanup(t, "", []string{stream, dlq}, []string{group, effectGroup})
	db := env.store.DB()

	state := newHandlerState()
	consumer, err := NewConsumer(db, env.rdb, ConsumerOptions{
		Group: group, Name: "recovering", Stream: stream, DLQStream: dlq,
		Handler: state.handle(effectGroup), MaxAttempts: 2,
		RetryBackoff: time.Millisecond, Block: -1, ClaimMinIdle: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := consumer.EnsureGroup(ctx); err != nil {
		t.Fatal(err)
	}
	evA := Event{ID: "evtA-" + env.suffix, Topic: "snapshot.updated", Payload: json.RawMessage(`{"a":1}`)}
	evB := Event{ID: "evtB-" + env.suffix, Topic: "snapshot.updated", Payload: json.RawMessage(`{"b":2}`)}
	publishRaw(t, ctx, env.rdb, stream, evA)
	publishRaw(t, ctx, env.rdb, stream, evB)

	// Simulate a crashed consumer that received both messages but never
	// acknowledged them.
	streams, err := env.rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group: group, Consumer: "crashed", Streams: []string{stream, ">"}, Count: 10, Block: -1,
	}).Result()
	if err != nil {
		t.Fatalf("seed crashed consumer: %v", err)
	}
	if len(streams) != 1 || len(streams[0].Messages) != 2 {
		t.Fatalf("crashed read = %+v", streams)
	}
	msgs := streams[0].Messages
	if p := pendingCount(t, ctx, env.rdb, stream, group); p != 2 {
		t.Fatalf("pending after crash = %d, want 2", p)
	}

	// The crashed worker committed evA's effect + idempotency marker but died
	// before XACK. evB was never handled.
	applied, err := consumer.processOnce(ctx, msgs[0].ID, evA)
	if err != nil || !applied {
		t.Fatalf("processOnce evA = (%v, %v), want (true, nil)", applied, err)
	}
	if state.callCount(evA.ID) != 1 {
		t.Fatalf("evA handler calls = %d, want 1", state.callCount(evA.ID))
	}

	time.Sleep(20 * time.Millisecond)
	stats, err := consumer.RecoverPending(ctx)
	if err != nil {
		t.Fatalf("RecoverPending: %v", err)
	}
	if stats.Received != 2 || stats.Processed != 1 || stats.Duplicates != 1 || stats.DeadLettered != 0 {
		t.Fatalf("recover stats = %+v", stats)
	}
	if n := state.callCount(evA.ID); n != 1 {
		t.Fatalf("evA handler calls after recovery = %d, want 1 (idempotent)", n)
	}
	if n := state.callCount(evB.ID); n != 1 {
		t.Fatalf("evB handler calls = %d, want 1", n)
	}
	for _, id := range []string{evA.ID, evB.ID} {
		if n := countRows(t, db, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND event_id = $2`, effectGroup, id); n != 1 {
			t.Fatalf("effect rows for %s = %d, want 1", id, n)
		}
		if n := countRows(t, db, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND event_id = $2 AND status = 'processed'`, group, id); n != 1 {
			t.Fatalf("idempotency rows for %s = %d, want 1", id, n)
		}
	}
	if p := pendingCount(t, ctx, env.rdb, stream, group); p != 0 {
		t.Fatalf("pending after recovery = %d, want 0", p)
	}
	if n, err := env.rdb.XLen(ctx, dlq).Result(); err != nil || n != 0 {
		t.Fatalf("DLQ after recovery = (%d, %v), want 0", n, err)
	}
}
