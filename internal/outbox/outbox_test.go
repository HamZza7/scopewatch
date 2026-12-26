package outbox

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestNormalizeEvent(t *testing.T) {
	ev, err := normalizeEvent(Event{Topic: " snapshot.updated ", TenantID: " t1 ", Payload: json.RawMessage(`{ "b": 2, "a": 1 }`)})
	if err != nil {
		t.Fatalf("normalizeEvent: %v", err)
	}
	if ev.ID == "" || len(ev.ID) != 32 {
		t.Fatalf("generated id = %q, want 32 hex chars", ev.ID)
	}
	if ev.Topic != "snapshot.updated" || ev.TenantID != "t1" {
		t.Fatalf("normalized fields = %+v", ev)
	}
	if string(ev.Payload) != `{"a":1,"b":2}` {
		t.Fatalf("canonical payload = %s", ev.Payload)
	}
	ev2, err := normalizeEvent(Event{Topic: "t", ID: "fixed"})
	if err != nil {
		t.Fatal(err)
	}
	if ev2.ID != "fixed" || string(ev2.Payload) != `{}` {
		t.Fatalf("defaults = %+v payload=%s", ev2, ev2.Payload)
	}

	bad := []Event{
		{},
		{Topic: "   "},
		{Topic: strings.Repeat("t", MaxEventTopicBytes+1)},
		{ID: strings.Repeat("i", MaxEventIDBytes+1), Topic: "t"},
		{TenantID: strings.Repeat("x", MaxEventTenantBytes+1), Topic: "t"},
		{Topic: "t", Payload: json.RawMessage(`{bad`)},
		{Topic: "t", Payload: json.RawMessage(`{"x":"` + strings.Repeat("y", MaxEventPayloadSize) + `"}`)},
	}
	for i, in := range bad {
		if _, err := normalizeEvent(in); !errors.Is(err, ErrInvalidEvent) {
			t.Errorf("bad event %d: err = %v, want ErrInvalidEvent", i, err)
		}
	}
}

func TestParseStreamMessage(t *testing.T) {
	rawEvent := `{"id":"evt-1","topic":"asset.changed","tenant_id":"t1","payload":{"a":1},"created_at":"2026-01-02T03:04:05Z"}`
	msg := redis.XMessage{ID: "1-0", Values: map[string]any{"event": rawEvent}}
	ev, err := parseStreamMessage(msg)
	if err != nil {
		t.Fatalf("parseStreamMessage: %v", err)
	}
	if ev.ID != "evt-1" || ev.Topic != "asset.changed" || ev.TenantID != "t1" || string(ev.Payload) != `{"a":1}` {
		t.Fatalf("parsed event = %+v payload=%s", ev, ev.Payload)
	}

	// Missing event id falls back to the stream field; missing payload defaults to {}.
	ev, err = parseStreamMessage(redis.XMessage{ID: "2-0", Values: map[string]any{
		"event_id": "evt-2",
		"event":    `{"topic":"t"}`,
	}})
	if err != nil {
		t.Fatalf("fallback parse: %v", err)
	}
	if ev.ID != "evt-2" || string(ev.Payload) != `{}` {
		t.Fatalf("fallback event = %+v", ev)
	}

	cases := []struct {
		name string
		vals map[string]any
	}{
		{"missing field", map[string]any{}},
		{"not string", map[string]any{"event": 42}},
		{"empty string", map[string]any{"event": ""}},
		{"bad json", map[string]any{"event": "{bad"}},
		{"missing id", map[string]any{"event": `{"topic":"t"}`}},
		{"missing topic", map[string]any{"event": `{"id":"e"}`}},
		{"bad payload", map[string]any{"event": `{"id":"e","topic":"t","payload":[}`}},
		{"payload too large", map[string]any{"event": `{"id":"e","topic":"t","payload":"` + strings.Repeat("a", MaxEventPayloadSize+1) + `"}`}},
		{"id too long", map[string]any{"event": `{"id":"` + strings.Repeat("i", MaxEventIDBytes+1) + `","topic":"t"}`}},
	}
	for _, tc := range cases {
		if _, err := parseStreamMessage(redis.XMessage{ID: "3-0", Values: tc.vals}); !errors.Is(err, ErrMalformedStreamMsg) {
			t.Errorf("%s: err = %v, want ErrMalformedStreamMsg", tc.name, err)
		}
	}
}

func newTestSQLDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", "postgres://asm:asm@127.0.0.1:1/asm?sslmode=disable")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestConstructorValidationAndDefaults(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer rdb.Close()
	db := newTestSQLDB(t)

	if _, err := NewRelay(nil, rdb, RelayOptions{}); !errors.Is(err, ErrInvalidRelay) {
		t.Fatalf("nil db error = %v", err)
	}
	if _, err := NewRelay(db, nil, RelayOptions{}); !errors.Is(err, ErrInvalidRelay) {
		t.Fatalf("nil redis error = %v", err)
	}
	if _, err := NewRelay(db, rdb, RelayOptions{BatchSize: maxRelayBatchSize + 1}); !errors.Is(err, ErrInvalidRelay) {
		t.Fatalf("batch error = %v", err)
	}
	if _, err := NewRelay(db, rdb, RelayOptions{PollInterval: -time.Second}); !errors.Is(err, ErrInvalidRelay) {
		t.Fatalf("poll error = %v", err)
	}
	relay, err := NewRelay(db, rdb, RelayOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if relay.stream != DefaultStream || relay.batchSize != defaultRelayBatchSize || relay.pollInterval != defaultRelayPoll {
		t.Fatalf("relay defaults = %+v", relay)
	}
	if _, err := (&Relay{}).RelayOnce(context.Background()); !errors.Is(err, ErrInvalidRelay) {
		t.Fatalf("unconfigured relay error = %v", err)
	}

	handler := func(context.Context, *sql.Tx, Event) error { return nil }
	if _, err := NewConsumer(nil, rdb, ConsumerOptions{Group: "g", Handler: handler}); !errors.Is(err, ErrInvalidConsumer) {
		t.Fatalf("nil db consumer error = %v", err)
	}
	if _, err := NewConsumer(db, nil, ConsumerOptions{Group: "g", Handler: handler}); !errors.Is(err, ErrInvalidConsumer) {
		t.Fatalf("nil redis consumer error = %v", err)
	}
	if _, err := NewConsumer(db, rdb, ConsumerOptions{Handler: handler}); !errors.Is(err, ErrInvalidConsumer) {
		t.Fatalf("missing group error = %v", err)
	}
	if _, err := NewConsumer(db, rdb, ConsumerOptions{Group: "g"}); !errors.Is(err, ErrInvalidConsumer) {
		t.Fatalf("missing handler error = %v", err)
	}
	for _, opts := range []ConsumerOptions{
		{Group: "g", Handler: handler, MaxAttempts: -1},
		{Group: "g", Handler: handler, RetryBackoff: -1},
		{Group: "g", Handler: handler, Count: -1},
	} {
		if _, err := NewConsumer(db, rdb, opts); !errors.Is(err, ErrInvalidConsumer) {
			t.Errorf("invalid consumer options %+v: err = %v", opts, err)
		}
	}
	c, err := NewConsumer(db, rdb, ConsumerOptions{Group: "g", Handler: handler})
	if err != nil {
		t.Fatal(err)
	}
	if c.stream != DefaultStream || c.dlqStream != DefaultDLQStream || c.maxAttempts != defaultMaxAttempts ||
		c.retryBackoff != defaultRetryBackoff || c.block != defaultBlock || c.count != defaultCount ||
		c.claimMinIdle != defaultClaimMinIdle || c.name == "" {
		t.Fatalf("consumer defaults = %+v", c)
	}
	c, err = NewConsumer(db, rdb, ConsumerOptions{
		Group: "g", Name: "c1", Handler: handler, Block: -5 * time.Second,
		Stream: "s", DLQStream: "d", MaxAttempts: 5, RetryBackoff: time.Millisecond,
		Count: 3, ClaimMinIdle: -time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.block != -1 || c.stream != "s" || c.dlqStream != "d" || c.name != "c1" ||
		c.maxAttempts != 5 || c.retryBackoff != time.Millisecond || c.count != 3 || c.claimMinIdle != -time.Second {
		t.Fatalf("explicit consumer options = %+v", c)
	}
	if _, err := (&Consumer{}).RunOnce(context.Background()); !errors.Is(err, ErrInvalidConsumer) {
		t.Fatalf("unconfigured consumer error = %v", err)
	}
	if _, err := (&Consumer{}).RecoverPending(context.Background()); !errors.Is(err, ErrInvalidConsumer) {
		t.Fatalf("unconfigured consumer recover error = %v", err)
	}
}
