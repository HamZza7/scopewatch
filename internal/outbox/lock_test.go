package outbox

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hamzza7/scopewatch/internal/pgstore"
)

// relayTestLockKey is a PostgreSQL session advisory-lock key shared with the
// core E2E test in internal/core. Relay.RelayOnce deliberately scans the
// global outbox table and publishes every unpublished row, so tests in
// different packages that rely on their own enqueued events staying
// unpublished until their relay runs must not overlap against the same
// database. `go test ./...` runs packages in parallel; this lock serializes
// the relay-using tests while keeping the rest of the suite parallel.
const relayTestLockKey int64 = 0x41534D4F55544258 // "ASMOUTBX"

// drainUnpublishedOutbox publishes any unpublished outbox rows left behind by
// an earlier failed or interrupted test run to a throwaway stream and deletes
// that stream. Relay is global by design, so without a clean slate the relay
// under test would also publish stray rows into the stream it asserts on.
// Callers must hold relayTestLockKey (TestMain holds it for the whole package).
func drainUnpublishedOutbox(t *testing.T, db *sql.DB, rdb redis.UniversalClient, suffix string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream := "asm:test:drain:" + suffix
	relay, err := NewRelay(db, rdb, RelayOptions{Stream: stream, BatchSize: maxRelayBatchSize})
	if err != nil {
		t.Fatalf("drain relay: %v", err)
	}
	for {
		n, err := relay.RelayOnce(ctx)
		if err != nil {
			t.Fatalf("drain unpublished outbox rows: %v", err)
		}
		if n == 0 {
			break
		}
	}
	if err := rdb.Del(ctx, stream).Err(); err != nil {
		t.Fatalf("delete drain stream: %v", err)
	}
}

func TestMain(m *testing.M) {
	os.Exit(runWithRelayTestLock(m))
}

func runWithRelayTestLock(m *testing.M) int {
	dsn := os.Getenv("ASM_TEST_PG_DSN")
	if dsn == "" {
		// Integration tests skip themselves without a database.
		return m.Run()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := pgstore.Open(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "outbox tests: open database for relay test lock: %v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()
	unlock, err := acquireRelayTestLock(ctx, store.DB())
	if err != nil {
		fmt.Fprintf(os.Stderr, "outbox tests: acquire relay test lock: %v\n", err)
		return 1
	}
	defer unlock()
	return m.Run()
}

// acquireRelayTestLock takes the cross-package advisory lock on a dedicated
// connection. The lock is released by unlock or automatically when the
// session ends (for example if the test process is killed).
func acquireRelayTestLock(ctx context.Context, db *sql.DB) (func(), error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, relayTestLockKey); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, relayTestLockKey)
		_ = conn.Close()
	}, nil
}
