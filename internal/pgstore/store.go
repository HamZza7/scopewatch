// Package pgstore provides PostgreSQL persistence for canonical assets,
// deduplicated snapshots, retention jobs and the Apache AGE asset graph.
package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "github.com/lib/pq" // database/sql driver

	"github.com/hamzza7/scopewatch/internal/observability"
)

// Store wraps a PostgreSQL connection pool.
type Store struct {
	db      *sql.DB
	metrics *observability.Metrics
}

// SetMetrics attaches optional Prometheus metrics to the store. It is safe to
// call with nil to disable metrics and is not synchronized with concurrent
// store operations; configure the store before serving traffic.
func (s *Store) SetMetrics(m *observability.Metrics) {
	if s == nil {
		return
	}
	s.metrics = m
}

// Open connects to PostgreSQL using a lib/pq DSN and verifies the connection.
func Open(ctx context.Context, dsn string) (*Store, error) {
	if dsn == "" {
		return nil, errors.New("pgstore: empty DSN")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("pgstore: open: %w", err)
	}
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("pgstore: ping: %w", err)
	}
	return &Store{db: db}, nil
}

// DB exposes the underlying pool for transactional integrations such as the
// outbox. Callers must not close it directly.
func (s *Store) DB() *sql.DB {
	if s == nil {
		return nil
	}
	return s.db
}

// Close closes the connection pool.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// WithTx runs fn inside a transaction, committing only when fn returns nil.
func (s *Store) WithTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s == nil || s.db == nil {
		return errors.New("pgstore: store is not open")
	}
	if fn == nil {
		return errors.New("pgstore: nil transaction callback")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("pgstore: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("pgstore: commit: %w", err)
	}
	return nil
}
