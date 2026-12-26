package pgstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/hamzza7/scopewatch/pkg/canonicaljson"
)

var (
	ErrInvalidSnapshot  = errors.New("pgstore: invalid snapshot input")
	ErrInvalidRetention = errors.New("pgstore: invalid retention policy")
)

const (
	MaxSnapshotBytes   = 8 << 20
	maxTenantIDLen     = 128
	maxAssetTypeLen    = 64
	maxAssetKeyLen     = 512
	maxDisplayNameLen  = 512
	maxManifestIDLen   = 256
	retentionRunStatus = "completed"
)

// SnapshotInput is one observation of an asset. Data must be valid JSON; it is
// canonicalized (RFC 8785-style) before hashing so semantically identical
// observations deduplicate regardless of key order or whitespace.
type SnapshotInput struct {
	TenantID   string
	AssetType  string
	AssetKey   string
	AssetName  string
	Data       json.RawMessage
	ManifestID string
	ObservedAt time.Time
}

// SnapshotRecord identifies the deduplicated snapshot row and reports how many
// times the same content has been observed.
type SnapshotRecord struct {
	ID               int64           `json:"id"`
	AssetID          int64           `json:"asset_id"`
	TenantID         string          `json:"tenant_id"`
	AssetType        string          `json:"asset_type"`
	AssetKey         string          `json:"asset_key"`
	AssetName        string          `json:"asset_name,omitempty"`
	ContentHash      string          `json:"content_hash"`
	Data             json.RawMessage `json:"data"`
	ManifestID       string          `json:"manifest_id,omitempty"`
	ObservationCount int             `json:"observation_count"`
	FirstObservedAt  time.Time       `json:"first_observed_at"`
	LastObservedAt   time.Time       `json:"last_observed_at"`
	Deduplicated     bool            `json:"deduplicated"`
}

func normalizeSnapshotInput(in SnapshotInput) (SnapshotInput, []byte, string, error) {
	in.TenantID = strings.TrimSpace(in.TenantID)
	in.AssetType = strings.TrimSpace(in.AssetType)
	in.AssetKey = strings.TrimSpace(in.AssetKey)
	in.AssetName = strings.TrimSpace(in.AssetName)
	in.ManifestID = strings.TrimSpace(in.ManifestID)
	switch {
	case in.TenantID == "" || len(in.TenantID) > maxTenantIDLen:
		return in, nil, "", fmt.Errorf("%w: tenant_id is required and must be <= %d bytes", ErrInvalidSnapshot, maxTenantIDLen)
	case in.AssetType == "" || len(in.AssetType) > maxAssetTypeLen:
		return in, nil, "", fmt.Errorf("%w: asset_type is required and must be <= %d bytes", ErrInvalidSnapshot, maxAssetTypeLen)
	case in.AssetKey == "" || len(in.AssetKey) > maxAssetKeyLen:
		return in, nil, "", fmt.Errorf("%w: asset_key is required and must be <= %d bytes", ErrInvalidSnapshot, maxAssetKeyLen)
	case len(in.AssetName) > maxDisplayNameLen:
		return in, nil, "", fmt.Errorf("%w: asset_name must be <= %d bytes", ErrInvalidSnapshot, maxDisplayNameLen)
	case len(in.ManifestID) > maxManifestIDLen:
		return in, nil, "", fmt.Errorf("%w: manifest_id must be <= %d bytes", ErrInvalidSnapshot, maxManifestIDLen)
	case len(in.Data) == 0:
		return in, nil, "", fmt.Errorf("%w: data is required", ErrInvalidSnapshot)
	}
	canon, err := canonicaljson.Canonicalize(in.Data)
	if err != nil {
		return in, nil, "", fmt.Errorf("%w: data must be valid JSON: %v", ErrInvalidSnapshot, err)
	}
	if len(canon) > MaxSnapshotBytes {
		return in, nil, "", fmt.Errorf("%w: canonical data is %d bytes, limit is %d", ErrInvalidSnapshot, len(canon), MaxSnapshotBytes)
	}
	sum := sha256.Sum256(canon)
	if in.ObservedAt.IsZero() {
		in.ObservedAt = time.Now().UTC()
	} else {
		in.ObservedAt = in.ObservedAt.UTC()
	}
	return in, canon, hex.EncodeToString(sum[:]), nil
}

// RecordSnapshot records one observation in its own transaction.
func (s *Store) RecordSnapshot(ctx context.Context, in SnapshotInput) (*SnapshotRecord, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("pgstore: store is not open")
	}
	var rec *SnapshotRecord
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		var err error
		rec, err = s.RecordSnapshotTx(ctx, tx, in)
		return err
	})
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// RecordSnapshotTx records one observation inside a caller-provided
// transaction. It can be combined atomically with outbox event insertion.
//
// The asset row upsert takes a row lock on (tenant_id, asset_type,
// canonical_key), serializing snapshot writes for the same asset so the
// dedup update-then-insert path is race free.
func (s *Store) RecordSnapshotTx(ctx context.Context, tx *sql.Tx, in SnapshotInput) (*SnapshotRecord, error) {
	if tx == nil {
		return nil, errors.New("pgstore: nil transaction")
	}
	in, canon, hash, err := normalizeSnapshotInput(in)
	if err != nil {
		return nil, err
	}

	var rec SnapshotRecord
	var assetName string
	err = tx.QueryRowContext(ctx, `
INSERT INTO assets (tenant_id, asset_type, canonical_key, display_name, first_seen_at, last_seen_at)
VALUES ($1, $2, $3, NULLIF($4, ''), $5, $5)
ON CONFLICT (tenant_id, asset_type, canonical_key) DO UPDATE
SET display_name = COALESCE(NULLIF(EXCLUDED.display_name, ''), assets.display_name),
    first_seen_at = LEAST(assets.first_seen_at, EXCLUDED.first_seen_at),
    last_seen_at  = GREATEST(assets.last_seen_at, EXCLUDED.last_seen_at),
    updated_at    = now()
RETURNING id, COALESCE(display_name, '')`,
		in.TenantID, in.AssetType, in.AssetKey, in.AssetName, in.ObservedAt,
	).Scan(&rec.AssetID, &assetName)
	if err != nil {
		return nil, fmt.Errorf("pgstore: upsert asset: %w", err)
	}

	var firstObserved, lastObserved time.Time
	dedup := true
	err = tx.QueryRowContext(ctx, `
UPDATE asset_snapshots
SET observation_count = observation_count + 1,
    first_observed_at = LEAST(first_observed_at, $3),
    last_observed_at  = GREATEST(last_observed_at, $3),
    manifest_id       = COALESCE(NULLIF($4, ''), manifest_id),
    updated_at        = now()
WHERE asset_id = $1 AND content_hash = $2
RETURNING id, observation_count, first_observed_at, last_observed_at`,
		rec.AssetID, hash, in.ObservedAt, in.ManifestID,
	).Scan(&rec.ID, &rec.ObservationCount, &firstObserved, &lastObserved)
	if errors.Is(err, sql.ErrNoRows) {
		dedup = false
		err = tx.QueryRowContext(ctx, `
INSERT INTO asset_snapshots
    (asset_id, content_hash, data, manifest_id, observation_count, first_observed_at, last_observed_at)
VALUES ($1, $2, $3::jsonb, NULLIF($4, ''), 1, $5, $5)
RETURNING id, observation_count, first_observed_at, last_observed_at`,
			rec.AssetID, hash, string(canon), in.ManifestID, in.ObservedAt,
		).Scan(&rec.ID, &rec.ObservationCount, &firstObserved, &lastObserved)
		if err != nil {
			return nil, fmt.Errorf("pgstore: insert snapshot: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("pgstore: update snapshot: %w", err)
	}

	rec.TenantID = in.TenantID
	rec.AssetType = in.AssetType
	rec.AssetKey = in.AssetKey
	rec.AssetName = assetName
	rec.ContentHash = hash
	rec.Data = append(json.RawMessage(nil), canon...)
	rec.ManifestID = in.ManifestID
	rec.FirstObservedAt = firstObserved.UTC()
	rec.LastObservedAt = lastObserved.UTC()
	rec.Deduplicated = dedup
	if _, err := tx.ExecContext(ctx, `
INSERT INTO snapshot_observations (asset_id, snapshot_id, observed_at)
VALUES ($1, $2, $3)`, rec.AssetID, rec.ID, in.ObservedAt); err != nil {
		return nil, fmt.Errorf("pgstore: record snapshot observation: %w", err)
	}
	s.metrics.SnapshotRecorded(dedup)
	return &rec, nil
}

// RetentionPolicy controls snapshot pruning. A snapshot is eligible only when
// it is older than MaxAge AND is outside the KeepLast most recent distinct
// snapshots of its asset.
type RetentionPolicy struct {
	TenantID  string
	AssetType string
	MaxAge    time.Duration
	KeepLast  int
	Now       time.Time
}

// RetentionRun reports the outcome of one ApplyRetention invocation.
type RetentionRun struct {
	ID               int64     `json:"id"`
	TenantID         string    `json:"tenant_id,omitempty"`
	AssetType        string    `json:"asset_type,omitempty"`
	MaxAgeSeconds    int64     `json:"max_age_seconds"`
	KeepLast         int       `json:"keep_last"`
	CutoffAt         time.Time `json:"cutoff_at"`
	StartedAt        time.Time `json:"started_at"`
	FinishedAt       time.Time `json:"finished_at"`
	DeletedSnapshots int64     `json:"deleted_snapshots"`
	Status           string    `json:"status"`
}

// ApplyRetention deletes deduplicated snapshot rows that are both older than
// MaxAge and beyond the KeepLast newest snapshots per asset, then records the
// run in retention_runs. The delete and run record commit atomically.
func (s *Store) ApplyRetention(ctx context.Context, policy RetentionPolicy) (*RetentionRun, error) {
	policy.TenantID = strings.TrimSpace(policy.TenantID)
	policy.AssetType = strings.TrimSpace(policy.AssetType)
	if policy.MaxAge <= 0 {
		return nil, fmt.Errorf("%w: max_age must be positive", ErrInvalidRetention)
	}
	if policy.KeepLast < 0 {
		return nil, fmt.Errorf("%w: keep_last must be >= 0", ErrInvalidRetention)
	}
	if s == nil || s.db == nil {
		return nil, errors.New("pgstore: store is not open")
	}
	now := policy.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	cutoff := now.Add(-policy.MaxAge)
	maxAgeSeconds := int64(math.Ceil(policy.MaxAge.Seconds()))
	if maxAgeSeconds < 1 {
		maxAgeSeconds = 1
	}
	startedAt := time.Now().UTC()

	var run *RetentionRun
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		var deleted int64
		if err := tx.QueryRowContext(ctx, `
WITH ranked AS (
    SELECT s.id,
           s.last_observed_at,
           row_number() OVER (
               PARTITION BY s.asset_id
               ORDER BY s.last_observed_at DESC, s.id DESC
           ) AS rn
    FROM asset_snapshots s
    JOIN assets a ON a.id = s.asset_id
    WHERE ($1 = '' OR a.tenant_id = $1)
      AND ($2 = '' OR a.asset_type = $2)
), victims AS (
    SELECT id
    FROM ranked
    WHERE rn > $3
      AND last_observed_at < $4
), deleted AS (
    DELETE FROM asset_snapshots s
    USING victims v
    WHERE s.id = v.id
    RETURNING s.id
)
SELECT count(*) FROM deleted`,
			policy.TenantID, policy.AssetType, policy.KeepLast, cutoff,
		).Scan(&deleted); err != nil {
			return fmt.Errorf("pgstore: retention delete: %w", err)
		}

		run = &RetentionRun{
			TenantID:         policy.TenantID,
			AssetType:        policy.AssetType,
			MaxAgeSeconds:    maxAgeSeconds,
			KeepLast:         policy.KeepLast,
			CutoffAt:         cutoff,
			StartedAt:        startedAt,
			FinishedAt:       time.Now().UTC(),
			DeletedSnapshots: deleted,
			Status:           retentionRunStatus,
		}
		if err := tx.QueryRowContext(ctx, `
INSERT INTO retention_runs
    (tenant_id, asset_type, max_age_seconds, keep_last, cutoff_at, started_at, finished_at, deleted_snapshots, status)
VALUES (NULLIF($1, ''), NULLIF($2, ''), $3, $4, $5, $6, $7, $8, $9)
RETURNING id, started_at, finished_at`,
			policy.TenantID, policy.AssetType, maxAgeSeconds, policy.KeepLast, cutoff,
			run.StartedAt, run.FinishedAt, deleted, run.Status,
		).Scan(&run.ID, &run.StartedAt, &run.FinishedAt); err != nil {
			return fmt.Errorf("pgstore: record retention run: %w", err)
		}
		run.StartedAt = run.StartedAt.UTC()
		run.FinishedAt = run.FinishedAt.UTC()
		return nil
	})
	if err != nil {
		s.metrics.RetentionRun("failed", 0)
		return nil, err
	}
	s.metrics.RetentionRun("completed", run.DeletedSnapshots)
	return run, nil
}
