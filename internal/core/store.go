package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrScanNotFound reports an unknown scan id.
	ErrScanNotFound = errors.New("core: scan not found")
	// ErrNoQueuedScan reports that no runnable scan was available to claim.
	ErrNoQueuedScan = errors.New("core: no queued scan")
	// ErrFindingNotFound reports an unknown finding id.
	ErrFindingNotFound = errors.New("core: finding not found")
	// ErrScheduleNotFound reports an unknown scan schedule id.
	ErrScheduleNotFound = errors.New("core: scan schedule not found")
)

const (
	scanColumns = `id, tenant_id, manifest_id, target, options, status, attempt, not_before,
		COALESCE(error_code, ''), COALESCE(error, ''), result, created_at, started_at, finished_at`

	findingColumns = `id, COALESCE(scan_id, ''), tenant_id, asset_id, asset_type, asset_key, kind,
		severity, title, summary, evidence, annotation, COALESCE(annotation_error, ''), created_at`

	alertColumns = `id, event_id, finding_id, tenant_id, severity, title, payload, created_at`

	maxErrorMessageBytes = 2048
	maxListLimit         = 200
)

// ScanTarget is the validated, normalized description of what to probe.
type ScanTarget struct {
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Path   string `json:"path,omitempty"`
	Method string `json:"method,omitempty"`
}

// ScanOptions are non-security execution options for one scan.
type ScanOptions struct {
	SkipAnnotation bool `json:"skip_annotation,omitempty"`
}

// Scan is one row of the durable job queue.
type Scan struct {
	ID         string          `json:"id"`
	TenantID   string          `json:"tenant_id"`
	ManifestID string          `json:"manifest_id"`
	Target     ScanTarget      `json:"target"`
	Options    ScanOptions     `json:"options"`
	Status     string          `json:"status"`
	Attempt    int             `json:"attempt"`
	NotBefore  time.Time       `json:"not_before"`
	ErrorCode  string          `json:"error_code,omitempty"`
	Error      string          `json:"error,omitempty"`
	Result     json.RawMessage `json:"result,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
}

// ScanSchedule is a recurring scan definition: the same target/manifest is
// re-probed every IntervalSeconds without an operator re-submitting
// POST /v1/scans by hand.
type ScanSchedule struct {
	ID              string      `json:"id"`
	TenantID        string      `json:"tenant_id"`
	ManifestID      string      `json:"manifest_id"`
	Target          ScanTarget  `json:"target"`
	Options         ScanOptions `json:"options"`
	IntervalSeconds int64       `json:"interval_seconds"`
	Enabled         bool        `json:"enabled"`
	NextRunAt       time.Time   `json:"next_run_at"`
	LastScanID      string      `json:"last_scan_id,omitempty"`
	LastRunAt       *time.Time  `json:"last_run_at,omitempty"`
	LastError       string      `json:"last_error,omitempty"`
	CreatedAt       time.Time   `json:"created_at"`
	UpdatedAt       time.Time   `json:"updated_at"`
}

const scheduleColumns = `id, tenant_id, manifest_id, target, options, interval_seconds, enabled,
	next_run_at, COALESCE(last_scan_id, ''), last_run_at, COALESCE(last_error, ''), created_at, updated_at`

func scanSchedule(row interface{ Scan(dest ...any) error }) (*ScanSchedule, error) {
	var sc ScanSchedule
	var targetRaw, optionsRaw []byte
	if err := row.Scan(&sc.ID, &sc.TenantID, &sc.ManifestID, &targetRaw, &optionsRaw,
		&sc.IntervalSeconds, &sc.Enabled, &sc.NextRunAt, &sc.LastScanID, &sc.LastRunAt,
		&sc.LastError, &sc.CreatedAt, &sc.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(targetRaw, &sc.Target); err != nil {
		return nil, fmt.Errorf("core: decode schedule target: %w", err)
	}
	if err := json.Unmarshal(optionsRaw, &sc.Options); err != nil {
		return nil, fmt.Errorf("core: decode schedule options: %w", err)
	}
	sc.NextRunAt = sc.NextRunAt.UTC()
	sc.CreatedAt = sc.CreatedAt.UTC()
	sc.UpdatedAt = sc.UpdatedAt.UTC()
	if sc.LastRunAt != nil {
		t := sc.LastRunAt.UTC()
		sc.LastRunAt = &t
	}
	return &sc, nil
}

// createScanSchedule persists a new recurring scan definition. The first run
// fires at now()+interval, matching the ordinary ticker-driven cadence
// rather than firing immediately on creation.
func (s *Server) createScanSchedule(ctx context.Context, tenantID, manifestID string, target ScanTarget, options ScanOptions, intervalSeconds int64) (*ScanSchedule, error) {
	id, err := randomID("sched_")
	if err != nil {
		return nil, err
	}
	targetRaw, err := json.Marshal(target)
	if err != nil {
		return nil, fmt.Errorf("core: encode schedule target: %w", err)
	}
	optionsRaw, err := json.Marshal(options)
	if err != nil {
		return nil, fmt.Errorf("core: encode schedule options: %w", err)
	}
	// next_run_at is computed from PostgreSQL's own now(), the same wall
	// clock claimDueSchedules compares against (matching the scans table's
	// own not_before DEFAULT now() convention) rather than from the
	// server's injectable s.now(), which exists for deterministic unit
	// testing of business logic, not for timestamps that are later compared
	// against the database's own clock.
	row := s.store.DB().QueryRowContext(ctx, `
INSERT INTO public.scan_schedules (id, tenant_id, manifest_id, target, options, interval_seconds, next_run_at)
VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, $6::bigint, now() + make_interval(secs => $6::bigint::double precision))
RETURNING `+scheduleColumns,
		id, tenantID, manifestID, string(targetRaw), string(optionsRaw), intervalSeconds,
	)
	sc, err := scanSchedule(row)
	if err != nil {
		return nil, fmt.Errorf("core: insert schedule: %w", err)
	}
	return sc, nil
}

func (s *Server) getScanSchedule(ctx context.Context, id string) (*ScanSchedule, error) {
	row := s.store.DB().QueryRowContext(ctx, `SELECT `+scheduleColumns+` FROM public.scan_schedules WHERE id = $1`, id)
	sc, err := scanSchedule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrScheduleNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("core: get schedule: %w", err)
	}
	return sc, nil
}

func (s *Server) listScanSchedules(ctx context.Context, tenantID string, limit, offset int) ([]ScanSchedule, error) {
	limit, offset, err := normalizeListLimit(limit, offset)
	if err != nil {
		return nil, err
	}
	query := `SELECT ` + scheduleColumns + ` FROM public.scan_schedules`
	args := []any{}
	if tenantID != "" {
		query += ` WHERE tenant_id = $1`
		args = append(args, tenantID)
	}
	query += fmt.Sprintf(` ORDER BY created_at DESC, id LIMIT %d OFFSET %d`, limit, offset)
	rows, err := s.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("core: list schedules: %w", err)
	}
	defer rows.Close()
	var out []ScanSchedule
	for rows.Next() {
		sc, err := scanSchedule(rows)
		if err != nil {
			return nil, fmt.Errorf("core: scan schedule row: %w", err)
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

// deleteScanSchedule removes a recurring definition. It does not touch scans
// already created by it.
func (s *Server) deleteScanSchedule(ctx context.Context, id string) error {
	res, err := s.store.DB().ExecContext(ctx, `DELETE FROM public.scan_schedules WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("core: delete schedule: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrScheduleNotFound
	}
	return nil
}

// claimDueSchedules atomically claims up to limit due, enabled schedules and
// advances each one's next_run_at to now()+interval in the same statement,
// so two asm-core instances sharing a database can never both dispatch the
// same firing (mirrors claimNextScan's FOR UPDATE SKIP LOCKED pattern).
func (s *Server) claimDueSchedules(ctx context.Context, limit int) ([]ScanSchedule, error) {
	rows, err := s.store.DB().QueryContext(ctx, `
WITH due AS (
    SELECT id AS due_id FROM public.scan_schedules
    WHERE enabled AND next_run_at <= now()
    ORDER BY next_run_at, id
    FOR UPDATE SKIP LOCKED
    LIMIT $1
)
UPDATE public.scan_schedules
SET next_run_at = now() + make_interval(secs => interval_seconds::double precision),
    updated_at = now()
FROM due
WHERE public.scan_schedules.id = due.due_id
RETURNING `+scheduleColumns, limit)
	if err != nil {
		return nil, fmt.Errorf("core: claim due schedules: %w", err)
	}
	defer rows.Close()
	var out []ScanSchedule
	for rows.Next() {
		sc, err := scanSchedule(rows)
		if err != nil {
			return nil, fmt.Errorf("core: claim schedule row: %w", err)
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

// recordScheduleRun stamps the outcome of one firing for operator visibility.
// It never changes next_run_at (already advanced by claimDueSchedules), so a
// persistently failing schedule (expired manifest, out-of-scope target)
// retries once per interval forever rather than tight-looping.
func (s *Server) recordScheduleRun(ctx context.Context, id, scanID, errMsg string) {
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := s.store.DB().ExecContext(qctx, `
UPDATE public.scan_schedules
SET last_scan_id = NULLIF($2, ''), last_run_at = now(), last_error = NULLIF($3, ''), updated_at = now()
WHERE id = $1`,
		id, scanID, truncateText(errMsg, maxErrorMessageBytes))
	if err != nil {
		s.log.Error("record schedule run failed", "schedule_id", id, "error", err)
	}
}

// Finding is one confirmed change backed by evidence.
type Finding struct {
	ID              string          `json:"id"`
	ScanID          string          `json:"scan_id,omitempty"`
	TenantID        string          `json:"tenant_id"`
	AssetID         int64           `json:"asset_id"`
	AssetType       string          `json:"asset_type"`
	AssetKey        string          `json:"asset_key"`
	Kind            string          `json:"kind"`
	Severity        string          `json:"severity"`
	Title           string          `json:"title"`
	Summary         string          `json:"summary"`
	Evidence        json.RawMessage `json:"evidence"`
	Annotation      json.RawMessage `json:"annotation,omitempty"`
	AnnotationError string          `json:"annotation_error,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
}

// Asset is a canonical asset row with snapshot counters.
type Asset struct {
	ID               int64     `json:"id"`
	TenantID         string    `json:"tenant_id"`
	AssetType        string    `json:"asset_type"`
	AssetKey         string    `json:"asset_key"`
	DisplayName      string    `json:"display_name,omitempty"`
	FirstSeenAt      time.Time `json:"first_seen_at"`
	LastSeenAt       time.Time `json:"last_seen_at"`
	SnapshotCount    int64     `json:"snapshot_count"`
	ObservationCount int64     `json:"observation_count"`
}

// Alert is the downstream projection of a finding.created event.
type Alert struct {
	ID        int64           `json:"id"`
	EventID   string          `json:"event_id"`
	FindingID string          `json:"finding_id"`
	TenantID  string          `json:"tenant_id"`
	Severity  string          `json:"severity"`
	Title     string          `json:"title"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

// OutboxStats summarizes the transactional outbox.
type OutboxStats struct {
	Total       int64 `json:"total"`
	Published   int64 `json:"published"`
	Unpublished int64 `json:"unpublished"`
}

// ConsumedStats summarizes stream consumption for this core's group.
type ConsumedStats struct {
	Processed    int64 `json:"processed"`
	DeadLettered int64 `json:"dead_lettered"`
}

// LedgerStats summarizes the audit ledger writer state.
type LedgerStats struct {
	Offset   int64  `json:"offset"`
	LastSeq  int64  `json:"last_seq"`
	LastHash string `json:"last_hash"`
}

// Stats is the operational snapshot returned by GET /v1/stats.
type Stats struct {
	Service       string           `json:"service"`
	Version       string           `json:"version"`
	StartedAt     time.Time        `json:"started_at"`
	Manifests     int              `json:"manifests"`
	Workers       int              `json:"workers"`
	RedisEnabled  bool             `json:"redis_enabled"`
	ConsumerGroup string           `json:"consumer_group,omitempty"`
	EventStream   string           `json:"event_stream,omitempty"`
	Scans         map[string]int64 `json:"scans"`
	Findings      int64            `json:"findings"`
	Assets        int64            `json:"assets"`
	Snapshots     int64            `json:"snapshots"`
	Observations  int64            `json:"observations"`
	Alerts        int64            `json:"alerts"`
	Outbox        OutboxStats      `json:"outbox"`
	Consumed      ConsumedStats    `json:"consumed"`
	RetentionRuns int64            `json:"retention_runs"`
	Ledger        LedgerStats      `json:"ledger"`
}

func randomID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("core: generate id: %w", err)
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

// truncateText bounds free-form error text stored in the database or returned
// by the API. It never splits a multi-byte UTF-8 rune.
func truncateText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	const suffix = "…"
	cut := max - len(suffix)
	if cut < 0 {
		cut = 0
	}
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// utf8RuneStart reports whether b is not a UTF-8 continuation byte.
func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

func normalizeListLimit(limit, offset int) (int, int, error) {
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > maxListLimit {
		return 0, 0, fmt.Errorf("limit must be between 1 and %d", maxListLimit)
	}
	if offset < 0 {
		return 0, 0, errors.New("offset must be >= 0")
	}
	return limit, offset, nil
}

func (s *Server) createScan(ctx context.Context, tenantID, manifestID string, target ScanTarget, options ScanOptions) (*Scan, error) {
	id, err := randomID("scan_")
	if err != nil {
		return nil, err
	}
	targetRaw, err := json.Marshal(target)
	if err != nil {
		return nil, fmt.Errorf("core: encode scan target: %w", err)
	}
	optionsRaw, err := json.Marshal(options)
	if err != nil {
		return nil, fmt.Errorf("core: encode scan options: %w", err)
	}
	scan := &Scan{
		ID:         id,
		TenantID:   tenantID,
		ManifestID: manifestID,
		Target:     target,
		Options:    options,
		Status:     "queued",
		Attempt:    0,
	}
	err = s.store.DB().QueryRowContext(ctx, `
INSERT INTO public.scans (id, tenant_id, manifest_id, target, options)
VALUES ($1, $2, $3, $4::jsonb, $5::jsonb)
RETURNING not_before, created_at`,
		id, tenantID, manifestID, string(targetRaw), string(optionsRaw),
	).Scan(&scan.NotBefore, &scan.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("core: insert scan: %w", err)
	}
	scan.NotBefore = scan.NotBefore.UTC()
	scan.CreatedAt = scan.CreatedAt.UTC()
	return scan, nil
}

func scanScan(row interface{ Scan(dest ...any) error }) (*Scan, error) {
	var sc Scan
	var targetRaw, optionsRaw, resultRaw []byte
	var errCode, errMsg string
	var started, finished sql.NullTime
	if err := row.Scan(&sc.ID, &sc.TenantID, &sc.ManifestID, &targetRaw, &optionsRaw, &sc.Status,
		&sc.Attempt, &sc.NotBefore, &errCode, &errMsg, &resultRaw, &sc.CreatedAt, &started, &finished); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(targetRaw, &sc.Target); err != nil {
		return nil, fmt.Errorf("core: decode stored scan target: %w", err)
	}
	if len(bytes.TrimSpace(optionsRaw)) > 0 && string(bytes.TrimSpace(optionsRaw)) != "null" {
		if err := json.Unmarshal(optionsRaw, &sc.Options); err != nil {
			return nil, fmt.Errorf("core: decode stored scan options: %w", err)
		}
	}
	sc.ErrorCode = errCode
	sc.Error = errMsg
	if len(resultRaw) > 0 {
		sc.Result = append(json.RawMessage(nil), resultRaw...)
	}
	sc.NotBefore = sc.NotBefore.UTC()
	sc.CreatedAt = sc.CreatedAt.UTC()
	if started.Valid {
		t := started.Time.UTC()
		sc.StartedAt = &t
	}
	if finished.Valid {
		t := finished.Time.UTC()
		sc.FinishedAt = &t
	}
	return &sc, nil
}

// claimNextScan atomically leases the oldest runnable queued scan. Multiple
// workers and multiple core instances coordinate through FOR UPDATE SKIP
// LOCKED, so a scan is never handed to two workers.
func (s *Server) claimNextScan(ctx context.Context) (*Scan, error) {
	row := s.store.DB().QueryRowContext(ctx, `
WITH next AS (
    SELECT id AS next_id
    FROM public.scans
    WHERE status = 'queued' AND not_before <= now()
    ORDER BY not_before, created_at, id
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE public.scans
SET status = 'running',
    attempt = attempt + 1,
    started_at = now(),
    finished_at = NULL,
    error_code = NULL,
    error = NULL
FROM next
WHERE public.scans.id = next.next_id
RETURNING `+scanColumns)
	sc, err := scanScan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoQueuedScan
	}
	if err != nil {
		return nil, fmt.Errorf("core: claim scan: %w", err)
	}
	return sc, nil
}

// recoverStaleScans requeues scans left in running by a crashed process.
func (s *Server) recoverStaleScans(ctx context.Context) (int64, error) {
	res, err := s.store.DB().ExecContext(ctx, `
UPDATE public.scans
SET status = 'queued',
    started_at = NULL,
    finished_at = NULL,
    not_before = now(),
    error_code = 'worker_restart',
    error = 'requeued after core restart',
    result = NULL
WHERE status = 'running'`)
	if err != nil {
		return 0, fmt.Errorf("core: recover stale scans: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Server) requeueScan(ctx context.Context, scanID string, delay time.Duration, code, message string) {
	if delay < 0 {
		delay = 0
	}
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	notBefore := s.now().UTC().Add(delay)
	res, err := s.store.DB().ExecContext(qctx, `
UPDATE public.scans
SET status = 'queued', not_before = $2, error_code = NULLIF($3, ''), error = NULLIF($4, ''),
    result = NULL, started_at = NULL, finished_at = NULL
WHERE id = $1 AND status = 'running'`,
		scanID, notBefore, code, truncateText(message, maxErrorMessageBytes))
	if err != nil {
		s.log.Error("requeue scan failed", "scan_id", scanID, "error", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		s.log.Warn("requeue scan skipped: scan is no longer running", "scan_id", scanID)
		return
	}
	s.log.Info("scan requeued", "scan_id", scanID, "delay_ms", delay.Milliseconds(), "error_code", code)
}

func (s *Server) failScan(ctx context.Context, scan *Scan, code, message string, started time.Time, result json.RawMessage) {
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	finished := s.now().UTC()
	var resParam any
	if trimmed := bytes.TrimSpace(result); len(trimmed) > 0 {
		resParam = string(trimmed)
	}
	_, err := s.store.DB().ExecContext(qctx, `
UPDATE public.scans
SET status = 'failed', error_code = NULLIF($2, ''), error = NULLIF($3, ''),
    result = $4::jsonb, finished_at = $5, started_at = COALESCE(started_at, $5)
WHERE id = $1 AND status = 'running'`,
		scan.ID, code, truncateText(message, maxErrorMessageBytes), resParam, finished)
	if err != nil {
		s.log.Error("mark scan failed", "scan_id", scan.ID, "error", err)
	}
	s.metrics.ScanFinished("failed", s.now().Sub(started))
	s.log.Warn("scan failed", "scan_id", scan.ID, "manifest_id", scan.ManifestID, "error_code", code, "error", truncateText(message, 512))
}

func (s *Server) updateScanResult(ctx context.Context, scanID string, result []byte) error {
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := s.store.DB().ExecContext(qctx, `UPDATE public.scans SET result = $2::jsonb WHERE id = $1`, scanID, string(result))
	if err != nil {
		return fmt.Errorf("core: update scan result: %w", err)
	}
	return nil
}

func (s *Server) getScan(ctx context.Context, id string) (*Scan, error) {
	row := s.store.DB().QueryRowContext(ctx, `SELECT `+scanColumns+` FROM public.scans WHERE id = $1`, id)
	sc, err := scanScan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrScanNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("core: get scan: %w", err)
	}
	return sc, nil
}

func (s *Server) listScans(ctx context.Context, status, tenantID string, limit, offset int) ([]Scan, error) {
	rows, err := s.store.DB().QueryContext(ctx, `
SELECT `+scanColumns+`
FROM public.scans
WHERE ($1 = '' OR status = $1) AND ($2 = '' OR tenant_id = $2)
ORDER BY created_at DESC, id DESC
LIMIT $3 OFFSET $4`, status, tenantID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("core: list scans: %w", err)
	}
	defer rows.Close()
	out := make([]Scan, 0)
	for rows.Next() {
		sc, err := scanScan(rows)
		if err != nil {
			return nil, fmt.Errorf("core: scan row: %w", err)
		}
		out = append(out, *sc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("core: list scans: %w", err)
	}
	return out, nil
}

func (s *Server) insertFindingTx(ctx context.Context, tx *sql.Tx, f *Finding) error {
	// scan_id is a nullable FK (ON DELETE SET NULL): a finding not tied to
	// any one scan - such as one raised by on-demand active discovery -
	// must bind SQL NULL here, not the empty string, or the insert fails
	// with "findings_scan_id_fkey" because no scan with id "" exists.
	var scanID any
	if f.ScanID != "" {
		scanID = f.ScanID
	}
	err := tx.QueryRowContext(ctx, `
INSERT INTO public.findings
    (id, scan_id, tenant_id, asset_id, asset_type, asset_key, kind, severity, title, summary, evidence, annotation, annotation_error, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, NULL, NULL, $12)
RETURNING created_at`,
		f.ID, scanID, f.TenantID, f.AssetID, f.AssetType, f.AssetKey, f.Kind, f.Severity,
		f.Title, f.Summary, string(f.Evidence), f.CreatedAt,
	).Scan(&f.CreatedAt)
	if err != nil {
		return fmt.Errorf("core: insert finding: %w", err)
	}
	f.CreatedAt = f.CreatedAt.UTC()
	return nil
}

func (s *Server) updateFindingAnnotation(ctx context.Context, id string, annotation json.RawMessage, annotationErr string) error {
	if len(bytes.TrimSpace(annotation)) > 0 {
		_, err := s.store.DB().ExecContext(ctx, `
UPDATE public.findings SET annotation = $2::jsonb, annotation_error = NULL WHERE id = $1`, id, string(annotation))
		if err != nil {
			return fmt.Errorf("core: update finding annotation: %w", err)
		}
		return nil
	}
	_, err := s.store.DB().ExecContext(ctx, `
UPDATE public.findings SET annotation = NULL, annotation_error = NULLIF($2, '') WHERE id = $1`,
		id, truncateText(annotationErr, maxErrorMessageBytes))
	if err != nil {
		return fmt.Errorf("core: update finding annotation error: %w", err)
	}
	return nil
}

func scanFinding(row interface{ Scan(dest ...any) error }) (*Finding, error) {
	var f Finding
	var evidence, annotation []byte
	if err := row.Scan(&f.ID, &f.ScanID, &f.TenantID, &f.AssetID, &f.AssetType, &f.AssetKey, &f.Kind,
		&f.Severity, &f.Title, &f.Summary, &evidence, &annotation, &f.AnnotationError, &f.CreatedAt); err != nil {
		return nil, err
	}
	f.Evidence = append(json.RawMessage(nil), evidence...)
	if len(annotation) > 0 {
		f.Annotation = append(json.RawMessage(nil), annotation...)
	}
	f.CreatedAt = f.CreatedAt.UTC()
	return &f, nil
}

func (s *Server) getFinding(ctx context.Context, id string) (*Finding, error) {
	row := s.store.DB().QueryRowContext(ctx, `SELECT `+findingColumns+` FROM public.findings WHERE id = $1`, id)
	f, err := scanFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("core: get finding: %w", err)
	}
	return f, nil
}

type findingFilter struct {
	TenantID string
	ScanID   string
	Severity string
	AssetID  int64
	Limit    int
	Offset   int
}

func (s *Server) listFindings(ctx context.Context, filter findingFilter) ([]Finding, error) {
	rows, err := s.store.DB().QueryContext(ctx, `
SELECT `+findingColumns+`
FROM public.findings
WHERE ($1 = '' OR tenant_id = $1)
  AND ($2 = '' OR scan_id = $2)
  AND ($3 = '' OR severity = $3)
  AND ($4 = 0 OR asset_id = $4)
ORDER BY created_at DESC, id DESC
LIMIT $5 OFFSET $6`, filter.TenantID, filter.ScanID, filter.Severity, filter.AssetID, filter.Limit, filter.Offset)
	if err != nil {
		return nil, fmt.Errorf("core: list findings: %w", err)
	}
	defer rows.Close()
	out := make([]Finding, 0)
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, fmt.Errorf("core: finding row: %w", err)
		}
		out = append(out, *f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("core: list findings: %w", err)
	}
	return out, nil
}

func (s *Server) listAssets(ctx context.Context, tenantID, assetType string, limit, offset int) ([]Asset, error) {
	rows, err := s.store.DB().QueryContext(ctx, `
SELECT a.id, a.tenant_id, a.asset_type, a.canonical_key, COALESCE(a.display_name, ''),
       a.first_seen_at, a.last_seen_at,
       (SELECT count(*) FROM public.asset_snapshots snap WHERE snap.asset_id = a.id),
       (SELECT COALESCE(sum(snap.observation_count), 0)::bigint FROM public.asset_snapshots snap WHERE snap.asset_id = a.id)
FROM public.assets a
WHERE ($1 = '' OR a.tenant_id = $1) AND ($2 = '' OR a.asset_type = $2)
ORDER BY a.last_seen_at DESC, a.id DESC
LIMIT $3 OFFSET $4`, tenantID, assetType, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("core: list assets: %w", err)
	}
	defer rows.Close()
	out := make([]Asset, 0)
	for rows.Next() {
		var a Asset
		if err := rows.Scan(&a.ID, &a.TenantID, &a.AssetType, &a.AssetKey, &a.DisplayName,
			&a.FirstSeenAt, &a.LastSeenAt, &a.SnapshotCount, &a.ObservationCount); err != nil {
			return nil, fmt.Errorf("core: asset row: %w", err)
		}
		a.FirstSeenAt = a.FirstSeenAt.UTC()
		a.LastSeenAt = a.LastSeenAt.UTC()
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("core: list assets: %w", err)
	}
	return out, nil
}

func (s *Server) listAlerts(ctx context.Context, tenantID string, limit, offset int) ([]Alert, error) {
	rows, err := s.store.DB().QueryContext(ctx, `
SELECT `+alertColumns+`
FROM public.alerts
WHERE ($1 = '' OR tenant_id = $1)
ORDER BY created_at DESC, id DESC
LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("core: list alerts: %w", err)
	}
	defer rows.Close()
	out := make([]Alert, 0)
	for rows.Next() {
		var a Alert
		var payload []byte
		if err := rows.Scan(&a.ID, &a.EventID, &a.FindingID, &a.TenantID, &a.Severity, &a.Title, &payload, &a.CreatedAt); err != nil {
			return nil, fmt.Errorf("core: alert row: %w", err)
		}
		a.Payload = append(json.RawMessage(nil), payload...)
		a.CreatedAt = a.CreatedAt.UTC()
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("core: list alerts: %w", err)
	}
	return out, nil
}

// loadObservationHistory returns every recorded snapshot observation for an
// asset in insertion order, using the latest 10000 at most. It is used to
// reconstruct diff-engine state after a restart or storage failure.
func (s *Server) loadObservationHistory(ctx context.Context, tenantID, assetType, assetKey string) ([]json.RawMessage, error) {
	rows, err := s.store.DB().QueryContext(ctx, `
SELECT h.data
FROM (
    SELECT o.id, s.data
    FROM public.snapshot_observations o
    JOIN public.asset_snapshots s ON s.id = o.snapshot_id
    JOIN public.assets a ON a.id = o.asset_id
    WHERE a.tenant_id = $1 AND a.asset_type = $2 AND a.canonical_key = $3
    ORDER BY o.id DESC
    LIMIT 10000
) h
ORDER BY h.id`, tenantID, assetType, assetKey)
	if err != nil {
		return nil, fmt.Errorf("core: load observation history: %w", err)
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("core: scan observation history: %w", err)
		}
		out = append(out, append(json.RawMessage(nil), raw...))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("core: load observation history: %w", err)
	}
	return out, nil
}

func (s *Server) countQuery(ctx context.Context, query string, args ...any) (int64, error) {
	var n int64
	if err := s.store.DB().QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// collectStats gathers operational counters from PostgreSQL, the outbox and
// the ledger writer.
func (s *Server) collectStats(ctx context.Context) (*Stats, error) {
	scans := map[string]int64{"queued": 0, "running": 0, "succeeded": 0, "failed": 0}
	rows, err := s.store.DB().QueryContext(ctx, `SELECT status, count(*) FROM public.scans GROUP BY status`)
	if err != nil {
		return nil, fmt.Errorf("core: stats scans: %w", err)
	}
	for rows.Next() {
		var status string
		var n int64
		if err := rows.Scan(&status, &n); err != nil {
			rows.Close()
			return nil, fmt.Errorf("core: stats scans: %w", err)
		}
		scans[status] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("core: stats scans: %w", err)
	}

	st := &Stats{
		Service:       "asm-core",
		Version:       Version,
		StartedAt:     s.startedAt.UTC(),
		Manifests:     s.manifests.snapshot().count(),
		Workers:       s.cfg.Workers,
		RedisEnabled:  s.redis != nil,
		ConsumerGroup: s.cfg.ConsumerGroup,
		EventStream:   s.cfg.EventStream,
		Scans:         scans,
	}
	if !st.RedisEnabled {
		st.ConsumerGroup = ""
		st.EventStream = ""
	}
	single := []struct {
		dst   *int64
		query string
		args  []any
	}{
		{&st.Findings, `SELECT count(*) FROM public.findings`, nil},
		{&st.Assets, `SELECT count(*) FROM public.assets`, nil},
		{&st.Snapshots, `SELECT count(*) FROM public.asset_snapshots`, nil},
		{&st.Observations, `SELECT count(*) FROM public.snapshot_observations`, nil},
		{&st.Alerts, `SELECT count(*) FROM public.alerts`, nil},
		{&st.RetentionRuns, `SELECT count(*) FROM public.retention_runs`, nil},
		{&st.Outbox.Total, `SELECT count(*) FROM public.outbox`, nil},
		{&st.Outbox.Published, `SELECT count(*) FROM public.outbox WHERE published_at IS NOT NULL`, nil},
		{&st.Consumed.Processed, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND status = 'processed'`, []any{s.cfg.ConsumerGroup}},
		{&st.Consumed.DeadLettered, `SELECT count(*) FROM public.stream_consumed WHERE consumer_group = $1 AND status = 'dead_lettered'`, []any{s.cfg.ConsumerGroup}},
	}
	for _, q := range single {
		n, err := s.countQuery(ctx, q.query, q.args...)
		if err != nil {
			return nil, fmt.Errorf("core: stats: %w", err)
		}
		*q.dst = n
	}
	st.Outbox.Unpublished = st.Outbox.Total - st.Outbox.Published
	if s.ledger != nil {
		last := s.ledger.Last()
		st.Ledger = LedgerStats{
			Offset:   s.ledger.Offset(),
			LastSeq:  last.Seq,
			LastHash: last.Hash,
		}
	}
	return st, nil
}
