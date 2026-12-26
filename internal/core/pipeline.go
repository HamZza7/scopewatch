package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hamzza7/scopewatch/internal/agentclient"
	"github.com/hamzza7/scopewatch/internal/diff"
	"github.com/hamzza7/scopewatch/internal/outbox"
	"github.com/hamzza7/scopewatch/internal/pgstore"
	"github.com/hamzza7/scopewatch/internal/prober"
	"github.com/hamzza7/scopewatch/internal/scopegate"
	"github.com/hamzza7/scopewatch/pkg/canonicaljson"
)

// bodySensitiveLeafRe matches a changed body leaf path that looks like an
// access-control or privilege field (role, admin flag, owner/tenant id, …).
// Such a change is promoted to "high" severity: in practice this is the
// single strongest automatable signal for IDOR and broken-access-control
// findings - the exact class of real, reportable vulnerability structured
// body diffing exists to surface.
var bodySensitiveLeafRe = regexp.MustCompile(bodySensitiveLeafPattern)

const (
	assetTypeWebEndpoint    = "web_endpoint"
	findingKindSnapshot     = "snapshot_change"
	TopicFindingCreated     = "finding.created"
	TopicScanCompleted      = "scan.completed"
	maxTargetPathBytes      = 512
	maxAssetKeyBytes        = 480
	maxSnapshotHeaders      = 64
	maxSnapshotHeaderValues = 16
	maxSnapshotHeaderBytes  = 1024
	maxSnapshotValueBytes   = 4096
	maxAnnotationIDBytes    = 256

	// maxSnapshotBodyInlineBytes bounds how much of a response body is ever
	// inlined into the diffed/stored snapshot (as parsed JSON leaves or as
	// base64 text). Below this cap, a body participates fully in structured
	// field-level diffing and is kept as durable evidence; above it the
	// snapshot falls back to body_sha256 only (the previous behavior), so a
	// large or binary response cannot blow up Postgres row size or flood the
	// diff engine with pending leaf paths.
	maxSnapshotBodyInlineBytes = 65536

	// bodySensitiveLeafMarkers are JSON-pointer path segments that, when they
	// appear in a changed body leaf, often indicate an access-control or
	// privilege change (an IDOR or broken-authz signal) rather than cosmetic
	// content drift. Matched case-insensitively against each path segment.
	bodySensitiveLeafPattern = `(?i)(^|[_\-/])(role|roles|is[_\-]?admin|admin|permission|permissions|scope|scopes|privilege|privileges|access[_\-]?level|entitlement|entitlements|owner|owner[_\-]?id|user[_\-]?id|account[_\-]?id|tenant[_\-]?id)([_\-/]|$)`
)

// snapVolatileHeaders are response headers excluded from the deterministic
// snapshot because they vary per response for the same resource. Header names
// are lowercased before lookup.
var snapVolatileHeaders = map[string]bool{
	"date":                  true,
	"age":                   true,
	"set-cookie":            true,
	"server-timing":         true,
	"request-id":            true,
	"x-request-id":          true,
	"x-correlation-id":      true,
	"x-trace-id":            true,
	"traceparent":           true,
	"tracestate":            true,
	"x-amzn-requestid":      true,
	"x-amzn-trace-id":       true,
	"cf-ray":                true,
	"x-runtime":             true,
	"x-vercel-id":           true,
	"x-cloud-trace-context": true,
}

type snapshotRedirect struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Location   string `json:"location,omitempty"`
}

// webSnapshot is the deterministic, volatile-filtered representation of one
// HTTP probe. Only this representation is hashed, stored and diffed.
//
// Below maxSnapshotBodyInlineBytes, the body itself is carried as either
// BodyJSON (when it parses as JSON - the common case for APIs) or BodyText
// (base64, for everything else) so the diff engine's generic JSON-leaf
// flattening walks into the body's own structure: a single field flipping
// (a role, an owner id, a balance) becomes its own confirmed change at a
// path like /body_json/user/role, not just "the hash changed". Above the
// cap, both are left empty and only BodySHA256 participates in diffing,
// exactly as before this field existed.
type webSnapshot struct {
	URL             string              `json:"url"`
	FinalURL        string              `json:"final_url,omitempty"`
	Method          string              `json:"method"`
	StatusCode      int                 `json:"status_code"`
	Headers         map[string][]string `json:"headers"`
	Redirects       []snapshotRedirect  `json:"redirects,omitempty"`
	BodySHA256      string              `json:"body_sha256"`
	BodyBytes       int64               `json:"body_bytes"`
	BodyTruncated   bool                `json:"body_truncated"`
	BodyContentType string              `json:"body_content_type,omitempty"`
	BodyEncoding    string              `json:"body_encoding,omitempty"` // "json" | "base64" | "" (omitted: too large)
	BodyJSON        json.RawMessage     `json:"body_json,omitempty"`
	BodyText        string              `json:"body_text,omitempty"`
}

// truncateUTF8 shortens s to at most max bytes, never splitting a multi-byte
// rune, and marks truncation with an ellipsis counted inside the limit.
func truncateUTF8(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	const suffix = "…"
	if max <= len(suffix) {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut]
	}
	cut := max - len(suffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

func sanitizeSnapshotHeaders(in http.Header) map[string][]string {
	out := make(map[string][]string)
	if len(in) == 0 {
		return out
	}
	keys := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for k := range in {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || seen[lk] || snapVolatileHeaders[lk] {
			continue
		}
		seen[lk] = true
		keys = append(keys, lk)
	}
	sort.Strings(keys)
	totalValues := 0
	for _, lk := range keys {
		if len(out) >= maxSnapshotHeaders || totalValues >= maxSnapshotHeaders*4 {
			break
		}
		if len(lk) > 128 {
			continue
		}
		var vals []string
		for _, rawKey := range headerKeysMatching(in, lk) {
			for _, v := range in[rawKey] {
				if len(vals) >= maxSnapshotHeaderValues {
					break
				}
				clean := strings.TrimSpace(v)
				if clean == "" {
					continue
				}
				vals = append(vals, truncateUTF8(clean, maxSnapshotHeaderBytes))
				totalValues++
			}
		}
		if len(vals) > 0 {
			out[lk] = vals
		}
	}
	return out
}

// headerKeysMatching returns all keys in h whose lowercased, trimmed form is
// lk, sorted for determinism. Go's http.Header is canonicalized, but callers
// and tests can construct non-canonical maps.
func headerKeysMatching(h http.Header, lk string) []string {
	var keys []string
	for k := range h {
		if strings.ToLower(strings.TrimSpace(k)) == lk {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

// buildWebSnapshot converts a probe result into deterministic snapshot JSON.
func buildWebSnapshot(pr *prober.ProbeResult) ([]byte, webSnapshot, error) {
	if pr == nil {
		return nil, webSnapshot{}, errors.New("core: nil probe result")
	}
	sum := sha256.Sum256(pr.Body)
	ws := webSnapshot{
		URL:             pr.URL,
		FinalURL:        pr.FinalURL,
		Method:          pr.Method,
		StatusCode:      pr.StatusCode,
		Headers:         sanitizeSnapshotHeaders(pr.Headers),
		BodySHA256:      "sha256:" + hex.EncodeToString(sum[:]),
		BodyBytes:       pr.BodyBytes,
		BodyTruncated:   pr.BodyTruncated,
		BodyContentType: truncateUTF8(strings.TrimSpace(pr.Headers.Get("Content-Type")), maxSnapshotHeaderBytes),
	}
	inlineBody(&ws, pr.Body, pr.BodyTruncated)
	for _, hop := range pr.Redirects {
		ws.Redirects = append(ws.Redirects, snapshotRedirect{
			URL:        hop.URL,
			StatusCode: hop.StatusCode,
			Location:   truncateUTF8(hop.Location, maxSnapshotHeaderBytes),
		})
	}
	raw, err := json.Marshal(ws)
	if err != nil {
		return nil, webSnapshot{}, fmt.Errorf("core: encode snapshot: %w", err)
	}
	return raw, ws, nil
}

// inlineBody decides how (or whether) the response body participates in the
// snapshot beyond its hash, and fills ws.BodyJSON/ws.BodyText/ws.BodyEncoding
// accordingly. A truncated body is never inlined: a partial read of either
// JSON or binary content cannot be meaningfully parsed or compared, and
// re-truncating it differently on a later probe would manufacture a fake
// diff. Bodies over maxSnapshotBodyInlineBytes are likewise left out - only
// their hash is kept, matching the tool's behavior before this field
// existed.
func inlineBody(ws *webSnapshot, body []byte, truncated bool) {
	if truncated || len(body) == 0 || len(body) > maxSnapshotBodyInlineBytes {
		return
	}
	// JSON is detected by content, not by the Content-Type header: plenty of
	// real APIs serve JSON mislabeled as text/plain or omit the header
	// entirely, and that JSON is exactly what structured diffing needs.
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed) {
		canon, err := canonicaljson.Canonicalize(trimmed)
		if err == nil {
			ws.BodyEncoding = "json"
			ws.BodyJSON = json.RawMessage(canon)
			return
		}
		// Valid per encoding/json but canonicaljson rejected it (e.g. a
		// number outside the safe range for cross-language canonical
		// encoding): fall through and keep the body as opaque base64 rather
		// than silently dropping it from the evidence trail.
	}
	ws.BodyEncoding = "base64"
	ws.BodyText = base64.StdEncoding.EncodeToString(body)
}

// canonicalWebURL renders a URL with default ports omitted, matching the
// prober's canonical URL form.
func canonicalWebURL(scheme, canonicalHost string, port int, uri string) string {
	host := canonicalHost
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
		host = net.JoinHostPort(canonicalHost, fmt.Sprintf("%d", port))
	}
	return scheme + "://" + host + uri
}

func containsControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// normalizeTarget validates and canonicalizes a scan target, returning the
// normalized target and its canonical asset key.
func normalizeTarget(in ScanTarget) (ScanTarget, string, error) {
	out := ScanTarget{
		Scheme: strings.ToLower(strings.TrimSpace(in.Scheme)),
		Host:   strings.TrimSpace(in.Host),
		Port:   in.Port,
		Path:   strings.TrimSpace(in.Path),
		Method: strings.ToUpper(strings.TrimSpace(in.Method)),
	}
	if out.Scheme != "http" && out.Scheme != "https" {
		return ScanTarget{}, "", errors.New("target.scheme must be http or https")
	}
	if out.Host == "" {
		return ScanTarget{}, "", errors.New("target.host is required")
	}
	canonHost, err := scopegate.CanonicalHostname(out.Host)
	if err != nil {
		return ScanTarget{}, "", fmt.Errorf("target.host is invalid: %v", err)
	}
	out.Host = canonHost
	if out.Port < 1 || out.Port > 65535 {
		return ScanTarget{}, "", errors.New("target.port must be between 1 and 65535")
	}
	if out.Method == "" {
		out.Method = http.MethodGet
	}
	if out.Method != http.MethodGet && out.Method != http.MethodHead {
		return ScanTarget{}, "", errors.New("target.method must be GET or HEAD")
	}
	if out.Path == "" {
		out.Path = "/"
	}
	if len(out.Path) > maxTargetPathBytes {
		return ScanTarget{}, "", fmt.Errorf("target.path must be at most %d bytes", maxTargetPathBytes)
	}
	if !strings.HasPrefix(out.Path, "/") || strings.HasPrefix(out.Path, "//") {
		return ScanTarget{}, "", errors.New("target.path must start with a single '/'")
	}
	if strings.Contains(out.Path, "://") || strings.Contains(out.Path, "#") {
		return ScanTarget{}, "", errors.New("target.path must be a relative request path without scheme or fragment")
	}
	if containsControlOrSpace(out.Path) {
		return ScanTarget{}, "", errors.New("target.path must not contain whitespace or control characters")
	}
	assetKey := canonicalWebURL(out.Scheme, out.Host, out.Port, out.Path)
	if len(assetKey) > maxAssetKeyBytes {
		return ScanTarget{}, "", fmt.Errorf("target URL must be at most %d bytes", maxAssetKeyBytes)
	}
	return out, assetKey, nil
}

// preflightTarget applies static manifest checks before a scan is queued.
// The Scope Gate still authorizes every actual connection (DNS, CNAME hops,
// redirects and per-request rate limits).
func preflightTarget(rt *manifestRuntime, target ScanTarget, now time.Time) error {
	m := rt.verified.Manifest
	if now.Before(m.NotBefore) {
		return errors.New("manifest is not yet valid")
	}
	if !now.Before(m.ExpiresAt) {
		return errors.New("manifest has expired")
	}
	scope := rt.gate.Scope()
	if !scope.SchemeAllowed(target.Scheme) {
		return fmt.Errorf("scheme %q is outside the manifest scope", target.Scheme)
	}
	if !scope.PortAllowed(target.Port) {
		return fmt.Errorf("port %d is outside the manifest scope", target.Port)
	}
	if ip, _ := scopegate.ParseIPLiteral(target.Host); ip != nil {
		if scopegate.HardDeniedIP(ip) || !scope.IPAllowed(ip) {
			return fmt.Errorf("ip %s is outside the manifest scope or hard-denied", ip.String())
		}
	} else if !scope.HostAllowed(target.Host) {
		return fmt.Errorf("host %q is outside the manifest scope", target.Host)
	}
	return nil
}

func (s *Server) assetLock(key string) *sync.Mutex {
	if v, ok := s.assetLocks.Load(key); ok {
		return v.(*sync.Mutex)
	}
	mu := &sync.Mutex{}
	actual, _ := s.assetLocks.LoadOrStore(key, mu)
	return actual.(*sync.Mutex)
}

// workerLoop continuously claims and processes scans until ctx is cancelled.
func (s *Server) workerLoop(ctx context.Context, id int) {
	for {
		if ctx.Err() != nil {
			return
		}
		scan, err := s.claimNextScan(ctx)
		if errors.Is(err, ErrNoQueuedScan) {
			timer := time.NewTimer(s.cfg.ScanPollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.log.Error("claim scan failed", "worker", id, "error", err)
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		s.log.Info("scan claimed", "worker", id, "scan_id", scan.ID, "manifest_id", scan.ManifestID, "attempt", scan.Attempt)
		s.processScan(ctx, scan)
	}
}

// processScan executes one claimed scan end to end. It always leaves the scan
// row in a terminal or queued state unless the process crashes, in which case
// recoverStaleScans requeues it on restart.
func (s *Server) processScan(ctx context.Context, scan *Scan) {
	started := s.now()
	rt := s.manifests.snapshot().get(scan.ManifestID)
	if rt == nil {
		s.failScan(ctx, scan, "manifest_unavailable", fmt.Sprintf("manifest %q is not loaded", scan.ManifestID), started, nil)
		return
	}
	target, assetKey, err := normalizeTarget(scan.Target)
	if err != nil {
		s.failScan(ctx, scan, "invalid_target", err.Error(), started, nil)
		return
	}
	manifest := rt.verified.Manifest

	release, ok := s.concurrency.TryAcquire(manifest.ManifestID, target.Host,
		manifest.Limits.MaxConcurrentPerHost, manifest.Limits.MaxConcurrentTotal)
	if !ok {
		if scan.Attempt < s.cfg.MaxScanAttempts {
			s.requeueScan(ctx, scan.ID, 250*time.Millisecond, "concurrency_limited", "manifest concurrency limit reached")
		} else {
			s.failScan(ctx, scan, "concurrency_limited", "manifest concurrency limit reached", started, nil)
		}
		return
	}
	pr, err := rt.prober.Probe(ctx, prober.ProbeRequest{
		Host:    target.Host,
		Port:    target.Port,
		Scheme:  target.Scheme,
		Method:  target.Method,
		Path:    target.Path,
		Headers: nil,
	})
	release()
	if err != nil {
		s.handleProbeError(ctx, scan, err, started)
		return
	}

	snapBytes, ws, err := buildWebSnapshot(pr)
	if err != nil {
		s.failScan(ctx, scan, "internal_error", err.Error(), started, nil)
		return
	}
	s.discoverPassiveAssets(ctx, scan, rt, pr)
	observedAt := s.now().UTC()
	tenantID := manifest.TenantID
	diffID := tenantID + "|" + assetKey

	lock := s.assetLock(diffID)
	lock.Lock()
	defer lock.Unlock()

	if err := s.ensureDiffLoaded(ctx, diffID, tenantID, assetTypeWebEndpoint, assetKey); err != nil {
		s.diff.Reset(diffID)
		s.diffLoaded.Delete(diffID)
		s.failScan(ctx, scan, "storage_error", err.Error(), started, nil)
		return
	}
	diffRes, err := s.diff.Observe(diffID, snapBytes)
	if err != nil {
		s.diff.Reset(diffID)
		s.diffLoaded.Delete(diffID)
		s.failScan(ctx, scan, "internal_error", err.Error(), started, nil)
		return
	}

	rec, findings, coreResult, err := s.commitScan(ctx, scan, rt, target, assetKey, snapBytes, ws, pr, diffRes, observedAt)
	if err != nil {
		// The database transaction rolled back, so remove the in-memory
		// observation; the next touch replays persisted history.
		s.diff.Reset(diffID)
		s.diffLoaded.Delete(diffID)
		if ctx.Err() != nil {
			s.requeueScan(ctx, scan.ID, 0, "worker_shutdown", "scan interrupted by core shutdown")
			return
		}
		s.failScan(ctx, scan, "storage_error", err.Error(), started, nil)
		return
	}

	postCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancel()
	finalResult := *coreResult
	finalResult.Graph = s.upsertGraphNode(postCtx, rec, ws, scan.ID)
	finalResult.Annotation = s.annotateFindings(postCtx, scan, manifest, assetKey, findings, diffRes, ws, pr)
	if raw, merr := json.Marshal(finalResult); merr != nil {
		s.log.Error("encode final scan result failed", "scan_id", scan.ID, "error", merr)
	} else if uerr := s.updateScanResult(postCtx, scan.ID, raw); uerr != nil {
		s.log.Warn("update final scan result failed", "scan_id", scan.ID, "error", uerr)
	}
	s.metrics.ScanFinished("succeeded", s.now().Sub(started))
	s.log.Info("scan succeeded",
		"scan_id", scan.ID,
		"asset_key", assetKey,
		"snapshot_id", rec.ID,
		"baseline_established", diffRes.BaselineEstablished,
		"confirmed_changes", len(diffRes.Changes),
		"pending_changes", len(diffRes.Pending),
		"findings", len(findings),
		"decision_id", pr.DecisionID,
	)
}

func (s *Server) ensureDiffLoaded(ctx context.Context, diffID, tenantID, assetType, assetKey string) error {
	if _, ok := s.diffLoaded.Load(diffID); ok {
		return nil
	}
	history, err := s.loadObservationHistory(ctx, tenantID, assetType, assetKey)
	if err != nil {
		return err
	}
	for _, raw := range history {
		if _, err := s.diff.Observe(diffID, raw); err != nil {
			return fmt.Errorf("core: replay observation history: %w", err)
		}
	}
	s.diffLoaded.Store(diffID, struct{}{})
	return nil
}

func (s *Server) handleProbeError(ctx context.Context, scan *Scan, err error, started time.Time) {
	if ctx.Err() != nil {
		s.requeueScan(ctx, scan.ID, 0, "worker_shutdown", "scan interrupted by core shutdown")
		return
	}
	if errors.Is(err, scopegate.ErrRateLimited) {
		if scan.Attempt < s.cfg.MaxScanAttempts {
			s.requeueScan(ctx, scan.ID, rateLimitRetryDelay(err, scan.Attempt), "rate_limited", err.Error())
			return
		}
		s.failScan(ctx, scan, "rate_limited", err.Error(), started, nil)
		return
	}
	s.failScan(ctx, scan, classifyProbeError(err), err.Error(), started, nil)
}

func classifyProbeError(err error) string {
	switch {
	case err == nil:
		return "probe_failed"
	case errors.Is(err, context.DeadlineExceeded):
		return "probe_timeout"
	case errors.Is(err, scopegate.ErrAuditFailed):
		return "audit_failed"
	case errors.Is(err, scopegate.ErrManifestExpired):
		return "manifest_expired"
	case errors.Is(err, scopegate.ErrManifestNotYet):
		return "manifest_not_yet"
	case errors.Is(err, scopegate.ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, scopegate.ErrResolveFailed):
		return "resolve_failed"
	case errors.Is(err, scopegate.ErrSchemeDenied),
		errors.Is(err, scopegate.ErrPortDenied),
		errors.Is(err, scopegate.ErrHostDenied),
		errors.Is(err, scopegate.ErrCNAMEOutOfScope),
		errors.Is(err, scopegate.ErrIPDenied),
		errors.Is(err, scopegate.ErrNoIPs),
		errors.Is(err, scopegate.ErrGrantInvalid),
		errors.Is(err, scopegate.ErrGrantExpired):
		return "scope_denied"
	case errors.Is(err, prober.ErrCircuitOpen):
		return "circuit_open"
	case errors.Is(err, prober.ErrTooManyRedirects),
		errors.Is(err, prober.ErrSchemeDowngrade),
		errors.Is(err, prober.ErrInvalidRedirect),
		errors.Is(err, prober.ErrInvalidRequest),
		errors.Is(err, prober.ErrMethodNotAllowed):
		return "probe_rejected"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "probe_timeout"
	}
	return "probe_failed"
}

// rateLimitRetryDelay extracts retry_after from the Gate's rate-limit error
// when present and otherwise backs off linearly with the attempt number.
func rateLimitRetryDelay(err error, attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	fallback := time.Duration(attempt) * 500 * time.Millisecond
	if fallback > 5*time.Second {
		fallback = 5 * time.Second
	}
	if err == nil {
		return fallback
	}
	msg := err.Error()
	const marker = "retry_after="
	idx := strings.Index(msg, marker)
	if idx < 0 {
		return fallback
	}
	rest := msg[idx+len(marker):]
	if end := strings.IndexAny(rest, " )"); end >= 0 {
		rest = rest[:end]
	}
	d, perr := time.ParseDuration(rest)
	if perr != nil || d <= 0 {
		return fallback
	}
	if d < 50*time.Millisecond {
		d = 50 * time.Millisecond
	}
	if d > 10*time.Second {
		d = 10 * time.Second
	}
	return d + 25*time.Millisecond
}

type snapshotSummary struct {
	ID               int64     `json:"id"`
	ContentHash      string    `json:"content_hash"`
	Deduplicated     bool      `json:"deduplicated"`
	ObservationCount int       `json:"observation_count"`
	ObservedAt       time.Time `json:"observed_at"`
}

type probeSummary struct {
	URL           string               `json:"url"`
	FinalURL      string               `json:"final_url,omitempty"`
	Method        string               `json:"method"`
	StatusCode    int                  `json:"status_code"`
	BodyBytes     int64                `json:"body_bytes"`
	BodyTruncated bool                 `json:"body_truncated"`
	BodySHA256    string               `json:"body_sha256"`
	Redirects     []prober.RedirectHop `json:"redirects,omitempty"`
	DurationMS    int64                `json:"duration_ms"`
	DecisionID    string               `json:"decision_id"`
	DecisionIDs   []string             `json:"decision_ids,omitempty"`
	CircuitOpened bool                 `json:"circuit_opened,omitempty"`
}

type annotationSummary struct {
	Attempted         bool              `json:"attempted"`
	Skipped           bool              `json:"skipped,omitempty"`
	Error             string            `json:"error,omitempty"`
	FindingsAnnotated int               `json:"findings_annotated"`
	FindingsFailed    int               `json:"findings_failed"`
	Routings          map[string]string `json:"routings,omitempty"`
}

// scanResult is stored in scans.result on success.
type scanResult struct {
	ScanID              string            `json:"scan_id"`
	ManifestID          string            `json:"manifest_id"`
	AssetID             int64             `json:"asset_id"`
	AssetType           string            `json:"asset_type"`
	AssetKey            string            `json:"asset_key"`
	Snapshot            snapshotSummary   `json:"snapshot"`
	Probe               probeSummary      `json:"probe"`
	Diff                diff.Result       `json:"diff"`
	BaselineEstablished bool              `json:"baseline_established"`
	PendingCount        int               `json:"pending_count"`
	FlakeCount          int               `json:"flake_count"`
	FindingIDs          []string          `json:"finding_ids"`
	OutboxEventIDs      []string          `json:"outbox_event_ids"`
	Annotation          annotationSummary `json:"annotation"`
	Graph               string            `json:"graph,omitempty"`
	FinishedAt          time.Time         `json:"finished_at"`
}

type findingEvent struct {
	FindingID  string    `json:"finding_id"`
	ScanID     string    `json:"scan_id"`
	TenantID   string    `json:"tenant_id"`
	ManifestID string    `json:"manifest_id"`
	AssetID    int64     `json:"asset_id"`
	AssetType  string    `json:"asset_type"`
	AssetKey   string    `json:"asset_key"`
	Kind       string    `json:"kind"`
	Severity   string    `json:"severity"`
	Title      string    `json:"title"`
	Path       string    `json:"path"`
	CreatedAt  time.Time `json:"created_at"`
}

type scanCompletedEvent struct {
	ScanID              string    `json:"scan_id"`
	TenantID            string    `json:"tenant_id"`
	ManifestID          string    `json:"manifest_id"`
	Status              string    `json:"status"`
	AssetID             int64     `json:"asset_id"`
	AssetType           string    `json:"asset_type"`
	AssetKey            string    `json:"asset_key"`
	SnapshotID          int64     `json:"snapshot_id"`
	SnapshotHash        string    `json:"snapshot_hash"`
	BaselineEstablished bool      `json:"baseline_established"`
	ConfirmedChanges    int       `json:"confirmed_changes"`
	PendingChanges      int       `json:"pending_changes"`
	FindingIDs          []string  `json:"finding_ids"`
	FinishedAt          time.Time `json:"finished_at"`
}

type findingAssetEvidence struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
	Key  string `json:"key"`
}

type findingSnapshotEvidence struct {
	ID               int64           `json:"id"`
	ContentHash      string          `json:"content_hash"`
	Deduplicated     bool            `json:"deduplicated"`
	ObservationCount int             `json:"observation_count"`
	ObservedAt       time.Time       `json:"observed_at"`
	Data             json.RawMessage `json:"data"`
}

type findingProbeEvidence struct {
	URL           string               `json:"url"`
	FinalURL      string               `json:"final_url,omitempty"`
	Method        string               `json:"method"`
	StatusCode    int                  `json:"status_code"`
	BodyBytes     int64                `json:"body_bytes"`
	BodyTruncated bool                 `json:"body_truncated"`
	BodySHA256    string               `json:"body_sha256"`
	DurationMS    int64                `json:"duration_ms"`
	DecisionID    string               `json:"decision_id"`
	DecisionIDs   []string             `json:"decision_ids,omitempty"`
	Redirects     []prober.RedirectHop `json:"redirects,omitempty"`
}

type findingDiffEvidence struct {
	ObservationSeq   int64 `json:"observation_seq"`
	ConfirmedChanges int   `json:"confirmed_changes"`
	PendingChanges   int   `json:"pending_changes"`
	Flakes           int   `json:"flakes"`
	VolatilePaths    int   `json:"volatile_paths"`
}

type findingEvidence struct {
	ScanID     string                  `json:"scan_id"`
	ManifestID string                  `json:"manifest_id"`
	Asset      findingAssetEvidence    `json:"asset"`
	Change     diff.Change             `json:"change"`
	Snapshot   findingSnapshotEvidence `json:"snapshot"`
	Probe      findingProbeEvidence    `json:"probe"`
	Diff       findingDiffEvidence     `json:"diff"`
}

func compactJSONValue(raw json.RawMessage, absent string) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return absent
	}
	return truncateUTF8(trimmed, 280)
}

func findingSeverity(path string) string {
	if path == "/status_code" {
		return "high"
	}
	if strings.HasPrefix(path, "/body_json/") && bodySensitiveLeafRe.MatchString(path) {
		return "high"
	}
	return "medium"
}

func buildFinding(findingID string, scan *Scan, manifest scopegate.Manifest, rec *pgstore.SnapshotRecord,
	pr *prober.ProbeResult, ws webSnapshot, snapBytes []byte, change diff.Change, diffRes diff.Result, now time.Time) (*Finding, error) {
	severity := findingSeverity(change.Path)
	evidence := findingEvidence{
		ScanID:     scan.ID,
		ManifestID: manifest.ManifestID,
		Asset:      findingAssetEvidence{ID: rec.AssetID, Type: rec.AssetType, Key: rec.AssetKey},
		Change:     change,
		Snapshot: findingSnapshotEvidence{
			ID:               rec.ID,
			ContentHash:      rec.ContentHash,
			Deduplicated:     rec.Deduplicated,
			ObservationCount: rec.ObservationCount,
			ObservedAt:       rec.LastObservedAt.UTC(),
			Data:             append(json.RawMessage(nil), snapBytes...),
		},
		Probe: findingProbeEvidence{
			URL:           pr.URL,
			FinalURL:      pr.FinalURL,
			Method:        pr.Method,
			StatusCode:    pr.StatusCode,
			BodyBytes:     pr.BodyBytes,
			BodyTruncated: pr.BodyTruncated,
			BodySHA256:    ws.BodySHA256,
			DurationMS:    pr.DurationMS,
			DecisionID:    pr.DecisionID,
			DecisionIDs:   append([]string(nil), pr.DecisionIDs...),
			Redirects:     append([]prober.RedirectHop(nil), pr.Redirects...),
		},
		Diff: findingDiffEvidence{
			ObservationSeq:   diffRes.ObservationSeq,
			ConfirmedChanges: len(diffRes.Changes),
			PendingChanges:   len(diffRes.Pending),
			Flakes:           len(diffRes.Flakes),
			VolatilePaths:    len(diffRes.Volatile),
		},
	}
	evidenceRaw, err := json.Marshal(evidence)
	if err != nil {
		return nil, fmt.Errorf("core: encode finding evidence: %w", err)
	}
	title := truncateUTF8(fmt.Sprintf("HTTP response change at %s on %s", change.Path, rec.AssetKey), 512)
	summary := truncateUTF8(fmt.Sprintf(
		"Confirmed %s change at %s from %s to %s (first seen at observation %d, confirmed at observation %d).",
		change.Kind, change.Path, compactJSONValue(change.OldValue, "absent"), compactJSONValue(change.NewValue, "absent"),
		change.FirstSeenSeq, change.ConfirmedAtSeq), 2048)
	return &Finding{
		ID:        findingID,
		ScanID:    scan.ID,
		TenantID:  manifest.TenantID,
		AssetID:   rec.AssetID,
		AssetType: rec.AssetType,
		AssetKey:  rec.AssetKey,
		Kind:      findingKindSnapshot,
		Severity:  severity,
		Title:     title,
		Summary:   summary,
		Evidence:  evidenceRaw,
		CreatedAt: now,
	}, nil
}

// commitScan persists the snapshot, findings, outbox events and terminal scan
// status in a single PostgreSQL transaction. It returns the created findings
// and the initial scan result (before post-commit graph/annotation updates).
func (s *Server) commitScan(ctx context.Context, scan *Scan, rt *manifestRuntime, target ScanTarget, assetKey string,
	snapBytes []byte, ws webSnapshot, pr *prober.ProbeResult, diffRes diff.Result, observedAt time.Time) (*pgstore.SnapshotRecord, []*Finding, *scanResult, error) {
	manifest := rt.verified.Manifest
	var rec *pgstore.SnapshotRecord
	var findings []*Finding
	var result *scanResult

	err := s.store.WithTx(ctx, func(tx *sql.Tx) error {
		r, err := s.store.RecordSnapshotTx(ctx, tx, pgstore.SnapshotInput{
			TenantID:   manifest.TenantID,
			AssetType:  assetTypeWebEndpoint,
			AssetKey:   assetKey,
			AssetName:  assetKey,
			Data:       snapBytes,
			ManifestID: manifest.ManifestID,
			ObservedAt: observedAt,
		})
		if err != nil {
			return err
		}
		rec = r
		findings = make([]*Finding, 0, len(diffRes.Changes))
		findingIDs := make([]string, 0, len(diffRes.Changes))
		eventIDs := make([]string, 0, len(diffRes.Changes)+1)
		for _, ch := range diffRes.Changes {
			fid, err := randomID("find_")
			if err != nil {
				return err
			}
			f, err := buildFinding(fid, scan, manifest, r, pr, ws, snapBytes, ch, diffRes, s.now().UTC())
			if err != nil {
				return err
			}
			if err := s.insertFindingTx(ctx, tx, f); err != nil {
				return err
			}
			payload, err := json.Marshal(findingEvent{
				FindingID:  f.ID,
				ScanID:     scan.ID,
				TenantID:   manifest.TenantID,
				ManifestID: manifest.ManifestID,
				AssetID:    f.AssetID,
				AssetType:  f.AssetType,
				AssetKey:   f.AssetKey,
				Kind:       f.Kind,
				Severity:   f.Severity,
				Title:      f.Title,
				Path:       ch.Path,
				CreatedAt:  f.CreatedAt,
			})
			if err != nil {
				return fmt.Errorf("core: encode finding event: %w", err)
			}
			ev, err := outbox.EnqueueTx(ctx, tx, outbox.Event{Topic: TopicFindingCreated, TenantID: manifest.TenantID, Payload: payload})
			if err != nil {
				return err
			}
			findings = append(findings, f)
			findingIDs = append(findingIDs, f.ID)
			eventIDs = append(eventIDs, ev.ID)
		}
		finished := s.now().UTC()
		res := &scanResult{
			ScanID:     scan.ID,
			ManifestID: manifest.ManifestID,
			AssetID:    r.AssetID,
			AssetType:  r.AssetType,
			AssetKey:   assetKey,
			Snapshot: snapshotSummary{
				ID:               r.ID,
				ContentHash:      r.ContentHash,
				Deduplicated:     r.Deduplicated,
				ObservationCount: r.ObservationCount,
				ObservedAt:       observedAt,
			},
			Probe: probeSummary{
				URL:           pr.URL,
				FinalURL:      pr.FinalURL,
				Method:        pr.Method,
				StatusCode:    pr.StatusCode,
				BodyBytes:     pr.BodyBytes,
				BodyTruncated: pr.BodyTruncated,
				BodySHA256:    ws.BodySHA256,
				Redirects:     append([]prober.RedirectHop(nil), pr.Redirects...),
				DurationMS:    pr.DurationMS,
				DecisionID:    pr.DecisionID,
				DecisionIDs:   append([]string(nil), pr.DecisionIDs...),
				CircuitOpened: pr.CircuitOpened,
			},
			Diff:                diffRes,
			BaselineEstablished: diffRes.BaselineEstablished,
			PendingCount:        len(diffRes.Pending),
			FlakeCount:          len(diffRes.Flakes),
			FindingIDs:          findingIDs,
			OutboxEventIDs:      eventIDs,
			Annotation:          annotationSummary{Skipped: scan.Options.SkipAnnotation},
			FinishedAt:          finished,
		}
		scanPayload, err := json.Marshal(scanCompletedEvent{
			ScanID:              scan.ID,
			TenantID:            manifest.TenantID,
			ManifestID:          manifest.ManifestID,
			Status:              "succeeded",
			AssetID:             r.AssetID,
			AssetType:           r.AssetType,
			AssetKey:            assetKey,
			SnapshotID:          r.ID,
			SnapshotHash:        r.ContentHash,
			BaselineEstablished: diffRes.BaselineEstablished,
			ConfirmedChanges:    len(diffRes.Changes),
			PendingChanges:      len(diffRes.Pending),
			FindingIDs:          findingIDs,
			FinishedAt:          finished,
		})
		if err != nil {
			return fmt.Errorf("core: encode scan event: %w", err)
		}
		scanEv, err := outbox.EnqueueTx(ctx, tx, outbox.Event{Topic: TopicScanCompleted, TenantID: manifest.TenantID, Payload: scanPayload})
		if err != nil {
			return err
		}
		res.OutboxEventIDs = append(res.OutboxEventIDs, scanEv.ID)
		resultRaw, err := json.Marshal(res)
		if err != nil {
			return fmt.Errorf("core: encode scan result: %w", err)
		}
		upd, err := tx.ExecContext(ctx, `
UPDATE public.scans
SET status = 'succeeded', finished_at = $2, error_code = NULL, error = NULL, result = $3::jsonb
WHERE id = $1 AND status = 'running'`, scan.ID, finished, string(resultRaw))
		if err != nil {
			return fmt.Errorf("core: complete scan: %w", err)
		}
		if n, _ := upd.RowsAffected(); n != 1 {
			return fmt.Errorf("core: complete scan: scan %s is no longer running", scan.ID)
		}
		result = res
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return rec, findings, result, nil
}

func (s *Server) upsertGraphNode(ctx context.Context, rec *pgstore.SnapshotRecord, ws webSnapshot, scanID string) string {
	props, err := json.Marshal(map[string]any{
		"asset_id":         rec.AssetID,
		"asset_type":       rec.AssetType,
		"asset_key":        rec.AssetKey,
		"last_scan_id":     scanID,
		"last_snapshot_id": rec.ID,
		"last_status_code": ws.StatusCode,
		"last_body_sha256": ws.BodySHA256,
	})
	if err != nil {
		s.log.Warn("encode graph node props failed", "error", err)
		return "error"
	}
	node := pgstore.GraphNode{
		TenantID: rec.TenantID,
		Key:      "asset:" + rec.AssetType + ":" + rec.AssetKey,
		Kind:     rec.AssetType,
		Name:     truncateUTF8(rec.AssetKey, 512),
		Props:    props,
	}
	if _, err := s.store.UpsertNode(ctx, node); err != nil {
		if errors.Is(err, pgstore.ErrGraphBudgetExceeded) {
			s.log.Warn("graph node skipped: tenant budget exceeded", "tenant_id", rec.TenantID, "key", node.Key)
			return "budget_exceeded"
		}
		if ctx.Err() != nil {
			s.log.Warn("graph node upsert abandoned", "tenant_id", rec.TenantID, "key", node.Key, "error", ctx.Err())
			return "error"
		}
		s.log.Warn("graph node upsert failed", "tenant_id", rec.TenantID, "key", node.Key, "error", err)
		return "error"
	}
	return "ok"
}

// annotationAssetID returns the identifier passed to the annotator. Asset keys
// up to the annotator's ID limit are used verbatim; longer keys are replaced
// by a deterministic hash-based identifier.
func annotationAssetID(assetKey string) string {
	if len(assetKey) <= maxAnnotationIDBytes {
		return assetKey
	}
	sum := sha256.Sum256([]byte(assetKey))
	return "asset:sha256:" + hex.EncodeToString(sum[:])
}

type annotationEvidence struct {
	ID      string `json:"id"`
	Source  string `json:"source"`
	AssetID string `json:"asset_id"`
	Summary string `json:"summary"`
}

type annotationClaim struct {
	ID       string   `json:"id"`
	Text     string   `json:"text"`
	Evidence []string `json:"evidence"`
}

type annotationParams struct {
	AssetID   string               `json:"asset_id"`
	FindingID string               `json:"finding_id"`
	Claims    []annotationClaim    `json:"claims"`
	Evidence  []annotationEvidence `json:"evidence"`
}

// buildAnnotationParams constructs the evidence-gated annotation request for
// one finding. Both trusted collectors (snapshot_diff and http_probe) back the
// single claim; the annotator never confirms findings on its own.
func buildAnnotationParams(findingID, assetKey string, change diff.Change, pr *prober.ProbeResult, ws webSnapshot) []byte {
	annotAsset := annotationAssetID(assetKey)
	diffSummary := truncateUTF8(fmt.Sprintf(
		"Two-observation confirmation: %s change at JSON pointer %s from %s to %s (first seen observation %d, confirmed observation %d).",
		change.Kind, change.Path, compactJSONValue(change.OldValue, "absent"), compactJSONValue(change.NewValue, "absent"),
		change.FirstSeenSeq, change.ConfirmedAtSeq), maxSnapshotValueBytes)
	probeSummary := truncateUTF8(fmt.Sprintf(
		"HTTP %s %s returned status %d, %d body bytes (truncated=%t), body sha256 %s, probe decision %s.",
		pr.Method, pr.FinalURL, pr.StatusCode, pr.BodyBytes, pr.BodyTruncated, ws.BodySHA256, pr.DecisionID), maxSnapshotValueBytes)
	claimText := truncateUTF8(fmt.Sprintf(
		"HTTP response field %s changed (%s) on %s, confirmed by two consecutive observations.", change.Path, change.Kind, assetKey), maxSnapshotValueBytes)
	params := annotationParams{
		AssetID:   annotAsset,
		FindingID: findingID,
		Claims: []annotationClaim{{
			ID:       "claim-1",
			Text:     claimText,
			Evidence: []string{"ev-snapshot-diff", "ev-http-probe"},
		}},
		Evidence: []annotationEvidence{
			{ID: "ev-snapshot-diff", Source: "snapshot_diff", AssetID: annotAsset, Summary: diffSummary},
			{ID: "ev-http-probe", Source: "http_probe", AssetID: annotAsset, Summary: probeSummary},
		},
	}
	raw, _ := json.Marshal(params)
	return raw
}

type annotatorCard struct {
	CardVersion   int             `json:"card_version"`
	AssetID       string          `json:"asset_id"`
	FindingID     string          `json:"finding_id"`
	Routing       string          `json:"routing"`
	AutoConfirmed *bool           `json:"auto_confirmed"`
	Score         json.RawMessage `json:"score,omitempty"`
}

func validateAnnotatorCard(raw json.RawMessage, wantFindingID string) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") {
		return "", errors.New("annotator returned a non-object card")
	}
	var card annotatorCard
	if err := json.Unmarshal(raw, &card); err != nil {
		return "", fmt.Errorf("annotator returned invalid JSON: %v", err)
	}
	if card.AutoConfirmed == nil || *card.AutoConfirmed {
		return "", errors.New("annotator card violated auto_confirmed=false invariant")
	}
	if card.FindingID != "" && card.FindingID != wantFindingID {
		return "", errors.New("annotator card finding_id mismatch")
	}
	if card.Routing == "" {
		return "", errors.New("annotator card is missing routing")
	}
	return card.Routing, nil
}

func annotationErrorText(err error) string {
	var remote *agentclient.RemoteError
	if errors.As(err, &remote) {
		return truncateText("annotator_error: "+remote.Error(), maxErrorMessageBytes)
	}
	return truncateText("annotator_unavailable: "+err.Error(), maxErrorMessageBytes)
}

// annotateFindings requests evidence-gated annotation cards for the findings
// created by one scan. Failures are recorded per finding and never change the
// finding's confirmed status or severity.
func (s *Server) annotateFindings(ctx context.Context, scan *Scan, manifest scopegate.Manifest, assetKey string,
	findings []*Finding, diffRes diff.Result, ws webSnapshot, pr *prober.ProbeResult) annotationSummary {
	sum := annotationSummary{}
	if len(findings) == 0 {
		return sum
	}
	if scan.Options.SkipAnnotation {
		sum.Skipped = true
		return sum
	}
	if s.annotator == nil {
		for _, f := range findings {
			if err := s.updateFindingAnnotation(ctx, f.ID, nil, "annotator_unavailable: no annotator socket configured"); err != nil {
				s.log.Warn("record annotation error failed", "finding_id", f.ID, "error", err)
			}
		}
		sum.Error = "annotator_unavailable"
		sum.FindingsFailed = len(findings)
		return sum
	}
	sum.Attempted = true
	sum.Routings = make(map[string]string, len(findings))
	for i, f := range findings {
		if i >= len(diffRes.Changes) {
			break
		}
		params := buildAnnotationParams(f.ID, assetKey, diffRes.Changes[i], pr, ws)
		raw, err := s.annotator.Annotate(ctx, params)
		if err == nil {
			var route string
			route, err = validateAnnotatorCard(raw, f.ID)
			if err == nil {
				if uerr := s.updateFindingAnnotation(ctx, f.ID, raw, ""); uerr != nil {
					err = uerr
				} else {
					f.Annotation = append(json.RawMessage(nil), raw...)
					f.AnnotationError = ""
					sum.FindingsAnnotated++
					sum.Routings[f.ID] = route
					continue
				}
			}
		}
		errText := annotationErrorText(err)
		f.AnnotationError = errText
		sum.FindingsFailed++
		s.log.Warn("finding annotation failed", "finding_id", f.ID, "error", errText)
		if uerr := s.updateFindingAnnotation(context.WithoutCancel(ctx), f.ID, nil, errText); uerr != nil {
			s.log.Warn("record annotation error failed", "finding_id", f.ID, "error", uerr)
		}
	}
	if sum.FindingsFailed > 0 {
		sum.Error = fmt.Sprintf("%d of %d annotation calls failed", sum.FindingsFailed, len(findings))
	}
	if len(sum.Routings) == 0 {
		sum.Routings = nil
	}
	return sum
}

// handleEvent is the outbox consumer handler. It runs inside the consumer's
// idempotency transaction; returning an error triggers retries and eventually
// dead-lettering.
func (s *Server) handleEvent(ctx context.Context, tx *sql.Tx, ev outbox.Event) error {
	switch ev.Topic {
	case TopicFindingCreated:
		var p findingEvent
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return fmt.Errorf("core: decode finding.created event: %w", err)
		}
		if p.FindingID == "" || p.TenantID == "" || p.Severity == "" || p.Title == "" {
			return errors.New("core: finding.created event is missing required fields")
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO public.alerts (event_id, finding_id, tenant_id, severity, title, payload)
VALUES ($1, $2, $3, $4, $5, $6::jsonb)
ON CONFLICT (event_id) DO NOTHING`,
			ev.ID, p.FindingID, p.TenantID, p.Severity, p.Title, string(ev.Payload)); err != nil {
			return fmt.Errorf("core: project alert from event %s: %w", ev.ID, err)
		}
		return nil
	case TopicScanCompleted:
		var p scanCompletedEvent
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			return fmt.Errorf("core: decode scan.completed event: %w", err)
		}
		if p.ScanID == "" || p.TenantID == "" || p.Status != "succeeded" {
			return errors.New("core: scan.completed event is missing required fields")
		}
		return nil
	default:
		// Unknown topics are acknowledged for forward compatibility.
		return nil
	}
}
