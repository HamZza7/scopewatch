package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/hamzza7/scopewatch/internal/agentclient"
	"github.com/hamzza7/scopewatch/internal/observability"
)

const (
	maxAPIBodyBytes     = 8 << 20
	maxPathValueBytes   = 128
	readinessAgentLimit = time.Second
)

type apiError struct {
	Status  int
	Code    string
	Message string
	Payload map[string]any
}

func (e *apiError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func writeRawJSON(w http.ResponseWriter, status int, raw []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
	_, _ = w.Write([]byte("\n"))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		writeRawJSON(w, http.StatusInternalServerError, []byte(`{"error":{"code":"internal_error","message":"failed to encode response"}}`))
		return
	}
	writeRawJSON(w, status, raw)
}

func writeAPIError(w http.ResponseWriter, e *apiError) {
	if e == nil {
		e = &apiError{Status: http.StatusInternalServerError, Code: "internal_error", Message: "internal server error"}
	}
	if e.Payload != nil {
		writeJSON(w, e.Status, map[string]any{"error": e.Payload})
		return
	}
	writeJSON(w, e.Status, map[string]any{"error": map[string]any{"code": e.Code, "message": e.Message}})
}

func writeList(w http.ResponseWriter, key string, items any, count, limit, offset int) {
	writeJSON(w, http.StatusOK, map[string]any{
		key:      items,
		"count":  count,
		"limit":  limit,
		"offset": offset,
	})
}

// statusRecorder captures the response status and byte count for request
// logging. It keeps the first status written.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status != 0 {
		return
	}
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

// jsonErrorResponses replaces the ServeMux's plain-text 404/405 responses with
// the API's JSON error envelope.
type errorInterceptWriter struct {
	http.ResponseWriter
	status    int
	intercept bool
}

func (w *errorInterceptWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	w.status = code
	if (code == http.StatusNotFound || code == http.StatusMethodNotAllowed) &&
		strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		w.intercept = true
		w.Header().Del("Content-Length")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *errorInterceptWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.intercept {
		code, msg := "not_found", "unknown endpoint"
		if w.status == http.StatusMethodNotAllowed {
			code, msg = "method_not_allowed", "method not allowed for this endpoint"
		}
		body, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": msg}})
		body = append(body, '\n')
		_, _ = w.ResponseWriter.Write(body)
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

func jsonErrorResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&errorInterceptWriter{ResponseWriter: w}, r)
	})
}

func safeRequestID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == ':', c == '/':
		default:
			return false
		}
	}
	return true
}

func requestID(r *http.Request) string {
	if id := strings.TrimSpace(r.Header.Get("X-Request-ID")); safeRequestID(id) {
		return id
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return strconv.FormatInt(time.Now().UnixNano(), 16)
}

// loggingMiddleware assigns a request ID, writes security headers, recovers
// handler panics and emits one structured access log per request.
func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := s.now()
		reqID := requestID(r)
		w.Header().Set("X-Request-ID", reqID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		rec := &statusRecorder{ResponseWriter: w}
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("http handler panic",
					"request_id", reqID,
					"method", r.Method,
					"path", r.URL.Path,
					"panic", fmt.Sprint(p),
					"stack", string(debug.Stack()),
				)
				if rec.status == 0 {
					writeAPIError(rec, &apiError{Status: http.StatusInternalServerError, Code: "internal_error", Message: "internal server error"})
				}
			}
			status := rec.status
			if status == 0 {
				status = http.StatusOK
			}
			attrs := []any{
				"request_id", reqID,
				"method", r.Method,
				"path", r.URL.Path,
				"status", status,
				"bytes", rec.bytes,
				"duration_ms", s.now().Sub(started).Milliseconds(),
			}
			if tid, sid := observability.TraceFields(r.Context()); tid != "" {
				attrs = append(attrs, "trace_id", tid, "span_id", sid)
			}
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				s.log.Debug("http request", attrs...)
			} else {
				s.log.Info("http request", attrs...)
			}
		}()
		next.ServeHTTP(rec, r)
	})
}

func bearerToken(r *http.Request) (string, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	return parts[1], true
}

func tokenEqual(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	hg := sha256.Sum256([]byte(got))
	hw := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(hg[:], hw[:]) == 1
}

// authMiddleware protects every /v1/* endpoint with a constant-time bearer
// token check. The token value is never logged.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.InsecureNoAuth {
			next.ServeHTTP(w, r)
			return
		}
		tok, ok := bearerToken(r)
		if !ok || !tokenEqual(tok, s.cfg.APIToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="asm-core"`)
			writeAPIError(w, &apiError{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "missing or invalid bearer token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func checkJSONContentType(r *http.Request) *apiError {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return nil
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || !(mt == "application/json" || strings.HasSuffix(mt, "+json")) {
		return &apiError{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type", Message: "Content-Type must be application/json"}
	}
	return nil
}

func decodeBodyError(err error) *apiError {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return &apiError{Status: http.StatusRequestEntityTooLarge, Code: "request_too_large", Message: fmt.Sprintf("request body exceeds %d bytes", maxAPIBodyBytes)}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body is required"}
	}
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "malformed JSON: " + syntaxErr.Error()}
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		if typeErr.Field != "" {
			return &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: fmt.Sprintf("invalid type for field %q", typeErr.Field)}
		}
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: fmt.Sprintf("invalid type: expected %s", typeErr.Type)}
	}
	return &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: truncateText(err.Error(), 512)}
}

// decodeJSONBody decodes exactly one JSON value from the request body with a
// hard size limit. When strict is true, unknown object fields are rejected.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, strict bool) *apiError {
	if aerr := checkJSONContentType(r); aerr != nil {
		return aerr
	}
	if r.Body == nil {
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body is required"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAPIBodyBytes))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return decodeBodyError(err)
	}
	var extra json.RawMessage
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
		return nil
	case err == nil:
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body must contain a single JSON value"}
	default:
		return decodeBodyError(err)
	}
}

// decodeRawObject reads exactly one JSON object and returns it compacted.
func decodeRawObject(w http.ResponseWriter, r *http.Request) (json.RawMessage, *apiError) {
	if aerr := checkJSONContentType(r); aerr != nil {
		return nil, aerr
	}
	if r.Body == nil {
		return nil, &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body is required"}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAPIBodyBytes))
	if err != nil {
		return nil, decodeBodyError(err)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body is required"}
	}
	if trimmed[0] != '{' {
		return nil, &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body must be a JSON object"}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		return nil, decodeBodyError(err)
	}
	var extra json.RawMessage
	switch err := dec.Decode(&extra); {
	case errors.Is(err, io.EOF):
	case err == nil:
		return nil, &apiError{Status: http.StatusBadRequest, Code: "invalid_json", Message: "request body must contain a single JSON value"}
	default:
		return nil, decodeBodyError(err)
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		return nil, decodeBodyError(err)
	}
	return json.RawMessage(buf.Bytes()), nil
}

func (s *Server) buildHandler() http.Handler {
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", s.handleHealthz)
	root.HandleFunc("GET /readyz", s.handleReadyz)
	root.Handle("GET /metrics", s.metrics.Handler())
	// Method-only fallbacks for the unauthenticated endpoints so a wrong
	// method yields a JSON 405 (with Allow) instead of the root 404 catch-all.
	methodNotAllowed := func(allow string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Allow", allow)
			writeAPIError(w, &apiError{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed", Message: "method not allowed for this endpoint"})
		}
	}
	root.HandleFunc("/healthz", methodNotAllowed("GET"))
	root.HandleFunc("/readyz", methodNotAllowed("GET"))
	root.Handle("/metrics", methodNotAllowed("GET"))

	api := http.NewServeMux()
	api.HandleFunc("GET /v1/info", s.handleInfo)
	api.HandleFunc("GET /v1/manifests", s.handleListManifests)
	api.HandleFunc("POST /v1/manifests/reload", s.handleReloadManifests)
	api.HandleFunc("POST /v1/scans", s.handleCreateScan)
	api.HandleFunc("GET /v1/scans", s.handleListScans)
	api.HandleFunc("GET /v1/scans/{id}", s.handleGetScan)
	api.HandleFunc("POST /v1/schedules", s.handleCreateSchedule)
	api.HandleFunc("GET /v1/schedules", s.handleListSchedules)
	api.HandleFunc("GET /v1/schedules/{id}", s.handleGetSchedule)
	api.HandleFunc("DELETE /v1/schedules/{id}", s.handleDeleteSchedule)
	api.HandleFunc("POST /v1/discover", s.handleRunDiscovery)
	api.HandleFunc("GET /v1/findings", s.handleListFindings)
	api.HandleFunc("GET /v1/findings/{id}", s.handleGetFinding)
	api.HandleFunc("GET /v1/assets", s.handleListAssets)
	api.HandleFunc("GET /v1/alerts", s.handleListAlerts)
	api.HandleFunc("GET /v1/stats", s.handleStats)
	api.HandleFunc("POST /v1/analyze", s.handleAnalyze)
	api.HandleFunc("POST /v1/annotate", s.handleAnnotate)
	root.Handle("/v1/", s.authMiddleware(jsonErrorResponses(api)))
	root.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "not_found", Message: "unknown endpoint"})
	})
	return s.loggingMiddleware(jsonErrorResponses(root))
}

// --- health and readiness -------------------------------------------------

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"service":        "asm-core",
		"version":        Version,
		"uptime_seconds": int64(s.now().Sub(s.startedAt).Seconds()),
	})
}

type readinessCheck struct {
	OK       bool   `json:"ok"`
	Critical bool   `json:"critical"`
	Error    string `json:"error,omitempty"`
}

// handleReadyz reports dependency readiness. PostgreSQL, the audit ledger,
// loaded manifests and (when configured) Redis are critical. Configured Python
// agents are reported for observability only: scan processing tolerates
// annotation failures and /v1/analyze returns 503 when the analyzer is down.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	checks := map[string]readinessCheck{}
	ready := true
	fail := func(name string, critical bool, err error) {
		checks[name] = readinessCheck{OK: false, Critical: critical, Error: truncateText(err.Error(), 256)}
		if critical {
			ready = false
		}
	}

	if s.store == nil {
		fail("postgres", true, errors.New("store is not initialized"))
	} else if err := s.store.DB().PingContext(ctx); err != nil {
		fail("postgres", true, err)
	} else {
		checks["postgres"] = readinessCheck{OK: true, Critical: true}
	}

	if s.ledger == nil {
		fail("ledger", true, errors.New("audit ledger is not open"))
	} else {
		checks["ledger"] = readinessCheck{OK: true, Critical: true}
	}

	manifestCount := 0
	if s.manifests != nil {
		manifestCount = s.manifests.snapshot().count()
	}
	if manifestCount == 0 {
		fail("manifests", true, errors.New("no signed manifests loaded"))
	} else {
		checks["manifests"] = readinessCheck{OK: true, Critical: true}
	}

	if s.cfg.RedisAddr != "" {
		if s.redis == nil {
			fail("redis", true, errors.New("redis client is not initialized"))
		} else if err := s.redis.Ping(ctx).Err(); err != nil {
			fail("redis", true, err)
		} else {
			checks["redis"] = readinessCheck{OK: true, Critical: true}
		}
	}

	checkAgent := func(name string, client *agentclient.Client) {
		if client == nil {
			return
		}
		actx, acancel := context.WithTimeout(ctx, readinessAgentLimit)
		defer acancel()
		if err := client.Health(actx); err != nil {
			fail(name, false, err)
			return
		}
		checks[name] = readinessCheck{OK: true, Critical: false}
	}
	checkAgent("ast_analyzer", s.ast)
	checkAgent("annotator", s.annotator)

	status := "ready"
	code := http.StatusOK
	if !ready {
		status = "not_ready"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{
		"status":         status,
		"checks":         checks,
		"manifest_count": manifestCount,
		"time":           s.now().UTC(),
	})
}

// --- manifests ------------------------------------------------------------

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service":     "asm-core",
		"version":     Version,
		"api_version": "v1",
		"started_at":  s.startedAt.UTC(),
		"features": map[string]bool{
			"redis_outbox": s.redis != nil,
			"ast_analyzer": s.ast != nil,
			"annotator":    s.annotator != nil,
			"tracing":      s.cfg.TraceStdout,
		},
	})
}

type manifestsResponse struct {
	Count int `json:"count"`
	ManifestSummary
}

func (s *Server) handleListManifests(w http.ResponseWriter, r *http.Request) {
	sum := s.manifests.snapshot().summary()
	writeJSON(w, http.StatusOK, manifestsResponse{Count: len(sum.Manifests), ManifestSummary: sum})
}

func (s *Server) handleReloadManifests(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	sum, err := s.ReloadManifests(ctx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeAPIError(w, &apiError{Status: http.StatusGatewayTimeout, Code: "reload_timeout", Message: "manifest reload timed out"})
			return
		}
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "manifest_reload_failed", Message: truncateText(err.Error(), 1024)})
		return
	}
	writeJSON(w, http.StatusOK, manifestsResponse{Count: len(sum.Manifests), ManifestSummary: sum})
}

// --- scans ----------------------------------------------------------------

type createScanRequest struct {
	ManifestID     string      `json:"manifest_id"`
	TenantID       string      `json:"tenant_id"`
	Target         *ScanTarget `json:"target"`
	SkipAnnotation bool        `json:"skip_annotation"`
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	var req createScanRequest
	if aerr := decodeJSONBody(w, r, &req, true); aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	if req.Target == nil {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "invalid_target", Message: "target is required"})
		return
	}
	target, _, err := normalizeTarget(*req.Target)
	if err != nil {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "invalid_target", Message: err.Error()})
		return
	}
	rt, err := s.manifests.snapshot().selectManifest(req.ManifestID, req.TenantID)
	if err != nil {
		status, code := http.StatusInternalServerError, "internal_error"
		switch {
		case errors.Is(err, ErrManifestNotFound):
			status, code = http.StatusNotFound, "manifest_not_found"
		case errors.Is(err, ErrManifestAmbiguous):
			status, code = http.StatusConflict, "manifest_ambiguous"
		}
		writeAPIError(w, &apiError{Status: status, Code: code, Message: err.Error()})
		return
	}
	now := s.now().UTC()
	m := rt.verified.Manifest
	if now.Before(m.NotBefore) {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "manifest_not_yet_valid", Message: "manifest is not yet valid"})
		return
	}
	if !now.Before(m.ExpiresAt) {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "manifest_expired", Message: "manifest has expired"})
		return
	}
	if err := preflightTarget(rt, target, now); err != nil {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "target_out_of_scope", Message: err.Error()})
		return
	}
	scan, err := s.createScan(r.Context(), m.TenantID, m.ManifestID, target, ScanOptions{SkipAnnotation: req.SkipAnnotation})
	if err != nil {
		s.log.Error("create scan failed", "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to persist scan"})
		return
	}
	w.Header().Set("Location", "/v1/scans/"+scan.ID)
	writeJSON(w, http.StatusAccepted, scan)
}

func parsePagination(r *http.Request) (int, int, *apiError) {
	q := r.URL.Query()
	limit, offset := 0, 0
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return 0, 0, &apiError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "limit must be an integer"}
		}
		limit = n
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return 0, 0, &apiError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "offset must be an integer"}
		}
		offset = n
	}
	limit, offset, err := normalizeListLimit(limit, offset)
	if err != nil {
		return 0, 0, &apiError{Status: http.StatusBadRequest, Code: "invalid_request", Message: err.Error()}
	}
	return limit, offset, nil
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.TrimSpace(q.Get("status"))
	switch status {
	case "", "queued", "running", "succeeded", "failed":
	default:
		writeAPIError(w, &apiError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "status must be queued, running, succeeded or failed"})
		return
	}
	limit, offset, aerr := parsePagination(r)
	if aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	scans, err := s.listScans(r.Context(), status, strings.TrimSpace(q.Get("tenant_id")), limit, offset)
	if err != nil {
		s.log.Error("list scans failed", "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to list scans"})
		return
	}
	writeList(w, "scans", scans, len(scans), limit, offset)
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" || len(id) > maxPathValueBytes {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "scan_not_found", Message: "scan not found"})
		return
	}
	scan, err := s.getScan(r.Context(), id)
	if errors.Is(err, ErrScanNotFound) {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "scan_not_found", Message: "scan not found"})
		return
	}
	if err != nil {
		s.log.Error("get scan failed", "scan_id", id, "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to load scan"})
		return
	}
	writeJSON(w, http.StatusOK, scan)
}

// --- scan schedules ---------------------------------------------------------

// minScheduleIntervalSeconds bounds how tight a recurring schedule can be, so
// a mistyped interval cannot turn into an accidental denial-of-service
// against the target: this is the same spirit as the manifest's own
// max_rps_per_host limit, just at the schedule-creation layer instead of the
// prober layer. The scope gate's own rate limiter still applies underneath.
const minScheduleIntervalSeconds = 60

type runDiscoveryRequest struct {
	ManifestID string `json:"manifest_id"`
	TenantID   string `json:"tenant_id"`
}

// handleRunDiscovery performs one on-demand active subdomain discovery pass
// against the selected manifest's own scope: brute forces its base domains
// with the built-in wordlist, records any newly discovered in-scope host as
// an asset with a confirmed finding, and queues a plain scan against each
// one. It is opt-in and synchronous by design, matching the zero-mistakes,
// scope-respecting posture of every other scan this service runs: nothing
// here bypasses the Scope Gate, and a manifest with no domains in scope (CIDR-only) simply discovers nothing.
func (s *Server) handleRunDiscovery(w http.ResponseWriter, r *http.Request) {
	var req runDiscoveryRequest
	if aerr := decodeJSONBody(w, r, &req, true); aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	rt, err := s.manifests.snapshot().selectManifest(req.ManifestID, req.TenantID)
	if err != nil {
		status, code := http.StatusInternalServerError, "internal_error"
		switch {
		case errors.Is(err, ErrManifestNotFound):
			status, code = http.StatusNotFound, "manifest_not_found"
		case errors.Is(err, ErrManifestAmbiguous):
			status, code = http.StatusConflict, "manifest_ambiguous"
		}
		writeAPIError(w, &apiError{Status: status, Code: code, Message: err.Error()})
		return
	}
	now := s.now().UTC()
	m := rt.verified.Manifest
	if now.Before(m.NotBefore) {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "manifest_not_yet_valid", Message: "manifest is not yet valid"})
		return
	}
	if !now.Before(m.ExpiresAt) {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "manifest_expired", Message: "manifest has expired"})
		return
	}
	res, err := s.runActiveDiscovery(r.Context(), rt)
	if err != nil {
		s.log.Error("run active discovery failed", "manifest_id", m.ManifestID, "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "discovery_failed", Message: "failed to run discovery"})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type createScheduleRequest struct {
	ManifestID      string      `json:"manifest_id"`
	TenantID        string      `json:"tenant_id"`
	Target          *ScanTarget `json:"target"`
	SkipAnnotation  bool        `json:"skip_annotation"`
	IntervalSeconds int64       `json:"interval_seconds"`
}

func (s *Server) handleCreateSchedule(w http.ResponseWriter, r *http.Request) {
	var req createScheduleRequest
	if aerr := decodeJSONBody(w, r, &req, true); aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	if req.Target == nil {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "invalid_target", Message: "target is required"})
		return
	}
	if req.IntervalSeconds < minScheduleIntervalSeconds {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "invalid_interval",
			Message: fmt.Sprintf("interval_seconds must be >= %d", minScheduleIntervalSeconds)})
		return
	}
	target, _, err := normalizeTarget(*req.Target)
	if err != nil {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "invalid_target", Message: err.Error()})
		return
	}
	rt, err := s.manifests.snapshot().selectManifest(req.ManifestID, req.TenantID)
	if err != nil {
		status, code := http.StatusInternalServerError, "internal_error"
		switch {
		case errors.Is(err, ErrManifestNotFound):
			status, code = http.StatusNotFound, "manifest_not_found"
		case errors.Is(err, ErrManifestAmbiguous):
			status, code = http.StatusConflict, "manifest_ambiguous"
		}
		writeAPIError(w, &apiError{Status: status, Code: code, Message: err.Error()})
		return
	}
	now := s.now().UTC()
	if err := preflightTarget(rt, target, now); err != nil {
		writeAPIError(w, &apiError{Status: http.StatusUnprocessableEntity, Code: "target_out_of_scope", Message: err.Error()})
		return
	}
	m := rt.verified.Manifest
	sched, err := s.createScanSchedule(r.Context(), m.TenantID, m.ManifestID, target, ScanOptions{SkipAnnotation: req.SkipAnnotation}, req.IntervalSeconds)
	if err != nil {
		s.log.Error("create schedule failed", "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to persist schedule"})
		return
	}
	w.Header().Set("Location", "/v1/schedules/"+sched.ID)
	writeJSON(w, http.StatusCreated, sched)
}

func (s *Server) handleListSchedules(w http.ResponseWriter, r *http.Request) {
	limit, offset, aerr := parsePagination(r)
	if aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	schedules, err := s.listScanSchedules(r.Context(), strings.TrimSpace(r.URL.Query().Get("tenant_id")), limit, offset)
	if err != nil {
		s.log.Error("list schedules failed", "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to list schedules"})
		return
	}
	writeList(w, "schedules", schedules, len(schedules), limit, offset)
}

func (s *Server) handleGetSchedule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" || len(id) > maxPathValueBytes {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "schedule_not_found", Message: "schedule not found"})
		return
	}
	sched, err := s.getScanSchedule(r.Context(), id)
	if errors.Is(err, ErrScheduleNotFound) {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "schedule_not_found", Message: "schedule not found"})
		return
	}
	if err != nil {
		s.log.Error("get schedule failed", "schedule_id", id, "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to load schedule"})
		return
	}
	writeJSON(w, http.StatusOK, sched)
}

func (s *Server) handleDeleteSchedule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" || len(id) > maxPathValueBytes {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "schedule_not_found", Message: "schedule not found"})
		return
	}
	err := s.deleteScanSchedule(r.Context(), id)
	if errors.Is(err, ErrScheduleNotFound) {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "schedule_not_found", Message: "schedule not found"})
		return
	}
	if err != nil {
		s.log.Error("delete schedule failed", "schedule_id", id, "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to delete schedule"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- findings, assets, alerts, stats ---------------------------------------

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	severity := strings.TrimSpace(q.Get("severity"))
	switch severity {
	case "", "low", "medium", "high", "critical":
	default:
		writeAPIError(w, &apiError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "severity must be low, medium, high or critical"})
		return
	}
	var assetID int64
	if raw := strings.TrimSpace(q.Get("asset_id")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			writeAPIError(w, &apiError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "asset_id must be a non-negative integer"})
			return
		}
		assetID = n
	}
	limit, offset, aerr := parsePagination(r)
	if aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	findings, err := s.listFindings(r.Context(), findingFilter{
		TenantID: strings.TrimSpace(q.Get("tenant_id")),
		ScanID:   strings.TrimSpace(q.Get("scan_id")),
		Severity: severity,
		AssetID:  assetID,
		Limit:    limit,
		Offset:   offset,
	})
	if err != nil {
		s.log.Error("list findings failed", "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to list findings"})
		return
	}
	writeList(w, "findings", findings, len(findings), limit, offset)
}

func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" || len(id) > maxPathValueBytes {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "finding_not_found", Message: "finding not found"})
		return
	}
	f, err := s.getFinding(r.Context(), id)
	if errors.Is(err, ErrFindingNotFound) {
		writeAPIError(w, &apiError{Status: http.StatusNotFound, Code: "finding_not_found", Message: "finding not found"})
		return
	}
	if err != nil {
		s.log.Error("get finding failed", "finding_id", id, "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to load finding"})
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset, aerr := parsePagination(r)
	if aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	assets, err := s.listAssets(r.Context(), strings.TrimSpace(q.Get("tenant_id")), strings.TrimSpace(q.Get("asset_type")), limit, offset)
	if err != nil {
		s.log.Error("list assets failed", "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to list assets"})
		return
	}
	writeList(w, "assets", assets, len(assets), limit, offset)
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset, aerr := parsePagination(r)
	if aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	alerts, err := s.listAlerts(r.Context(), strings.TrimSpace(q.Get("tenant_id")), limit, offset)
	if err != nil {
		s.log.Error("list alerts failed", "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to list alerts"})
		return
	}
	writeList(w, "alerts", alerts, len(alerts), limit, offset)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	st, err := s.collectStats(ctx)
	if err != nil {
		s.log.Error("collect stats failed", "error", err)
		writeAPIError(w, &apiError{Status: http.StatusInternalServerError, Code: "storage_error", Message: "failed to collect stats"})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// --- Python agent proxies --------------------------------------------------

type analyzeRequest struct {
	Source   *string `json:"source"`
	Filename string  `json:"filename"`
	// Language selects the analyzer: "python" (default) or "javascript"
	// (aliases "js"/"jsx"). Left empty, the ast-analyzer service infers it
	// from Filename's extension, defaulting to python when that doesn't
	// resolve either - unchanged behavior for every existing caller that
	// never set this field.
	Language string `json:"language"`
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func writeAgentError(w http.ResponseWriter, err error, analyze bool) {
	var remote *agentclient.RemoteError
	if errors.As(err, &remote) {
		status := http.StatusBadGateway
		switch remote.Code {
		case "invalid_request":
			status = http.StatusBadRequest
		case "source_too_large", "request_too_large":
			status = http.StatusRequestEntityTooLarge
		case "analysis_failed":
			if analyze {
				status = http.StatusUnprocessableEntity
			}
		case "syntax_error":
			if analyze {
				status = http.StatusUnprocessableEntity
			}
		case "internal_error":
			status = http.StatusBadGateway
		}
		writeJSON(w, status, map[string]any{"error": remote.Payload()})
		return
	}
	switch {
	case errors.Is(err, agentclient.ErrRequestTooLarge):
		writeAPIError(w, &apiError{Status: http.StatusRequestEntityTooLarge, Code: "request_too_large", Message: "request exceeds the agent line limit"})
	case errors.Is(err, agentclient.ErrResponseTooLarge), errors.Is(err, agentclient.ErrProtocol):
		writeAPIError(w, &apiError{Status: http.StatusBadGateway, Code: "agent_protocol_error", Message: truncateText(err.Error(), 512)})
	case errors.Is(err, context.DeadlineExceeded), isNetTimeout(err):
		writeAPIError(w, &apiError{Status: http.StatusGatewayTimeout, Code: "agent_timeout", Message: "agent request timed out"})
	case errors.Is(err, context.Canceled):
		writeAPIError(w, &apiError{Status: http.StatusServiceUnavailable, Code: "agent_unavailable", Message: "agent request cancelled"})
	default:
		writeAPIError(w, &apiError{Status: http.StatusServiceUnavailable, Code: "agent_unavailable", Message: truncateText(err.Error(), 512)})
	}
}

func writeRawAgentJSON(w http.ResponseWriter, raw json.RawMessage) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		writeAPIError(w, &apiError{Status: http.StatusBadGateway, Code: "agent_protocol_error", Message: "agent returned invalid JSON"})
		return
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		writeAPIError(w, &apiError{Status: http.StatusBadGateway, Code: "agent_protocol_error", Message: "agent returned invalid JSON"})
		return
	}
	writeRawJSON(w, http.StatusOK, buf.Bytes())
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	var req analyzeRequest
	if aerr := decodeJSONBody(w, r, &req, true); aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	if req.Source == nil {
		writeAPIError(w, &apiError{Status: http.StatusBadRequest, Code: "invalid_request", Message: "source is required"})
		return
	}
	if s.ast == nil {
		writeAPIError(w, &apiError{Status: http.StatusServiceUnavailable, Code: "ast_unavailable", Message: "AST analyzer socket is not configured (ASM_AST_SOCKET)"})
		return
	}
	raw, err := s.ast.Analyze(r.Context(), *req.Source, req.Filename, req.Language)
	if err != nil {
		writeAgentError(w, err, true)
		return
	}
	writeRawAgentJSON(w, raw)
}

func (s *Server) handleAnnotate(w http.ResponseWriter, r *http.Request) {
	raw, aerr := decodeRawObject(w, r)
	if aerr != nil {
		writeAPIError(w, aerr)
		return
	}
	if s.annotator == nil {
		writeAPIError(w, &apiError{Status: http.StatusServiceUnavailable, Code: "annotator_unavailable", Message: "annotator socket is not configured (ASM_ANNOTATOR_SOCKET)"})
		return
	}
	result, err := s.annotator.Annotate(r.Context(), raw)
	if err != nil {
		writeAgentError(w, err, false)
		return
	}
	writeRawAgentJSON(w, result)
}
