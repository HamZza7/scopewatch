package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hamzza7/scopewatch/internal/agentclient"
	"github.com/hamzza7/scopewatch/internal/observability"
)

const testAPIToken = "test-token-0123456789"

func newTestHTTPServer(mutate func(*Config)) *Server {
	cfg := validTestConfig()
	cfg.APIToken = testAPIToken
	if mutate != nil {
		mutate(&cfg)
	}
	cfg.Normalize()
	now := time.Now().UTC()
	return &Server{
		cfg:       cfg,
		log:       discardLogger(),
		metrics:   observability.NewMetrics(),
		now:       time.Now,
		startedAt: now,
	}
}

func doRequest(h http.Handler, method, path, token, contentType, body string, headers map[string]string) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func decodeErrorEnvelope(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json (body=%q)", ct, rec.Body.String())
	}
	var env map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("error body is not JSON: %v (body=%q)", err, rec.Body.String())
	}
	errObj, ok := env["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object: %v", env)
	}
	return errObj
}

func TestHTTPHealthAndAuth(t *testing.T) {
	srv := newTestHTTPServer(nil)
	h := srv.buildHandler()

	rec := doRequest(h, http.MethodGet, "/healthz", "", "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d: %s", rec.Code, rec.Body.String())
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("healthz JSON: %v", err)
	}
	if health["status"] != "ok" || health["service"] != "asm-core" || health["version"] != Version {
		t.Fatalf("unexpected healthz body: %v", health)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatal("healthz response missing X-Request-ID")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}

	// Missing, malformed and wrong credentials are rejected uniformly.
	for name, tc := range map[string]struct {
		header string
	}{
		"missing":   {""},
		"wrong":     {"Bearer wrong-token-0123456789"},
		"basic":     {"Basic dXNlcjpwYXNz"},
		"no token":  {"Bearer"},
		"extra":     {"Bearer " + testAPIToken + " extra"},
		"raw token": {testAPIToken},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/v1/info", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if got := rec.Header().Get("WWW-Authenticate"); !strings.Contains(got, "Bearer") {
				t.Fatalf("WWW-Authenticate = %q", got)
			}
			errObj := decodeErrorEnvelope(t, rec)
			if errObj["code"] != "unauthorized" {
				t.Fatalf("error = %v", errObj)
			}
		})
	}

	// Valid token succeeds and echoes a safe request ID.
	rec = doRequest(h, http.MethodGet, "/v1/info", testAPIToken, "", "", map[string]string{"X-Request-ID": "req-abc_123.4"})
	if rec.Code != http.StatusOK {
		t.Fatalf("/v1/info status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Request-ID"); got != "req-abc_123.4" {
		t.Fatalf("X-Request-ID = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var info map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("/v1/info JSON: %v", err)
	}
	if info["service"] != "asm-core" || info["version"] != Version || info["api_version"] != "v1" {
		t.Fatalf("unexpected info: %v", info)
	}
	if features, ok := info["features"].(map[string]any); !ok || features["redis_outbox"] != false {
		t.Fatalf("features = %v", info["features"])
	}

	// Unsafe request IDs are replaced rather than reflected.
	rec = doRequest(h, http.MethodGet, "/v1/info", testAPIToken, "", "", map[string]string{"X-Request-ID": "bad id <script>"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("X-Request-ID"); got == "" || strings.ContainsAny(got, " <>") {
		t.Fatalf("unsafe request id reflected: %q", got)
	}

	// InsecureNoAuth disables the check.
	insecure := newTestHTTPServer(func(c *Config) { c.InsecureNoAuth = true; c.APIToken = "" })
	rec = doRequest(insecure.buildHandler(), http.MethodGet, "/v1/info", "", "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("insecure /v1/info status = %d", rec.Code)
	}
}

func TestHTTPJSONErrorsAndMethods(t *testing.T) {
	h := newTestHTTPServer(nil).buildHandler()

	cases := []struct {
		name   string
		method string
		path   string
		auth   bool
		want   int
		code   string
	}{
		{"unknown api path", http.MethodGet, "/v1/nope", true, 404, "not_found"},
		{"unknown root path", http.MethodGet, "/nope", false, 404, "not_found"},
		{"method not allowed on api", http.MethodPost, "/v1/info", true, 405, "method_not_allowed"},
		{"method not allowed on health", http.MethodPost, "/healthz", false, 405, "method_not_allowed"},
		{"delete scan collection", http.MethodDelete, "/v1/scans", true, 405, "method_not_allowed"},
		{"unauthorized unknown path still 401", http.MethodGet, "/v1/nope", false, 401, "unauthorized"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := ""
			if tc.auth {
				token = testAPIToken
			}
			rec := doRequest(h, tc.method, tc.path, token, "", "", nil)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.want, rec.Body.String())
			}
			errObj := decodeErrorEnvelope(t, rec)
			if errObj["code"] != tc.code {
				t.Fatalf("error code = %v, want %q", errObj["code"], tc.code)
			}
			if msg, _ := errObj["message"].(string); msg == "" {
				t.Fatalf("error message missing: %v", errObj)
			}
		})
	}
}

func TestHTTPReadyzAndMetrics(t *testing.T) {
	h := newTestHTTPServer(nil).buildHandler()

	rec := doRequest(h, http.MethodGet, "/readyz", "", "", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want 503", rec.Code)
	}
	var body struct {
		Status string                    `json:"status"`
		Checks map[string]readinessCheck `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("readyz JSON: %v", err)
	}
	if body.Status != "not_ready" {
		t.Fatalf("readyz status = %q", body.Status)
	}
	for _, name := range []string{"postgres", "ledger", "manifests"} {
		c, ok := body.Checks[name]
		if !ok || c.OK || !c.Critical {
			t.Fatalf("check %q = %+v (present=%v)", name, c, ok)
		}
	}
	if _, ok := body.Checks["redis"]; ok {
		t.Fatal("redis check present although Redis is disabled")
	}

	rec = doRequest(h, http.MethodGet, "/metrics", "", "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "asm_gate_audit_failures_total") {
		t.Fatalf("/metrics missing ASM metrics: %s", rec.Body.String())
	}
}

func TestHTTPAnalyzeValidation(t *testing.T) {
	h := newTestHTTPServer(nil).buildHandler()
	cases := []struct {
		name        string
		body        string
		contentType string
		wantStatus  int
		wantCode    string
	}{
		{"missing source", `{}`, "application/json", 400, "invalid_request"},
		{"wrong type", `{"source": 5}`, "application/json", 400, "invalid_json"},
		{"unknown field", `{"source":"x=1","extra":true}`, "application/json", 400, "invalid_json"},
		{"malformed", `{"source":`, "application/json", 400, "invalid_json"},
		{"empty body", ``, "application/json", 400, "invalid_json"},
		{"trailing value", `{"source":"x=1"}{"source":"y=2"}`, "application/json", 400, "invalid_json"},
		{"wrong content type", `{"source":"x=1"}`, "text/plain", 415, "unsupported_media_type"},
		{"source ok but no analyzer", `{"source":"x = 1","filename":"a.py"}`, "application/json; charset=utf-8", 503, "ast_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doRequest(h, http.MethodPost, "/v1/analyze", testAPIToken, tc.contentType, tc.body, nil)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			errObj := decodeErrorEnvelope(t, rec)
			if errObj["code"] != tc.wantCode {
				t.Fatalf("error code = %v, want %q", errObj["code"], tc.wantCode)
			}
		})
	}

	t.Run("oversized body", func(t *testing.T) {
		body := `{"source":"` + strings.Repeat("a", maxAPIBodyBytes) + `"}`
		rec := doRequest(h, http.MethodPost, "/v1/analyze", testAPIToken, "application/json", body, nil)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		if errObj := decodeErrorEnvelope(t, rec); errObj["code"] != "request_too_large" {
			t.Fatalf("error = %v", errObj)
		}
	})
}

func TestHTTPAnnotateValidation(t *testing.T) {
	h := newTestHTTPServer(nil).buildHandler()
	cases := []struct {
		name        string
		body        string
		contentType string
		wantStatus  int
		wantCode    string
	}{
		{"no annotator configured", `{"asset_id":"a1"}`, "application/json", 503, "annotator_unavailable"},
		{"array body", `[1,2]`, "application/json", 400, "invalid_json"},
		{"trailing value", `{"a":1}{"b":2}`, "application/json", 400, "invalid_json"},
		{"malformed", `{"a":`, "application/json", 400, "invalid_json"},
		{"empty body", ``, "application/json", 400, "invalid_json"},
		{"json null", `null`, "application/json", 400, "invalid_json"},
		{"wrong content type", `{"a":1}`, "text/plain", 415, "unsupported_media_type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doRequest(h, http.MethodPost, "/v1/annotate", testAPIToken, tc.contentType, tc.body, nil)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			errObj := decodeErrorEnvelope(t, rec)
			if errObj["code"] != tc.wantCode {
				t.Fatalf("error code = %v, want %q", errObj["code"], tc.wantCode)
			}
		})
	}

	t.Run("oversized body", func(t *testing.T) {
		body := `{"asset_id":"` + strings.Repeat("a", maxAPIBodyBytes) + `"}`
		rec := doRequest(h, http.MethodPost, "/v1/annotate", testAPIToken, "application/json", body, nil)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
	})

	t.Run("unauthorized before body parsing", func(t *testing.T) {
		rec := doRequest(h, http.MethodPost, "/v1/annotate", "", "text/plain", "not json", nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})
}

func TestDecodeRawObjectCompacts(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/annotate", strings.NewReader(" {\n  \"b\": 2,\n  \"a\": [1, 2]\n } "))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	raw, aerr := decodeRawObject(rec, r)
	if aerr != nil {
		t.Fatalf("decodeRawObject: %v", aerr)
	}
	if string(raw) != `{"b":2,"a":[1,2]}` {
		t.Fatalf("compacted = %s", raw)
	}
}

func TestWriteAgentErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		analyze    bool
		wantStatus int
		wantCode   string
		checkExtra func(*testing.T, map[string]any)
	}{
		{
			name:       "syntax error analyze",
			err:        &agentclient.RemoteError{Code: "syntax_error", Message: "invalid syntax", Details: map[string]any{"line": float64(3), "col": float64(4)}},
			analyze:    true,
			wantStatus: 422,
			wantCode:   "syntax_error",
			checkExtra: func(t *testing.T, e map[string]any) {
				if e["line"] != float64(3) || e["col"] != float64(4) {
					t.Fatalf("syntax details lost: %v", e)
				}
			},
		},
		{name: "syntax error annotate", err: &agentclient.RemoteError{Code: "syntax_error", Message: "x"}, analyze: false, wantStatus: 502, wantCode: "syntax_error"},
		{name: "invalid request", err: &agentclient.RemoteError{Code: "invalid_request", Message: "bad"}, analyze: true, wantStatus: 400, wantCode: "invalid_request"},
		{name: "source too large", err: &agentclient.RemoteError{Code: "source_too_large", Message: "big", Details: map[string]any{"max_bytes": float64(1048576)}}, analyze: true, wantStatus: 413, wantCode: "source_too_large"},
		{name: "request too large remote", err: &agentclient.RemoteError{Code: "request_too_large", Message: "big"}, analyze: false, wantStatus: 413, wantCode: "request_too_large"},
		{name: "analysis failed", err: &agentclient.RemoteError{Code: "analysis_failed", Message: "deep"}, analyze: true, wantStatus: 422, wantCode: "analysis_failed"},
		{name: "analysis failed annotate", err: &agentclient.RemoteError{Code: "analysis_failed", Message: "deep"}, analyze: false, wantStatus: 502, wantCode: "analysis_failed"},
		{name: "remote internal", err: &agentclient.RemoteError{Code: "internal_error", Message: "oops"}, analyze: true, wantStatus: 502, wantCode: "internal_error"},
		{name: "request too large local", err: fmt.Errorf("%w: request exceeds 10 bytes", agentclient.ErrRequestTooLarge), analyze: true, wantStatus: 413, wantCode: "request_too_large"},
		{name: "response too large", err: agentclient.ErrResponseTooLarge, analyze: true, wantStatus: 502, wantCode: "agent_protocol_error"},
		{name: "protocol", err: fmt.Errorf("%w: bad id", agentclient.ErrProtocol), analyze: true, wantStatus: 502, wantCode: "agent_protocol_error"},
		{name: "deadline", err: fmt.Errorf("agentclient: %w", context.DeadlineExceeded), analyze: true, wantStatus: 504, wantCode: "agent_timeout"},
		{name: "net timeout", err: fmt.Errorf("read: %w", timeoutErr{}), analyze: true, wantStatus: 504, wantCode: "agent_timeout"},
		{name: "canceled", err: fmt.Errorf("agentclient: %w", context.Canceled), analyze: true, wantStatus: 503, wantCode: "agent_unavailable"},
		{name: "unavailable", err: errors.New("dial unix /run/asm/x.sock: no such file"), analyze: true, wantStatus: 503, wantCode: "agent_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeAgentError(rec, tc.err, tc.analyze)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			errObj := decodeErrorEnvelope(t, rec)
			if errObj["code"] != tc.wantCode {
				t.Fatalf("error code = %v, want %q", errObj["code"], tc.wantCode)
			}
			if tc.checkExtra != nil {
				tc.checkExtra(t, errObj)
			}
		})
	}
}

func TestBearerTokenParsing(t *testing.T) {
	cases := []struct {
		header string
		token  string
		ok     bool
	}{
		{"Bearer abc", "abc", true},
		{"bearer abc", "abc", true},
		{"BEARER   abc", "abc", true},
		{"Bearer a b", "", false},
		{"Basic abc", "", false},
		{"abc", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.header != "" {
			r.Header.Set("Authorization", tc.header)
		}
		tok, ok := bearerToken(r)
		if ok != tc.ok || tok != tc.token {
			t.Errorf("bearerToken(%q) = (%q, %v), want (%q, %v)", tc.header, tok, ok, tc.token, tc.ok)
		}
	}
	if tokenEqual("abc", "abc") != true || tokenEqual("abc", "abd") != false || tokenEqual("", "") != false {
		t.Fatal("tokenEqual misbehaved")
	}
}

func TestSafeRequestID(t *testing.T) {
	for _, ok := range []string{"abc", "A-b_c.d:1/2", strings.Repeat("a", 128)} {
		if !safeRequestID(ok) {
			t.Errorf("safeRequestID(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a<b", "a\nb", strings.Repeat("a", 129), "é"} {
		if safeRequestID(bad) {
			t.Errorf("safeRequestID(%q) = true", bad)
		}
	}
}
