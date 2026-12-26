package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hamzza7/scopewatch/internal/diff"
	"github.com/hamzza7/scopewatch/internal/prober"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

func TestNormalizeTargetValid(t *testing.T) {
	cases := []struct {
		name    string
		in      ScanTarget
		wantT   ScanTarget
		wantKey string
	}{
		{
			name:    "defaults path and method",
			in:      ScanTarget{Scheme: "HTTP", Host: "Example.COM", Port: 80},
			wantT:   ScanTarget{Scheme: "http", Host: "example.com", Port: 80, Path: "/", Method: "GET"},
			wantKey: "http://example.com/",
		},
		{
			name:    "explicit path and head",
			in:      ScanTarget{Scheme: "https", Host: "example.com", Port: 443, Path: "/a?b=c", Method: "head"},
			wantT:   ScanTarget{Scheme: "https", Host: "example.com", Port: 443, Path: "/a?b=c", Method: "HEAD"},
			wantKey: "https://example.com/a?b=c",
		},
		{
			name:    "non-default port kept in key",
			in:      ScanTarget{Scheme: "https", Host: "example.com", Port: 8443, Path: "/x"},
			wantT:   ScanTarget{Scheme: "https", Host: "example.com", Port: 8443, Path: "/x", Method: "GET"},
			wantKey: "https://example.com:8443/x",
		},
		{
			name:    "http on 443 keeps port",
			in:      ScanTarget{Scheme: "http", Host: "example.com", Port: 443, Path: "/"},
			wantT:   ScanTarget{Scheme: "http", Host: "example.com", Port: 443, Path: "/", Method: "GET"},
			wantKey: "http://example.com:443/",
		},
		{
			name:    "ipv6 literal bracketed",
			in:      ScanTarget{Scheme: "http", Host: "2001:DB8::1", Port: 8080, Path: "/p"},
			wantT:   ScanTarget{Scheme: "http", Host: "2001:db8::1", Port: 8080, Path: "/p", Method: "GET"},
			wantKey: "http://[2001:db8::1]:8080/p",
		},
		{
			name:    "ipv6 default port omitted",
			in:      ScanTarget{Scheme: "http", Host: "[::1]", Port: 80},
			wantT:   ScanTarget{Scheme: "http", Host: "::1", Port: 80, Path: "/", Method: "GET"},
			wantKey: "http://[::1]/",
		},
		{
			name:    "trailing dot and case folded",
			in:      ScanTarget{Scheme: "https", Host: "WWW.Example.COM.", Port: 443, Path: "/"},
			wantT:   ScanTarget{Scheme: "https", Host: "www.example.com", Port: 443, Path: "/", Method: "GET"},
			wantKey: "https://www.example.com/",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, key, err := normalizeTarget(tc.in)
			if err != nil {
				t.Fatalf("normalizeTarget: %v", err)
			}
			if got != tc.wantT {
				t.Fatalf("target = %+v, want %+v", got, tc.wantT)
			}
			if key != tc.wantKey {
				t.Fatalf("assetKey = %q, want %q", key, tc.wantKey)
			}
		})
	}
}

func TestNormalizeTargetInvalid(t *testing.T) {
	longPath := "/" + strings.Repeat("a", 512)
	cases := map[string]ScanTarget{
		"empty scheme":    {Host: "example.com", Port: 80},
		"ftp scheme":      {Scheme: "ftp", Host: "example.com", Port: 21},
		"empty host":      {Scheme: "http", Port: 80},
		"host with space": {Scheme: "http", Host: "exa mple.com", Port: 80},
		"host with slash": {Scheme: "http", Host: "example.com/x", Port: 80},
		"port zero":       {Scheme: "http", Host: "example.com", Port: 0},
		"port too high":   {Scheme: "http", Host: "example.com", Port: 65536},
		"post method":     {Scheme: "http", Host: "example.com", Port: 80, Method: "POST"},
		"path no slash":   {Scheme: "http", Host: "example.com", Port: 80, Path: "abc"},
		"path double":     {Scheme: "http", Host: "example.com", Port: 80, Path: "//evil"},
		"path scheme":     {Scheme: "http", Host: "example.com", Port: 80, Path: "/x?u=http://evil"},
		"path fragment":   {Scheme: "http", Host: "example.com", Port: 80, Path: "/x#frag"},
		"path space":      {Scheme: "http", Host: "example.com", Port: 80, Path: "/a b"},
		"path control":    {Scheme: "http", Host: "example.com", Port: 80, Path: "/a\nb"},
		"path too long":   {Scheme: "http", Host: "example.com", Port: 80, Path: longPath},
	}
	for name, in := range cases {
		if _, _, err := normalizeTarget(in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	// Asset key length cap (480) triggers even with a valid path length.
	longHost := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + "." + strings.Repeat("e", 60) + ".com"
	if _, _, err := normalizeTarget(ScanTarget{Scheme: "https", Host: longHost, Port: 443, Path: "/"}); err == nil {
		t.Error("expected asset key length error for very long host")
	}
}

func TestSanitizeSnapshotHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Date", "Mon, 01 Jan 2024 00:00:00 GMT")
	h.Set("Set-Cookie", "sid=abc")
	h.Set("X-Request-Id", "req-1")
	h.Set("Server-Timing", "db;dur=5")
	h.Set("CF-RAY", "abc")
	h.Set("Content-Type", "application/json")
	h.Add("X-Multi", "one")
	h.Add("X-Multi", "two")
	h.Set("Server", "test")
	out := sanitizeSnapshotHeaders(h)
	if len(out) != 3 {
		t.Fatalf("expected 3 kept headers, got %v", out)
	}
	for _, volatile := range []string{"date", "set-cookie", "x-request-id", "server-timing", "cf-ray"} {
		if _, ok := out[volatile]; ok {
			t.Errorf("volatile header %q was kept", volatile)
		}
	}
	if got := out["content-type"]; len(got) != 1 || got[0] != "application/json" {
		t.Fatalf("content-type = %v", got)
	}
	if got := out["x-multi"]; len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("x-multi = %v", got)
	}
	if got := out["server"]; len(got) != 1 || got[0] != "test" {
		t.Fatalf("server = %v", got)
	}
	// Non-canonical keys collapse to lowercase and merge deterministically.
	weird := http.Header{
		"X-Custom":   {"a"},
		"x-custom":   {"b"},
		"X-Volatile": {"x"},
		"Date":       {"ignored"},
	}
	out = sanitizeSnapshotHeaders(weird)
	if len(out) != 2 || len(out["x-custom"]) != 2 || out["x-volatile"][0] != "x" {
		t.Fatalf("non-canonical sanitize = %v", out)
	}
}

func TestSanitizeSnapshotHeadersCaps(t *testing.T) {
	h := http.Header{}
	for i := 0; i < 100; i++ {
		h.Set(fmt.Sprintf("X-H-%03d", i), "v")
	}
	out := sanitizeSnapshotHeaders(h)
	if len(out) > maxSnapshotHeaders {
		t.Fatalf("kept %d headers, cap %d", len(out), maxSnapshotHeaders)
	}
	if len(out) == 0 {
		t.Fatal("expected some headers")
	}

	values := http.Header{}
	for i := 0; i < 40; i++ {
		values.Add("X-Many", fmt.Sprintf("v-%02d", i))
	}
	values.Add("X-Long", strings.Repeat("z", 5000))
	values.Add("X-UTF8", strings.Repeat("é", 2000))
	out = sanitizeSnapshotHeaders(values)
	if len(out["x-many"]) != maxSnapshotHeaderValues {
		t.Fatalf("x-many kept %d values, want %d", len(out["x-many"]), maxSnapshotHeaderValues)
	}
	if got := out["x-long"][0]; len(got) > maxSnapshotHeaderBytes {
		t.Fatalf("x-long length %d exceeds cap %d", len(got), maxSnapshotHeaderBytes)
	}
	if got := out["x-utf8"][0]; len(got) > maxSnapshotHeaderBytes || !strings.HasSuffix(got, "…") {
		t.Fatalf("x-utf8 length %d / suffix check failed", len(got))
	}
}

func TestBuildWebSnapshotDeterministic(t *testing.T) {
	body := []byte(`{"status":"ok","count":1}`)
	base := func(date, reqID string, body []byte) *prober.ProbeResult {
		h := http.Header{}
		h.Set("Content-Type", "application/json")
		h.Set("Date", date)
		h.Set("X-Request-ID", reqID)
		h.Set("ETag", `"v1"`)
		return &prober.ProbeResult{
			DecisionID:  "dec_1",
			DecisionIDs: []string{"dec_1"},
			ManifestID:  "mf_1",
			URL:         "https://example.com/",
			FinalURL:    "https://example.com/",
			Method:      "GET",
			StatusCode:  200,
			Headers:     h,
			Body:        body,
			BodyBytes:   int64(len(body)),
			Redirects:   []prober.RedirectHop{{URL: "https://example.com/a", StatusCode: 302, Location: "/"}},
			DurationMS:  12,
		}
	}
	raw1, ws1, err := buildWebSnapshot(base("Mon, 01 Jan 2024 00:00:00 GMT", "r1", body))
	if err != nil {
		t.Fatalf("buildWebSnapshot: %v", err)
	}
	raw2, _, err := buildWebSnapshot(base("Tue, 02 Jan 2024 11:11:11 GMT", "r2", body))
	if err != nil {
		t.Fatalf("buildWebSnapshot: %v", err)
	}
	if string(raw1) != string(raw2) {
		t.Fatalf("snapshots differ when only volatile headers differ:\n%s\n%s", raw1, raw2)
	}
	sum := sha256.Sum256(body)
	if ws1.BodySHA256 != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("BodySHA256 = %q", ws1.BodySHA256)
	}
	if ws1.StatusCode != 200 || ws1.BodyBytes != int64(len(body)) || ws1.BodyTruncated {
		t.Fatalf("unexpected snapshot fields: %+v", ws1)
	}
	if len(ws1.Redirects) != 1 || ws1.Redirects[0].Location != "/" {
		t.Fatalf("redirects not captured: %+v", ws1.Redirects)
	}
	if _, ok := ws1.Headers["date"]; ok {
		t.Fatal("date header leaked into snapshot")
	}
	if ws1.Headers["etag"][0] != `"v1"` {
		t.Fatalf("etag missing: %v", ws1.Headers)
	}

	raw3, ws3, err := buildWebSnapshot(base("Mon, 01 Jan 2024 00:00:00 GMT", "r1", []byte(`{"status":"changed"}`)))
	if err != nil {
		t.Fatalf("buildWebSnapshot: %v", err)
	}
	if string(raw1) == string(raw3) {
		t.Fatal("body change must change the snapshot")
	}
	var decoded webSnapshot
	if err := json.Unmarshal(raw3, &decoded); err != nil {
		t.Fatalf("snapshot is not valid JSON: %v", err)
	}
	if decoded.BodySHA256 != ws3.BodySHA256 {
		t.Fatalf("decoded snapshot mismatch: %+v", decoded)
	}
	if _, _, err := buildWebSnapshot(nil); err == nil {
		t.Fatal("nil probe result must error")
	}
}

func TestFindingSeverity(t *testing.T) {
	if got := findingSeverity("/status_code"); got != "high" {
		t.Fatalf("status_code severity = %q", got)
	}
	for _, p := range []string{"/headers/etag", "/body_sha256", ""} {
		if got := findingSeverity(p); got != "medium" {
			t.Fatalf("%q severity = %q", p, got)
		}
	}
}

func TestAnnotationAssetID(t *testing.T) {
	short := "https://example.com/"
	if got := annotationAssetID(short); got != short {
		t.Fatalf("short key changed: %q", got)
	}
	exact := strings.Repeat("a", maxAnnotationIDBytes)
	if got := annotationAssetID(exact); got != exact {
		t.Fatalf("exactly %d-byte key changed", maxAnnotationIDBytes)
	}
	long := strings.Repeat("b", maxAnnotationIDBytes+1)
	got := annotationAssetID(long)
	if !strings.HasPrefix(got, "asset:sha256:") || len(got) != len("asset:sha256:")+64 {
		t.Fatalf("long key id = %q", got)
	}
	if got != annotationAssetID(long) {
		t.Fatal("hashed asset id is not deterministic")
	}
	if annotationAssetID(strings.Repeat("c", maxAnnotationIDBytes+1)) == got {
		t.Fatal("distinct keys collided")
	}
}

func TestBuildAnnotationParams(t *testing.T) {
	change := diff.Change{
		Path: "/status_code", Kind: diff.KindModified,
		OldValue: json.RawMessage(`200`), NewValue: json.RawMessage(`502`),
		FirstSeenSeq: 2, ConfirmedAtSeq: 3,
	}
	longKey := "https://example.com/" + strings.Repeat("p", 300)
	raw := buildAnnotationParams("find_abc", longKey, change, &prober.ProbeResult{
		Method: "GET", FinalURL: "https://example.com/" + strings.Repeat("p", 300), StatusCode: 502,
		BodyBytes: 1234, DecisionID: "dec_9",
	}, webSnapshot{BodySHA256: "sha256:deadbeef"})
	var params annotationParams
	if err := json.Unmarshal(raw, &params); err != nil {
		t.Fatalf("params invalid JSON: %v", err)
	}
	wantAsset := annotationAssetID(longKey)
	if params.AssetID != wantAsset || params.FindingID != "find_abc" {
		t.Fatalf("unexpected ids: %+v", params)
	}
	if len(params.Claims) != 1 || len(params.Claims[0].Evidence) != 2 {
		t.Fatalf("unexpected claims: %+v", params.Claims)
	}
	if len(params.Evidence) != 2 {
		t.Fatalf("unexpected evidence: %+v", params.Evidence)
	}
	sources := map[string]bool{}
	for _, ev := range params.Evidence {
		sources[ev.Source] = true
		if ev.AssetID != wantAsset {
			t.Fatalf("evidence asset id = %q", ev.AssetID)
		}
		if len(ev.Summary) == 0 || len(ev.Summary) > maxSnapshotValueBytes {
			t.Fatalf("evidence summary length %d", len(ev.Summary))
		}
	}
	if !sources["snapshot_diff"] || !sources["http_probe"] {
		t.Fatalf("evidence sources = %v", sources)
	}
	if len(params.Claims[0].Text) == 0 || len(params.Claims[0].Text) > maxSnapshotValueBytes {
		t.Fatalf("claim text length %d", len(params.Claims[0].Text))
	}
	for _, ref := range params.Claims[0].Evidence {
		found := false
		for _, ev := range params.Evidence {
			if ev.ID == ref {
				found = true
			}
		}
		if !found {
			t.Fatalf("claim references unknown evidence %q", ref)
		}
	}
	// A short key is passed through unchanged.
	raw = buildAnnotationParams("find_short", "https://example.com/", change, &prober.ProbeResult{Method: "GET", FinalURL: "https://example.com/", StatusCode: 200}, webSnapshot{})
	var shortParams annotationParams
	if err := json.Unmarshal(raw, &shortParams); err != nil {
		t.Fatalf("params invalid JSON: %v", err)
	}
	if shortParams.AssetID != "https://example.com/" {
		t.Fatalf("short asset id = %q", shortParams.AssetID)
	}
}

func TestValidateAnnotatorCard(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		finding string
		want    string
		wantErr bool
	}{
		{"valid with matching finding", `{"card_version":1,"asset_id":"a","finding_id":"find_1","routing":"analyst_review","auto_confirmed":false,"score":0.6125}`, "find_1", "analyst_review", false},
		{"valid empty finding id", `{"routing":"suppressed","auto_confirmed":false}`, "find_1", "suppressed", false},
		{"auto confirmed true", `{"routing":"analyst_review","auto_confirmed":true}`, "find_1", "", true},
		{"auto confirmed missing", `{"routing":"analyst_review"}`, "find_1", "", true},
		{"finding mismatch", `{"finding_id":"find_other","routing":"analyst_review","auto_confirmed":false}`, "find_1", "", true},
		{"missing routing", `{"finding_id":"find_1","auto_confirmed":false}`, "find_1", "", true},
		{"not object", `[1,2,3]`, "find_1", "", true},
		{"not json", `not-json`, "find_1", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			route, err := validateAnnotatorCard(json.RawMessage(tc.raw), tc.finding)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got route %q", route)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if route != tc.want {
				t.Fatalf("route = %q, want %q", route, tc.want)
			}
		})
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestClassifyProbeError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, "probe_failed"},
		{"deadline", fmt.Errorf("probe: %w", context.DeadlineExceeded), "probe_timeout"},
		{"net timeout", fmt.Errorf("dial: %w", timeoutErr{}), "probe_timeout"},
		{"audit", fmt.Errorf("gate: %w", scopegate.ErrAuditFailed), "audit_failed"},
		{"expired", fmt.Errorf("gate: %w", scopegate.ErrManifestExpired), "manifest_expired"},
		{"not yet", scopegate.ErrManifestNotYet, "manifest_not_yet"},
		{"rate limit", fmt.Errorf("%w: bucket=host retry_after=1s", scopegate.ErrRateLimited), "rate_limited"},
		{"resolve", fmt.Errorf("dns: %w", scopegate.ErrResolveFailed), "resolve_failed"},
		{"host denied", scopegate.ErrHostDenied, "scope_denied"},
		{"ip denied", fmt.Errorf("a: %w", scopegate.ErrIPDenied), "scope_denied"},
		{"cname", scopegate.ErrCNAMEOutOfScope, "scope_denied"},
		{"scheme", scopegate.ErrSchemeDenied, "scope_denied"},
		{"port", scopegate.ErrPortDenied, "scope_denied"},
		{"no ips", scopegate.ErrNoIPs, "scope_denied"},
		{"grant invalid", scopegate.ErrGrantInvalid, "scope_denied"},
		{"grant expired", scopegate.ErrGrantExpired, "scope_denied"},
		{"breaker", fmt.Errorf("%w: state=open retry_after=30m", prober.ErrCircuitOpen), "circuit_open"},
		{"redirects", prober.ErrTooManyRedirects, "probe_rejected"},
		{"downgrade", prober.ErrSchemeDowngrade, "probe_rejected"},
		{"invalid redirect", prober.ErrInvalidRedirect, "probe_rejected"},
		{"invalid request", prober.ErrInvalidRequest, "probe_rejected"},
		{"method", prober.ErrMethodNotAllowed, "probe_rejected"},
		{"other", errors.New("connection reset"), "probe_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyProbeError(tc.err); got != tc.want {
				t.Fatalf("classifyProbeError = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRateLimitRetryDelay(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		attempt int
		want    time.Duration
	}{
		{"parsed retry after", fmt.Errorf("%w: bucket=host retry_after=2s", scopegate.ErrRateLimited), 1, 2*time.Second + 25*time.Millisecond},
		{"retry after with trailing paren", errors.New("limited (retry_after=750ms)"), 1, 750*time.Millisecond + 25*time.Millisecond},
		{"retry after capped", errors.New("retry_after=1h"), 1, 10*time.Second + 25*time.Millisecond},
		{"retry after floor", errors.New("retry_after=1ms"), 1, 75 * time.Millisecond},
		{"invalid duration falls back", errors.New("retry_after=soon"), 2, time.Second},
		{"no marker attempt 1", errors.New("rate limited"), 1, 500 * time.Millisecond},
		{"no marker attempt 3", errors.New("rate limited"), 3, 1500 * time.Millisecond},
		{"no marker capped", errors.New("rate limited"), 40, 5 * time.Second},
		{"nil error", nil, 2, time.Second},
		{"attempt zero treated as one", errors.New("rate limited"), 0, 500 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rateLimitRetryDelay(tc.err, tc.attempt); got != tc.want {
				t.Fatalf("rateLimitRetryDelay = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTruncationHelpers(t *testing.T) {
	if got := truncateText("short", 100); got != "short" {
		t.Fatalf("short truncated: %q", got)
	}
	long := strings.Repeat("é", 50) // 100 bytes
	got := truncateText(long, 20)
	if len(got) > 20 || !strings.HasSuffix(got, "…") {
		t.Fatalf("truncateText = %q (%d bytes)", got, len(got))
	}
	if !json.Valid([]byte(fmt.Sprintf("%q", got))) {
		t.Fatalf("truncated text is not valid utf8 string")
	}
	if got := truncateText("abc", 0); got != "abc" {
		t.Fatalf("non-positive max should pass through: %q", got)
	}

	if got := truncateUTF8("hello", 10); got != "hello" {
		t.Fatalf("truncateUTF8 short = %q", got)
	}
	for _, s := range []string{strings.Repeat("a", 100), strings.Repeat("é", 100), strings.Repeat("😀", 50)} {
		for _, max := range []int{0, 1, 2, 3, 4, 5, 10, 31, 64} {
			got := truncateUTF8(s, max)
			if max <= 0 {
				if got != s {
					t.Fatalf("max=%d changed string", max)
				}
				continue
			}
			if len(got) > max {
				t.Fatalf("truncateUTF8(len=%d,max=%d) returned %d bytes", len(s), max, len(got))
			}
			if !utf8.ValidString(got) {
				t.Fatalf("truncateUTF8 produced invalid UTF-8: %q", got)
			}
		}
	}
}

// Regression test for the headline capability behind storing the body and
// feeding it into structured diffing: a single field changing inside a JSON
// API response (a role flipping from "user" to "admin" - the canonical
// broken-access-control / IDOR signal) must surface as its own confirmed,
// high-severity change at a body_json leaf path, not merely as "the body
// hash changed". Before body inlining existed, only body_sha256 was part of
// the diffed snapshot, so this kind of change was indistinguishable from any
// other cosmetic body edit and never separately reportable.
func TestBuildWebSnapshotInlinesJSONBodyForFieldLevelDiff(t *testing.T) {
	mkResult := func(body []byte) *prober.ProbeResult {
		h := http.Header{}
		h.Set("Content-Type", "application/json")
		return &prober.ProbeResult{
			URL: "https://example.com/api/profile", FinalURL: "https://example.com/api/profile",
			Method: "GET", StatusCode: 200, Headers: h,
			Body: body, BodyBytes: int64(len(body)),
		}
	}

	before := []byte(`{"user":{"id":42,"role":"user","name":"mo"}}`)
	after := []byte(`{"user":{"id":42,"role":"admin","name":"mo"}}`)

	raw1, ws1, err := buildWebSnapshot(mkResult(before))
	if err != nil {
		t.Fatalf("buildWebSnapshot(before): %v", err)
	}
	if ws1.BodyEncoding != "json" {
		t.Fatalf("BodyEncoding = %q, want json", ws1.BodyEncoding)
	}
	if ws1.BodyJSON == nil {
		t.Fatal("BodyJSON not populated for a small JSON body")
	}

	raw2, _, err := buildWebSnapshot(mkResult(after))
	if err != nil {
		t.Fatalf("buildWebSnapshot(after): %v", err)
	}

	eng, err := diff.NewEngine(diff.Options{Confirmations: 1})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if _, err := eng.Observe("asset_1", raw1); err != nil {
		t.Fatalf("Observe(baseline): %v", err)
	}
	res, err := eng.Observe("asset_1", raw2)
	if err != nil {
		t.Fatalf("Observe(changed): %v", err)
	}

	const wantPath = "/body_json/user/role"
	var found *diff.Change
	for i := range res.Changes {
		if res.Changes[i].Path == wantPath {
			found = &res.Changes[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a confirmed change at %s, got changes=%+v", wantPath, res.Changes)
	}
	if string(found.OldValue) != `"user"` || string(found.NewValue) != `"admin"` {
		t.Fatalf("role change old=%s new=%s, want \"user\"->\"admin\"", found.OldValue, found.NewValue)
	}
	if got := findingSeverity(found.Path); got != "high" {
		t.Fatalf("severity for %s = %q, want high (role/privilege change)", found.Path, got)
	}
	// id and name did not change and must not appear as separate changes.
	for _, c := range res.Changes {
		if c.Path == "/body_json/user/id" || c.Path == "/body_json/user/name" {
			t.Fatalf("unchanged field %s reported as a change", c.Path)
		}
	}
}

// Regression test: a body over the inline cap must fall back to hash-only
// behavior (no BodyJSON/BodyText), so a large or adversarial response cannot
// bloat the stored snapshot or the diff engine's per-asset state.
func TestBuildWebSnapshotSkipsInliningOversizedBody(t *testing.T) {
	big := bytes.Repeat([]byte(`{"pad":"x"},`), maxSnapshotBodyInlineBytes) // well over the cap
	body := append([]byte(`[`), append(big, []byte(`{"pad":"end"}]`)...)...)
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	_, ws, err := buildWebSnapshot(&prober.ProbeResult{
		URL: "https://example.com/big", FinalURL: "https://example.com/big",
		Method: "GET", StatusCode: 200, Headers: h, Body: body, BodyBytes: int64(len(body)),
	})
	if err != nil {
		t.Fatalf("buildWebSnapshot: %v", err)
	}
	if ws.BodyEncoding != "" || ws.BodyJSON != nil || ws.BodyText != "" {
		t.Fatalf("oversized body was inlined: encoding=%q json_len=%d text_len=%d", ws.BodyEncoding, len(ws.BodyJSON), len(ws.BodyText))
	}
	if ws.BodySHA256 == "" {
		t.Fatal("hash must still be present when the body is too large to inline")
	}
}

// Regression test: a truncated body (the prober hit its response-size limit
// mid-read) must never be inlined, since a differently-truncated body on a
// later probe would otherwise manufacture a spurious structural diff.
func TestBuildWebSnapshotSkipsInliningTruncatedBody(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	_, ws, err := buildWebSnapshot(&prober.ProbeResult{
		URL: "https://example.com/t", FinalURL: "https://example.com/t",
		Method: "GET", StatusCode: 200, Headers: h,
		Body: []byte(`{"partial":`), BodyBytes: 11, BodyTruncated: true,
	})
	if err != nil {
		t.Fatalf("buildWebSnapshot: %v", err)
	}
	if ws.BodyEncoding != "" || ws.BodyJSON != nil || ws.BodyText != "" {
		t.Fatal("truncated body was inlined")
	}
}
