package agentclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeServer struct {
	ln      net.Listener
	handler func(req map[string]any) string
}

func newFakeServer(t *testing.T, handler func(req map[string]any) string) *fakeServer {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "svc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	fs := &fakeServer{ln: ln, handler: handler}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err != nil {
					return
				}
				var req map[string]any
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				_, _ = c.Write([]byte(fs.handler(req) + "\n"))
			}(conn)
		}
	}()
	return fs
}

func (f *fakeServer) socket() string { return f.ln.Addr().String() }

func jsonID(t *testing.T, id any) string {
	t.Helper()
	b, err := json.Marshal(id)
	if err != nil {
		t.Fatalf("marshal id: %v", err)
	}
	return string(b)
}

func TestCallHealthAnalyzeAndRemoteError(t *testing.T) {
	var last map[string]any
	srv := newFakeServer(t, func(req map[string]any) string {
		last = req
		switch req["method"] {
		case "health":
			return `{"id":` + jsonID(t, req["id"]) + `,"ok":true,"result":{"status":"ok","service":"ast-analyzer","version":"1.0.0"}}`
		case "analyze":
			params := req["params"].(map[string]any)
			if params["filename"] == "syntax.py" {
				return `{"id":` + jsonID(t, req["id"]) + `,"ok":false,"error":{"code":"syntax_error","message":"bad syntax","line":3,"col":4}}`
			}
			return `{"id":` + jsonID(t, req["id"]) + `,"ok":true,"result":{"entity_count":1,"source":"` + params["source"].(string) + `"}}`
		default:
			return `{"id":` + jsonID(t, req["id"]) + `,"ok":false,"error":{"code":"method_not_found","message":"nope"}}`
		}
	})
	c, err := New(srv.socket(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Health(ctx); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !c.Available() {
		t.Fatal("Available() = false for live socket")
	}
	if last["method"] != "health" {
		t.Fatalf("last method = %v", last["method"])
	}
	if _, hasParams := last["params"]; hasParams {
		t.Fatalf("health request should omit params: %v", last)
	}

	result, err := c.Analyze(ctx, "x = 1", "a.py", "")
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(result, &parsed); err != nil {
		t.Fatalf("result not JSON: %v", err)
	}
	if parsed["source"] != "x = 1" || parsed["entity_count"] != float64(1) {
		t.Fatalf("result = %v", parsed)
	}
	if lastParams, _ := last["params"].(map[string]any); lastParams != nil {
		if _, hasLanguage := lastParams["language"]; hasLanguage {
			t.Fatalf("empty language must be omitted from params, got %v", lastParams)
		}
	}

	if _, err := c.Analyze(ctx, "const x = 1", "a.js", "javascript"); err != nil {
		t.Fatalf("Analyze with language: %v", err)
	}
	if lastParams, _ := last["params"].(map[string]any); lastParams["language"] != "javascript" {
		t.Fatalf("expected language=javascript in sent params, got %v", lastParams)
	}

	_, err = c.Analyze(ctx, "def broken(:", "syntax.py", "")
	var remote *RemoteError
	if !errors.As(err, &remote) {
		t.Fatalf("error = %v, want *RemoteError", err)
	}
	if remote.Code != "syntax_error" || remote.Message != "bad syntax" {
		t.Fatalf("remote = %+v", remote)
	}
	payload := remote.Payload()
	if payload["code"] != "syntax_error" || payload["line"] != float64(3) || payload["col"] != float64(4) {
		t.Fatalf("payload = %v", payload)
	}
}

func TestCallAnnotateSuccess(t *testing.T) {
	srv := newFakeServer(t, func(req map[string]any) string {
		if req["method"] == "annotate" {
			return `{"id":` + jsonID(t, req["id"]) + `,"ok":true,"result":{"score":0.6125,"routing":"analyst_review","auto_confirmed":false}}`
		}
		return `{"id":` + jsonID(t, req["id"]) + `,"ok":false,"error":{"code":"method_not_found","message":"bad"}}`
	})
	c, _ := New(srv.socket(), 2*time.Second)
	raw, err := c.Annotate(context.Background(), json.RawMessage(`{"asset_id":"a1"}`))
	if err != nil {
		t.Fatalf("Annotate: %v", err)
	}
	var card map[string]any
	if err := json.Unmarshal(raw, &card); err != nil {
		t.Fatalf("decode card: %v", err)
	}
	if card["routing"] != "analyst_review" || card["auto_confirmed"] != false {
		t.Fatalf("card = %v", card)
	}
	if _, err := c.Annotate(context.Background(), nil); err == nil {
		t.Fatal("expected error for empty annotate params")
	}
}

func TestProtocolFailures(t *testing.T) {
	cases := []struct {
		name    string
		handler func(req map[string]any) string
		wantSub string
	}{
		{
			"id mismatch",
			func(map[string]any) string { return `{"id":999,"ok":true,"result":{}}` },
			"response id",
		},
		{
			"invalid json",
			func(map[string]any) string { return `{not-json}` },
			"decode response",
		},
		{
			"missing error",
			func(req map[string]any) string { return `{"id":` + jsonID(t, req["id"]) + `,"ok":false}` },
			"without error object",
		},
		{
			"non-object response",
			func(map[string]any) string { return `[]` },
			"decode response",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newFakeServer(t, tc.handler)
			c, _ := New(srv.socket(), 2*time.Second)
			err := c.Health(context.Background())
			if err == nil {
				t.Fatal("expected protocol error")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantSub)
			}
		})
	}
}

func TestMissingNewlineOversizedAndTimeout(t *testing.T) {
	dir := t.TempDir()

	// Server that writes a complete JSON object but no newline, then closes.
	sock := filepath.Join(dir, "raw.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadBytes('\n')
		_, _ = conn.Write([]byte(`{"id":1,"ok":true,"result":{"status":"ok"}}`))
	}()
	c, _ := New(sock, 2*time.Second)
	err = c.Health(context.Background())
	if err == nil || !strings.Contains(err.Error(), "missing newline") {
		t.Fatalf("missing newline error = %v", err)
	}

	// Oversized response line.
	sock2 := filepath.Join(dir, "big.sock")
	ln2, err := net.Listen("unix", sock2)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		conn, err := ln2.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadBytes('\n')
		_, _ = conn.Write([]byte(strings.Repeat("x", 4096) + "\n"))
	}()
	c2, _ := New(sock2, 2*time.Second)
	c2.maxLine = 256
	if err := c2.Health(context.Background()); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("oversized error = %v, want ErrResponseTooLarge", err)
	}

	// Slow server that never replies: client deadline fires, and context
	// cancellation unblocks promptly.
	sock3 := filepath.Join(dir, "slow.sock")
	ln3, err := net.Listen("unix", sock3)
	if err != nil {
		t.Fatal(err)
	}
	defer ln3.Close()
	release := make(chan struct{})
	defer close(release)
	go func() {
		for {
			conn, err := ln3.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = bufio.NewReader(c).ReadBytes('\n')
				<-release
			}(conn)
		}
	}()
	slow, _ := New(sock3, 100*time.Millisecond)
	start := time.Now()
	err = slow.Health(context.Background())
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("timeout error = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout took too long: %s", time.Since(start))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := slow.Health(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("context timeout error = %v, want DeadlineExceeded", err)
	}
}

func TestValidationAndMissingSocket(t *testing.T) {
	if _, err := New("", time.Second); err == nil {
		t.Fatal("expected error for empty socket path")
	}
	if _, err := New(strings.Repeat("x", 2000), time.Second); err == nil {
		t.Fatal("expected error for overlong socket path")
	}
	c, _ := New(filepath.Join(t.TempDir(), "missing.sock"), time.Second)
	if c.Available() {
		t.Fatal("Available() = true for missing socket")
	}
	if err := c.Health(context.Background()); err == nil {
		t.Fatal("expected dial error for missing socket")
	}
	var nilClient *Client
	if err := nilClient.Health(context.Background()); err == nil {
		t.Fatal("nil client should fail")
	}
}
