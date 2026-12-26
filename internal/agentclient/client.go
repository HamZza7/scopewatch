// Package agentclient is a small newline-delimited JSON client for the
// AF_UNIX Python services (ast-analyzer and llm-annotator). The Go core only
// ever speaks to these services over filesystem Unix sockets.
package agentclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// MaxLineBytes matches the services' request line limit (8 MiB).
	MaxLineBytes   = 8 * 1024 * 1024
	defaultTimeout = 15 * time.Second
)

var (
	ErrResponseTooLarge = errors.New("agentclient: response exceeds line limit")
	ErrRequestTooLarge  = errors.New("agentclient: request exceeds line limit")
	ErrProtocol         = errors.New("agentclient: protocol error")
)

// RemoteError is a structured error returned by a Python service.
type RemoteError struct {
	Code    string
	Message string
	Details map[string]any
}

func (e *RemoteError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Code == "" {
		return e.Message
	}
	return e.Code + ": " + e.Message
}

// Payload renders the upstream error object for HTTP responses, preserving
// extra fields such as line/col on syntax_error.
func (e *RemoteError) Payload() map[string]any {
	out := map[string]any{}
	for k, v := range e.Details {
		out[k] = v
	}
	if e.Code != "" {
		out["code"] = e.Code
	}
	if e.Message != "" {
		out["message"] = e.Message
	}
	return out
}

// Client talks to one AF_UNIX NDJSON service. It is safe for concurrent use;
// each call opens its own connection.
type Client struct {
	socketPath string
	timeout    time.Duration
	maxLine    int
	nextID     atomic.Uint64
}

// New validates the socket path and builds a client. A non-positive timeout
// selects 15s.
func New(socketPath string, timeout time.Duration) (*Client, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, errors.New("agentclient: socket path is required")
	}
	if len(socketPath) > 1024 {
		return nil, errors.New("agentclient: socket path too long")
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Client{socketPath: socketPath, timeout: timeout, maxLine: MaxLineBytes}, nil
}

func (c *Client) lineLimit() int {
	if c == nil || c.maxLine <= 0 {
		return MaxLineBytes
	}
	return c.maxLine
}

// Socket returns the configured socket path.
func (c *Client) Socket() string {
	if c == nil {
		return ""
	}
	return c.socketPath
}

// Available reports whether the socket currently exists and is connectable.
func (c *Client) Available() bool {
	if c == nil {
		return false
	}
	info, err := os.Stat(c.socketPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return false
	}
	conn, err := net.DialTimeout("unix", c.socketPath, 500*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

type request struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type response struct {
	ID     json.RawMessage `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// Call invokes method with params (encoded as JSON) and decodes result into
// out when out is non-nil. Remote failures are returned as *RemoteError.
func (c *Client) Call(ctx context.Context, method string, params any, out any) error {
	if c == nil {
		return errors.New("agentclient: nil client")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(method) == "" {
		return errors.New("agentclient: empty method")
	}
	var rawParams json.RawMessage
	switch p := params.(type) {
	case nil:
	case json.RawMessage:
		rawParams = p
	case []byte:
		rawParams = p
	default:
		enc, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("agentclient: encode params: %w", err)
		}
		rawParams = enc
	}
	id := c.nextID.Add(1)
	reqBytes, err := json.Marshal(request{ID: id, Method: method, Params: rawParams})
	if err != nil {
		return fmt.Errorf("agentclient: encode request: %w", err)
	}
	if len(reqBytes)+1 > c.lineLimit() {
		return fmt.Errorf("%w: request exceeds %d bytes", ErrRequestTooLarge, c.lineLimit())
	}
	reqBytes = append(reqBytes, '\n')

	deadline := time.Now().Add(c.timeout)
	ctxDeadlineApplied := false
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
		ctxDeadlineApplied = true
	}
	dialer := net.Dialer{Timeout: c.timeout}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return fmt.Errorf("agentclient: dial %s: %w", c.socketPath, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("agentclient: set deadline: %w", err)
	}
	if _, err := conn.Write(reqBytes); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("agentclient: %w", ctx.Err())
		}
		// The socket deadline may fire a moment before the context timer
		// observes the same instant. When the context supplied the earlier
		// deadline, report a context timeout deterministically.
		if ctxDeadlineApplied && isNetTimeout(err) {
			return fmt.Errorf("agentclient: %w", context.DeadlineExceeded)
		}
		return fmt.Errorf("agentclient: write request: %w", err)
	}

	// LimitReader bounds allocations if a misbehaving peer never sends a
	// newline. One extra byte beyond the newline limit is enough to detect an
	// oversized line.
	limit := c.lineLimit()
	limited := io.LimitReader(conn, int64(limit)+2)
	reader := bufio.NewReaderSize(limited, 64*1024)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		if len(line) > limit {
			return ErrResponseTooLarge
		}
		if ctx.Err() != nil {
			return fmt.Errorf("agentclient: %w", ctx.Err())
		}
		if isNetTimeout(err) {
			if ctxDeadlineApplied {
				return fmt.Errorf("agentclient: %w", context.DeadlineExceeded)
			}
			return fmt.Errorf("agentclient: response timeout after %s: %w", c.timeout, err)
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return fmt.Errorf("%w: response missing newline", ErrProtocol)
		}
		return fmt.Errorf("agentclient: read response: %w", err)
	}
	if len(line) > limit+1 {
		return ErrResponseTooLarge
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(bytes.TrimSpace(line)) == 0 {
		return fmt.Errorf("%w: empty response line", ErrProtocol)
	}
	var resp response
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("%w: decode response: %v", ErrProtocol, err)
	}
	wantID := fmt.Sprintf("%d", id)
	if gotID := strings.TrimSpace(string(resp.ID)); gotID != wantID {
		return fmt.Errorf("%w: response id %q, want %s", ErrProtocol, gotID, wantID)
	}
	if !resp.OK {
		if len(resp.Error) == 0 || string(resp.Error) == "null" {
			return fmt.Errorf("%w: error response without error object", ErrProtocol)
		}
		var fields map[string]any
		if err := json.Unmarshal(resp.Error, &fields); err != nil {
			return fmt.Errorf("%w: decode error object: %v", ErrProtocol, err)
		}
		remote := &RemoteError{Details: map[string]any{}}
		for k, v := range fields {
			switch k {
			case "code":
				if s, ok := v.(string); ok {
					remote.Code = s
				}
			case "message":
				if s, ok := v.(string); ok {
					remote.Message = s
				}
			default:
				remote.Details[k] = v
			}
		}
		if remote.Code == "" {
			remote.Code = "remote_error"
		}
		return remote
	}
	if out == nil || len(resp.Result) == 0 || string(resp.Result) == "null" {
		return nil
	}
	if err := json.Unmarshal(resp.Result, out); err != nil {
		return fmt.Errorf("%w: decode result: %v", ErrProtocol, err)
	}
	return nil
}

// Health checks the service's health method.
func (c *Client) Health(ctx context.Context) error {
	var out struct {
		Status  string `json:"status"`
		Service string `json:"service"`
		Version string `json:"version"`
	}
	if err := c.Call(ctx, "health", nil, &out); err != nil {
		return err
	}
	if out.Status != "ok" {
		return fmt.Errorf("agentclient: unhealthy service status %q", out.Status)
	}
	return nil
}

// Analyze runs source through the AST analyzer. language selects "python"
// (default) or "javascript" (aliases "js"/"jsx"); an empty language lets
// the service infer it from filename's extension, defaulting to python.
func (c *Client) Analyze(ctx context.Context, source, filename, language string) (json.RawMessage, error) {
	params := map[string]any{"source": source}
	if filename != "" {
		params["filename"] = filename
	}
	if language != "" {
		params["language"] = language
	}
	var out json.RawMessage
	if err := c.Call(ctx, "analyze", params, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Annotate runs annotation params (a JSON object) through the LLM annotator.
func (c *Client) Annotate(ctx context.Context, params json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, errors.New("agentclient: annotate params are required")
	}
	var out json.RawMessage
	if err := c.Call(ctx, "annotate", params, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// isNetTimeout reports whether err is a network timeout (a socket deadline
// firing), as opposed to another I/O error.
func isNetTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
