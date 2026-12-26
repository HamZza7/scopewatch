package scopegate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewPinnedTransportValidationAndDefaults(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res})
	grant, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"})
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}

	if _, err := NewPinnedTransport(nil, PinnedTransportOptions{}); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("nil grant error = %v, want ErrGrantInvalid", err)
	}
	forged := &ConnectGrant{CanonicalHost: "example.com", Port: 443, PinnedIPs: []string{"203.0.113.10"}}
	if _, err := NewPinnedTransport(forged, PinnedTransportOptions{}); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("forged grant error = %v, want ErrGrantInvalid", err)
	}
	// A caller-supplied ServerName that disagrees with the grant must be
	// rejected rather than silently overridden.
	if _, err := NewPinnedTransport(grant, PinnedTransportOptions{
		BaseTLSConfig: &tls.Config{ServerName: "evil.example.net"},
	}); err == nil || !strings.Contains(err.Error(), "ServerName") {
		t.Fatalf("mismatched ServerName error = %v", err)
	}

	// Defaults: never trust proxy env, no keep-alives, no decompression, TLS >= 1.2,
	// SNI pinned to the canonical grant host.
	tr, err := NewPinnedTransport(grant, PinnedTransportOptions{})
	if err != nil {
		t.Fatalf("NewPinnedTransport: %v", err)
	}
	if tr.Proxy != nil {
		t.Error("transport must not consult proxy environment")
	}
	if !tr.DisableKeepAlives {
		t.Error("transport must disable keep-alives (one fresh dial per grant)")
	}
	if !tr.DisableCompression {
		t.Error("transport must disable transparent decompression")
	}
	if tr.TLSClientConfig == nil {
		t.Fatal("nil TLSClientConfig")
	}
	if tr.TLSClientConfig.ServerName != "example.com" {
		t.Errorf("TLS ServerName = %q, want example.com", tr.TLSClientConfig.ServerName)
	}
	if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Errorf("TLS MinVersion = %x, want >= TLS 1.2", tr.TLSClientConfig.MinVersion)
	}

	// BaseTLSConfig is cloned: original untouched, our copy gets defaults.
	base := &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS10, ServerName: "example.com"}
	tr2, err := NewPinnedTransport(grant, PinnedTransportOptions{BaseTLSConfig: base})
	if err != nil {
		t.Fatalf("NewPinnedTransport with base config: %v", err)
	}
	if tr2.TLSClientConfig == base {
		t.Error("TLS config must be cloned, not mutated in place")
	}
	if tr2.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr2.TLSClientConfig.RootCAs != base.RootCAs {
		t.Errorf("cloned TLS config not upgraded/preserved: min=%x roots_same=%v", tr2.TLSClientConfig.MinVersion, tr2.TLSClientConfig.RootCAs == base.RootCAs)
	}
	if base.MinVersion != tls.VersionTLS10 {
		t.Errorf("caller BaseTLSConfig was mutated: MinVersion=%x", base.MinVersion)
	}
	// Matching ServerName in BaseTLSConfig is accepted.
	if _, err := NewPinnedTransport(grant, PinnedTransportOptions{BaseTLSConfig: &tls.Config{ServerName: "example.com"}}); err != nil {
		t.Fatalf("matching ServerName rejected: %v", err)
	}
}

type forwardingDialer struct {
	mu       sync.Mutex
	target   string
	addrs    []string
	networks []string
}

func (d *forwardingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, address)
	d.networks = append(d.networks, network)
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.target)
}

func TestPinnedTransportDialsPinnedIPOnlyAndExpires(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, grantTTL: 30 * time.Second})
	grant, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "Example.COM.", Port: 80, Scheme: "http"})
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}

	// Environment proxies must be ignored by the transport (Proxy == nil).
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	var hostMu sync.Mutex
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostMu.Lock()
		gotHost = r.Host
		hostMu.Unlock()
		_, _ = io.WriteString(w, "pinned-ok")
	}))
	defer srv.Close()

	fd := &forwardingDialer{target: srv.Listener.Addr().String()}
	pd, err := NewPinnedDialer(grant, fd)
	if err != nil {
		t.Fatal(err)
	}
	pd.WithClock(func() time.Time { return clock })
	// Non-TCP networks are rejected by the pinned dialer.
	if _, err := pd.DialContext(context.Background(), "udp", "example.com:80"); err == nil || !strings.Contains(err.Error(), "rejects network") {
		t.Fatalf("udp dial error = %v", err)
	}
	// An IPv4-only pin matches nothing for tcp6.
	if _, err := pd.DialContext(context.Background(), "tcp6", "example.com:80"); err == nil {
		t.Fatal("tcp6 dial with only IPv4 pinned IP should fail")
	}

	tr, err := NewPinnedTransport(grant, PinnedTransportOptions{
		Dialer: fd,
		Now:    func() time.Time { return clock },
	})
	if err != nil {
		t.Fatalf("NewPinnedTransport: %v", err)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	resp, err := client.Get("http://example.com/hello")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "pinned-ok" {
		t.Fatalf("body = %q", body)
	}
	hostMu.Lock()
	host := gotHost
	hostMu.Unlock()
	if host != "example.com" {
		t.Fatalf("Host header = %q, want example.com", host)
	}
	fd.mu.Lock()
	addrs := append([]string(nil), fd.addrs...)
	networks := append([]string(nil), fd.networks...)
	fd.mu.Unlock()
	if len(addrs) != 1 || addrs[0] != "203.0.113.10:80" {
		t.Fatalf("dialed addresses = %v, want [203.0.113.10:80]", addrs)
	}
	if networks[0] != "tcp" {
		t.Fatalf("dialed network = %q, want tcp", networks[0])
	}
	if res.calls != 1 {
		t.Fatalf("resolver calls = %d, want 1 (transport must never resolve)", res.calls)
	}

	// A different hostname cannot reuse the grant even though it would hit the
	// same underlying fake dialer.
	if _, err := client.Get("http://other.example.com/hello"); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("host mismatch error = %v, want ErrGrantInvalid", err)
	}

	// After the grant expires the pinned dialer refuses before touching the
	// underlying dialer.
	clock = clock.Add(31 * time.Second)
	if _, err := client.Get("http://example.com/hello"); !errors.Is(err, ErrGrantExpired) {
		t.Fatalf("expired grant error = %v, want ErrGrantExpired", err)
	}
	fd.mu.Lock()
	n := len(fd.addrs)
	fd.mu.Unlock()
	if n != 1 {
		t.Fatalf("underlying dialer called %d times after rejected requests, want 1", n)
	}
}
