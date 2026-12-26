package prober

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamzza7/scopewatch/internal/scopegate"
)

var testEpoch = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

const testManifestID = "mf_prober_test"

// --- test clock -----------------------------------------------------------------

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// --- deterministic resolver -------------------------------------------------------

type stubResolver struct {
	mu    sync.Mutex
	ips   map[string][]net.IP
	calls []string
}

func (r *stubResolver) Resolve(_ context.Context, host string) (scopegate.Resolution, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, host)
	ips, ok := r.ips[host]
	if !ok {
		return scopegate.Resolution{Host: host}, fmt.Errorf("stub resolver: no records for %s", host)
	}
	out := make([]net.IP, len(ips))
	copy(out, ips)
	return scopegate.Resolution{Host: host, IPs: out}, nil
}

func (r *stubResolver) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// --- recording dialer that rewrites pinned target to a local test server --------

type rewriteDialer struct {
	mu     sync.Mutex
	target string
	onDial func()
	addrs  []string
}

func (d *rewriteDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, address)
	d.mu.Unlock()
	if d.onDial != nil {
		d.onDial()
	}
	if d.target == "" {
		return nil, errors.New("rewriteDialer: no test target configured")
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.target)
}

func (d *rewriteDialer) Addrs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

// --- custom CA TLS test server ------------------------------------------------------

type sniRecorder struct {
	mu    sync.Mutex
	names []string
}

func (s *sniRecorder) add(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.names = append(s.names, name)
}

func (s *sniRecorder) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

// startTestTLSServer runs an httptest TLS server whose leaf certificate is
// signed by a fresh test CA and covers dnsNames. The returned *tls.Config has
// only RootCAs set: PinnedTransport must supply ServerName from the grant.
func startTestTLSServer(t *testing.T, dnsNames []string, h http.Handler) (*httptest.Server, *tls.Config, *sniRecorder) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "scopewatch test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	seen := &sniRecorder{}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
		}},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			seen.add(chi.ServerName)
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return srv, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, seen
}

// --- harness ------------------------------------------------------------------------

type harnessOpts struct {
	start          time.Time
	target         string
	ips            map[string][]net.IP
	cfg            Config
	sustain        time.Duration
	cooldowns      []time.Duration
	onDial         func()
	mutateManifest func(*scopegate.Manifest)
	audit          scopegate.DecisionSink
}

type harness struct {
	prober   *Prober
	gate     *scopegate.Gate
	breaker  *CircuitBreaker
	dialer   *rewriteDialer
	clock    *testClock
	resolver *stubResolver
}

func defaultTestIPs() map[string][]net.IP {
	return map[string][]net.IP{
		"example.com":     {net.ParseIP("203.0.113.10")},
		"cdn.example.org": {net.ParseIP("203.0.113.11")},
		"sub.example.org": {net.ParseIP("203.0.113.12")},
	}
}

func newHarness(t *testing.T, o harnessOpts) *harness {
	t.Helper()
	start := o.start
	if start.IsZero() {
		start = testEpoch
	}
	clock := &testClock{t: start}
	ips := o.ips
	if ips == nil {
		ips = defaultTestIPs()
	}
	resolver := &stubResolver{ips: ips}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := scopegate.Manifest{
		SchemaVersion: scopegate.SchemaVersion,
		ManifestID:    testManifestID,
		TenantID:      "tenant_test",
		IssuedAt:      start.Add(-time.Minute),
		NotBefore:     start.Add(-time.Minute),
		ExpiresAt:     start.Add(30 * 24 * time.Hour),
		Sequence:      1,
		Scope: scopegate.Scope{
			Domains: []string{"example.com", "*.example.org"},
			CIDRs:   []string{"203.0.113.0/24"},
			Ports:   []int{80, 443},
			Schemes: []string{"http", "https"},
		},
		Limits: scopegate.Limits{
			MaxRPSPerHost:             10,
			MaxTotalRPS:               100,
			MaxConcurrentPerHost:      2,
			MaxConcurrentTotal:        10,
			MaxSessionDurationSeconds: 3600,
		},
	}
	if o.mutateManifest != nil {
		o.mutateManifest(&m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := scopegate.SignEnvelope(raw, "key-1", priv)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := scopegate.VerifyEnvelope(signed, scopegate.StaticKeyResolver{"key-1": pub}, start)
	if err != nil {
		t.Fatalf("verify test manifest: %v", err)
	}
	gate, err := scopegate.NewGate(vm, scopegate.GateOptions{
		Resolver: resolver,
		Now:      clock.Now,
		GrantTTL: 30 * time.Second,
		Audit:    o.audit,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	breaker := NewBreaker(BreakerOptions{
		SustainWindow: o.sustain,
		Cooldowns:     o.cooldowns,
		Now:           clock.Now,
	})
	dialer := &rewriteDialer{target: o.target, onDial: o.onDial}
	cfg := o.cfg
	cfg.Dialer = dialer
	cfg.Now = clock.Now
	p, err := New(gate, breaker, cfg)
	if err != nil {
		t.Fatalf("New prober: %v", err)
	}
	return &harness{prober: p, gate: gate, breaker: breaker, dialer: dialer, clock: clock, resolver: resolver}
}

// advanceOnDial returns an onDial hook that advances the fake clock so that a
// redirect to the same host passes the per-host GCRA rate limiter (10 rps).
func advanceOnDial(clock *testClock, d time.Duration) func() {
	return func() { clock.Advance(d) }
}

// --- tests --------------------------------------------------------------------------

func TestProberRejectsInvalidRequests(t *testing.T) {
	if _, err := New(nil, nil, Config{}); err == nil {
		t.Fatal("New(nil gate) should fail")
	}
	h := newHarness(t, harnessOpts{})
	cases := []struct {
		name string
		req  ProbeRequest
		want error
	}{
		{"post", ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Method: "POST"}, ErrMethodNotAllowed},
		{"put lowercase", ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Method: "put"}, ErrMethodNotAllowed},
		{"delete", ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Method: "DELETE"}, ErrMethodNotAllowed},
		{"port zero", ProbeRequest{Host: "example.com", Port: 0, Scheme: "https"}, ErrInvalidRequest},
		{"port too large", ProbeRequest{Host: "example.com", Port: 70000, Scheme: "https"}, ErrInvalidRequest},
		{"scheme ftp", ProbeRequest{Host: "example.com", Port: 443, Scheme: "ftp"}, ErrInvalidRequest},
		{"host with port", ProbeRequest{Host: "example.com:443", Port: 443, Scheme: "https"}, ErrInvalidRequest},
		{"absolute path", ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "https://evil.example.net/"}, ErrInvalidRequest},
		{"scheme-relative path", ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "//evil.example.net/"}, ErrInvalidRequest},
		{"bad hostname", ProbeRequest{Host: "bad..host", Port: 443, Scheme: "https"}, ErrInvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := h.prober.Probe(context.Background(), tc.req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Probe error = %v, want %v", err, tc.want)
			}
			if res != nil {
				t.Fatalf("Probe returned result %+v on invalid request", res)
			}
		})
	}
	if len(h.dialer.Addrs()) != 0 {
		t.Fatalf("invalid requests dialed: %v", h.dialer.Addrs())
	}
	if calls := h.resolver.Calls(); len(calls) != 0 {
		t.Fatalf("invalid requests resolved: %v", calls)
	}
}

func TestProberHTTPSPinnedTLSHeadersAndProxyIgnored(t *testing.T) {
	type captured struct {
		host, path, query, rawQuery, method, ua, auth, custom string
		tls                                                   bool
	}
	var mu sync.Mutex
	var got captured
	srv, clientTLS, seen := startTestTLSServer(t, []string{"example.com", "cdn.example.org", "sub.example.org"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = captured{
			host: r.Host, path: r.URL.Path, query: r.URL.RawQuery, method: r.Method,
			ua: r.Header.Get("User-Agent"), auth: r.Header.Get("Authorization"),
			custom: r.Header.Get("X-Custom"), tls: r.TLS != nil,
		}
		mu.Unlock()
		w.Header().Set("X-Reply", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "hello")
	}))
	// Proxy environment must never be consulted: the transport uses Proxy=nil
	// and the PinnedDialer only talks to the grant-pinned IP.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")

	h := newHarness(t, harnessOpts{target: srv.Listener.Addr().String(), cfg: Config{BaseTLSConfig: clientTLS}})
	res, err := h.prober.Probe(context.Background(), ProbeRequest{
		Host:   "Example.COM.",
		Port:   443,
		Scheme: "https",
		Method: "GET",
		Path:   "/robots.txt?x=1",
		Headers: http.Header{
			"Authorization": {"Bearer secret"},
			"X-Custom":      {"abc"},
			"Host":          {"evil.example.net"},
			"Connection":    {"close"},
			"User-Agent":    {"custom-ua/1.0"},
		},
	})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if res.StatusCode != 200 || string(res.Body) != "hello" || res.BodyBytes != 5 || res.BodyTruncated {
		t.Fatalf("unexpected body/status: status=%d body=%q bytes=%d truncated=%v", res.StatusCode, res.Body, res.BodyBytes, res.BodyTruncated)
	}
	if res.URL != "https://example.com/robots.txt?x=1" || res.FinalURL != res.URL {
		t.Fatalf("URL=%q FinalURL=%q", res.URL, res.FinalURL)
	}
	if res.CanonicalHost != "example.com" || res.ManifestID != testManifestID || res.Method != "GET" {
		t.Fatalf("unexpected result metadata: %+v", res)
	}
	if !strings.HasPrefix(res.DecisionID, "dec_") || len(res.DecisionIDs) != 1 || res.DecisionIDs[0] != res.DecisionID {
		t.Fatalf("unexpected decision IDs: id=%q ids=%v", res.DecisionID, res.DecisionIDs)
	}
	if !res.StartedAt.Equal(testEpoch) {
		t.Fatalf("StartedAt = %v, want %v", res.StartedAt, testEpoch)
	}
	if res.Headers.Get("X-Reply") != "yes" {
		t.Fatalf("response headers not captured: %v", res.Headers)
	}
	if addrs := h.dialer.Addrs(); !reflect.DeepEqual(addrs, []string{"203.0.113.10:443"}) {
		t.Fatalf("dialed addresses = %v, want [203.0.113.10:443]", addrs)
	}
	if calls := h.resolver.Calls(); !reflect.DeepEqual(calls, []string{"example.com"}) {
		t.Fatalf("resolver calls = %v", calls)
	}
	if names := seen.Names(); !reflect.DeepEqual(names, []string{"example.com"}) {
		t.Fatalf("SNI names = %v, want [example.com]", names)
	}
	mu.Lock()
	defer mu.Unlock()
	if got.host != "example.com" {
		t.Errorf("server Host = %q, want example.com", got.host)
	}
	if got.path != "/robots.txt" || got.query != "x=1" {
		t.Errorf("server path/query = %q?%q", got.path, got.query)
	}
	if got.auth != "Bearer secret" || got.custom != "abc" || got.ua != "custom-ua/1.0" {
		t.Errorf("server headers auth=%q custom=%q ua=%q", got.auth, got.custom, got.ua)
	}
	if !got.tls || got.method != "GET" {
		t.Errorf("server tls=%v method=%q", got.tls, got.method)
	}
}

func TestProberNonDefaultPortPreservedAndInScope(t *testing.T) {
	var gotHost string
	var mu sync.Mutex
	srv, clientTLS, seen := startTestTLSServer(t, []string{"example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHost = r.Host
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "p8443")
	}))
	h := newHarness(t, harnessOpts{
		target: srv.Listener.Addr().String(),
		cfg:    Config{BaseTLSConfig: clientTLS},
		mutateManifest: func(m *scopegate.Manifest) {
			m.Scope.Ports = []int{80, 443, 8443}
		},
	})
	res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 8443, Scheme: "https", Path: "/p"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if res.URL != "https://example.com:8443/p" {
		t.Fatalf("URL = %q", res.URL)
	}
	if addrs := h.dialer.Addrs(); !reflect.DeepEqual(addrs, []string{"203.0.113.10:8443"}) {
		t.Fatalf("dialed addresses = %v", addrs)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotHost != "example.com:8443" {
		t.Fatalf("server Host = %q, want example.com:8443", gotHost)
	}
	if names := seen.Names(); !reflect.DeepEqual(names, []string{"example.com"}) {
		t.Fatalf("SNI names = %v", names)
	}
	// Port 8443 is not in scope for a fresh manifest without it.
	h2 := newHarness(t, harnessOpts{target: srv.Listener.Addr().String(), cfg: Config{BaseTLSConfig: clientTLS}})
	if _, err := h2.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 8443, Scheme: "https"}); !errors.Is(err, scopegate.ErrPortDenied) {
		t.Fatalf("out-of-scope port error = %v, want ErrPortDenied", err)
	}
	if len(h2.dialer.Addrs()) != 0 {
		t.Fatalf("out-of-scope port dialed %v", h2.dialer.Addrs())
	}
}

func TestProberHTTPAndHEAD(t *testing.T) {
	type seenReq struct {
		method, ua, host, uri string
	}
	var mu sync.Mutex
	var seenReqs []seenReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenReqs = append(seenReqs, seenReq{method: r.Method, ua: r.Header.Get("User-Agent"), host: r.Host, uri: r.RequestURI})
		mu.Unlock()
		w.Header().Set("X-Method", r.Method)
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "body-only-for-get")
	}))
	t.Cleanup(srv.Close)

	var clock *testClock
	h := newHarness(t, harnessOpts{
		target: srv.Listener.Addr().String(),
		onDial: func() { clock.Advance(150 * time.Millisecond) },
	})
	clock = h.clock

	res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 80, Scheme: "http", Method: "GET", Path: "/x?y=1"})
	if err != nil {
		t.Fatalf("GET probe: %v", err)
	}
	if res.StatusCode != 200 || string(res.Body) != "body-only-for-get" || res.URL != "http://example.com/x?y=1" {
		t.Fatalf("GET result: %+v body=%q", res, res.Body)
	}

	resHead, err := h.prober.Probe(context.Background(), ProbeRequest{
		Host: "example.com", Port: 80, Scheme: "http", Method: "HEAD", Path: "/x?y=1",
		Headers: http.Header{"User-Agent": {"head-check/1.0"}},
	})
	if err != nil {
		t.Fatalf("HEAD probe: %v", err)
	}
	if resHead.StatusCode != 200 || resHead.Method != "HEAD" || len(resHead.Body) != 0 || resHead.BodyBytes != 0 || resHead.BodyTruncated {
		t.Fatalf("HEAD result: %+v body=%q", resHead, resHead.Body)
	}
	if resHead.Headers.Get("X-Method") != "HEAD" {
		t.Fatalf("HEAD headers = %v", resHead.Headers)
	}
	if resHead.DecisionID == res.DecisionID {
		t.Fatalf("each probe must get its own decision id, both = %q", res.DecisionID)
	}

	if addrs := h.dialer.Addrs(); !reflect.DeepEqual(addrs, []string{"203.0.113.10:80", "203.0.113.10:80"}) {
		t.Fatalf("dialed addresses = %v", addrs)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenReqs) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(seenReqs))
	}
	if seenReqs[0].method != "GET" || seenReqs[0].ua != "scopewatch-prober/0.1" || seenReqs[0].host != "example.com" || seenReqs[0].uri != "/x?y=1" {
		t.Fatalf("first server request = %+v", seenReqs[0])
	}
	if seenReqs[1].method != "HEAD" || seenReqs[1].ua != "head-check/1.0" || seenReqs[1].host != "example.com" {
		t.Fatalf("second server request = %+v", seenReqs[1])
	}
}

func TestProberResponseBodyCapTruncates(t *testing.T) {
	srv, clientTLS, _ := startTestTLSServer(t, []string{"example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = io.WriteString(w, strings.Repeat("a", 1000))
		case "/exact":
			_, _ = io.WriteString(w, strings.Repeat("b", 64))
		case "/empty":
			w.WriteHeader(204)
		}
	}))
	var h *harness
	h = newHarness(t, harnessOpts{
		target: srv.Listener.Addr().String(),
		cfg:    Config{MaxResponseBytes: 64, BaseTLSConfig: clientTLS},
		onDial: func() { h.clock.Advance(150 * time.Millisecond) },
	})
	h.clock.Set(testEpoch)

	big, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/big"})
	if err != nil {
		t.Fatalf("big probe: %v", err)
	}
	if len(big.Body) != 64 || big.BodyBytes != 64 || !big.BodyTruncated || string(big.Body) != strings.Repeat("a", 64) {
		t.Fatalf("big body: len=%d bytes=%d truncated=%v", len(big.Body), big.BodyBytes, big.BodyTruncated)
	}

	exact, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/exact"})
	if err != nil {
		t.Fatalf("exact probe: %v", err)
	}
	if len(exact.Body) != 64 || exact.BodyBytes != 64 || exact.BodyTruncated {
		t.Fatalf("exact body: len=%d bytes=%d truncated=%v", len(exact.Body), exact.BodyBytes, exact.BodyTruncated)
	}

	empty, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/empty"})
	if err != nil {
		t.Fatalf("empty probe: %v", err)
	}
	if empty.StatusCode != 204 || len(empty.Body) != 0 || empty.BodyBytes != 0 || empty.BodyTruncated {
		t.Fatalf("empty body: status=%d len=%d truncated=%v", empty.StatusCode, len(empty.Body), empty.BodyTruncated)
	}
	if len(h.dialer.Addrs()) != 3 {
		t.Fatalf("dials = %v", h.dialer.Addrs())
	}
}

func TestProberRedirectSameHostReauthorizedAndStripsCredentials(t *testing.T) {
	var mu sync.Mutex
	var auths, cookies, keeps []string
	srv, clientTLS, seen := startTestTLSServer(t, []string{"example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		cookies = append(cookies, r.Header.Get("Cookie"))
		keeps = append(keeps, r.Header.Get("X-Keep"))
		mu.Unlock()
		switch r.URL.Path {
		case "/start":
			// Relative Location must resolve against the authorized request URL.
			w.Header().Set("Location", "/final?x=1")
			w.WriteHeader(http.StatusFound)
		case "/final":
			w.WriteHeader(200)
			_, _ = io.WriteString(w, "final")
		default:
			http.NotFound(w, r)
		}
	}))
	var h *harness
	h = newHarness(t, harnessOpts{
		target: srv.Listener.Addr().String(),
		cfg:    Config{BaseTLSConfig: clientTLS},
		onDial: func() { h.clock.Advance(200 * time.Millisecond) },
	})
	h.clock.Set(testEpoch)

	res, err := h.prober.Probe(context.Background(), ProbeRequest{
		Host: "example.com", Port: 443, Scheme: "https", Path: "/start",
		Headers: http.Header{
			"Authorization": {"Bearer topsecret"},
			"Cookie":        {"sid=1"},
			"X-Keep":        {"yes"},
		},
	})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if res.StatusCode != 200 || string(res.Body) != "final" {
		t.Fatalf("final response: status=%d body=%q", res.StatusCode, res.Body)
	}
	if res.URL != "https://example.com/start" || res.FinalURL != "https://example.com/final?x=1" {
		t.Fatalf("URL=%q FinalURL=%q", res.URL, res.FinalURL)
	}
	if len(res.Redirects) != 1 {
		t.Fatalf("redirects = %+v", res.Redirects)
	}
	wantHop := RedirectHop{URL: "https://example.com/start", StatusCode: 302, Location: "/final?x=1"}
	if res.Redirects[0] != wantHop {
		t.Fatalf("redirect hop = %+v, want %+v", res.Redirects[0], wantHop)
	}
	if len(res.DecisionIDs) != 2 || res.DecisionIDs[0] == res.DecisionIDs[1] || res.DecisionID != res.DecisionIDs[1] {
		t.Fatalf("decision IDs = %v (last=%q)", res.DecisionIDs, res.DecisionID)
	}
	if addrs := h.dialer.Addrs(); !reflect.DeepEqual(addrs, []string{"203.0.113.10:443", "203.0.113.10:443"}) {
		t.Fatalf("dialed addresses = %v", addrs)
	}
	if calls := h.resolver.Calls(); !reflect.DeepEqual(calls, []string{"example.com", "example.com"}) {
		t.Fatalf("resolver calls = %v, want two full re-authorizations", calls)
	}
	if names := seen.Names(); !reflect.DeepEqual(names, []string{"example.com", "example.com"}) {
		t.Fatalf("SNI names = %v, want one fresh handshake per hop", names)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(auths, []string{"Bearer topsecret", ""}) {
		t.Errorf("Authorization per hop = %v, want stripped on redirect", auths)
	}
	if !reflect.DeepEqual(cookies, []string{"sid=1", ""}) {
		t.Errorf("Cookie per hop = %v, want stripped on redirect", cookies)
	}
	if !reflect.DeepEqual(keeps, []string{"yes", "yes"}) {
		t.Errorf("X-Keep per hop = %v", keeps)
	}
}

func TestProberRedirectCrossHostCanonicalizedAndReauthorized(t *testing.T) {
	srv, clientTLS, seen := startTestTLSServer(t, []string{"example.com", "cdn.example.org"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "https://CDN.Example.ORG./final?a=b")
			w.WriteHeader(http.StatusMovedPermanently)
		case "/final":
			w.WriteHeader(200)
			_, _ = io.WriteString(w, "cdn-body")
		default:
			http.NotFound(w, r)
		}
	}))
	var h *harness
	h = newHarness(t, harnessOpts{
		target: srv.Listener.Addr().String(),
		cfg:    Config{BaseTLSConfig: clientTLS},
		onDial: func() { h.clock.Advance(200 * time.Millisecond) },
	})
	h.clock.Set(testEpoch)

	res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/start"})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if res.StatusCode != 200 || string(res.Body) != "cdn-body" {
		t.Fatalf("final response: status=%d body=%q", res.StatusCode, res.Body)
	}
	if res.URL != "https://example.com/start" || res.FinalURL != "https://cdn.example.org/final?a=b" {
		t.Fatalf("URL=%q FinalURL=%q", res.URL, res.FinalURL)
	}
	if res.CanonicalHost != "cdn.example.org" {
		t.Fatalf("CanonicalHost = %q", res.CanonicalHost)
	}
	if len(res.Redirects) != 1 || res.Redirects[0].Location != "https://CDN.Example.ORG./final?a=b" || res.Redirects[0].StatusCode != 301 {
		t.Fatalf("redirects = %+v", res.Redirects)
	}
	if len(res.DecisionIDs) != 2 || res.DecisionIDs[0] == res.DecisionIDs[1] {
		t.Fatalf("decision IDs = %v", res.DecisionIDs)
	}
	if addrs := h.dialer.Addrs(); !reflect.DeepEqual(addrs, []string{"203.0.113.10:443", "203.0.113.11:443"}) {
		t.Fatalf("dialed addresses = %v", addrs)
	}
	if calls := h.resolver.Calls(); !reflect.DeepEqual(calls, []string{"example.com", "cdn.example.org"}) {
		t.Fatalf("resolver calls = %v", calls)
	}
	if names := seen.Names(); !reflect.DeepEqual(names, []string{"example.com", "cdn.example.org"}) {
		t.Fatalf("SNI names = %v, want canonicalized redirect host", names)
	}
}

func TestProberRedirectRejections(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/out-of-scope", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example.net/steal")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/denied-ip", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://sub.example.org/x")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/downgrade", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://example.com/plain")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/bad-scheme", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "ftp://example.com/file")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://user:pass@example.com/x")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/missing-host", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https:///nohost")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/loop")
		w.WriteHeader(302)
	})
	srv, clientTLS, _ := startTestTLSServer(t, []string{"example.com"}, mux)

	baseOpts := func() harnessOpts {
		return harnessOpts{
			target: srv.Listener.Addr().String(),
			cfg:    Config{BaseTLSConfig: clientTLS, MaxRedirects: 2},
		}
	}
	newH := func(t *testing.T, mutate func(*harnessOpts)) *harness {
		o := baseOpts()
		o.onDial = func() {}
		if mutate != nil {
			mutate(&o)
		}
		h := newHarness(t, o)
		h.clock.Set(testEpoch)
		h.dialer.onDial = func() { h.clock.Advance(200 * time.Millisecond) }
		return h
	}

	t.Run("out of scope redirect host never dialed", func(t *testing.T) {
		h := newH(t, nil)
		res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/out-of-scope"})
		if !errors.Is(err, scopegate.ErrHostDenied) {
			t.Fatalf("error = %v, want ErrHostDenied", err)
		}
		if len(res.DecisionIDs) != 1 {
			t.Fatalf("decision IDs = %v, want only the first hop", res.DecisionIDs)
		}
		if addrs := h.dialer.Addrs(); !reflect.DeepEqual(addrs, []string{"203.0.113.10:443"}) {
			t.Fatalf("dialed addresses = %v, want only first hop", addrs)
		}
		if calls := h.resolver.Calls(); !reflect.DeepEqual(calls, []string{"example.com"}) {
			t.Fatalf("resolver calls = %v; host scope must be checked before DNS", calls)
		}
	})

	t.Run("in-scope redirect host resolving to hard-denied IP", func(t *testing.T) {
		ips := defaultTestIPs()
		ips["sub.example.org"] = []net.IP{net.ParseIP("127.0.0.1")}
		h := newH(t, func(o *harnessOpts) { o.ips = ips })
		res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/denied-ip"})
		if !errors.Is(err, scopegate.ErrIPDenied) {
			t.Fatalf("error = %v, want ErrIPDenied", err)
		}
		if len(res.DecisionIDs) != 1 {
			t.Fatalf("decision IDs = %v, want only the first hop", res.DecisionIDs)
		}
		if addrs := h.dialer.Addrs(); !reflect.DeepEqual(addrs, []string{"203.0.113.10:443"}) {
			t.Fatalf("dialed addresses = %v", addrs)
		}
		if calls := h.resolver.Calls(); !reflect.DeepEqual(calls, []string{"example.com", "sub.example.org"}) {
			t.Fatalf("resolver calls = %v", calls)
		}
	})

	t.Run("https to http scheme downgrade", func(t *testing.T) {
		h := newH(t, nil)
		res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/downgrade"})
		if !errors.Is(err, ErrSchemeDowngrade) {
			t.Fatalf("error = %v, want ErrSchemeDowngrade", err)
		}
		if len(res.DecisionIDs) != 1 || len(h.dialer.Addrs()) != 1 {
			t.Fatalf("downgrade should not be reauthorized/dialed: ids=%v dials=%v", res.DecisionIDs, h.dialer.Addrs())
		}
	})

	for _, tc := range []struct {
		path string
		want error
	}{
		{"/bad-scheme", ErrInvalidRedirect},
		{"/userinfo", ErrInvalidRedirect},
		{"/missing-host", ErrInvalidRedirect},
	} {
		t.Run("invalid redirect "+tc.path, func(t *testing.T) {
			h := newH(t, nil)
			res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: tc.path})
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if len(res.DecisionIDs) != 1 || len(h.dialer.Addrs()) != 1 {
				t.Fatalf("invalid redirect should not be dialed again: ids=%v dials=%v", res.DecisionIDs, h.dialer.Addrs())
			}
		})
	}

	t.Run("redirect loop hits hop limit", func(t *testing.T) {
		h := newH(t, nil)
		res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/loop"})
		if !errors.Is(err, ErrTooManyRedirects) {
			t.Fatalf("error = %v, want ErrTooManyRedirects", err)
		}
		if len(res.Redirects) != 2 {
			t.Fatalf("redirects = %d, want 2", len(res.Redirects))
		}
		if len(res.DecisionIDs) != 3 {
			t.Fatalf("decision IDs = %d, want 3 (initial + MaxRedirects)", len(res.DecisionIDs))
		}
		if len(h.dialer.Addrs()) != 3 {
			t.Fatalf("dials = %d, want 3", len(h.dialer.Addrs()))
		}
	})
}

func TestProberCircuitBreaker429And403(t *testing.T) {
	for _, blockStatus := range []int{429, 403} {
		t.Run(fmt.Sprintf("status_%d", blockStatus), func(t *testing.T) {
			var mu sync.Mutex
			mode := blockStatus
			setMode := func(s int) {
				mu.Lock()
				mode = s
				mu.Unlock()
			}
			srv, clientTLS, _ := startTestTLSServer(t, []string{"example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				m := mode
				mu.Unlock()
				w.WriteHeader(m)
				if m == 200 {
					_, _ = io.WriteString(w, "ok")
				}
			}))
			h := newHarness(t, harnessOpts{target: srv.Listener.Addr().String(), cfg: Config{BaseTLSConfig: clientTLS}})
			ctx := context.Background()
			req := ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/"}
			state := func() string { return h.breaker.State(testManifestID, "example.com") }

			// t0: first block response starts the 10m sustain window.
			res1, err := h.prober.Probe(ctx, req)
			if err != nil || res1.StatusCode != blockStatus || res1.CircuitOpened {
				t.Fatalf("probe1: res=%+v err=%v", res1, err)
			}
			if state() != StateClosed {
				t.Fatalf("state after first block = %q, want closed", state())
			}

			// t0+10m: sustained blocks open the circuit (30m cooldown).
			h.clock.Set(testEpoch.Add(10 * time.Minute))
			res2, err := h.prober.Probe(ctx, req)
			if err != nil || res2.StatusCode != blockStatus || !res2.CircuitOpened {
				t.Fatalf("probe2: res=%+v err=%v", res2, err)
			}
			if state() != StateOpen {
				t.Fatalf("state after sustained blocks = %q, want open", state())
			}
			if addrs := h.dialer.Addrs(); len(addrs) != 2 {
				t.Fatalf("dials after open = %d, want 2", len(addrs))
			}

			// t0+11m: open circuit denies before rate limiter / DNS / dial.
			h.clock.Advance(time.Minute)
			res3, err := h.prober.Probe(ctx, req)
			if !errors.Is(err, ErrCircuitOpen) {
				t.Fatalf("probe3 error = %v, want ErrCircuitOpen", err)
			}
			if len(res3.DecisionIDs) != 0 || len(h.dialer.Addrs()) != 2 || len(h.resolver.Calls()) != 2 {
				t.Fatalf("open circuit leaked work: ids=%v dials=%v resolver=%v", res3.DecisionIDs, h.dialer.Addrs(), h.resolver.Calls())
			}
			if a := h.breaker.Allow(testManifestID, "example.com"); a.Allowed || a.State != StateOpen || a.RetryAfter != 29*time.Minute {
				t.Fatalf("breaker.Allow while open = %+v", a)
			}

			// t0+40m: cooldown elapsed; one half-open probe is sent and its
			// block response escalates the cooldown to 2h.
			h.clock.Set(testEpoch.Add(40 * time.Minute))
			res4, err := h.prober.Probe(ctx, req)
			if err != nil || res4.StatusCode != blockStatus || res4.CircuitOpened {
				t.Fatalf("probe4 (half-open block): res=%+v err=%v", res4, err)
			}
			if len(res4.DecisionIDs) != 1 || len(h.dialer.Addrs()) != 3 {
				t.Fatalf("half-open probe should be authorized once: ids=%v dials=%v", res4.DecisionIDs, h.dialer.Addrs())
			}
			if a := h.breaker.Allow(testManifestID, "example.com"); a.Allowed || a.RetryAfter != 2*time.Hour {
				t.Fatalf("breaker.Allow after escalation to 2h = %+v", a)
			}

			// +2h: half-open probe receives 5xx -> stays open, escalates to 12h.
			h.clock.Advance(2 * time.Hour)
			setMode(500)
			res5, err := h.prober.Probe(ctx, req)
			if err != nil || res5.StatusCode != 500 {
				t.Fatalf("probe5 (half-open 5xx): res=%+v err=%v", res5, err)
			}
			if len(h.dialer.Addrs()) != 4 {
				t.Fatalf("dials after 5xx half-open = %d, want 4", len(h.dialer.Addrs()))
			}
			if a := h.breaker.Allow(testManifestID, "example.com"); a.Allowed || a.RetryAfter != 12*time.Hour {
				t.Fatalf("breaker.Allow after escalation to 12h = %+v", a)
			}

			// +12h: half-open probe succeeds -> breaker closes and resets.
			h.clock.Advance(12 * time.Hour)
			setMode(200)
			res6, err := h.prober.Probe(ctx, req)
			if err != nil || res6.StatusCode != 200 || string(res6.Body) != "ok" || res6.CircuitOpened {
				t.Fatalf("probe6 (half-open healthy): res=%+v err=%v", res6, err)
			}
			if state() != StateClosed {
				t.Fatalf("state after healthy half-open = %q, want closed", state())
			}
			if a := h.breaker.Allow(testManifestID, "example.com"); !a.Allowed || a.HalfOpen || a.State != StateClosed {
				t.Fatalf("breaker.Allow after close = %+v", a)
			}
			if len(h.dialer.Addrs()) != 5 {
				t.Fatalf("dials after healthy half-open = %d, want 5", len(h.dialer.Addrs()))
			}

			// A normal request afterwards passes without half-open semantics.
			h.clock.Advance(150 * time.Millisecond)
			res7, err := h.prober.Probe(ctx, req)
			if err != nil || res7.StatusCode != 200 || len(h.dialer.Addrs()) != 6 {
				t.Fatalf("probe7 (normal): res=%+v err=%v dials=%v", res7, err, h.dialer.Addrs())
			}
		})
	}
}

func TestProberBreakerSustainedWindowResetByHealthyResponse(t *testing.T) {
	seq := []int{429, 200, 429, 429, 429}
	var mu sync.Mutex
	idx := 0
	srv, clientTLS, _ := startTestTLSServer(t, []string{"example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		s := seq[idx]
		idx++
		mu.Unlock()
		w.WriteHeader(s)
		if s == 200 {
			_, _ = io.WriteString(w, "healthy")
		}
	}))
	h := newHarness(t, harnessOpts{target: srv.Listener.Addr().String(), cfg: Config{BaseTLSConfig: clientTLS}})
	ctx := context.Background()
	req := ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/"}
	probeAt := func(at time.Time, wantStatus int, wantOpened bool) {
		t.Helper()
		h.clock.Set(at)
		res, err := h.prober.Probe(ctx, req)
		if err != nil {
			t.Fatalf("probe at %v: %v", at.Sub(testEpoch), err)
		}
		if res.StatusCode != wantStatus || res.CircuitOpened != wantOpened {
			t.Fatalf("probe at %v: status=%d opened=%v, want %d/%v", at.Sub(testEpoch), res.StatusCode, res.CircuitOpened, wantStatus, wantOpened)
		}
	}

	probeAt(testEpoch, 429, false)
	probeAt(testEpoch.Add(9*time.Minute), 200, false) // breaks the 429 streak
	probeAt(testEpoch.Add(10*time.Minute), 429, false)
	probeAt(testEpoch.Add(19*time.Minute), 429, false)
	probeAt(testEpoch.Add(20*time.Minute), 429, true) // 10m continuous from t0+10m
	if addrs := h.dialer.Addrs(); len(addrs) != 5 {
		t.Fatalf("dials = %d, want 5", len(addrs))
	}

	// Once opened, the next probe is rejected without dialing.
	h.clock.Advance(time.Second)
	if _, err := h.prober.Probe(ctx, req); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("post-open probe error = %v, want ErrCircuitOpen", err)
	}
	if len(h.dialer.Addrs()) != 5 {
		t.Fatalf("open circuit dialed: %d dials", len(h.dialer.Addrs()))
	}
}

func TestProberBreakerKeyedPerHost(t *testing.T) {
	srv, clientTLS, _ := startTestTLSServer(t, []string{"example.com", "cdn.example.org"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(200)
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.WriteHeader(429)
	}))
	h := newHarness(t, harnessOpts{target: srv.Listener.Addr().String(), cfg: Config{BaseTLSConfig: clientTLS}})
	ctx := context.Background()

	reqExample := ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/"}
	if res, err := h.prober.Probe(ctx, reqExample); err != nil || res.StatusCode != 429 {
		t.Fatalf("probe1: res=%+v err=%v", res, err)
	}
	h.clock.Set(testEpoch.Add(10 * time.Minute))
	if res, err := h.prober.Probe(ctx, reqExample); err != nil || !res.CircuitOpened {
		t.Fatalf("probe2: res=%+v err=%v", res, err)
	}
	if h.breaker.State(testManifestID, "example.com") != StateOpen {
		t.Fatalf("example.com breaker not open")
	}

	// A different canonical host in the same manifest is unaffected. Advance
	// the fake clock past the manifest-wide 100 rps total-bucket interval.
	h.clock.Advance(20 * time.Millisecond)
	res, err := h.prober.Probe(ctx, ProbeRequest{Host: "CDN.Example.ORG.", Port: 443, Scheme: "https", Path: "/ok"})
	if err != nil || res.StatusCode != 200 || string(res.Body) != "ok" {
		t.Fatalf("cdn probe: res=%+v err=%v", res, err)
	}
	if h.breaker.State(testManifestID, "cdn.example.org") != StateClosed {
		t.Fatalf("cdn.example.org breaker should stay closed")
	}
	if addrs := h.dialer.Addrs(); !reflect.DeepEqual(addrs, []string{"203.0.113.10:443", "203.0.113.10:443", "203.0.113.11:443"}) {
		t.Fatalf("dialed addresses = %v", addrs)
	}

	// example.com remains blocked even for a path that would return 200.
	if _, err := h.prober.Probe(ctx, ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/ok"}); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("open host error = %v, want ErrCircuitOpen", err)
	}
	if len(h.dialer.Addrs()) != 3 {
		t.Fatalf("dials after blocked host = %d, want 3", len(h.dialer.Addrs()))
	}
}

type captureSink struct {
	mu      sync.Mutex
	records []scopegate.DecisionRecord
}

func (s *captureSink) RecordDecision(_ context.Context, rec scopegate.DecisionRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, rec)
	return nil
}

func (s *captureSink) Records() []scopegate.DecisionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]scopegate.DecisionRecord(nil), s.records...)
}

func TestProberEveryHopAuditedWithMatchingDecisionID(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/final")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "done")
	})
	mux.HandleFunc("/out", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example.net/steal")
		w.WriteHeader(302)
	})
	srv, clientTLS, _ := startTestTLSServer(t, []string{"example.com"}, mux)

	newAuditedHarness := func(t *testing.T, sink *captureSink) *harness {
		t.Helper()
		var h *harness
		h = newHarness(t, harnessOpts{
			target: srv.Listener.Addr().String(),
			cfg:    Config{BaseTLSConfig: clientTLS},
			audit:  sink,
			onDial: func() { h.clock.Advance(200 * time.Millisecond) },
		})
		h.clock.Set(testEpoch)
		return h
	}

	t.Run("allow redirect hop audited", func(t *testing.T) {
		sink := &captureSink{}
		h := newAuditedHarness(t, sink)
		res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/start"})
		if err != nil {
			t.Fatalf("Probe: %v", err)
		}
		recs := sink.Records()
		if len(recs) != 2 || len(res.DecisionIDs) != 2 {
			t.Fatalf("audit records=%d decision ids=%d, want 2/2", len(recs), len(res.DecisionIDs))
		}
		for i, rec := range recs {
			if !rec.Allowed || rec.DecisionID != res.DecisionIDs[i] || rec.Grant == nil || rec.Grant.DecisionID != rec.DecisionID {
				t.Errorf("record %d = %+v, want allowed grant %s", i, rec, res.DecisionIDs[i])
			}
			if rec.CanonicalHost != "example.com" || rec.RateKey != testManifestID+"|example.com" || rec.SessionID != "" {
				t.Errorf("record %d correlation = %+v", i, rec)
			}
		}
	})

	t.Run("denied redirect hop audited with its own decision id", func(t *testing.T) {
		sink := &captureSink{}
		h := newAuditedHarness(t, sink)
		res, err := h.prober.Probe(context.Background(), ProbeRequest{Host: "example.com", Port: 443, Scheme: "https", Path: "/out"})
		if !errors.Is(err, scopegate.ErrHostDenied) {
			t.Fatalf("Probe error = %v, want ErrHostDenied", err)
		}
		if len(res.DecisionIDs) != 1 {
			t.Fatalf("result decision ids = %v, want only the successful hop", res.DecisionIDs)
		}
		recs := sink.Records()
		if len(recs) != 2 {
			t.Fatalf("audit records = %d, want 2 (allow hop + deny hop)", len(recs))
		}
		if !recs[0].Allowed || recs[0].DecisionID != res.DecisionIDs[0] {
			t.Errorf("first record = %+v", recs[0])
		}
		if recs[1].Allowed || recs[1].DecisionID == "" || recs[1].DecisionID == recs[0].DecisionID {
			t.Errorf("deny record = %+v, want denied with a fresh decision id", recs[1])
		}
		if recs[1].ReasonCode != "host_denied" || recs[1].CanonicalHost != "evil.example.net" || recs[1].RateKey != testManifestID+"|evil.example.net" {
			t.Errorf("deny record correlation = %+v", recs[1])
		}
		// The deny decision was audited under the same manifest identity.
		if recs[1].ManifestID != testManifestID || recs[1].ManifestHash != h.gate.ManifestHash() {
			t.Errorf("deny record manifest = %+v", recs[1])
		}
	})
}

// Regression test: a tight per-host rate limit (max_rps_per_host=1) must not
// make a same-host redirect impossible. Before authorizeHop existed, the
// second hop's AuthorizeConnect call - made moments after the first consumed
// the host's only token for that second - was rejected outright and the
// whole probe failed, meaning a redirect (a near-universal HTTP pattern:
// www->apex, http->https, a trailing-slash normalize, a login bounce) could
// never be followed whenever a manifest's limiter was tight. The fake clock
// only advances by a few milliseconds per dial (simulating real I/O
// latency); the injected Sleep implementation advances the same fake clock
// by the Gate's reported retry_after instead of actually blocking, so the
// test proves the retry logic deterministically and instantly rather than by
// sleeping in wall-clock time.
func TestProberSameHostRedirectSurvivesTightPerHostRateLimit(t *testing.T) {
	srv, clientTLS, _ := startTestTLSServer(t, []string{"example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "/final")
			w.WriteHeader(http.StatusFound)
		case "/final":
			w.WriteHeader(200)
			_, _ = io.WriteString(w, "final")
		default:
			http.NotFound(w, r)
		}
	}))
	var h *harness
	h = newHarness(t, harnessOpts{
		target: srv.Listener.Addr().String(),
		cfg: Config{
			BaseTLSConfig: clientTLS,
			Sleep: func(_ context.Context, d time.Duration) error {
				h.clock.Advance(d)
				return nil
			},
		},
		onDial: func() { h.clock.Advance(5 * time.Millisecond) },
		mutateManifest: func(m *scopegate.Manifest) {
			m.Limits.MaxRPSPerHost = 1 // one request per second per host
			m.Limits.MaxTotalRPS = 50
		},
	})
	h.clock.Set(testEpoch)

	res, err := h.prober.Probe(context.Background(), ProbeRequest{
		Host: "example.com", Port: 443, Scheme: "https", Path: "/start",
	})
	if err != nil {
		t.Fatalf("Probe should follow the same-host redirect despite the tight rate limit, got: %v", err)
	}
	if res.StatusCode != 200 || string(res.Body) != "final" || len(res.Redirects) != 1 {
		t.Fatalf("status=%d body=%q redirects=%d", res.StatusCode, res.Body, len(res.Redirects))
	}
}
