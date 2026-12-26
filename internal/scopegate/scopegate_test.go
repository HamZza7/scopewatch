package scopegate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCanonicalHostname(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"Example.COM.", "example.com", false},
		{"  sub.Example.COM.  ", "sub.example.com", false},
		{"BÜCHER.example", "xn--bcher-kva.example", false},
		{"مثال.إختبار", "xn--mgbh0fb.xn--kgbechtv", false},
		{"example.com:443", "", true},
		{"example.com/path", "", true},
		{"user@example.com", "", true},
		{"example..com", "", true},
		{"example.com..", "", true},
		{"-bad.example.com", "", true},
		{"bad-.example.com", "", true},
		{"", "", true},
		{"[2001:db8::1]", "2001:db8::1", false},
		{"::ffff:127.0.0.1", "127.0.0.1", false},
	}
	for _, tc := range cases {
		got, err := CanonicalHostname(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("CanonicalHostname(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("CanonicalHostname(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("CanonicalHostname(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalHostnameExcludesPortFromRateKey(t *testing.T) {
	// CanonicalHostname rejects a port; the same host with/without a trailing
	// dot and uppercase must produce a single canonical value.
	a, err := CanonicalHostname("Example.COM.")
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalHostname("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if a != b || strings.Contains(a, ":") {
		t.Fatalf("canonical mismatch: %q vs %q", a, b)
	}
}

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func testManifest(now time.Time) Manifest {
	return Manifest{
		SchemaVersion: SchemaVersion,
		ManifestID:    "mf_test_001",
		TenantID:      "tenant_test",
		IssuedAt:      now.Add(-time.Minute),
		NotBefore:     now.Add(-time.Minute),
		ExpiresAt:     now.Add(time.Hour),
		Sequence:      1,
		Scope: Scope{
			Domains: []string{"example.com", "*.example.org"},
			CIDRs:   []string{"203.0.113.0/24", "2606:4700:4700::/48"},
			Ports:   []int{80, 443},
			Schemes: []string{"http", "https"},
		},
		Limits: Limits{
			MaxRPSPerHost:             10,
			MaxTotalRPS:               100,
			MaxConcurrentPerHost:      2,
			MaxConcurrentTotal:        10,
			MaxSessionDurationSeconds: 3600,
		},
	}
}

func signTestManifest(t *testing.T, m Manifest, keyID string, priv ed25519.PrivateKey) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignEnvelope(raw, keyID, priv)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestManifestSignVerifyAndTamper(t *testing.T) {
	pub, priv := testKey(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	raw := signTestManifest(t, testManifest(now), "key-1", priv)
	resolver := StaticKeyResolver{"key-1": pub}
	vm, err := VerifyEnvelope(raw, resolver, now)
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if vm.ManifestHash == "" || !strings.HasPrefix(vm.ManifestHash, "sha256:") {
		t.Fatalf("bad manifest hash %q", vm.ManifestHash)
	}
	if vm.Manifest.ManifestID != "mf_test_001" {
		t.Fatalf("manifest_id = %q", vm.Manifest.ManifestID)
	}

	// Tamper with a scope entry while keeping the original signature.
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	payload["manifest_id"] = "mf_tampered"
	env.Payload, _ = json.Marshal(payload)
	tampered, _ := json.Marshal(env)
	if _, err := VerifyEnvelope(tampered, resolver, now); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("tampered manifest error = %v, want ErrSignatureInvalid", err)
	}

	// Unknown key.
	if _, err := VerifyEnvelope(raw, StaticKeyResolver{}, now); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key error = %v, want ErrUnknownKey", err)
	}
	// Expired.
	if _, err := VerifyEnvelope(raw, resolver, now.Add(2*time.Hour)); !errors.Is(err, ErrManifestExpired) {
		t.Fatalf("expired error = %v, want ErrManifestExpired", err)
	}
	// Not yet valid.
	if _, err := VerifyEnvelope(raw, resolver, now.Add(-2*time.Minute)); !errors.Is(err, ErrManifestNotYet) {
		t.Fatalf("not-yet error = %v, want ErrManifestNotYet", err)
	}
	// Truncated JSON.
	if _, err := VerifyEnvelope(raw[:len(raw)-10], resolver, now); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("truncated error = %v, want ErrManifestInvalid", err)
	}
}

func TestManifestHardLimitAndScopeValidation(t *testing.T) {
	pub, priv := testKey(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := testManifest(now)
	m.Limits.MaxRPSPerHost = 999
	raw := signTestManifest(t, m, "key-1", priv)
	if _, err := VerifyEnvelope(raw, StaticKeyResolver{"key-1": pub}, now); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("hard limit error = %v, want ErrManifestInvalid", err)
	}
	m = testManifest(now)
	m.Scope.CIDRs = []string{"203.0.113.5/24"}
	raw = signTestManifest(t, m, "key-1", priv)
	if _, err := VerifyEnvelope(raw, StaticKeyResolver{"key-1": pub}, now); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("cidr host bits error = %v, want ErrManifestInvalid", err)
	}
}

func mustCompileScope(t *testing.T, s Scope) *CompiledScope {
	t.Helper()
	cs, err := CompileScope(s)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func TestCompiledScopeMatching(t *testing.T) {
	cs := mustCompileScope(t, Scope{
		Domains: []string{"example.com", "*.example.org"},
		CIDRs:   []string{"203.0.113.0/24", "2606:4700:4700::/48"},
		Ports:   []int{80, 443},
		Schemes: []string{"http", "https"},
	})
	for host, want := range map[string]bool{
		"example.com":      true,
		"sub.example.com":  false,
		"example.org":      false,
		"sub.example.org":  true,
		"a.b.example.org":  true,
		"bad-example.org":  false,
		"example.com.evil": false,
	} {
		if got := cs.HostAllowed(host); got != want {
			t.Errorf("HostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
	for ip, want := range map[string]bool{
		"203.0.113.10":           true,
		"203.0.114.10":           false,
		"2606:4700:4700::111":    true,
		"2606:4700:4701::111":    false,
		"169.254.169.254":        false, // metadata always denied
		"127.0.0.1":              false, // loopback always denied
		"::1":                    false,
		"::ffff:169.254.169.254": false,
	} {
		if got := cs.IPAllowed(net.ParseIP(ip)); got != want {
			t.Errorf("IPAllowed(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestRateLimiterKeyedByCanonicalHostAndTotal(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	// Per-host bucket: 2 rps (500ms interval), burst 1; total is generous.
	l := NewLimiter()
	if d := l.Allow("mf1", "example.com", 2, 100, t0); !d.Allowed {
		t.Fatalf("first request denied: %+v", d)
	}
	d := l.Allow("mf1", "example.com", 2, 100, t0.Add(100*time.Millisecond))
	if d.Allowed || d.Bucket != "host" || d.RetryAfter != 400*time.Millisecond {
		t.Fatalf("expected host rate limit with 400ms retry, got %+v", d)
	}
	// Other host in the same manifest has its own per-host bucket.
	if d := l.Allow("mf1", "other.example.com", 2, 100, t0.Add(100*time.Millisecond)); !d.Allowed {
		t.Fatalf("other host denied: %+v", d)
	}
	// Same canonical host in a different manifest has an independent bucket.
	if d := l.Allow("mf2", "example.com", 2, 100, t0.Add(100*time.Millisecond)); !d.Allowed {
		t.Fatalf("independent manifest host denied: %+v", d)
	}
	// Per-host bucket recovers after the 500ms interval.
	if d := l.Allow("mf1", "example.com", 2, 100, t0.Add(500*time.Millisecond)); !d.Allowed {
		t.Fatalf("host bucket did not recover: %+v", d)
	}

	// Total bucket: 1 rps across all hosts of one manifest, burst 1.
	g := NewLimiter()
	if d := g.Allow("mf1", "a.example.com", 100, 1, t0); !d.Allowed {
		t.Fatalf("total first request denied: %+v", d)
	}
	d = g.Allow("mf1", "b.example.com", 100, 1, t0)
	if d.Allowed || d.Bucket != "total" || d.RetryAfter != time.Second {
		t.Fatalf("expected total rate limit with 1s retry, got %+v", d)
	}
	if d := g.Allow("mf2", "b.example.com", 100, 1, t0); !d.Allowed {
		t.Fatalf("other manifest total bucket should be independent: %+v", d)
	}
	if d := g.Allow("mf1", "b.example.com", 100, 1, t0.Add(time.Second)); !d.Allowed {
		t.Fatalf("total bucket did not recover: %+v", d)
	}
}

func TestRateLimiterConcurrency(t *testing.T) {
	c := NewConcurrencyLimiter()
	r1, ok := c.TryAcquire("mf1", "example.com", 2, 3)
	if !ok {
		t.Fatal("first acquire failed")
	}
	r2, ok := c.TryAcquire("mf1", "example.com", 2, 3)
	if !ok {
		t.Fatal("second acquire failed")
	}
	if _, ok := c.TryAcquire("mf1", "example.com", 2, 3); ok {
		t.Fatal("third acquire for same host should fail")
	}
	if _, ok := c.TryAcquire("mf1", "other.example.com", 2, 3); !ok {
		t.Fatal("other host should acquire")
	}
	if _, ok := c.TryAcquire("mf1", "third.example.com", 2, 3); ok {
		t.Fatal("fourth total acquire should fail")
	}
	r1()
	r1() // idempotent
	if _, ok := c.TryAcquire("mf1", "example.com", 2, 3); !ok {
		t.Fatal("acquire after release should succeed")
	}
	r2()
}

type fakeResolver struct {
	res   Resolution
	err   error
	calls int
}

func (f *fakeResolver) Resolve(_ context.Context, host string) (Resolution, error) {
	f.calls++
	if f.err != nil {
		return Resolution{}, f.err
	}
	out := f.res
	out.Host = host
	out.CNAMEChain = append([]string(nil), f.res.CNAMEChain...)
	out.IPs = append([]net.IP(nil), f.res.IPs...)
	return out, nil
}

type newTestGateOpts struct {
	now      *time.Time
	resolver Resolver
	manifest *Manifest
	limiter  *Limiter
	grantTTL time.Duration
	audit    DecisionSink
	newID    func() (string, error)
}

func newTestGate(t *testing.T, o newTestGateOpts) (*Gate, *fakeResolver) {
	t.Helper()
	pub, priv := testKey(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if o.now != nil {
		now = *o.now
	}
	m := testManifest(now)
	if o.manifest != nil {
		m = *o.manifest
	}
	m.IssuedAt = now.Add(-time.Minute)
	m.NotBefore = now.Add(-time.Minute)
	m.ExpiresAt = now.Add(time.Hour)
	raw := signTestManifest(t, m, "key-1", priv)
	vm, err := VerifyEnvelope(raw, StaticKeyResolver{"key-1": pub}, now)
	if err != nil {
		t.Fatalf("verify test manifest: %v", err)
	}
	fr, _ := o.resolver.(*fakeResolver)
	if fr == nil {
		fr = &fakeResolver{}
	}
	limiter := o.limiter
	if limiter == nil {
		limiter = NewLimiter()
	}
	newID := o.newID
	if newID == nil {
		newID = func() (string, error) { return "dec_test", nil }
	}
	g, err := NewGate(vm, GateOptions{
		Resolver: fr,
		Limiter:  limiter,
		Now:      func() time.Time { return *o.now },
		GrantTTL: o.grantTTL,
		NewID:    newID,
		Audit:    o.audit,
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	// Make sure the caller's now pointer is stable for clock advances.
	*o.now = now
	return g, fr
}

func TestGateDNSRebindingPinsResolvedIPAndRejectsOutOfScopeAnswers(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}
	manifest := testManifest(clock)
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, manifest: &manifest})
	// newTestGate uses supplied fake only if type assertion matches; it does.
	g.resolver = res

	grant, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "Example.COM.", Port: 443, Scheme: "https"})
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if grant.CanonicalHost != "example.com" || len(grant.PinnedIPs) != 1 || grant.PinnedIPs[0] != "203.0.113.10" {
		t.Fatalf("unexpected grant: %+v", grant)
	}
	if grant.RateKey != "mf_test_001|example.com" {
		t.Fatalf("rate key = %q", grant.RateKey)
	}
	if grant.DecisionID != "dec_test" {
		t.Fatalf("decision id = %q", grant.DecisionID)
	}

	// DNS answer changes after authorization to an out-of-scope/loopback IP.
	clock = clock.Add(time.Second)
	res.res.IPs = []net.IP{net.ParseIP("127.0.0.1")}
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrIPDenied) {
		t.Fatalf("rebinding error = %v, want ErrIPDenied", err)
	}

	// The previously issued grant still dials only its pinned IP; the dialer
	// never consults DNS and therefore cannot observe the new answer.
	fake := &recordingDialer{err: errors.New("stop")}
	d, err := NewPinnedDialer(grant, fake)
	if err != nil {
		t.Fatal(err)
	}
	d.WithClock(func() time.Time { return clock })
	_, _ = d.DialContext(context.Background(), "tcp", "example.com:443")
	if len(fake.addrs) != 1 || fake.addrs[0] != "203.0.113.10:443" {
		t.Fatalf("dialed addresses = %v, want [203.0.113.10:443]", fake.addrs)
	}
	if res.calls != 2 {
		t.Fatalf("resolver calls = %d, want 2", res.calls)
	}
}

type recordingDialer struct {
	addrs []string
	err   error
}

func (r *recordingDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	r.addrs = append(r.addrs, address)
	return nil, r.err
}

func TestGateCNAMEChainEscapeAndWildcard(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	res := &fakeResolver{res: Resolution{
		CNAMEChain: []string{"evil.example.net"},
		IPs:        []net.IP{net.ParseIP("203.0.113.10")},
	}}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res})
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrCNAMEOutOfScope) {
		t.Fatalf("cname escape error = %v, want ErrCNAMEOutOfScope", err)
	}

	// Every hop allowed: sub.example.org -> cdn.example.org.
	clock = clock.Add(time.Second)
	res.res = Resolution{
		CNAMEChain: []string{"cdn.example.org"},
		IPs:        []net.IP{net.ParseIP("203.0.113.11")},
	}
	grant, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "sub.example.org", Port: 443, Scheme: "https"})
	if err != nil {
		t.Fatalf("wildcard cname authorize: %v", err)
	}
	if len(grant.CNAMEChain) != 1 || grant.CNAMEChain[0] != "cdn.example.org" {
		t.Fatalf("cname chain not recorded: %+v", grant.CNAMEChain)
	}

	// CNAME pointing directly to an IP literal is always rejected.
	clock = clock.Add(time.Second)
	res.res = Resolution{CNAMEChain: []string{"203.0.113.10"}, IPs: []net.IP{net.ParseIP("203.0.113.10")}}
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrCNAMEOutOfScope) {
		t.Fatalf("cname to IP error = %v, want ErrCNAMEOutOfScope", err)
	}
}

func TestGateIPv4IPv6MismatchRejectsEntireAttempt(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	res := &fakeResolver{res: Resolution{IPs: []net.IP{
		net.ParseIP("203.0.113.10"),
		net.ParseIP("2606:4700:4701::1111"), // outside 2606:4700:4700::/48
	}}}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res})
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrIPDenied) {
		t.Fatalf("mixed-family error = %v, want ErrIPDenied", err)
	}
	// Both families in scope succeeds and pins both.
	res.res.IPs = []net.IP{net.ParseIP("203.0.113.10"), net.ParseIP("2606:4700:4700::1111")}
	clock = clock.Add(time.Second)
	grant, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"})
	if err != nil {
		t.Fatalf("dual-stack authorize: %v", err)
	}
	if len(grant.PinnedIPs) != 2 {
		t.Fatalf("pinned ips = %v", grant.PinnedIPs)
	}
}

func TestGateHardDeniedIPAndPolicyChecks(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := testManifest(clock)
	m.Scope.CIDRs = []string{"0.0.0.0/0", "::/0"}
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("169.254.169.254")}}}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, manifest: &m})
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "203.0.113.10", Port: 443, Scheme: "https"}); err == nil {
		// Direct in-scope IP literal path (not hard-denied).
	} else {
		t.Fatalf("authorized public IP literal rejected: %v", err)
	}
	clock = clock.Add(time.Second)
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "169.254.169.254", Port: 443, Scheme: "https"}); !errors.Is(err, ErrIPDenied) {
		t.Fatalf("metadata IP error = %v, want ErrIPDenied", err)
	}
	clock = clock.Add(time.Second)
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrIPDenied) {
		t.Fatalf("resolved metadata IP error = %v, want ErrIPDenied", err)
	}
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 22, Scheme: "https"}); !errors.Is(err, ErrPortDenied) {
		t.Fatalf("port error = %v, want ErrPortDenied", err)
	}
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "ftp"}); !errors.Is(err, ErrSchemeDenied) {
		t.Fatalf("scheme error = %v, want ErrSchemeDenied", err)
	}
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "evil.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrHostDenied) {
		t.Fatalf("host error = %v, want ErrHostDenied", err)
	}
}

func TestGateRateLimitUsesCanonicalHostname(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := testManifest(clock)
	m.Limits.MaxRPSPerHost = 2
	m.Limits.MaxTotalRPS = 100
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, manifest: &m})
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "Example.COM.", Port: 443, Scheme: "https"}); err != nil {
		t.Fatalf("first authorize: %v", err)
	}
	clock = clock.Add(100 * time.Millisecond)
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second authorize error = %v, want ErrRateLimited", err)
	}
	if res.calls != 1 {
		t.Fatalf("resolver calls = %d, want 1 (rate limit before DNS)", res.calls)
	}
}

func TestPinnedDialerRejectsForgedAndExpiredGrants(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, grantTTL: 30 * time.Second})
	grant, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"})
	if err != nil {
		t.Fatal(err)
	}
	// Forged literal (no gate pointer) is unusable.
	forged := &ConnectGrant{CanonicalHost: "example.com", Port: 443, PinnedIPs: []string{"203.0.113.10"}}
	if _, err := NewPinnedDialer(forged, &recordingDialer{}); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("forged grant error = %v, want ErrGrantInvalid", err)
	}
	fake := &recordingDialer{err: errors.New("stop")}
	d, err := NewPinnedDialer(grant, fake)
	if err != nil {
		t.Fatal(err)
	}
	d.WithClock(func() time.Time { return clock.Add(31 * time.Second) })
	if _, err := d.DialContext(context.Background(), "tcp", "example.com:443"); !errors.Is(err, ErrGrantExpired) {
		t.Fatalf("expired grant error = %v, want ErrGrantExpired", err)
	}
	d.WithClock(func() time.Time { return clock })
	if _, err := d.DialContext(context.Background(), "tcp", "other.example.com:443"); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("host mismatch error = %v, want ErrGrantInvalid", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "example.com:8443"); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("port mismatch error = %v, want ErrGrantInvalid", err)
	}
}

// --- Regression tests: domain-only scoping, private-IP hard-deny, exclude_domains ---

// A manifest scoped only by domains (no cidrs at all) must still be able to
// resolve and authorize a connection. Before this was fixed, every resolved
// IP was checked against CompiledScope.IPAllowed, which denies unconditionally
// when cidrs is empty - making every domain-only manifest (the common
// bug-bounty case: a wildcard domain behind a CDN with rotating IPs) unusable
// regardless of what it resolved to.
func TestGateDomainOnlyManifestResolvesSuccessfully(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("93.184.216.34")}}}
	manifest := testManifest(clock)
	manifest.Scope.CIDRs = nil
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, manifest: &manifest})
	grant, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"})
	if err != nil {
		t.Fatalf("domain-only manifest should authorize a public resolved IP: %v", err)
	}
	if len(grant.PinnedIPs) != 1 || grant.PinnedIPs[0] != "93.184.216.34" {
		t.Fatalf("unexpected pinned ips: %v", grant.PinnedIPs)
	}
}

// When a manifest DOES declare cidrs alongside domains, a resolved IP outside
// every declared range is still rejected (TestGateIPv4IPv6MismatchRejectsEntireAttempt
// covers this directly); this test only re-asserts it holds for a single-family
// mismatch too, guarding against a regression that drops the check entirely.
func TestGateDomainWithCIDRsStillRejectsOutOfRangeResolution(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("198.51.100.1")}}} // outside 203.0.113.0/24
	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res})
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrIPDenied) {
		t.Fatalf("resolved ip outside every scope cidr: err = %v, want ErrIPDenied", err)
	}
}

// Private (RFC 1918) and CGNAT ranges must never be dialable even when a
// manifest's cidrs explicitly include them (e.g. an overly broad 0.0.0.0/0),
// matching the README's documented hard-deny contract.
func TestGateHardDeniesPrivateAndCGNATRanges(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := testManifest(clock)
	m.Scope.CIDRs = []string{"0.0.0.0/0", "::/0"}
	for _, ip := range []string{"10.1.2.3", "172.16.0.1", "192.168.1.1", "100.80.0.1"} {
		res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP(ip)}}}
		g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, manifest: &m})
		if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "example.com", Port: 443, Scheme: "https"}); !errors.Is(err, ErrIPDenied) {
			t.Fatalf("private/CGNAT ip %s: err = %v, want ErrIPDenied", ip, err)
		}
		clock = clock.Add(time.Second)
	}
}

// exclude_domains always wins over a matching inclusion, however broad.
func TestGateExcludeDomainsWinsOverWildcardAndCIDR(t *testing.T) {
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := testManifest(clock)
	m.Scope.Domains = []string{"*.example.org"}
	m.Scope.ExcludeDomains = []string{"admin.example.org", "*.internal.example.org"}
	res := &fakeResolver{res: Resolution{IPs: []net.IP{net.ParseIP("203.0.113.10")}}}

	g, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, manifest: &m})
	if _, err := g.AuthorizeConnect(context.Background(), ConnectRequest{Host: "www.example.org", Port: 443, Scheme: "https"}); err != nil {
		t.Fatalf("non-excluded subdomain should be allowed: %v", err)
	}
	clock = clock.Add(time.Second)
	g2, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, manifest: &m})
	if _, err := g2.AuthorizeConnect(context.Background(), ConnectRequest{Host: "admin.example.org", Port: 443, Scheme: "https"}); !errors.Is(err, ErrHostDenied) {
		t.Fatalf("exact-excluded host: err = %v, want ErrHostDenied", err)
	}
	clock = clock.Add(time.Second)
	g3, _ := newTestGate(t, newTestGateOpts{now: &clock, resolver: res, manifest: &m})
	if _, err := g3.AuthorizeConnect(context.Background(), ConnectRequest{Host: "db.internal.example.org", Port: 443, Scheme: "https"}); !errors.Is(err, ErrHostDenied) {
		t.Fatalf("wildcard-excluded subtree: err = %v, want ErrHostDenied", err)
	}
}
