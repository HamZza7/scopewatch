package prober

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hamzza7/scopewatch/internal/scopegate"
)

var (
	ErrMethodNotAllowed = errors.New("prober: only GET and HEAD are allowed")
	ErrInvalidRequest   = errors.New("prober: invalid probe request")
	ErrCircuitOpen      = errors.New("prober: circuit breaker open")
	ErrTooManyRedirects = errors.New("prober: too many redirects")
	ErrSchemeDowngrade  = errors.New("prober: redirect would downgrade https to http")
	ErrInvalidRedirect  = errors.New("prober: invalid redirect")
)

const (
	DefaultMaxResponseBytes = 10 << 20 // 10 MiB hard cap
	DefaultMaxRedirects     = 5
)

// Config controls collector limits. Zero values get safe defaults.
type Config struct {
	MaxResponseBytes      int64
	TotalTimeout          time.Duration
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	MaxRedirects          int
	UserAgent             string
	Dialer                scopegate.TCPDialer // test/instrumentation injection; nil uses real pinned net.Dialer
	BaseTLSConfig         *tls.Config         // optional custom roots; ServerName is always pinned to the grant host
	Now                   func() time.Time
	// Sleep, if set, replaces the real timer authorizeHop uses to wait out a
	// rate-limit retry_after between hops. Production code leaves this nil
	// and gets a real, context-bounded sleep; tests can inject an
	// instantaneous or fake-clock-driven implementation so a tight
	// max_rps_per_host does not make the test suite slow.
	Sleep func(ctx context.Context, d time.Duration) error
}

func (c Config) withDefaults() Config {
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if c.TotalTimeout <= 0 {
		c.TotalTimeout = 30 * time.Second
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 5 * time.Second
	}
	if c.TLSHandshakeTimeout <= 0 {
		c.TLSHandshakeTimeout = 5 * time.Second
	}
	if c.ResponseHeaderTimeout <= 0 {
		c.ResponseHeaderTimeout = 10 * time.Second
	}
	if c.MaxRedirects <= 0 {
		c.MaxRedirects = DefaultMaxRedirects
	}
	if c.UserAgent == "" {
		c.UserAgent = "scopewatch-prober/0.1"
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = realSleep
	}
	return c
}

func realSleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ProbeRequest is a single logical collection request. Host must not include a
// port; port is explicit so the canonical rate key remains port-independent.
type ProbeRequest struct {
	Host    string
	Port    int
	Scheme  string
	Method  string
	Path    string
	Headers http.Header
}

// RedirectHop records one manually followed redirect.
type RedirectHop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Location   string `json:"location"`
}

// ProbeResult captures the bounded observation of one probe, including the
// decision IDs and redirect hops used along the way.
type ProbeResult struct {
	DecisionID    string        `json:"decision_id"`
	DecisionIDs   []string      `json:"decision_ids"`
	ManifestID    string        `json:"manifest_id"`
	CanonicalHost string        `json:"canonical_hostname"`
	URL           string        `json:"url"`
	FinalURL      string        `json:"final_url,omitempty"`
	Method        string        `json:"method"`
	StatusCode    int           `json:"status_code"`
	Headers       http.Header   `json:"headers,omitempty"`
	Body          []byte        `json:"-"`
	BodyBytes     int64         `json:"body_bytes"`
	BodyTruncated bool          `json:"body_truncated"`
	Redirects     []RedirectHop `json:"redirects,omitempty"`
	CircuitOpened bool          `json:"circuit_opened,omitempty"`
	StartedAt     time.Time     `json:"started_at"`
	DurationMS    int64         `json:"duration_ms"`
}

// Prober performs scope-gated HTTP probes with bounded resources and a
// 429/403 circuit breaker.
type Prober struct {
	gate    *scopegate.Gate
	breaker *CircuitBreaker
	cfg     Config
}

func New(gate *scopegate.Gate, breaker *CircuitBreaker, cfg Config) (*Prober, error) {
	if gate == nil {
		return nil, errors.New("prober: nil gate")
	}
	cfg = cfg.withDefaults()
	if breaker == nil {
		breaker = NewBreaker(BreakerOptions{Now: cfg.Now})
	}
	return &Prober{gate: gate, breaker: breaker, cfg: cfg}, nil
}

func (p *Prober) Breaker() *CircuitBreaker { return p.breaker }

// maxRateLimitRetries bounds how many times one hop re-asks the Scope Gate
// after a rate-limit denial before giving up and surfacing the error.
const maxRateLimitRetries = 4

// maxRateLimitWait caps how long authorizeHop sleeps for a single retry, so a
// manifest with a very small max_rps_per_host cannot stall one probe for an
// unbounded time; the caller's overall timeout remains the hard ceiling.
const maxRateLimitWait = 2 * time.Second

// authorizeHop calls Gate.AuthorizeConnect and, when the Gate denies the
// connection only because the GCRA rate limiter has not yet refilled, waits
// out the reported retry_after and asks again (bounded by maxRateLimitRetries
// and the caller's context deadline). This matters most for same-host
// redirects: a hop immediately following the initial request would otherwise
// always lose the race against a tight max_rps_per_host and the whole probe
// would fail before ever reaching the redirect target. Any other deny (scope,
// manifest validity, DNS, audit) is returned immediately without waiting.
func (p *Prober) authorizeHop(ctx context.Context, req scopegate.ConnectRequest) (*scopegate.ConnectGrant, error) {
	for attempt := 0; ; attempt++ {
		grant, err := p.gate.AuthorizeConnect(ctx, req)
		if err == nil {
			return grant, nil
		}
		var rlErr *scopegate.RateLimitError
		if attempt >= maxRateLimitRetries || !errors.As(err, &rlErr) {
			return nil, err
		}
		wait := rlErr.RetryAfter
		if wait <= 0 {
			wait = 10 * time.Millisecond
		}
		if wait > maxRateLimitWait {
			wait = maxRateLimitWait
		}
		if err := p.cfg.Sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

type target struct {
	scheme string
	host   string
	port   int
	uri    string // path plus optional query, always starts with "/"
}

// Probe authorizes, sends, reads and records exactly one logical HTTP probe.
// Every redirect hop re-runs the full Scope Gate (DNS pinning + scope checks)
// and uses a fresh, single-use HTTP transport bound to the new grant.
func (p *Prober) Probe(ctx context.Context, req ProbeRequest) (*ProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("%w: %s", ErrMethodNotAllowed, method)
	}
	if req.Port < 1 || req.Port > 65535 {
		return nil, fmt.Errorf("%w: invalid port %d", ErrInvalidRequest, req.Port)
	}
	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: invalid scheme %q", ErrInvalidRequest, req.Scheme)
	}
	uri := strings.TrimSpace(req.Path)
	if uri == "" {
		uri = "/"
	}
	if strings.Contains(uri, "://") || strings.HasPrefix(uri, "//") {
		return nil, fmt.Errorf("%w: path must be relative", ErrInvalidRequest)
	}
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	canonicalHost, err := scopegate.CanonicalHostname(req.Host)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}

	overallCtx, cancel := context.WithTimeout(ctx, p.cfg.TotalTimeout)
	defer cancel()

	result := &ProbeResult{
		ManifestID:    p.gate.Manifest().ManifestID,
		CanonicalHost: canonicalHost,
		Method:        method,
		StartedAt:     p.cfg.Now(),
	}
	startReal := time.Now()
	defer func() { result.DurationMS = time.Since(startReal).Milliseconds() }()

	cur := target{scheme: scheme, host: canonicalHost, port: req.Port, uri: uri}
	headers := cloneHeaders(req.Headers)
	manifestID := p.gate.Manifest().ManifestID

	for {
		// Canonicalize every hop hostname before keying circuit state; redirect
		// Location values are untrusted and may use mixed case or a trailing dot.
		canonHop, cerr := scopegate.CanonicalHostname(cur.host)
		if cerr != nil {
			return result, fmt.Errorf("%w: %v", ErrInvalidRedirect, cerr)
		}
		cur.host = canonHop

		// Check circuit before consuming a rate token or DNS query. Allow
		// reserves the single half-open slot when the cooldown has elapsed;
		// every code path below that can fail after this point calls
		// breaker.Record (directly or via the conditional helper) so the slot
		// can never leak.
		allow := p.breaker.Allow(manifestID, cur.host)
		if !allow.Allowed {
			return result, fmt.Errorf("%w: state=%s retry_after=%s", ErrCircuitOpen, allow.State, allow.RetryAfter)
		}
		failHop := func(err error) (*ProbeResult, error) {
			if allow.HalfOpen {
				p.breaker.Record(manifestID, cur.host, 0)
			}
			return result, err
		}

		grant, err := p.authorizeHop(overallCtx, scopegate.ConnectRequest{
			Host:   cur.host,
			Port:   cur.port,
			Scheme: cur.scheme,
		})
		if err != nil {
			return failHop(err)
		}
		result.DecisionID = grant.DecisionID
		result.DecisionIDs = append(result.DecisionIDs, grant.DecisionID)
		result.CanonicalHost = grant.CanonicalHost
		cur.host = grant.CanonicalHost
		cur.scheme = grant.Scheme
		cur.port = grant.Port

		tr, err := scopegate.NewPinnedTransport(grant, scopegate.PinnedTransportOptions{
			Dialer:                p.cfg.Dialer,
			DialTimeout:           p.cfg.DialTimeout,
			TLSHandshakeTimeout:   p.cfg.TLSHandshakeTimeout,
			ResponseHeaderTimeout: p.cfg.ResponseHeaderTimeout,
			BaseTLSConfig:         p.cfg.BaseTLSConfig,
			Now:                   p.cfg.Now,
		})
		if err != nil {
			return failHop(err)
		}
		client := &http.Client{
			Transport: tr,
			Timeout:   p.cfg.TotalTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		rawURL := canonicalProbeURL(grant.Scheme, grant.CanonicalHost, grant.Port, cur.uri)
		u, err := url.Parse(rawURL)
		if err != nil {
			tr.CloseIdleConnections()
			return failHop(fmt.Errorf("%w: %v", ErrInvalidRequest, err))
		}
		if u.User != nil {
			tr.CloseIdleConnections()
			return failHop(fmt.Errorf("%w: userinfo not allowed", ErrInvalidRequest))
		}
		if result.URL == "" {
			result.URL = rawURL
		}
		result.FinalURL = rawURL

		hreq, err := http.NewRequestWithContext(overallCtx, method, rawURL, nil)
		if err != nil {
			tr.CloseIdleConnections()
			return failHop(fmt.Errorf("%w: %v", ErrInvalidRequest, err))
		}
		for k, vs := range headers {
			for _, v := range vs {
				hreq.Header.Add(k, v)
			}
		}
		if hreq.Header.Get("User-Agent") == "" {
			hreq.Header.Set("User-Agent", p.cfg.UserAgent)
		}

		resp, err := client.Do(hreq)
		if err != nil {
			tr.CloseIdleConnections()
			p.breaker.Record(manifestID, cur.host, 0)
			return result, err
		}
		rec := p.breaker.Record(manifestID, cur.host, resp.StatusCode)
		if rec.Opened {
			result.CircuitOpened = true
		}

		data, readErr := io.ReadAll(io.LimitReader(resp.Body, p.cfg.MaxResponseBytes+1))
		_ = resp.Body.Close()
		tr.CloseIdleConnections()
		if int64(len(data)) > p.cfg.MaxResponseBytes {
			data = data[:p.cfg.MaxResponseBytes]
			result.BodyTruncated = true
		}
		result.StatusCode = resp.StatusCode
		result.Headers = resp.Header.Clone()
		result.Body = data
		result.BodyBytes = int64(len(data))
		result.FinalURL = rawURL
		if readErr != nil {
			return result, fmt.Errorf("prober: read body: %w", readErr)
		}

		loc := resp.Header.Get("Location")
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
			if len(result.Redirects) >= p.cfg.MaxRedirects {
				return result, fmt.Errorf("%w: exceeded %d", ErrTooManyRedirects, p.cfg.MaxRedirects)
			}
			locURL, err := resp.Location()
			if err != nil {
				return result, fmt.Errorf("%w: %v", ErrInvalidRedirect, err)
			}
			nextScheme := strings.ToLower(locURL.Scheme)
			if nextScheme != "http" && nextScheme != "https" {
				return result, fmt.Errorf("%w: scheme %q", ErrInvalidRedirect, locURL.Scheme)
			}
			if locURL.User != nil {
				return result, fmt.Errorf("%w: userinfo not allowed", ErrInvalidRedirect)
			}
			// Never allow a redirect to weaken transport security.
			if grant.Scheme == "https" && nextScheme == "http" {
				return result, ErrSchemeDowngrade
			}
			nextHost := locURL.Hostname()
			if nextHost == "" {
				return result, fmt.Errorf("%w: missing host", ErrInvalidRedirect)
			}
			nextPort := 0
			if ps := locURL.Port(); ps != "" {
				nextPort, err = strconv.Atoi(ps)
				if err != nil || nextPort < 1 || nextPort > 65535 {
					return result, fmt.Errorf("%w: bad port %q", ErrInvalidRedirect, ps)
				}
			} else if nextScheme == "https" {
				nextPort = 443
			} else {
				nextPort = 80
			}
			result.Redirects = append(result.Redirects, RedirectHop{
				URL:        rawURL,
				StatusCode: resp.StatusCode,
				Location:   loc,
			})
			nextURI := locURL.RequestURI()
			if nextURI == "" {
				nextURI = "/"
			}
			cur = target{scheme: nextScheme, host: nextHost, port: nextPort, uri: nextURI}
			headers = redirectHeaders(headers)
			continue
		}
		return result, nil
	}
}

// canonicalProbeURL renders a URL with the default port omitted (so the Host
// header stays canonical) and explicit non-default ports preserved.
func canonicalProbeURL(scheme, canonicalHost string, port int, uri string) string {
	host := canonicalHost
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
		host = net.JoinHostPort(canonicalHost, strconv.Itoa(port))
	}
	return scheme + "://" + host + uri
}

func cloneHeaders(in http.Header) http.Header {
	out := make(http.Header)
	if in == nil {
		return out
	}
	for k, vs := range in {
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "", "host", "connection", "transfer-encoding", "upgrade", "proxy-connection", "content-length":
			continue
		}
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	return out
}

func redirectHeaders(in http.Header) http.Header {
	out := cloneHeaders(in)
	for _, k := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
		out.Del(k)
	}
	return out
}
