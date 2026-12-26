package scopegate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/hamzza7/scopewatch/internal/observability"
)

var (
	ErrSchemeDenied    = errors.New("scopegate: scheme out of scope")
	ErrPortDenied      = errors.New("scopegate: port out of scope")
	ErrHostDenied      = errors.New("scopegate: host out of scope")
	ErrCNAMEOutOfScope = errors.New("scopegate: cname hop out of scope")
	ErrIPDenied        = errors.New("scopegate: ip out of scope or hard-denied")
	ErrNoIPs           = errors.New("scopegate: resolution returned no addresses")
	ErrRateLimited     = errors.New("scopegate: rate limit exceeded")
	ErrGrantInvalid    = errors.New("scopegate: connect grant invalid")
	ErrGrantExpired    = errors.New("scopegate: connect grant expired")
	ErrResolveFailed   = errors.New("scopegate: dns resolution failed")
)

// RateLimitError is the concrete error returned when a GCRA bucket denies a
// connection. It wraps ErrRateLimited (errors.Is still matches) and carries
// the bucket name and the duration a caller should wait before retrying, so
// callers do not need to parse the error string.
type RateLimitError struct {
	Bucket     string
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("%s: bucket=%s retry_after=%s", ErrRateLimited.Error(), e.Bucket, e.RetryAfter)
}

func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

// ConnectRequest describes exactly one outbound connection attempt. Host is a
// hostname or IP literal without port. SessionID is optional correlation
// metadata that is copied into the audit ledger decision record.
type ConnectRequest struct {
	Host      string
	Port      int
	Scheme    string
	SessionID string
}

// ConnectGrant is a short-lived, connection-scoped authorization produced by
// Gate.AuthorizeConnect. The unexported gate pointer makes zero-value and
// hand-constructed grants unusable by PinnedDialer.
type ConnectGrant struct {
	DecisionID    string    `json:"decision_id"`
	ManifestID    string    `json:"manifest_id"`
	ManifestHash  string    `json:"manifest_hash"`
	CanonicalHost string    `json:"canonical_hostname"`
	RateKey       string    `json:"rate_key"`
	Scheme        string    `json:"scheme"`
	Port          int       `json:"port"`
	PinnedIPs     []string  `json:"pinned_ips"`
	CNAMEChain    []string  `json:"cname_chain,omitempty"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`

	gate *Gate
}

type GateOptions struct {
	Resolver Resolver
	Limiter  *Limiter
	Now      func() time.Time
	GrantTTL time.Duration
	NewID    func() (string, error)
	// Audit, when non-nil, receives one DecisionRecord for every allow and
	// every deny produced by AuthorizeConnect. Allow decisions are only
	// returned after Audit.RecordDecision succeeds (fail-closed).
	Audit DecisionSink
	// Metrics, when non-nil, observes every AuthorizeConnect outcome,
	// latency and audit failure. It is nil-safe.
	Metrics *observability.Metrics
	// Tracer, when non-nil, receives one "scopegate.authorize_connect" span
	// per AuthorizeConnect call. When nil, the OpenTelemetry global tracer
	// named "scopewatch/scopegate" is used.
	Tracer trace.Tracer
}

// Gate holds one verified manifest and mints connection grants.
type Gate struct {
	verified *VerifiedManifest
	scope    *CompiledScope
	resolver Resolver
	limiter  *Limiter
	now      func() time.Time
	grantTTL time.Duration
	newID    func() (string, error)
	audit    DecisionSink
	metrics  *observability.Metrics
	tracer   trace.Tracer
}

func NewGate(verified *VerifiedManifest, opts GateOptions) (*Gate, error) {
	if verified == nil {
		return nil, errors.New("scopegate: nil verified manifest")
	}
	scope, err := CompileScope(verified.Manifest.Scope)
	if err != nil {
		return nil, err
	}
	limiter := opts.Limiter
	if limiter == nil {
		limiter = NewLimiter()
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = NetResolver{}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	ttl := opts.GrantTTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	newID := opts.NewID
	if newID == nil {
		newID = randomDecisionID
	}
	tracer := opts.Tracer
	if tracer == nil {
		tracer = otel.Tracer("scopewatch/scopegate")
	}
	return &Gate{
		verified: verified,
		scope:    scope,
		resolver: resolver,
		limiter:  limiter,
		now:      nowFn,
		grantTTL: ttl,
		newID:    newID,
		audit:    opts.Audit,
		metrics:  opts.Metrics,
		tracer:   tracer,
	}, nil
}

func randomDecisionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "dec_" + hex.EncodeToString(b[:]), nil
}

func (g *Gate) Manifest() Manifest    { return g.verified.Manifest }
func (g *Gate) ManifestHash() string  { return g.verified.ManifestHash }
func (g *Gate) Scope() *CompiledScope { return g.scope }

// Resolver returns the DNS resolver this Gate authorizes connections with
// (already defaulted to NetResolver{} if none was supplied to NewGate), so
// a caller doing its own DNS work on this manifest's behalf - such as
// active subdomain discovery - resolves candidates exactly the way a real
// probe through this Gate would.
func (g *Gate) Resolver() Resolver { return g.resolver }

// AuthorizeConnect re-validates manifest validity, scope, DNS pinning and
// rate limits before every connection. Callers must invoke it for every new
// connection, redirect hop and retry; grants are never cached by the Gate.
//
// Every call that reaches a decision generates a fresh decision_id and, when
// an Audit sink is configured, records exactly one allow or deny record with
// that same decision_id. An allow is returned only after the audit record is
// durably written; an audit failure on allow is fail-closed.
//
// Each call records exactly one metric outcome: "allow" (reason "allowed"),
// "deny" (with the stable deny reason code), "audit_error" (reason
// "audit_failed", allow blocked by a failed audit write) or "error" (reason
// "decision_id_failed"). Each call also emits one span named
// "scopegate.authorize_connect" with asm.* attributes.
func (g *Gate) AuthorizeConnect(ctx context.Context, req ConnectRequest) (*ConnectGrant, error) {
	started := time.Now()
	ctx, span := g.startSpan(ctx, req)

	var rec DecisionRecord
	outcome := "error"
	reason := "decision_id_failed"
	auditFailed := false
	defer func() {
		attrs := []attribute.KeyValue{
			attribute.String("asm.outcome", outcome),
			attribute.String("asm.reason_code", reason),
		}
		if rec.CanonicalHost != "" {
			attrs = append(attrs, attribute.String("asm.canonical_hostname", rec.CanonicalHost))
		}
		if rec.RateKey != "" {
			attrs = append(attrs, attribute.String("asm.rate_key", rec.RateKey))
		}
		if rec.Allowed {
			attrs = append(attrs, attribute.Bool("asm.allowed", true))
		} else if outcome == "deny" {
			attrs = append(attrs, attribute.Bool("asm.allowed", false))
		}
		span.SetAttributes(attrs...)
		if auditFailed {
			g.metrics.AuditFailure()
		}
		g.metrics.ScopeDecision(outcome, reason, time.Since(started))
		span.End()
	}()

	decisionID, err := g.newID()
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "decision id generation failed")
		return nil, fmt.Errorf("scopegate: decision id: %w", err)
	}
	span.SetAttributes(attribute.String("asm.decision_id", decisionID))
	now := g.now()
	rec = DecisionRecord{
		DecisionID:    decisionID,
		ManifestID:    g.verified.Manifest.ManifestID,
		ManifestHash:  g.verified.ManifestHash,
		SessionID:     req.SessionID,
		RequestedHost: req.Host,
		Port:          req.Port,
		Scheme:        req.Scheme,
		DecidedAt:     now.UTC(),
	}
	grant, derr := g.authorize(ctx, req, now, decisionID, &rec)
	if derr != nil {
		rec.ReasonCode = denyReasonCode(derr)
		rec.Reason = derr.Error()
		outcome = "deny"
		reason = rec.ReasonCode
		if g.audit != nil {
			if aerr := g.audit.RecordDecision(ctx, rec); aerr != nil {
				auditFailed = true
				span.RecordError(aerr)
				span.SetStatus(codes.Error, "audit write failed")
				return nil, fmt.Errorf("%w (audit of denied decision %s failed: %w: %w)", derr, decisionID, ErrAuditFailed, aerr)
			}
		}
		return nil, derr
	}
	rec.Allowed = true
	rec.CanonicalHost = grant.CanonicalHost
	rec.Scheme = grant.Scheme
	rec.Port = grant.Port
	rec.RateKey = grant.RateKey
	rec.Grant = grant
	outcome = "allow"
	reason = "allowed"
	if g.audit != nil {
		if aerr := g.audit.RecordDecision(ctx, rec); aerr != nil {
			auditFailed = true
			outcome = "audit_error"
			reason = "audit_failed"
			span.RecordError(aerr)
			span.SetStatus(codes.Error, "audit write failed")
			return nil, fmt.Errorf("%w: allow decision %s: %w", ErrAuditFailed, decisionID, aerr)
		}
	}
	return grant, nil
}

func (g *Gate) startSpan(ctx context.Context, req ConnectRequest) (context.Context, trace.Span) {
	tracer := g.tracer
	if tracer == nil {
		tracer = otel.Tracer("scopewatch/scopegate")
	}
	return tracer.Start(ctx, "scopegate.authorize_connect",
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(
			attribute.String("asm.manifest_id", g.verified.Manifest.ManifestID),
			attribute.String("asm.session_id", req.SessionID),
			attribute.String("asm.requested_host", req.Host),
			attribute.Int("asm.port", req.Port),
			attribute.String("asm.scheme", req.Scheme),
		))
}

// authorize performs the actual policy checks and fills rec as information
// becomes known. It never writes to the audit sink; AuthorizeConnect owns the
// single allow/deny audit record for the decision.
func (g *Gate) authorize(ctx context.Context, req ConnectRequest, now time.Time, decisionID string, rec *DecisionRecord) (*ConnectGrant, error) {
	m := g.verified.Manifest
	if now.Before(m.NotBefore) {
		return nil, ErrManifestNotYet
	}
	if !now.Before(m.ExpiresAt) {
		return nil, ErrManifestExpired
	}
	scheme := req.Scheme
	if scheme == "" {
		scheme = "https"
	}
	rec.Scheme = scheme
	if !g.scope.SchemeAllowed(scheme) {
		return nil, fmt.Errorf("%w: %s", ErrSchemeDenied, scheme)
	}
	if !g.scope.PortAllowed(req.Port) {
		return nil, fmt.Errorf("%w: %d", ErrPortDenied, req.Port)
	}

	canonicalHost, err := CanonicalHostname(req.Host)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHostDenied, err)
	}
	rec.CanonicalHost = canonicalHost
	rec.RateKey = m.ManifestID + "|" + canonicalHost
	ipLiteral, _ := ParseIPLiteral(req.Host)
	if ipLiteral == nil {
		if !g.scope.HostAllowed(canonicalHost) {
			return nil, fmt.Errorf("%w: %s", ErrHostDenied, canonicalHost)
		}
	} else if HardDeniedIP(ipLiteral) || !g.scope.IPAllowed(ipLiteral) {
		return nil, fmt.Errorf("%w: %s", ErrIPDenied, ipLiteral.String())
	}

	// Rate-limit key is strictly (manifest_id, canonical_hostname), port excluded.
	decision := g.limiter.Allow(m.ManifestID, canonicalHost, m.Limits.MaxRPSPerHost, m.Limits.MaxTotalRPS, now)
	if !decision.Allowed {
		return nil, &RateLimitError{Bucket: decision.Bucket, RetryAfter: decision.RetryAfter}
	}

	var pinned []string
	var chain []string
	if ipLiteral != nil {
		pinned = []string{ipLiteral.String()}
	} else {
		res, err := g.resolver.Resolve(ctx, canonicalHost)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrResolveFailed, canonicalHost, err)
		}
		seen := make(map[string]struct{}, len(res.CNAMEChain))
		for _, hopRaw := range res.CNAMEChain {
			hop, err := CanonicalHostname(hopRaw)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid hop %q", ErrCNAMEOutOfScope, hopRaw)
			}
			if _, ok := seen[hop]; ok {
				return nil, fmt.Errorf("%w: cname loop at %s", ErrCNAMEOutOfScope, hop)
			}
			seen[hop] = struct{}{}
			if hop == canonicalHost {
				continue
			}
			if ip, _ := ParseIPLiteral(hop); ip != nil {
				return nil, fmt.Errorf("%w: cname points to IP literal %s", ErrCNAMEOutOfScope, hop)
			}
			if !g.scope.HostAllowed(hop) {
				return nil, fmt.Errorf("%w: %s", ErrCNAMEOutOfScope, hop)
			}
			chain = append(chain, hop)
		}
		if len(res.IPs) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrNoIPs, canonicalHost)
		}
		// Fail closed: every returned A/AAAA record must clear the hard
		// denylist (loopback/link-local/metadata/private/etc.) regardless of
		// how the hostname reached scope. This is what makes DNS rebinding
		// useless: whatever a resolver answers, it can never land the dialer
		// on a forbidden address class.
		//
		// A resolved IP is additionally required to fall inside a scope CIDR
		// only when the manifest actually declares any cidrs: a manifest that
		// pairs domains with cidrs is deliberately pinning that domain's
		// expected infrastructure, and a resolved answer outside every listed
		// range (e.g. a hijacked or mismatched DNS/BGP answer) should still be
		// rejected even though it clears the hard denylist. But when a
		// manifest declares no cidrs at all, HostAllowed(canonicalHost) is the
		// only authorization the signer gave for this hostname, and demanding
		// a CIDR match against an empty list would make every domain-only
		// manifest permanently unusable - CompiledScope.IPAllowed denies every
		// address when cidrs is empty. Scoping by domain instead of (or in
		// addition to) a fixed IP range exists precisely so a CDN-fronted or
		// load-balanced target with rotating IPs keeps working.
		requireScopeCIDR := len(g.scope.cidrs) > 0
		seenIP := make(map[string]struct{}, len(res.IPs))
		for _, rawIP := range res.IPs {
			ip, err := CanonicalIP(rawIP)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrIPDenied, err)
			}
			if HardDeniedIP(ip) {
				return nil, fmt.Errorf("%w: resolved %s", ErrIPDenied, ip.String())
			}
			if requireScopeCIDR && !g.scope.IPAllowed(ip) {
				return nil, fmt.Errorf("%w: resolved %s", ErrIPDenied, ip.String())
			}
			s := ip.String()
			if _, ok := seenIP[s]; !ok {
				seenIP[s] = struct{}{}
				pinned = append(pinned, s)
			}
		}
	}

	expires := now.Add(g.grantTTL)
	if m.ExpiresAt.Before(expires) {
		expires = m.ExpiresAt
	}
	return &ConnectGrant{
		DecisionID:    decisionID,
		ManifestID:    m.ManifestID,
		ManifestHash:  g.verified.ManifestHash,
		CanonicalHost: canonicalHost,
		RateKey:       m.ManifestID + "|" + canonicalHost,
		Scheme:        scheme,
		Port:          req.Port,
		PinnedIPs:     pinned,
		CNAMEChain:    chain,
		IssuedAt:      now,
		ExpiresAt:     expires,
		gate:          g,
	}, nil
}

// denyReasonCode maps a Scope Gate error to a stable machine-readable code
// recorded in the audit ledger.
func denyReasonCode(err error) string {
	switch {
	case errors.Is(err, ErrManifestNotYet):
		return "manifest_not_yet_valid"
	case errors.Is(err, ErrManifestExpired):
		return "manifest_expired"
	case errors.Is(err, ErrSchemeDenied):
		return "scheme_denied"
	case errors.Is(err, ErrPortDenied):
		return "port_denied"
	case errors.Is(err, ErrHostDenied):
		return "host_denied"
	case errors.Is(err, ErrCNAMEOutOfScope):
		return "cname_out_of_scope"
	case errors.Is(err, ErrNoIPs):
		return "no_ips"
	case errors.Is(err, ErrIPDenied):
		return "ip_denied"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, ErrResolveFailed):
		return "resolve_failed"
	default:
		return "error"
	}
}

// IsIPLiteral reports whether the host is an IP literal (bracketed IPv6 is
// accepted). It is primarily useful to CLI and test helpers.
func IsIPLiteral(host string) bool {
	ip, _ := ParseIPLiteral(host)
	return ip != nil
}
