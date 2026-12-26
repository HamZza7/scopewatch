package scopegate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/hamzza7/scopewatch/pkg/canonicaljson"
)

const (
	SchemaVersion    = "1.0"
	MaxManifestBytes = 1 << 20 // 1 MiB

	// Hard ceilings enforced by the Scope Gate regardless of manifest values.
	HardMaxRPSPerHost      = 10.0
	HardMaxTotalRPS        = 200.0
	HardMaxConcurrentHost  = 8
	HardMaxConcurrentTotal = 128
)

var (
	ErrManifestInvalid  = errors.New("scopegate: manifest invalid")
	ErrManifestExpired  = errors.New("scopegate: manifest expired")
	ErrManifestNotYet   = errors.New("scopegate: manifest not yet valid")
	ErrSignatureInvalid = errors.New("scopegate: signature invalid")
	ErrUnknownKey       = errors.New("scopegate: unknown signing key")
	ErrManifestHash     = errors.New("scopegate: manifest hash mismatch")
)

// Envelope is the signed manifest wire format. Signature is computed over
// the RFC 8785 canonical JSON serialization of Payload.
type Envelope struct {
	Payload   json.RawMessage `json:"payload"`
	Signature Signature       `json:"signature"`
}

type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Value string `json:"value"`
}

type Manifest struct {
	SchemaVersion string    `json:"schema_version"`
	ManifestID    string    `json:"manifest_id"`
	TenantID      string    `json:"tenant_id"`
	IssuedAt      time.Time `json:"issued_at"`
	NotBefore     time.Time `json:"not_before"`
	ExpiresAt     time.Time `json:"expires_at"`
	Sequence      int64     `json:"sequence"`
	Scope         Scope     `json:"scope"`
	Limits        Limits    `json:"limits"`
}

type Scope struct {
	Domains []string `json:"domains"`
	CIDRs   []string `json:"cidrs"`
	Ports   []int    `json:"ports"`
	Schemes []string `json:"schemes"`
	// ExcludeDomains carves specific hosts or subtrees out of Domains/CIDRs
	// without a separate manifest. Entries follow the same exact/wildcard
	// ("*.sub.example.com") syntax as Domains. An exclusion always wins over
	// any inclusion, however broad (e.g. a CIDR match).
	ExcludeDomains []string `json:"exclude_domains,omitempty"`
}

type Limits struct {
	MaxRPSPerHost             float64 `json:"max_rps_per_host"`
	MaxTotalRPS               float64 `json:"max_total_rps"`
	MaxConcurrentPerHost      int     `json:"max_concurrent_per_host"`
	MaxConcurrentTotal        int     `json:"max_concurrent_total"`
	MaxSessionDurationSeconds int64   `json:"max_session_duration_seconds"`
}

type KeyResolver interface {
	ResolveKey(ctx context.Context, keyID string) (ed25519.PublicKey, error)
}

// StaticKeyResolver resolves Ed25519 public keys from an in-memory map.
type StaticKeyResolver map[string]ed25519.PublicKey

func (r StaticKeyResolver) ResolveKey(_ context.Context, keyID string) (ed25519.PublicKey, error) {
	k, ok := r[keyID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKey, keyID)
	}
	return k, nil
}

// VerifiedManifest carries the authenticated, canonical manifest.
type VerifiedManifest struct {
	Manifest         Manifest
	CanonicalPayload []byte
	ManifestHash     string
	KeyID            string
}

func (v *VerifiedManifest) Hash() string { return v.ManifestHash }

// SignEnvelope signs payload with an Ed25519 private key and returns a
// pretty-printed JSON envelope. Payload may be any JSON value; duplicate or
// insignificant whitespace is removed by canonicalization.
func SignEnvelope(payload []byte, keyID string, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("scopegate: invalid Ed25519 private key size")
	}
	if strings.TrimSpace(keyID) == "" {
		return nil, errors.New("scopegate: empty key_id")
	}
	canon, err := canonicaljson.Canonicalize(payload)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, canon)
	env := Envelope{
		Payload: json.RawMessage(canon),
		Signature: Signature{
			Alg:   "Ed25519",
			KeyID: keyID,
			Value: base64.StdEncoding.EncodeToString(sig),
		},
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	return out, nil
}

// VerifyEnvelope parses, authenticates, canonicalizes and validates a signed
// manifest. Failure is always fail-closed.
func VerifyEnvelope(raw []byte, resolver KeyResolver, now time.Time) (*VerifiedManifest, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: size %d outside [1,%d]", ErrManifestInvalid, len(raw), MaxManifestBytes)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	if env.Signature.Alg != "Ed25519" {
		return nil, fmt.Errorf("%w: unsupported alg %q", ErrSignatureInvalid, env.Signature.Alg)
	}
	if strings.TrimSpace(env.Signature.KeyID) == "" {
		return nil, fmt.Errorf("%w: missing key_id", ErrSignatureInvalid)
	}
	if len(env.Payload) == 0 {
		return nil, fmt.Errorf("%w: missing payload", ErrManifestInvalid)
	}
	canon, err := canonicaljson.Canonicalize(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrManifestInvalid, err)
	}
	pub, err := resolver.ResolveKey(context.Background(), env.Signature.KeyID)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature.Value)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: malformed signature encoding", ErrSignatureInvalid)
	}
	if !ed25519.Verify(pub, canon, sig) {
		return nil, ErrSignatureInvalid
	}
	var m Manifest
	if err := json.Unmarshal(canon, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	if err := validateManifest(&m, now); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canon)
	return &VerifiedManifest{
		Manifest:         m,
		CanonicalPayload: canon,
		ManifestHash:     "sha256:" + hex.EncodeToString(sum[:]),
		KeyID:            env.Signature.KeyID,
	}, nil
}

func validateManifest(m *Manifest, now time.Time) error {
	if m.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: schema_version %q", ErrManifestInvalid, m.SchemaVersion)
	}
	if strings.TrimSpace(m.ManifestID) == "" || strings.TrimSpace(m.TenantID) == "" {
		return fmt.Errorf("%w: manifest_id and tenant_id are required", ErrManifestInvalid)
	}
	if m.IssuedAt.IsZero() || m.NotBefore.IsZero() || m.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: issued_at, not_before, expires_at are required", ErrManifestInvalid)
	}
	if !m.ExpiresAt.After(m.NotBefore) || m.ExpiresAt.Sub(m.NotBefore) > 365*24*time.Hour {
		return fmt.Errorf("%w: invalid validity window", ErrManifestInvalid)
	}
	if m.IssuedAt.After(m.NotBefore.Add(5 * time.Minute)) {
		return fmt.Errorf("%w: issued_at is after not_before", ErrManifestInvalid)
	}
	if now.Before(m.NotBefore) {
		return ErrManifestNotYet
	}
	if !now.Before(m.ExpiresAt) {
		return ErrManifestExpired
	}
	if _, err := CompileScope(m.Scope); err != nil {
		return fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	l := m.Limits
	if l.MaxRPSPerHost <= 0 || l.MaxRPSPerHost > HardMaxRPSPerHost {
		return fmt.Errorf("%w: max_rps_per_host must be in (0, %.1f]", ErrManifestInvalid, HardMaxRPSPerHost)
	}
	if l.MaxTotalRPS <= 0 || l.MaxTotalRPS > HardMaxTotalRPS {
		return fmt.Errorf("%w: max_total_rps must be in (0, %.1f]", ErrManifestInvalid, HardMaxTotalRPS)
	}
	if l.MaxConcurrentPerHost <= 0 || l.MaxConcurrentPerHost > HardMaxConcurrentHost {
		return fmt.Errorf("%w: max_concurrent_per_host must be in [1,%d]", ErrManifestInvalid, HardMaxConcurrentHost)
	}
	if l.MaxConcurrentTotal < l.MaxConcurrentPerHost || l.MaxConcurrentTotal > HardMaxConcurrentTotal {
		return fmt.Errorf("%w: max_concurrent_total must be in [max_concurrent_per_host,%d]", ErrManifestInvalid, HardMaxConcurrentTotal)
	}
	if l.MaxSessionDurationSeconds <= 0 || l.MaxSessionDurationSeconds > 24*60*60 {
		return fmt.Errorf("%w: max_session_duration_seconds must be in (0, 86400]", ErrManifestInvalid)
	}
	return nil
}

// CompileScope validates scope entries and returns an immutable policy used
// for host/port/scheme/IP decisions.
type CompiledScope struct {
	exactDomains    map[string]struct{}
	wildcardDomains []string // entries are ".example.com"
	cidrs           []*net.IPNet
	ports           map[int]struct{}
	schemes         map[string]struct{}

	excludeExact    map[string]struct{}
	excludeWildcard []string // entries are ".example.com"
}

func CompileScope(s Scope) (*CompiledScope, error) {
	cs := &CompiledScope{
		exactDomains: make(map[string]struct{}),
		ports:        make(map[int]struct{}),
		schemes:      make(map[string]struct{}),
		excludeExact: make(map[string]struct{}),
	}
	if len(s.Domains) == 0 && len(s.CIDRs) == 0 {
		return nil, errors.New("scope must contain at least one domain or CIDR")
	}
	for _, raw := range s.Domains {
		d := strings.TrimSpace(raw)
		if strings.HasPrefix(d, "*.") {
			base, err := CanonicalHostname(d[2:])
			if err != nil {
				return nil, fmt.Errorf("invalid wildcard domain %q: %v", raw, err)
			}
			if ip, _ := ParseIPLiteral(base); ip != nil {
				return nil, fmt.Errorf("wildcard domain %q is an IP literal", raw)
			}
			cs.wildcardDomains = append(cs.wildcardDomains, "."+base)
			continue
		}
		d, err := CanonicalHostname(d)
		if err != nil {
			return nil, fmt.Errorf("invalid domain %q: %v", raw, err)
		}
		if ip, _ := ParseIPLiteral(d); ip != nil {
			return nil, fmt.Errorf("domain %q is an IP literal; use cidrs", raw)
		}
		cs.exactDomains[d] = struct{}{}
	}
	for _, raw := range s.ExcludeDomains {
		d := strings.TrimSpace(raw)
		if strings.HasPrefix(d, "*.") {
			base, err := CanonicalHostname(d[2:])
			if err != nil {
				return nil, fmt.Errorf("invalid wildcard exclude_domain %q: %v", raw, err)
			}
			cs.excludeWildcard = append(cs.excludeWildcard, "."+base)
			continue
		}
		d, err := CanonicalHostname(d)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude_domain %q: %v", raw, err)
		}
		cs.excludeExact[d] = struct{}{}
	}
	for _, raw := range s.CIDRs {
		ip, network, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q: %v", raw, err)
		}
		// Reject non-canonical host-bit CIDRs to keep policy auditable.
		if !ip.Equal(network.IP) {
			return nil, fmt.Errorf("cidr %q has host bits set; use %s", raw, network.String())
		}
		cs.cidrs = append(cs.cidrs, network)
	}
	for _, p := range s.Ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %d", p)
		}
		cs.ports[p] = struct{}{}
	}
	if len(cs.ports) == 0 {
		return nil, errors.New("scope must contain at least one port")
	}
	for _, sc := range s.Schemes {
		sc = strings.ToLower(strings.TrimSpace(sc))
		if sc != "http" && sc != "https" {
			return nil, fmt.Errorf("unsupported scheme %q", sc)
		}
		cs.schemes[sc] = struct{}{}
	}
	if len(cs.schemes) == 0 {
		return nil, errors.New("scope must contain at least one scheme")
	}
	return cs, nil
}

func (cs *CompiledScope) PortAllowed(port int) bool {
	_, ok := cs.ports[port]
	return ok
}

func (cs *CompiledScope) SchemeAllowed(scheme string) bool {
	_, ok := cs.schemes[strings.ToLower(strings.TrimSpace(scheme))]
	return ok
}

// HostAllowed checks a canonical hostname against exact and wildcard domain
// entries. Wildcards match exactly one or more subdomain labels and never the
// apex domain itself. ExcludeDomains is checked first and always wins: an
// excluded host or subtree is denied even if it also matches an inclusion.
func (cs *CompiledScope) HostAllowed(canonicalHost string) bool {
	if cs.hostExcluded(canonicalHost) {
		return false
	}
	if _, ok := cs.exactDomains[canonicalHost]; ok {
		return true
	}
	for _, suffix := range cs.wildcardDomains {
		if strings.HasSuffix(canonicalHost, suffix) && len(canonicalHost) > len(suffix) {
			return true
		}
	}
	return false
}

func (cs *CompiledScope) hostExcluded(canonicalHost string) bool {
	if _, ok := cs.excludeExact[canonicalHost]; ok {
		return true
	}
	for _, suffix := range cs.excludeWildcard {
		if canonicalHost == suffix[1:] || (strings.HasSuffix(canonicalHost, suffix) && len(canonicalHost) > len(suffix)) {
			return true
		}
	}
	return false
}

// IPAllowed applies hard denylists first, then checks CIDR allowlists. The
// denylist cannot be overridden by a manifest.
func (cs *CompiledScope) IPAllowed(ip net.IP) bool {
	c, err := CanonicalIP(ip)
	if err != nil {
		return false
	}
	if HardDeniedIP(c) {
		return false
	}
	for _, n := range cs.cidrs {
		if n.Contains(c) {
			return true
		}
	}
	return false
}

var hardDenyNets = mustCIDRs(
	"0.0.0.0/8",      // "this" network / unspecified
	"10.0.0.0/8",     // RFC 1918 private
	"100.64.0.0/10",  // RFC 6598 carrier-grade NAT
	"127.0.0.0/8",    // loopback
	"169.254.0.0/16", // link-local incl. cloud metadata 169.254.169.254
	"172.16.0.0/12",  // RFC 1918 private
	"192.168.0.0/16", // RFC 1918 private
	"224.0.0.0/4",    // multicast
	"240.0.0.0/4",    // reserved/broadcast
	"::/128",         // unspecified
	"::1/128",        // loopback
	"fe80::/10",      // link-local
	"ff00::/8",       // multicast
	"fc00::/7",       // unique local (private IPv6)
	"100::/64",       // discard-only
	"2001:db8::/32",  // documentation (never a real target)
	"2001:10::/28",   // ORCHID
	"2002::/16",      // 6to4 can embed private/loopback IPv4
	"64:ff9b::/96",   // NAT64 well-known prefix can embed private/loopback IPv4
)

func mustCIDRs(raw ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raw))
	for _, s := range raw {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// HardDeniedIP reports whether an IP falls in a range that can never be an
// authorized target, even if a manifest CIDR contains it.
func HardDeniedIP(ip net.IP) bool {
	c, err := CanonicalIP(ip)
	if err != nil {
		return true
	}
	for _, n := range hardDenyNets {
		if n.Contains(c) {
			return true
		}
	}
	return false
}
