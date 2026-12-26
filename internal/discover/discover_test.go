package discover

import (
	"context"
	"errors"
	"net"
	"reflect"
	"sort"
	"testing"

	"github.com/hamzza7/scopewatch/internal/scopegate"
)

func compileScope(t *testing.T, s scopegate.Scope) *scopegate.CompiledScope {
	t.Helper()
	if len(s.Ports) == 0 {
		s.Ports = []int{443}
	}
	if len(s.Schemes) == 0 {
		s.Schemes = []string{"https"}
	}
	cs, err := scopegate.CompileScope(s)
	if err != nil {
		t.Fatalf("CompileScope: %v", err)
	}
	return cs
}

func TestBaseDomainsFromScope(t *testing.T) {
	got := BaseDomainsFromScope([]string{"*.Example.ORG", "api.example.com", "*.example.org", "", "  sub.other.net.  "})
	want := []string{"api.example.com", "example.org", "sub.other.net"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("BaseDomainsFromScope = %v, want %v", got, want)
	}
}

func TestExtractHostnamesFiltersToScopeAndDedupes(t *testing.T) {
	scope := compileScope(t, scopegate.Scope{Domains: []string{"*.example.org"}})
	body := []byte(`{
		"api": "https://api-internal.example.org/v1",
		"cdn": "cdn.example.org",
		"again": "https://api-internal.example.org/v2",
		"outside_scope": "evil.attacker.example.net",
		"apex_not_matched_by_wildcard": "example.org",
		"ip_literal": "203.0.113.5",
		"not_a_host": "just some plain text with no dots at all"
	}`)
	cands := ExtractHostnames(body, scope)
	var hosts []string
	for _, c := range cands {
		hosts = append(hosts, c.Hostname)
		if c.Source != SourcePassiveBody {
			t.Fatalf("source = %q, want %q", c.Source, SourcePassiveBody)
		}
	}
	sort.Strings(hosts)
	want := []string{"api-internal.example.org", "cdn.example.org"}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("ExtractHostnames hosts = %v, want %v (apex, out-of-scope, IP literal and plain text must all be excluded, duplicate must be deduped)", hosts, want)
	}
}

func TestExtractHostnamesEmptyInputs(t *testing.T) {
	scope := compileScope(t, scopegate.Scope{Domains: []string{"*.example.org"}})
	if got := ExtractHostnames(nil, scope); got != nil {
		t.Fatalf("ExtractHostnames(nil) = %v, want nil", got)
	}
	if got := ExtractHostnames([]byte("cdn.example.org"), nil); got != nil {
		t.Fatalf("ExtractHostnames with nil scope = %v, want nil", got)
	}
}

// stubResolver is a minimal scopegate.Resolver fake: it answers only the
// hostnames it is told about and errors (as a real NXDOMAIN lookup would)
// for everything else - exactly mirroring how most wordlist labels behave
// against a real domain.
type stubResolver struct {
	answers map[string][]net.IP
}

func (r stubResolver) Resolve(_ context.Context, canonicalHost string) (scopegate.Resolution, error) {
	ips, ok := r.answers[canonicalHost]
	if !ok {
		return scopegate.Resolution{}, errors.New("no such host")
	}
	return scopegate.Resolution{Host: canonicalHost, IPs: ips}, nil
}

func TestBruteForceSubdomainsFindsOnlyResolvingInScopeLabels(t *testing.T) {
	scope := compileScope(t, scopegate.Scope{Domains: []string{"*.example.org"}, CIDRs: []string{"203.0.113.0/24"}})
	resolver := stubResolver{answers: map[string][]net.IP{
		"api.example.org":     {net.ParseIP("203.0.113.10")},
		"staging.example.org": {net.ParseIP("203.0.113.11")},
		// An answer that only resolves to a hard-denied (private) address
		// must never be surfaced as a discovered asset, exactly as the gate
		// would refuse to connect to it.
		"internal.example.org": {net.ParseIP("10.0.0.5")},
		// Out of the manifest's scope entirely: must never be queried-for
		// result purposes even if somehow resolvable.
		"api.other.net": {net.ParseIP("203.0.113.12")},
	}}

	cands, err := BruteForceSubdomains(context.Background(), resolver, scope,
		BaseDomainsFromScope([]string{"*.example.org"}), []string{"api", "staging", "internal", "doesnotexist"}, 4)
	if err != nil {
		t.Fatalf("BruteForceSubdomains: %v", err)
	}
	var hosts []string
	for _, c := range cands {
		hosts = append(hosts, c.Hostname)
		if c.Source != SourceWordlist {
			t.Fatalf("source = %q, want %q", c.Source, SourceWordlist)
		}
		if len(c.IPs) == 0 {
			t.Fatalf("candidate %s has no IPs", c.Hostname)
		}
	}
	sort.Strings(hosts)
	want := []string{"api.example.org", "staging.example.org"}
	if !reflect.DeepEqual(hosts, want) {
		t.Fatalf("BruteForceSubdomains hosts = %v, want %v (hard-denied-only answer and nonexistent/unresolved labels excluded)", hosts, want)
	}
}

func TestBruteForceSubdomainsRequiresResolverAndScope(t *testing.T) {
	scope := compileScope(t, scopegate.Scope{Domains: []string{"*.example.org"}})
	if _, err := BruteForceSubdomains(context.Background(), nil, scope, nil, nil, 1); err == nil {
		t.Fatal("expected error for nil resolver")
	}
	if _, err := BruteForceSubdomains(context.Background(), stubResolver{}, nil, nil, nil, 1); err == nil {
		t.Fatal("expected error for nil scope")
	}
}

func TestBruteForceSubdomainsRespectsContextCancellation(t *testing.T) {
	scope := compileScope(t, scopegate.Scope{Domains: []string{"*.example.org"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cands, err := BruteForceSubdomains(ctx, stubResolver{answers: map[string][]net.IP{
		"api.example.org": {net.ParseIP("203.0.113.10")},
	}}, scope, []string{"example.org"}, []string{"api"}, 2)
	if err == nil {
		t.Fatal("expected context.Canceled to be surfaced")
	}
	if len(cands) != 0 {
		t.Fatalf("cancelled run returned candidates: %v", cands)
	}
}
