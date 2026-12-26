// Package discover finds new in-scope hostnames for an already-authorized
// manifest: passively, by mining hostnames mentioned in response bodies the
// prober has already fetched, and actively, by resolving a short wordlist of
// common subdomain labels under the manifest's own base domains. Neither
// path ever connects to anything itself - discovery only produces
// candidate hostnames, each one re-checked against the compiled scope and,
// for active resolution, against the same hard-deny list the Scope Gate
// uses for every other connection. Turning a discovered hostname into an
// actual probe always goes back through the ordinary Scope Gate / prober
// path, so every existing SSRF and scope protection applies to it exactly
// as it would to a manually submitted target.
package discover

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/hamzza7/scopewatch/internal/scopegate"
)

// Candidate is one discovered, in-scope hostname.
type Candidate struct {
	Hostname string   `json:"hostname"`
	Source   string   `json:"source"` // "wordlist" | "passive_body"
	IPs      []string `json:"ips,omitempty"`
}

const (
	SourceWordlist    = "wordlist"
	SourcePassiveBody = "passive_body"
)

// DefaultWordlist is a short, curated list of common subdomain labels for
// active brute-force discovery. It is intentionally small: this is a recon
// aid that runs occasionally and on demand, not a dictionary attack, and the
// manifest's own rate limits still apply to every probe that follows a
// discovery. A caller may supply its own, longer wordlist to BruteForceSubdomains.
var DefaultWordlist = []string{
	"www", "api", "api-internal", "internal", "admin", "administrator",
	"dev", "develop", "development", "staging", "stage", "test", "testing",
	"qa", "uat", "demo", "sandbox", "preview", "beta", "canary",
	"app", "apps", "portal", "dashboard", "console", "panel",
	"mail", "smtp", "imap", "webmail", "autodiscover",
	"vpn", "remote", "gateway", "gw", "proxy",
	"cdn", "static", "assets", "media", "images", "files", "uploads",
	"docs", "doc", "wiki", "help", "support", "status",
	"auth", "sso", "login", "oauth", "identity", "accounts",
	"db", "database", "redis", "cache", "search", "elastic",
	"ci", "cd", "jenkins", "gitlab", "git", "build", "ns1", "ns2",
	"mx", "mx1", "mx2", "secure", "shop", "store", "payments", "billing",
	"backup", "monitor", "monitoring", "metrics", "logs", "grafana",
	"old", "legacy", "new", "mobile", "m", "api-v1", "api-v2", "graphql",
}

// hostnameTokenRe matches hostname-shaped tokens in arbitrary text: two or
// more dot-separated labels, each label alphanumeric-and-hyphen, with a
// final label (TLD) of at least two letters. It deliberately over-matches
// (it has no TLD allowlist); callers always narrow the result with scope
// checks, so over-matching only costs a discarded candidate, never a false
// inclusion.
var hostnameTokenRe = regexp.MustCompile(`(?i)\b[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?){1,8}\b`)

// BaseDomainsFromScope extracts the domains a wordlist can be brute-forced
// under: a wildcard entry ("*.example.org") yields its base ("example.org");
// an exact entry is used as-is, since labels can still be tried under it
// (sub.exact.example.com is a different, newly discovered hostname even
// when exact.example.com itself is not a wildcard). The result is
// deduplicated and sorted for deterministic iteration.
func BaseDomainsFromScope(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	for _, raw := range domains {
		d := strings.TrimSpace(strings.ToLower(raw))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			continue
		}
		seen[d] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// ExtractHostnames scans arbitrary response bytes (a JSON API body, HTML, a
// JS bundle, raw text) for hostname-shaped tokens and returns the distinct
// candidates that canonicalize successfully, fall within scope and are not
// already excluded. This costs no extra network request: it mines hosts
// already mentioned in content the prober fetched for an unrelated reason
// (an internal API host in a JSON payload, a CDN domain in HTML, a sibling
// subdomain referenced from JS) - exactly the kind of attack surface a
// target's own responses leak but a plain recon tool never looks at twice.
func ExtractHostnames(data []byte, scope *scopegate.CompiledScope) []Candidate {
	if scope == nil || len(data) == 0 {
		return nil
	}
	matches := hostnameTokenRe.FindAll(data, -1)
	seen := make(map[string]struct{}, len(matches))
	var out []Candidate
	for _, m := range matches {
		raw := strings.Trim(string(m), ".")
		canon, err := scopegate.CanonicalHostname(raw)
		if err != nil {
			continue
		}
		if ip, _ := scopegate.ParseIPLiteral(canon); ip != nil {
			// A bare IP address is not a discovered hostname.
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		if !scope.HostAllowed(canon) {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, Candidate{Hostname: canon, Source: SourcePassiveBody})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out
}

// BruteForceSubdomains resolves wordlist-label candidates under each base
// domain through the given resolver - the SAME Resolver implementation
// (DNS-pinned in production) the Scope Gate itself uses - and returns only
// hostnames that (a) actually resolve, (b) resolve to at least one IP that
// is not hard-denied (no RFC1918/CGNAT/loopback/link-local answer is ever
// surfaced as a discovered asset, exactly as the gate would refuse to
// connect to one), and (c) are allowed by the compiled scope. Resolution
// runs with bounded concurrency and stops promptly on context
// cancellation; a single label's resolution failure (the overwhelmingly
// common case - most tried labels simply don't exist) is not an error for
// the batch as a whole.
func BruteForceSubdomains(ctx context.Context, resolver scopegate.Resolver, scope *scopegate.CompiledScope, baseDomains []string, wordlist []string, concurrency int) ([]Candidate, error) {
	if resolver == nil {
		return nil, fmt.Errorf("discover: resolver is required")
	}
	if scope == nil {
		return nil, fmt.Errorf("discover: scope is required")
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if len(wordlist) == 0 {
		wordlist = DefaultWordlist
	}

	type job struct{ hostname string }
	jobs := make(chan job)
	var candidates []Candidate
	var mu sync.Mutex
	var wg sync.WaitGroup

	worker := func() {
		defer wg.Done()
		for j := range jobs {
			if ctx.Err() != nil {
				continue
			}
			canon, err := scopegate.CanonicalHostname(j.hostname)
			if err != nil {
				continue
			}
			if !scope.HostAllowed(canon) {
				continue
			}
			res, err := resolver.Resolve(ctx, canon)
			if err != nil || len(res.IPs) == 0 {
				continue
			}
			var ips []string
			allDenied := true
			for _, ip := range res.IPs {
				if scopegate.HardDeniedIP(ip) {
					continue
				}
				allDenied = false
				ips = append(ips, ip.String())
			}
			if allDenied || len(ips) == 0 {
				continue
			}
			mu.Lock()
			candidates = append(candidates, Candidate{Hostname: canon, Source: SourceWordlist, IPs: ips})
			mu.Unlock()
		}
	}
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go worker()
	}

	seenBase := make(map[string]struct{}, len(baseDomains))
feed:
	for _, base := range baseDomains {
		base = strings.TrimSpace(strings.ToLower(base))
		if base == "" {
			continue
		}
		if _, dup := seenBase[base]; dup {
			continue
		}
		seenBase[base] = struct{}{}
		for _, label := range wordlist {
			label = strings.TrimSpace(strings.ToLower(label))
			if label == "" {
				continue
			}
			select {
			case <-ctx.Done():
				break feed
			case jobs <- job{hostname: label + "." + base}:
			}
		}
	}
	close(jobs)
	wg.Wait()

	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Hostname < candidates[j].Hostname })
	return candidates, ctx.Err()
}
