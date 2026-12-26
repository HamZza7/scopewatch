package scopegate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Resolution is the complete answer returned by a resolver for a hostname.
// CNAMEChain contains every canonical CNAME hop in order, excluding the
// original hostname; IPs contains both A and AAAA answers.
type Resolution struct {
	Host       string
	CNAMEChain []string
	IPs        []net.IP
}

// Resolver is the DNS dependency used by the Scope Gate. Production code uses
// NetResolver; tests inject deterministic fakes to exercise rebinding and
// CNAME-escape scenarios.
type Resolver interface {
	Resolve(ctx context.Context, canonicalHost string) (Resolution, error)
}

// NetResolver adapts net.Resolver to the Resolver interface.
//
// Note: Go's net.Resolver exposes only the terminal canonical name through
// LookupCNAME. The returned chain therefore contains that terminal name; all
// terminal names and every returned A/AAAA record are still validated against
// the compiled scope. A production deployment that requires intermediate-hop
// visibility can provide a DNS-wire resolver implementing this same interface
// without changing the Scope Gate.
type NetResolver struct {
	R *net.Resolver
}

func (r NetResolver) Resolve(ctx context.Context, canonicalHost string) (Resolution, error) {
	res := Resolution{Host: canonicalHost}
	lookup := r.R
	if lookup == nil {
		lookup = net.DefaultResolver
	}
	cname, err := lookup.LookupCNAME(ctx, canonicalHost)
	if err != nil {
		return res, err
	}
	cname = strings.TrimSuffix(strings.TrimSpace(cname), ".")
	if cname != "" {
		c, err := CanonicalHostname(cname)
		if err != nil {
			return res, fmt.Errorf("scopegate: invalid cname %q: %w", cname, err)
		}
		if c != canonicalHost {
			res.CNAMEChain = append(res.CNAMEChain, c)
		}
	}
	ips, err := lookup.LookupIP(ctx, "ip", canonicalHost)
	if err != nil {
		return res, err
	}
	if len(ips) == 0 {
		return res, errors.New("scopegate: dns returned no addresses")
	}
	res.IPs = ips
	return res, nil
}
