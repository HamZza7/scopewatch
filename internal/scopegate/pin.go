package scopegate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// TCPDialer is the minimal dial surface used by PinnedDialer. The production
// implementation is *net.Dialer; tests use a recording fake to prove which IP
// was actually dialed.
type TCPDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// PinnedDialer dials only the pinned IP addresses carried by one ConnectGrant.
// It never resolves the hostname and ignores any IP not present in the grant.
type PinnedDialer struct {
	grant      *ConnectGrant
	underlying TCPDialer
	now        func() time.Time
}

func NewPinnedDialer(grant *ConnectGrant, underlying TCPDialer) (*PinnedDialer, error) {
	if grant == nil || grant.gate == nil {
		return nil, ErrGrantInvalid
	}
	if len(grant.PinnedIPs) == 0 {
		return nil, fmt.Errorf("%w: empty pinned_ips", ErrGrantInvalid)
	}
	if underlying == nil {
		underlying = &net.Dialer{Timeout: 5 * time.Second}
	}
	return &PinnedDialer{grant: grant, underlying: underlying, now: time.Now}, nil
}

func (d *PinnedDialer) WithClock(now func() time.Time) *PinnedDialer {
	d.now = now
	return d
}

// DialContext accepts the original host:port address from net/http and maps
// it onto the grant's pinned IPs. The hostname is only used to verify that the
// request still matches the grant; no DNS lookup occurs.
func (d *PinnedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("scopegate: pinned dialer rejects network %q", network)
	}
	if d == nil || d.grant == nil || d.grant.gate == nil {
		return nil, ErrGrantInvalid
	}
	now := d.now()
	if !now.Before(d.grant.ExpiresAt) {
		return nil, ErrGrantExpired
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("scopegate: invalid address %q: %w", address, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port != d.grant.Port {
		return nil, fmt.Errorf("%w: port mismatch", ErrGrantInvalid)
	}
	canonHost, err := CanonicalHostname(host)
	if err != nil || canonHost != d.grant.CanonicalHost {
		return nil, fmt.Errorf("%w: host mismatch", ErrGrantInvalid)
	}
	var lastErr error
	for _, ipStr := range d.grant.PinnedIPs {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			lastErr = fmt.Errorf("%w: bad pinned ip %q", ErrGrantInvalid, ipStr)
			continue
		}
		if network == "tcp4" && ip.To4() == nil {
			continue
		}
		if network == "tcp6" && ip.To4() != nil {
			continue
		}
		conn, err := d.underlying.DialContext(ctx, network, net.JoinHostPort(ipStr, portStr))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("scopegate: no pinned address matched network")
	}
	return nil, lastErr
}
