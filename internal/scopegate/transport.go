package scopegate

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"
)

// PinnedTransportOptions configures a one-grant HTTP transport. The transport
// never consults proxy environment variables and never performs DNS lookups:
// every TCP connection goes through the grant's PinnedDialer.
type PinnedTransportOptions struct {
	Dialer                TCPDialer
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	IdleConnTimeout       time.Duration
	BaseTLSConfig         *tls.Config
	Now                   func() time.Time
}

// NewPinnedTransport builds an *http.Transport bound to a single ConnectGrant.
// The returned transport is intended for one request (or one redirect hop);
// callers should call CloseIdleConnections when done.
func NewPinnedTransport(grant *ConnectGrant, opts PinnedTransportOptions) (*http.Transport, error) {
	if grant == nil || grant.gate == nil {
		return nil, ErrGrantInvalid
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	tlsTimeout := opts.TLSHandshakeTimeout
	if tlsTimeout <= 0 {
		tlsTimeout = 5 * time.Second
	}
	headerTimeout := opts.ResponseHeaderTimeout
	if headerTimeout <= 0 {
		headerTimeout = 10 * time.Second
	}
	idleTimeout := opts.IdleConnTimeout
	if idleTimeout <= 0 {
		idleTimeout = 30 * time.Second
	}
	var underlying TCPDialer = opts.Dialer
	if underlying == nil {
		underlying = &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	}
	pd, err := NewPinnedDialer(grant, underlying)
	if err != nil {
		return nil, err
	}
	if opts.Now != nil {
		pd.WithClock(opts.Now)
	}

	var tlsCfg *tls.Config
	if opts.BaseTLSConfig != nil {
		tlsCfg = opts.BaseTLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	// SNI must always be the canonical hostname authorized by the grant, not a
	// value controlled by an HTTP redirect or caller.
	if tlsCfg.ServerName != "" && tlsCfg.ServerName != grant.CanonicalHost {
		return nil, errors.New("scopegate: base TLS ServerName does not match grant hostname")
	}
	tlsCfg.ServerName = grant.CanonicalHost

	tr := &http.Transport{
		Proxy:                 nil, // never trust HTTP_PROXY / HTTPS_PROXY for target egress
		DialContext:           pd.DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: headerTimeout,
		IdleConnTimeout:       idleTimeout,
		MaxIdleConns:          1,
		MaxIdleConnsPerHost:   1,
		DisableCompression:    true, // do not expand compressed bodies beyond the byte cap
		DisableKeepAlives:     true, // each hop uses a fresh, grant-checked connection
		ForceAttemptHTTP2:     false,
	}
	return tr, nil
}
