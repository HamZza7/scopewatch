package scopegate

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

var (
	ErrEmptyHost       = errors.New("scopegate: empty hostname")
	ErrInvalidHostname = errors.New("scopegate: invalid hostname")
)

// CanonicalIP normalizes an IP address. IPv4-mapped IPv6 addresses are
// converted to their IPv4 form so scope decisions cannot be bypassed with
// ::ffff:127.0.0.1 style addresses.
func CanonicalIP(ip net.IP) (net.IP, error) {
	if ip == nil {
		return nil, errors.New("scopegate: nil IP")
	}
	if v4 := ip.To4(); v4 != nil {
		return append(net.IP(nil), v4...), nil
	}
	if v16 := ip.To16(); v16 != nil {
		return append(net.IP(nil), v16...), nil
	}
	return nil, fmt.Errorf("scopegate: invalid IP %q", ip.String())
}

// ParseIPLiteral parses a raw IP literal (with optional IPv6 brackets) and
// returns the canonical form. It returns nil, nil when s is not an IP.
func ParseIPLiteral(s string) (net.IP, error) {
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
		t = t[1 : len(t)-1]
	}
	if ip := net.ParseIP(t); ip != nil {
		return CanonicalIP(ip)
	}
	return nil, nil
}

func canonicalIPString(ip net.IP) (string, error) {
	c, err := CanonicalIP(ip)
	if err != nil {
		return "", err
	}
	return c.String(), nil
}

// CanonicalHostname implements the framework-wide canonical_hostname rule:
// IDNA/Punycode conversion, lowercasing, NFC normalization, trailing-dot
// removal and port exclusion. Callers must pass a hostname only; a string
// containing a port separator is rejected rather than silently truncated.
func CanonicalHostname(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", ErrEmptyHost
	}
	if strings.ContainsAny(h, "/\\?#@ \t\r\n") {
		return "", fmt.Errorf("%w: %q contains URL delimiters or whitespace", ErrInvalidHostname, raw)
	}
	if ip, err := ParseIPLiteral(h); err != nil {
		return "", err
	} else if ip != nil {
		return ip.String(), nil
	}
	if strings.Contains(h, ":") {
		return "", fmt.Errorf("%w: %q contains port or IPv6 separator", ErrInvalidHostname, raw)
	}
	// A single trailing root dot is part of a valid FQDN and is stripped.
	if strings.HasSuffix(h, ".") {
		h = h[:len(h)-1]
	}
	if h == "" || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return "", fmt.Errorf("%w: %q has an empty label", ErrInvalidHostname, raw)
	}
	h = norm.NFC.String(h)
	ascii, err := idna.Lookup.ToASCII(h)
	if err != nil {
		return "", fmt.Errorf("%w: idna: %v", ErrInvalidHostname, err)
	}
	ascii = strings.TrimSuffix(strings.ToLower(ascii), ".")
	if ascii == "" || len(ascii) > 253 {
		return "", fmt.Errorf("%w: %q has invalid length", ErrInvalidHostname, raw)
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("%w: %q has an invalid label length", ErrInvalidHostname, raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: %q has a label starting or ending with '-'", ErrInvalidHostname, raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("%w: %q contains invalid character %q", ErrInvalidHostname, raw, c)
			}
		}
	}
	return ascii, nil
}
