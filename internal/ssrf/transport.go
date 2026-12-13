// Package ssrf provides SSRF-safe HTTP transport that blocks connections
// to private/reserved IP addresses. Used by OIDC and CIMD adapters.
package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// privateNetworks defines the CIDR ranges considered non-routable for the
// purposes of SSRF protection: anything that is not globally-unicast public
// internet space. The list is derived from the IANA special-use registries
// (cited per entry) rather than mirrored from stdlib helpers — the LOW
// finding in the 2026-05-18 audit hid in exactly the gap between
// net.IP.IsPrivate/IsLinkLocal* and the actual IANA list.
var privateNetworks = []net.IPNet{
	// IPv4 — pre-existing.
	parseCIDR("127.0.0.0/8"),    // RFC 1122 loopback
	parseCIDR("10.0.0.0/8"),     // RFC 1918 private
	parseCIDR("172.16.0.0/12"),  // RFC 1918 private
	parseCIDR("192.168.0.0/16"), // RFC 1918 private
	parseCIDR("169.254.0.0/16"), // RFC 3927 link-local
	parseCIDR("0.0.0.0/8"),      // RFC 1122 "this" network

	// IPv4 — added 2026-05-18 audit follow-up.
	parseCIDR("100.64.0.0/10"),   // RFC 6598 CGNAT — carrier-grade NAT; not internet-routable
	parseCIDR("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	parseCIDR("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	parseCIDR("198.18.0.0/15"),   // RFC 2544 benchmark
	parseCIDR("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	parseCIDR("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	parseCIDR("224.0.0.0/4"),     // RFC 5771 multicast
	parseCIDR("240.0.0.0/4"),     // RFC 1112 reserved (Class E); also covers 255.255.255.255

	// IPv6 — pre-existing.
	parseCIDR("::1/128"),   // RFC 4291 loopback
	parseCIDR("fc00::/7"),  // RFC 4193 unique local addresses
	parseCIDR("fe80::/10"), // RFC 4291 link-local

	// IPv6 — added 2026-05-18 audit follow-up.
	parseCIDR("::/128"),        // RFC 4291 unspecified
	parseCIDR("2001:db8::/32"), // RFC 3849 documentation
	parseCIDR("ff00::/8"),      // RFC 4291 multicast (all scopes)

	// IPv6 ranges whose IPv4 target cannot be judged: under the local-use
	// NAT64 prefix the operator's gateway picks the mapping, and Teredo XORs
	// the address, so either could carry 169.254.169.254.
	parseCIDR("64:ff9b:1::/48"), // RFC 8215 local-use NAT64
	parseCIDR("2001::/32"),      // RFC 4380 Teredo
}

func parseCIDR(s string) net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("invalid CIDR: " + s)
	}
	return *n
}

// IsPrivateIP returns true if the given IP is in a private or reserved range.
func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range privateNetworks {
		if n.Contains(ip) {
			return true
		}
	}
	// A well-known NAT64 (64:ff9b::/96) or 6to4 (2002::/16) address is
	// delivered to the IPv4 address it carries, so judge that address.
	if v4 := embeddedIPv4(ip); v4 != nil {
		return IsPrivateIP(v4)
	}
	return false
}

// ipResolver is the DNS seam. Production uses net.DefaultResolver; tests
// substitute a fixed answer so a dial-time assertion can name an address.
type ipResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// ErrBlockedPrivateIP is the error a safe transport's dial wraps when the
// target resolves to an address the filter refuses. Callers test for it with
// errors.Is to name the setting that relaxes the filter.
var ErrBlockedPrivateIP = errors.New("ssrf: blocked connection to private IP")

// ErrBlockedLinkLocal is the error a transport built with
// AllowPrivateExceptLinkLocal wraps when the target resolves to a link-local
// address. It is distinct from ErrBlockedPrivateIP: the private ranges are
// already allowed there, so the hint for that error does not apply.
var ErrBlockedLinkLocal = errors.New("ssrf: blocked connection to link-local IP (cloud metadata range)")

// linkLocalNetworks stay refused under AllowPrivateExceptLinkLocal: the
// cloud metadata endpoints live here (169.254.169.254, fd00:ec2::254 on
// AWS's IPv6 IMDS), and no IdP on a host, container or cluster network does.
var linkLocalNetworks = []net.IPNet{
	parseCIDR("169.254.0.0/16"),     // RFC 3927 link-local, IMDS 169.254.169.254
	parseCIDR("fe80::/10"),          // RFC 4291 link-local
	parseCIDR("fd00:ec2::254/128"),  // AWS IMDS over IPv6
	parseCIDR("0.0.0.0/8"),          // RFC 1122 "this" network
	parseCIDR("::/128"),             // RFC 4291 unspecified
	parseCIDR("100.100.100.200/32"), // Alibaba Cloud metadata, inside CGNAT space
	parseCIDR("192.0.0.192/32"),     // Oracle Cloud legacy metadata, inside RFC 6890 space

	// The two IPv6 ranges privateNetworks also refuses because the IPv4
	// address they reach cannot be judged (see there), so a private-network
	// setting keeps them refused too.
	parseCIDR("64:ff9b:1::/48"), // RFC 8215 local-use NAT64
	parseCIDR("2001::/32"),      // RFC 4380 Teredo
}

var (
	nat64Prefix  = parseCIDR("64:ff9b::/96") // RFC 6052 well-known NAT64 prefix
	sixToFourNet = parseCIDR("2002::/16")    // RFC 3056 6to4
)

// embeddedIPv4 returns the IPv4 address an IPv6 address carries under NAT64
// or 6to4, where a gateway would deliver it to that IPv4 address, or nil.
// IPv4-mapped addresses need no unwrapping: net.IPNet.Contains already
// matches them against IPv4 networks.
func embeddedIPv4(ip net.IP) net.IP {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return nil
	}
	switch {
	case nat64Prefix.Contains(ip16):
		return net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15])
	case sixToFourNet.Contains(ip16):
		return net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5])
	}
	return nil
}

// IsLinkLocalIP reports whether ip is in a range that stays refused under
// AllowPrivateExceptLinkLocal: link-local (the cloud metadata endpoints) or
// unspecified. Config validation uses it to refuse such a literal up front.
func IsLinkLocalIP(ip net.IP) bool { return isLinkLocalIP(ip) }

func isLinkLocalIP(ip net.IP) bool {
	for _, n := range linkLocalNetworks {
		if n.Contains(ip) {
			return true
		}
	}
	if v4 := embeddedIPv4(ip); v4 != nil {
		return isLinkLocalIP(v4)
	}
	return false
}

type safeConfig struct {
	allowPrivate bool
	// allowPrivateExceptLinkLocal keeps the filter on but refuses only the
	// link-local and unspecified ranges (linkLocalNetworks).
	allowPrivateExceptLinkLocal bool
	resolver                    ipResolver
}

// Option configures a safe transport.
type Option func(*safeConfig)

// AllowPrivate permits connections to the private and reserved ranges this
// package otherwise refuses — loopback, RFC 1918 space, link-local including
// the cloud metadata endpoint, and the rest of privateNetworks. It turns the
// address filter off; it is for local development, and the caller is expected
// to have made that choice explicit and visible to the operator.
func AllowPrivate() Option {
	return func(c *safeConfig) { c.allowPrivate = true }
}

// AllowPrivateExceptLinkLocal permits loopback, RFC 1918, CGNAT, ULA and the
// other reserved ranges, but keeps refusing link-local addresses, where the
// cloud metadata endpoints are. It is for an upstream the operator runs on a
// private network (an in-cluster IdP): such an upstream never needs
// link-local, so leaving it reachable would only add risk.
func AllowPrivateExceptLinkLocal() Option {
	return func(c *safeConfig) { c.allowPrivateExceptLinkLocal = true }
}

// withResolver substitutes the DNS resolver. Unexported: tests in this package
// use it to assert on a named address without depending on real DNS. It reaches
// only the filtering path — with the filter off nothing is resolved here.
func withResolver(r ipResolver) Option {
	return func(c *safeConfig) { c.resolver = r }
}

// NewSafeTransport returns an http.Transport that blocks connections to
// private/reserved IP addresses. Used for outbound HTTP requests
// (OIDC discovery, CIMD fetch, etc.) to prevent SSRF attacks.
//
// Proxy is deliberately unset, unlike http.DefaultTransport, so no transport
// from here honors HTTP_PROXY/HTTPS_PROXY. It is not an omission to correct:
// with a proxy configured, DialContext is handed the proxy's address and never
// the target's, so the filter below would clear the proxy and let the request
// through to whatever the target was. ForceAttemptHTTP2 is unset for the same
// reason it is unset on any transport with a custom DialContext — HTTP/2 is not
// negotiated on these connections.
func NewSafeTransport(opts ...Option) *http.Transport {
	cfg := &safeConfig{resolver: net.DefaultResolver}
	for _, opt := range opts {
		opt(cfg)
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Filter off: there is no address to inspect, so the name goes to
			// the dialer untouched and it picks among every address the name
			// resolves to. Resolving here would pin the dial to one of them,
			// which fails whenever the listener is on another — a hostname
			// resolving to both ::1 and 127.0.0.1 against an IPv4-only server
			// being the ordinary local-development case.
			if cfg.allowPrivate {
				return dialer.DialContext(ctx, network, addr)
			}

			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("ssrf: invalid address %q: %w", addr, err)
			}

			// Resolve hostname to IPs.
			ips, err := cfg.resolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("ssrf: DNS resolution failed for %q: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("ssrf: no addresses resolved for %q", host)
			}

			if cfg.allowPrivateExceptLinkLocal {
				for _, ipAddr := range ips {
					if isLinkLocalIP(ipAddr.IP) {
						return nil, fmt.Errorf("%w %s (resolved from %s)", ErrBlockedLinkLocal, ipAddr.IP, host)
					}
				}
				// Every address is allowed, so try them in order rather than
				// pinning the first: a name resolving to both ::1 and
				// 127.0.0.1 against an IPv4-only listener must still connect.
				var lastErr error
				for _, ipAddr := range ips {
					conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
				return nil, lastErr
			}

			// Check all resolved IPs before connecting.
			for _, ipAddr := range ips {
				if IsPrivateIP(ipAddr.IP) {
					return nil, fmt.Errorf("%w %s (resolved from %s)", ErrBlockedPrivateIP, ipAddr.IP, host)
				}
			}

			// Connect to the first resolved address.
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
	}
}
