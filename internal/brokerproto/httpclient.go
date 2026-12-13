package brokerproto

import (
	"net/http"
	"time"

	"github.com/authplane/authserver/internal/ssrf"
)

// NewHTTPClient builds the client for outbound Broker provider calls
// (code exchange on the connect callback, refresh on vend, revoke). The
// transport resolves hostnames at dial time and refuses private, loopback
// and link-local addresses; the adapters' validateExternalURL is the IP
// literal pre-flight that runs before any DNS, and the transport closes the
// hostname-that-resolves-to-a-private-IP / DNS-rebinding gap. With
// connect.allow_private_addresses the transport allows the private ranges
// but still refuses link-local (cloud metadata). CheckRedirect returns the
// last response without following: every redirect hop would otherwise need
// its own SSRF check, and token/revoke endpoints have no reason to redirect.
func NewHTTPClient(allowPrivate bool) *http.Client {
	var opts []ssrf.Option
	if allowPrivate {
		opts = append(opts, ssrf.AllowPrivateExceptLinkLocal())
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: ssrf.NewSafeTransport(opts...),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
