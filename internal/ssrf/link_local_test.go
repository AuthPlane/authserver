package ssrf

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func getVia(tr *http.Transport, url string) error {
	client := &http.Client{Transport: tr, Timeout: 500 * time.Millisecond}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

// AllowPrivateExceptLinkLocal still refuses the link-local ranges, where the
// cloud metadata endpoints are, whether named by literal or by hostname, and
// with an error that is not ErrBlockedPrivateIP (whose hint would be wrong).
func TestAllowPrivateExceptLinkLocal_RefusesMetadataRange(t *testing.T) {
	cases := []struct{ host, ip string }{
		{"metadata.test", "169.254.169.254"},
		{"lladdr.test", "fe80::1"},
		{"imds6.test", "fd00:ec2::254"},
		{"zero.test", "0.0.0.0"},
		{"mapped.test", "::ffff:169.254.169.254"},
		{"nat64.test", "64:ff9b::a9fe:a9fe"},
		{"sixtofour.test", "2002:a9fe:a9fe::1"},
		{"alibaba.test", "100.100.100.200"},
	}
	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			tr := NewSafeTransport(AllowPrivateExceptLinkLocal(), withResolver(stubResolver{c.host: {{IP: net.ParseIP(c.ip)}}}))
			err := getVia(tr, "http://"+c.host+"/")
			if !errors.Is(err, ErrBlockedLinkLocal) {
				t.Fatalf("%s (%s): want ErrBlockedLinkLocal, got %v", c.host, c.ip, err)
			}
			if errors.Is(err, ErrBlockedPrivateIP) {
				t.Errorf("%s: must not match ErrBlockedPrivateIP", c.host)
			}
		})
	}
}

// The private ranges are not refused by address: the dial is attempted.
func TestAllowPrivateExceptLinkLocal_DoesNotRefusePrivateRanges(t *testing.T) {
	for _, c := range privateHosts {
		if isLinkLocalIP(net.ParseIP(c.ip)) {
			continue
		}
		t.Run(c.host, func(t *testing.T) {
			tr := NewSafeTransport(AllowPrivateExceptLinkLocal(), withResolver(stubResolver{c.host: {{IP: net.ParseIP(c.ip)}}}))
			err := getVia(tr, "http://"+net.JoinHostPort(c.host, "1")+"/")
			if errors.Is(err, ErrBlockedPrivateIP) || errors.Is(err, ErrBlockedLinkLocal) {
				t.Errorf("%s (%s) refused by address: %v", c.host, c.ip, err)
			}
		})
	}
}

// A name resolving to ::1 first and 127.0.0.1 second still reaches an
// IPv4-only listener: each allowed address is tried in turn.
func TestAllowPrivateExceptLinkLocal_TriesEachAddress(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	res := stubResolver{"idp.test": {{IP: net.ParseIP("::1")}, {IP: net.ParseIP("127.0.0.1")}}}
	tr := NewSafeTransport(AllowPrivateExceptLinkLocal(), withResolver(res))
	if err := getVia(tr, "http://"+net.JoinHostPort("idp.test", port)+"/"); err != nil {
		t.Fatalf("want the IPv4 listener reached after ::1 fails: %v", err)
	}
}

// One link-local address among private ones refuses the whole name: no
// address is dialed, so a resolver cannot slip the metadata endpoint in
// beside a reachable IdP.
func TestAllowPrivateExceptLinkLocal_MixedAnswerRefused(t *testing.T) {
	res := stubResolver{"idp.test": {{IP: net.ParseIP("10.0.0.5")}, {IP: net.ParseIP("169.254.169.254")}}}
	tr := NewSafeTransport(AllowPrivateExceptLinkLocal(), withResolver(res))
	if err := getVia(tr, "http://idp.test/"); !errors.Is(err, ErrBlockedLinkLocal) {
		t.Fatalf("want ErrBlockedLinkLocal for a mixed answer, got %v", err)
	}
}

// Other CGNAT and NAT64 addresses that do not carry a link-local address
// stay reachable.
func TestIsLinkLocalIP_OnlyTheMetadataAddresses(t *testing.T) {
	for _, ip := range []string{"100.64.0.1", "100.100.100.201", "64:ff9b::a00:5", "2002:a00:5::1", "10.0.0.5"} {
		if isLinkLocalIP(net.ParseIP(ip)) {
			t.Errorf("%s refused as link-local", ip)
		}
	}
}

// Under AllowPrivateExceptLinkLocal the ranges whose IPv4 target cannot be
// judged stay refused, and so do the less common metadata addresses.
func TestIsLinkLocalIP_UnjudgeableAndOtherMetadata(t *testing.T) {
	for _, ip := range []string{"64:ff9b:1::a9fe:a9fe", "64:ff9b:1::a00:5", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "192.0.0.192"} {
		if !isLinkLocalIP(net.ParseIP(ip)) {
			t.Errorf("%s not refused under AllowPrivateExceptLinkLocal", ip)
		}
	}
}

// With no setting, the default filter judges the IPv4 address a well-known
// NAT64 or 6to4 address carries, and refuses the local-use NAT64 and Teredo
// ranges whose target it cannot judge; public addresses in those forms pass.
func TestIsPrivateIP_EmbeddedIPv4AndOpaqueRanges(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"64:ff9b::a9fe:a9fe", true},   // NAT64 of 169.254.169.254
		{"64:ff9b::a00:1", true},       // NAT64 of 10.0.0.1
		{"2002:a9fe:a9fe::1", true},    // 6to4 of 169.254.169.254
		{"2002:7f00:1::1", true},       // 6to4 of 127.0.0.1
		{"64:ff9b:1::a9fe:a9fe", true}, // local-use NAT64
		{"2001:0:4136:e378::1", true},  // Teredo
		{"64:ff9b::808:808", false},    // NAT64 of 8.8.8.8
		{"2002:808:808::1", false},     // 6to4 of 8.8.8.8
		{"2001:4860:4860::8888", false},
	} {
		if got := IsPrivateIP(net.ParseIP(tc.addr)); got != tc.want {
			t.Errorf("IsPrivateIP(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}
