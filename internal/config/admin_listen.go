package config

import "net"

// AdminListenAddress is the address the admin server listens on.
//
// An admin server with no api_key and a localhost issuer is a local
// development setup. When admin.address leaves the host out (the default
// ":9001"), it listens on 127.0.0.1 only, so the admin port of a keyless dev
// server is not reachable from the network. narrowed reports that change.
//
// An address that names a host is used as written: "0.0.0.0:9001" or
// "[::]:9001" is how an operator asks for every interface on purpose, and
// openly reports that a keyless admin port is reachable from the network.
func (c *Config) AdminListenAddress() (addr string, narrowed, keylessOnNetwork bool) {
	addr = c.Admin.Address
	if !c.Admin.Enabled || c.Admin.APIKey != "" || !isLocalhostIssuer(c.Server.Issuer) {
		return addr, false, false
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, false, false
	}
	if host == "" {
		return net.JoinHostPort("127.0.0.1", port), true, false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return addr, false, true
	}
	if host == "localhost" {
		return addr, false, false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return addr, false, false
	}
	return addr, false, true
}
