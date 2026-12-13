package config

import "testing"

func TestAdminListenAddress(t *testing.T) {
	cases := []struct {
		name            string
		issuer, address string
		apiKey          string
		enabled         bool
		want            string
		narrowed, open  bool
	}{
		{"keyless localhost default port binds loopback", "http://localhost:9000", ":9001", "", true, "127.0.0.1:9001", true, false},
		{"keyless 127.0.0.1 issuer binds loopback", "http://127.0.0.1:9000", ":7001", "", true, "127.0.0.1:7001", true, false},
		{"keyless [::1] issuer binds loopback", "http://[::1]:9000", ":9001", "", true, "127.0.0.1:9001", true, false},
		{"keyless explicit 0.0.0.0 is kept and flagged", "http://localhost:9000", "0.0.0.0:9001", "", true, "0.0.0.0:9001", false, true},
		{"keyless explicit [::] is kept and flagged", "http://localhost:9000", "[::]:9001", "", true, "[::]:9001", false, true},
		{"keyless LAN address is kept and flagged", "http://localhost:9000", "192.168.1.5:9001", "", true, "192.168.1.5:9001", false, true},
		{"keyless loopback address is kept", "http://localhost:9000", "127.0.0.1:9001", "", true, "127.0.0.1:9001", false, false},
		{"keyless ::1 address is kept", "http://localhost:9000", "[::1]:9001", "", true, "[::1]:9001", false, false},
		{"keyless localhost address is kept", "http://localhost:9000", "localhost:9001", "", true, "localhost:9001", false, false},
		{"with a key nothing changes", "http://localhost:9000", ":9001", "0123456789abcdef0123", true, ":9001", false, false},
		{"real issuer nothing changes", "https://auth.example.com", ":9001", "", true, ":9001", false, false},
		{"userinfo issuer is not localhost", "https://localhost:@auth.example.com", ":9001", "", true, ":9001", false, false},
		{"admin disabled nothing changes", "http://localhost:9000", ":9001", "", false, ":9001", false, false},
		{"unparseable address is left to the listener", "http://localhost:9000", "9001", "", true, "9001", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{}
			c.Server.Issuer = tc.issuer
			c.Admin.Enabled = tc.enabled
			c.Admin.Address = tc.address
			c.Admin.APIKey = tc.apiKey
			got, narrowed, open := c.AdminListenAddress()
			if got != tc.want || narrowed != tc.narrowed || open != tc.open {
				t.Fatalf("AdminListenAddress() = (%q, %v, %v), want (%q, %v, %v)", got, narrowed, open, tc.want, tc.narrowed, tc.open)
			}
		})
	}
}
