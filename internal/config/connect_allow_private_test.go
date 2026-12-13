package config

import "testing"

// connect.allow_private_addresses lets Broker provider calls reach private
// addresses, so a config that does not mention it must come back false.
func TestConnectAllowPrivateAddresses_DefaultsFalse(t *testing.T) {
	if DefaultConfig().Connect.AllowPrivateAddresses {
		t.Error("connect.allow_private_addresses must default to false")
	}
}

func TestConnectAllowPrivateAddresses_YAML(t *testing.T) {
	path := writeTempYAML(t, `server:
  issuer: "https://auth.example.com"
admin:
  api_key: "fake-very-strong-admin-key-for-tests"
session:
  secret: "a-session-secret-that-is-long-enough-for-tests-0123"
  secure: true
connect:
  allow_private_addresses: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.Connect.AllowPrivateAddresses {
		t.Error("connect.allow_private_addresses: true was not decoded")
	}
}

func TestConnectAllowPrivateAddresses_EnvOverride(t *testing.T) {
	t.Setenv("AUTHPLANE_CONNECT_ALLOW_PRIVATE_ADDRESSES", "true")
	cfg := ConnectConfig{}
	loadConnectFromEnv(&cfg)
	if !cfg.AllowPrivateAddresses {
		t.Error("AUTHPLANE_CONNECT_ALLOW_PRIVATE_ADDRESSES=true did not set AllowPrivateAddresses")
	}
}

// The provider URLs come from admin configuration, never from a caller, so
// unlike cimd.allow_private_addresses the setting is valid with a production
// server.issuer.
func TestConnectAllowPrivateAddresses_ValidWithProductionIssuer(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Issuer = "https://auth.example.com"
	cfg.Admin.APIKey = "fake-very-strong-admin-key-for-tests"
	cfg.Session.Secret = "a-session-secret-that-is-long-enough-for-tests-0123"
	cfg.Session.Secure = true
	cfg.Connect.AllowPrivateAddresses = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}
