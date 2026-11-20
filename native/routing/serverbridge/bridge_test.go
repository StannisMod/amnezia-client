//go:build linux && !android

package serverbridge

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
)

func validConfig() Config {
	return Config{Interface: "hop0", Address: netip.MustParsePrefix("172.31.255.1/30"), MTU: 1420, SOCKSPort: 10820}
}

func TestCompileHasNoDirectFallbackOrOSRoutes(t *testing.T) {
	raw, err := validConfig().Compile()
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err = json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	in := root["inbounds"].([]any)[0].(map[string]any)
	if in["auto_route"] != false || in["auto_redirect"] != false || in["dns_mode"] != "disabled" {
		t.Fatal("bridge must not own OS routes or DNS")
	}
	if in["stack"] != "gvisor" {
		t.Fatal("TCP and UDP require the shared userspace IP stack")
	}
	outs := root["outbounds"].([]any)
	if len(outs) != 1 {
		t.Fatal("unexpected fallback")
	}
	out := outs[0].(map[string]any)
	if out["type"] != "socks" || out["server"] != "127.0.0.1" || out["version"] != "5" {
		t.Fatal("bridge must dial only the private local hop client")
	}
}

func TestInvalidConfigs(t *testing.T) {
	for _, change := range []func(*Config){
		func(c *Config) { c.Interface = "lo" },
		func(c *Config) { c.Interface = "hop0;true" },
		func(c *Config) { c.Interface = "hop0\n" },
		func(c *Config) { c.Address = netip.MustParsePrefix("192.0.2.1/30") },
		func(c *Config) { c.Address = netip.MustParsePrefix("fd00::1/64") },
		func(c *Config) { c.Address = netip.MustParsePrefix("172.31.255.1/32") },
		func(c *Config) { c.Address = netip.Prefix{} },
		func(c *Config) { c.MTU = 0 },
		func(c *Config) { c.MTU = 9000 },
		func(c *Config) { c.SOCKSPort = 0 },
	} {
		config := validConfig()
		change(&config)
		if _, err := config.Compile(); err == nil {
			t.Fatalf("accepted invalid configuration: %+v", config)
		}
	}
}

func TestConfigurationIsAcceptedByPinnedSDK(t *testing.T) {
	instance, err := New(context.Background(), validConfig())
	if err != nil {
		t.Fatal(err)
	}
	// No Start: unit tests must not create host interfaces or require root.
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
}
