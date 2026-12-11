package main

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/nomeaning777/shared-gateway-proxy/internal/proxy"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

var required = []string{
	"-service-addr=10.43.1.10:443",
	"-capability=hoge.cc/cap/shared-gateway",
	"-tls-cert-file=/tls/tls.crt",
	"-tls-key-file=/tls/tls.key",
}

func TestParseConfigDefaults(t *testing.T) {
	t.Parallel()
	c, err := parseConfig(required, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.proxyMd != proxy.ModeEnforce {
		t.Errorf("default mode = %q, want enforce", c.proxyMd)
	}
	if c.service != netip.MustParseAddrPort("10.43.1.10:443") {
		t.Errorf("service = %v", c.service)
	}
	if c.upstreamAddr != "10.43.1.10:443" {
		t.Errorf("upstream defaults to %q, want the service address", c.upstreamAddr)
	}
}

func TestParseConfigFromEnvironment(t *testing.T) {
	t.Parallel()
	c, err := parseConfig(nil, env(map[string]string{
		"SGP_SERVICE_ADDR":   "10.43.1.10:443",
		"SGP_CAPABILITY":     "hoge.cc/cap/shared-gateway",
		"SGP_TLS_CERT_FILE":  "/tls/tls.crt",
		"SGP_TLS_KEY_FILE":   "/tls/tls.key",
		"SGP_MODE":           "log-only",
		"SGP_UDP_PORT":       "41651",
		"SGP_ADVERTISE_TAGS": "tag:shared-gateway, tag:extra",
		"SGP_STATE":          "kube:shared-gateway-proxy-state",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.proxyMd != proxy.ModeLogOnly || c.udpPort != 41651 || c.state != "kube:shared-gateway-proxy-state" {
		t.Errorf("config = %+v", c)
	}
	if want := []string{"tag:shared-gateway", "tag:extra"}; !slices.Equal(c.tags, want) {
		t.Errorf("tags = %q, want %q", c.tags, want)
	}
}

func TestParseConfigFlagOverridesEnvironment(t *testing.T) {
	t.Parallel()
	c, err := parseConfig(append(slices.Clone(required), "-mode=enforce"), env(map[string]string{"SGP_MODE": "log-only"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.proxyMd != proxy.ModeEnforce {
		t.Errorf("mode = %q, want the flag to win", c.proxyMd)
	}
}

func TestParseConfigErrors(t *testing.T) {
	t.Parallel()
	with := func(extra ...string) []string { return append(slices.Clone(required), extra...) }
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want error
	}{
		{name: "nothing set", want: errMissingFlag},
		{name: "no capability", args: slices.Clone(required[:1]), want: errMissingFlag},
		{name: "unknown mode", args: with("-mode=permissive"), want: proxy.ErrInvalidMode},
		{name: "empty mode", args: with("-mode="), want: proxy.ErrInvalidMode},
		{name: "unknown mode in environment", args: required, env: map[string]string{"SGP_MODE": "off"}, want: proxy.ErrInvalidMode},
		{name: "service without port", args: with("-service-addr=10.43.1.10"), want: errBadFlag},
		{name: "service by name", args: with("-service-addr=gateway:443"), want: errBadFlag},
		{name: "udp port out of range", args: with("-udp-port=70000"), want: errBadFlag},
		{name: "bad number in environment", args: required, env: map[string]string{"SGP_UDP_PORT": "x"}, want: errBadFlag},
		{name: "zero cert reload interval", args: with("-cert-reload-interval=0"), want: errBadFlag},
		{name: "negative cert reload interval", args: with("-cert-reload-interval=-1s"), want: errBadFlag},
		{
			name: "zero cert reload interval in environment", args: required,
			env: map[string]string{"SGP_CERT_RELOAD_INTERVAL": "0s"}, want: errBadFlag,
		},
		{name: "negative shutdown timeout", args: with("-shutdown-timeout=-1s"), want: errBadFlag},
		{name: "stray argument", args: with("enforce"), want: errBadFlag},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseConfig(tt.args, env(tt.env)); !errors.Is(err, tt.want) {
				t.Errorf("parseConfig = %v, want %v", err, tt.want)
			}
		})
	}
}
