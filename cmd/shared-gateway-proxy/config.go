package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/nomeaning777/shared-gateway-proxy/internal/proxy"
)

const (
	envPrefix = "SGP_"

	defaultHostname           = "shared-gateway-proxy"
	defaultStateDir           = "/var/lib/shared-gateway-proxy"
	defaultMetricsAddr        = ":9090"
	defaultCertReloadInterval = 30 * time.Second
	defaultShutdownTimeout    = 15 * time.Second
)

var (
	errMissingFlag = errors.New("required setting is missing")
	errBadFlag     = errors.New("invalid setting")
)

// config is the proxy's configuration. Every flag can also be given as an
// environment variable: SGP_ followed by the flag name in upper case with
// underscores, such as SGP_SERVICE_ADDR. The auth key is read by tsnet from
// TS_AUTHKEY so that it never appears in the arguments.
type config struct {
	hostname      string
	stateDir      string
	state         string
	controlURL    string
	udpPort       uint
	advertiseTags string

	serviceAddr  string
	upstreamAddr string
	capability   string
	mode         string

	tlsCertFile        string
	tlsKeyFile         string
	upstreamCAFile     string
	certReloadInterval time.Duration

	metricsAddr     string
	logLevel        string
	tailscaleLogs   bool
	shutdownTimeout time.Duration

	// Derived by validate.
	service netip.AddrPort
	proxyMd proxy.Mode
	tags    []string
}

func parseConfig(args []string, getenv func(string) string) (*config, error) {
	c := &config{}
	fs := flag.NewFlagSet("shared-gateway-proxy", flag.ContinueOnError)

	fs.StringVar(&c.hostname, "hostname", defaultHostname, "name of the node on the tailnet")
	fs.StringVar(&c.stateDir, "state-dir", defaultStateDir,
		"directory for tsnet files; also holds the node state unless -state is set")
	fs.StringVar(&c.state, "state", "", `node state store, such as "kube:<secret-name>"; empty keeps it in -state-dir`)
	fs.StringVar(&c.controlURL, "control-url", "", "coordination server URL; empty means Tailscale's")
	fs.UintVar(&c.udpPort, "udp-port", 0, "fixed UDP port for direct connections; 0 picks one")
	fs.StringVar(&c.advertiseTags, "advertise-tags", "", "comma separated ACL tags to request for the node")

	fs.StringVar(&c.serviceAddr, "service-addr", "",
		"gateway address taken over on the tailnet, as ip:port; its /32 is advertised (required)")
	fs.StringVar(&c.upstreamAddr, "upstream-addr", "", "address requests are relayed to; default is -service-addr")
	fs.StringVar(&c.capability, "capability", "", "app capability that lists the allowed hosts (required)")
	fs.StringVar(&c.mode, "mode", string(proxy.ModeEnforce),
		fmt.Sprintf("%q refuses unauthorized requests, %q only records them", proxy.ModeEnforce, proxy.ModeLogOnly))

	fs.StringVar(&c.tlsCertFile, "tls-cert-file", "", "certificate presented to tailnet clients (required)")
	fs.StringVar(&c.tlsKeyFile, "tls-key-file", "", "private key of -tls-cert-file (required)")
	fs.StringVar(&c.upstreamCAFile, "upstream-ca-file", "",
		"CA bundle the upstream certificate is verified against; empty means the system roots")
	fs.DurationVar(&c.certReloadInterval, "cert-reload-interval", defaultCertReloadInterval,
		"how often the certificate files are checked for a replacement")

	fs.StringVar(&c.metricsAddr, "metrics-addr", defaultMetricsAddr,
		"address of the plain HTTP listener for /metrics, /healthz and /readyz")
	fs.StringVar(&c.logLevel, "log-level", "info", "debug, info, warn or error")
	fs.BoolVar(&c.tailscaleLogs, "tailscale-logs", false, "also print tsnet's backend logs")
	fs.DurationVar(&c.shutdownTimeout, "shutdown-timeout", defaultShutdownTimeout,
		"how long in-flight requests may finish on shutdown")

	var envErr error
	fs.VisitAll(func(f *flag.Flag) {
		name := envPrefix + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v := getenv(name); v != "" {
			if err := f.Value.Set(v); err != nil {
				envErr = errors.Join(envErr, fmt.Errorf("%w: %s=%q: %w", errBadFlag, name, v, err))
			}
		}
	})
	if envErr != nil {
		return nil, envErr
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("%w: unexpected argument %q", errBadFlag, fs.Arg(0))
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *config) validate() error {
	for name, v := range map[string]string{
		"service-addr":  c.serviceAddr,
		"capability":    c.capability,
		"tls-cert-file": c.tlsCertFile,
		"tls-key-file":  c.tlsKeyFile,
	} {
		if v == "" {
			return fmt.Errorf("%w: -%s", errMissingFlag, name)
		}
	}

	service, err := netip.ParseAddrPort(c.serviceAddr)
	if err != nil {
		return fmt.Errorf("%w: -service-addr: %w", errBadFlag, err)
	}
	c.service = service
	if c.upstreamAddr == "" {
		c.upstreamAddr = c.serviceAddr
	}

	mode, err := proxy.ParseMode(c.mode)
	if err != nil {
		return fmt.Errorf("%w: -mode: %w", errBadFlag, err)
	}
	c.proxyMd = mode

	if c.udpPort > uint(^uint16(0)) {
		return fmt.Errorf("%w: -udp-port: %d is not a port", errBadFlag, c.udpPort)
	}
	if c.certReloadInterval <= 0 {
		return fmt.Errorf("%w: -cert-reload-interval: %s is not a positive duration", errBadFlag, c.certReloadInterval)
	}
	if c.shutdownTimeout < 0 {
		return fmt.Errorf("%w: -shutdown-timeout: %s is negative", errBadFlag, c.shutdownTimeout)
	}
	for tag := range strings.SplitSeq(c.advertiseTags, ",") {
		if tag = strings.TrimSpace(tag); tag != "" {
			c.tags = append(c.tags, tag)
		}
	}
	return nil
}

func getenv(name string) string { return os.Getenv(name) }
