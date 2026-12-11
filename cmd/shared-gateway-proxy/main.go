// Command shared-gateway-proxy is a tailnet node that takes over the address
// of an HTTPS gateway and relays only the hosts a peer has been granted.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
	_ "tailscale.com/ipn/store/kubestore" // registers the "kube:" state store
	"tailscale.com/types/logger"

	"github.com/nomeaning777/shared-gateway-proxy/internal/authz"
	"github.com/nomeaning777/shared-gateway-proxy/internal/certreload"
	"github.com/nomeaning777/shared-gateway-proxy/internal/proxy"
	"github.com/nomeaning777/shared-gateway-proxy/internal/tsnode"
)

const (
	// Time allowed for a client to send its request headers. Bodies and
	// responses have no deadline.
	readHeaderTimeout = 30 * time.Second
	idleTimeout       = 120 * time.Second
	exitUsage         = 2
)

var errNoCertificates = errors.New("no certificates found")

func main() {
	cfg, err := parseConfig(os.Args[1:], getenv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "shared-gateway-proxy:", err)
		os.Exit(exitUsage)
	}

	var level slog.Level
	if levelErr := level.UnmarshalText([]byte(cfg.logLevel)); levelErr != nil {
		fmt.Fprintln(os.Stderr, "shared-gateway-proxy: -log-level:", levelErr)
		os.Exit(exitUsage)
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = run(ctx, cfg, log)
	stop()
	if err != nil {
		log.Error("exiting", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func run(ctx context.Context, cfg *config, log *slog.Logger) error {
	certs, err := certreload.New(cfg.tlsCertFile, cfg.tlsKeyFile, log)
	if err != nil {
		return fmt.Errorf("load certificate: %w", err)
	}
	go certs.Run(ctx, cfg.certReloadInterval)

	rootCAs, err := loadRootCAs(cfg.upstreamCAFile)
	if err != nil {
		return err
	}

	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	metrics := proxy.NewMetrics(registry)

	var ready atomic.Bool
	admin := newAdminServer(cfg.metricsAddr, registry, &ready)
	adminErr := make(chan error, 1)
	go func() { adminErr <- admin.ListenAndServe() }()
	defer func() { _ = admin.Close() }()

	node, err := startNode(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer func() { _ = node.Close() }()

	server := newProxyServer(cfg, log, authz.New(node.WhoIs), rootCAs, metrics, certs)
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ServeTLS(node.Listener(), "", "") }()
	ready.Store(true)

	select {
	case err := <-serveErr:
		return fmt.Errorf("serve: %w", err)
	case err := <-adminErr:
		return fmt.Errorf("metrics listener: %w", err)
	case <-ctx.Done():
	}

	log.Info("shutting down")
	ready.Store(false)
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.shutdownTimeout)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		_ = server.Close()
	}
	return nil
}

func startNode(ctx context.Context, cfg *config, log *slog.Logger) (*tsnode.Node, error) {
	nodeCfg, err := nodeConfig(cfg, log)
	if err != nil {
		return nil, err
	}
	node, err := tsnode.Start(ctx, nodeCfg)
	if err != nil {
		return nil, err
	}
	ip4, ip6 := node.TailscaleIPs()
	log.Info("tailnet node is up",
		slog.String("ipv4", ip4.String()), slog.String("ipv6", ip6.String()),
		slog.String("service", cfg.service.String()), slog.String("upstream", cfg.upstreamAddr),
		slog.String("capability", cfg.capability), slog.String("mode", string(cfg.proxyMd)))
	return node, nil
}

func newProxyServer(
	cfg *config, log *slog.Logger, authorizer proxy.Authorizer,
	rootCAs *x509.CertPool, metrics *proxy.Metrics, certs *certreload.Reloader,
) *http.Server {
	return &http.Server{
		Handler: proxy.NewHandler(proxy.Config{
			Mode:       cfg.proxyMd,
			Authorizer: authorizer,
			Transport:  proxy.NewTransport(cfg.upstreamAddr, rootCAs),
			Metrics:    metrics,
			Logger:     log,
		}),
		TLSConfig: &tls.Config{GetCertificate: certs.GetCertificate, MinVersion: tls.VersionTLS12},
		// Only the request headers have a deadline. Bodies and responses
		// may take as long as they need.
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
}

func nodeConfig(cfg *config, log *slog.Logger) (*tsnode.Config, error) {
	tsLog := slog.NewLogLogger(log.Handler(), slog.LevelInfo)
	userLogf := logger.Logf(tsLog.Printf)
	backendLogf := logger.Discard
	if cfg.tailscaleLogs {
		backendLogf = userLogf
	}

	var stateStore ipn.StateStore
	if cfg.state != "" {
		s, err := store.New(backendLogf, cfg.state)
		if err != nil {
			return nil, fmt.Errorf("open state store %q: %w", cfg.state, err)
		}
		stateStore = s
	}
	return &tsnode.Config{
		Hostname:      cfg.hostname,
		Dir:           cfg.stateDir,
		Store:         stateStore,
		ControlURL:    cfg.controlURL,
		Port:          uint16(cfg.udpPort), //nolint:gosec // range checked in config.validate
		AdvertiseTags: cfg.tags,
		ServiceAddr:   cfg.service,
		Capability:    cfg.capability,
		Logf:          backendLogf,
		UserLogf:      userLogf,
	}, nil
}

func loadRootCAs(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil //nolint:nilnil // nil pool selects the system roots
	}
	pem, err := os.ReadFile(file) //nolint:gosec // path comes from the operator's configuration
	if err != nil {
		return nil, fmt.Errorf("read upstream CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("upstream CA file %s: %w", file, errNoCertificates)
	}
	return pool, nil
}

func newAdminServer(addr string, registry *prometheus.Registry, ready *atomic.Bool) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
		BaseContext:       func(net.Listener) context.Context { return context.Background() },
	}
}
