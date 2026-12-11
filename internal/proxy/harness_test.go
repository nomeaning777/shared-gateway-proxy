package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/nomeaning777/shared-gateway-proxy/internal/authz"
	"github.com/nomeaning777/shared-gateway-proxy/internal/testca"
)

const (
	hostAllowed = "app.example.test"
	hostOther   = "other.example.test"
	hostDenied  = "denied.example.test"

	testTimeout = 30 * time.Second
)

var errTestWhoIs = errors.New("peer not found")

// hit is one request as the upstream gateway saw it.
type hit struct {
	Host   string
	SNI    string
	Proto  string
	Path   string
	Header http.Header
}

// upstream stands in for the gateway behind the proxy.
type upstream struct {
	addr string

	mu   sync.Mutex
	hits []hit
}

func (u *upstream) record(r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.hits = append(u.hits, hit{
		Host: r.Host, SNI: r.TLS.ServerName, Proto: r.Proto, Path: r.URL.RequestURI(), Header: r.Header.Clone(),
	})
}

func (u *upstream) seen() []hit {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]hit(nil), u.hits...)
}

func newUpstream(t *testing.T, cert tls.Certificate, handler http.Handler) *upstream {
	t.Helper()
	u := &upstream{}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u.record(r)
			handler.ServeHTTP(w, r)
		}),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: testTimeout,
	}
	u.addr = serveTLS(t, srv)
	return u
}

func serveTLS(t *testing.T, srv *http.Server) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// syncBuffer is a bytes.Buffer safe for the handler's concurrent log writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// harness is a proxy in front of an upstream, both on loopback.
type harness struct {
	ca       *testca.CA
	upstream *upstream
	addr     string
	metrics  *Metrics
	logs     *syncBuffer
}

type harnessOpts struct {
	mode  Mode
	whoIs authz.WhoIsFunc
	// upstreamCert defaults to a wildcard certificate from the harness CA.
	upstreamCert *tls.Certificate
}

// grant returns a WhoIs that grants every peer the given capability values.
func grant(vals ...string) authz.WhoIsFunc {
	return func(context.Context, netip.Addr) (*authz.Peer, error) {
		p := &authz.Peer{Node: "laptop.example.ts.net.", User: "user@example.com", HasCapability: true}
		for _, v := range vals {
			p.CapabilityValues = append(p.CapabilityValues, []byte(v))
		}
		return p, nil
	}
}

func grantHosts(hosts ...string) authz.WhoIsFunc {
	return grant(`{"hosts": ["` + strings.Join(hosts, `", "`) + `"]}`)
}

func newHarness(t *testing.T, opts harnessOpts, handler http.Handler) *harness {
	t.Helper()
	ca := testca.New(t)
	upstreamCert := ca.Issue(t, "*.example.test")
	if opts.upstreamCert != nil {
		upstreamCert = *opts.upstreamCert
	}
	if opts.mode == "" {
		opts.mode = ModeEnforce
	}
	h := &harness{
		ca:       ca,
		upstream: newUpstream(t, upstreamCert, handler),
		metrics:  NewMetrics(prometheus.NewRegistry()),
		logs:     &syncBuffer{},
	}
	transport := NewTransport(h.upstream.addr, ca.Pool())
	t.Cleanup(transport.CloseIdleConnections)
	srv := &http.Server{
		Handler: NewHandler(Config{
			Mode:       opts.mode,
			Authorizer: authz.New(opts.whoIs),
			Transport:  transport,
			Metrics:    h.metrics,
			Logger:     slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		}),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{ca.Issue(t, "*.example.test")},
			MinVersion:   tls.VersionTLS12,
		},
		ReadHeaderTimeout: testTimeout,
	}
	h.addr = serveTLS(t, srv)
	return h
}

// tlsConfig is the TLS configuration of a client of the proxy.
func (h *harness) tlsConfig(serverName string, protos ...string) *tls.Config {
	return &tls.Config{RootCAs: h.ca.Pool(), ServerName: serverName, NextProtos: protos, MinVersion: tls.VersionTLS12}
}

// dial connects to the proxy whatever address is asked for.
func (h *harness) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, h.addr)
}

// client returns an HTTP client that reaches every host through the proxy.
func (h *harness) client(t *testing.T, http2 bool) *http.Client {
	t.Helper()
	tr := &http.Transport{
		DialContext:       h.dial,
		TLSClientConfig:   &tls.Config{RootCAs: h.ca.Pool(), MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: http2,
	}
	if !http2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: testTimeout}
}

func (h *harness) count(decision string, reason string) float64 {
	return testutil.ToFloat64(h.metrics.requests.WithLabelValues(decision, reason))
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

func ok(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("upstream ok\n"))
}
