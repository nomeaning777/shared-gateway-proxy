package tsnode

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"

	"github.com/nomeaning777/shared-gateway-proxy/internal/authz"
	"github.com/nomeaning777/shared-gateway-proxy/internal/proxy"
	"github.com/nomeaning777/shared-gateway-proxy/internal/testca"
)

const (
	testCapability = "example.test/cap/shared-gateway"
	hostAllowed    = "app.example.test"
	hostDenied     = "denied.example.test"
)

func startControl(t *testing.T) (string, *testcontrol.Server) {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })

	control := &testcontrol.Server{
		DERPMap: integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		Logf:    logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control.HTTPTestServer.URL, control
}

// upstream records the requests that reach the gateway behind the proxy.
type upstream struct {
	addr string
	mu   sync.Mutex
	hits []*http.Request
}

func (u *upstream) seen() []*http.Request {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.hits)
}

func startUpstream(t *testing.T, cert tls.Certificate) *upstream {
	t.Helper()
	u := &upstream{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.hits = append(u.hits, r.Clone(context.Background()))
		u.mu.Unlock()
		_, _ = io.WriteString(w, "upstream ok\n")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u.addr = srv.Listener.Addr().String()
	return u
}

// TestNodeEndToEnd runs the proxy as a real tsnet node against an in-process
// control server and reaches it from a second node, over both the advertised
// gateway address and the proxy's own tailnet address.
func TestNodeEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	controlURL, control := startControl(t)
	control.SetGlobalAppCaps(tailcfg.PeerCapMap{
		testCapability: []tailcfg.RawMessage{`{"hosts": ["` + hostAllowed + `"]}`},
	})

	service := netip.MustParseAddrPort("10.43.1.10:443")
	node, err := Start(ctx, &Config{
		Hostname:    "proxy",
		Dir:         t.TempDir(),
		Store:       new(mem.Store),
		ControlURL:  controlURL,
		Ephemeral:   true,
		ServiceAddr: service,
		Capability:  testCapability,
		Logf:        logger.Discard,
		UserLogf:    logger.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })

	prefs, err := node.lc.GetPrefs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("10.43.1.10/32")}; !slices.Equal(prefs.AdvertiseRoutes, want) {
		t.Fatalf("advertised routes = %v, want %v", prefs.AdvertiseRoutes, want)
	}
	// Stand in for the route being approved in the admin console.
	st, err := node.lc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	control.SetSubnetRoutes(st.Self.PublicKey, prefs.AdvertiseRoutes)
	proxyIP, _ := node.TailscaleIPs()

	client := &tsnet.Server{
		Hostname:   "client",
		Dir:        t.TempDir(),
		Store:      new(mem.Store),
		ControlURL: controlURL,
		Ephemeral:  true,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	t.Cleanup(func() { _ = client.Close() })
	clientStatus, err := client.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clientIP := clientStatus.TailscaleIPs[0]
	clientLC, err := client.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientLC.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
		t.Fatal(err)
	}

	ca := testca.New(t)
	up := startUpstream(t, ca.Issue(t, "*.example.test"))
	transport := proxy.NewTransport(up.addr, ca.Pool())
	t.Cleanup(transport.CloseIdleConnections)
	server := &http.Server{
		Handler: proxy.NewHandler(proxy.Config{
			Mode:       proxy.ModeEnforce,
			Authorizer: authz.New(node.WhoIs),
			Transport:  transport,
			Metrics:    proxy.NewMetrics(prometheus.NewRegistry()),
			Logger:     slog.New(slog.DiscardHandler),
		}),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{ca.Issue(t, "*.example.test")}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: time.Minute,
	}
	go func() { _ = server.ServeTLS(node.Listener(), "", "") }()
	t.Cleanup(func() { _ = server.Close() })

	// request sends one GET for host to addr over the tailnet.
	request := func(t *testing.T, addr netip.AddrPort, host string) (int, string) {
		t.Helper()
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return client.Dial(ctx, network, addr.String())
			},
			TLSClientConfig:   &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: true,
		}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("GET %s via %s: %v", host, addr, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}

	// The route reaches the client asynchronously; wait until the gateway
	// address is dialable.
	waitDialable(ctx, t, client, service)

	for _, tt := range []struct {
		name string
		addr netip.AddrPort
	}{
		{"gateway address", service},
		{"own tailnet address", netip.AddrPortFrom(proxyIP, service.Port())},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := len(up.seen())
			if status, body := request(t, tt.addr, hostAllowed); status != http.StatusOK || body != "upstream ok\n" {
				t.Fatalf("allowed host: got %d %q", status, body)
			}
			hits := up.seen()
			if len(hits) != before+1 {
				t.Fatalf("upstream saw %d new requests, want 1", len(hits)-before)
			}
			got := hits[len(hits)-1]
			if got.Host != hostAllowed || got.TLS.ServerName != hostAllowed {
				t.Errorf("upstream Host %q, SNI %q", got.Host, got.TLS.ServerName)
			}
			if xff := got.Header.Values("X-Forwarded-For"); len(xff) != 1 || xff[0] != clientIP.String() {
				t.Errorf("X-Forwarded-For = %q, want the client's tailnet address %s", xff, clientIP)
			}

			status, body := request(t, tt.addr, hostDenied)
			if status != http.StatusForbidden || !strings.Contains(body, string(authz.ReasonHostNotAllowed)) {
				t.Errorf("denied host: got %d %q", status, body)
			}
			if n := len(up.seen()); n != before+1 {
				t.Errorf("denied request reached the upstream")
			}
		})
	}

	t.Run("other destinations are refused", func(t *testing.T) {
		for _, addr := range []string{
			"10.43.1.10:80", "10.43.1.10:8443", proxyIP.String() + ":80", proxyIP.String() + ":22",
		} {
			dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			c, err := client.Dial(dialCtx, "tcp", addr)
			cancel()
			if err == nil {
				_ = c.Close()
				t.Errorf("dial %s succeeded, want it refused", addr)
			}
		}
	})

	t.Run("whois of an unknown address fails", func(t *testing.T) {
		if _, err := node.WhoIs(ctx, netip.MustParseAddr("100.64.99.99")); err == nil {
			t.Errorf("WhoIs of an address that is no peer succeeded")
		}
	})

	t.Run("whois reports the capability", func(t *testing.T) {
		peer, err := node.WhoIs(ctx, clientIP)
		if err != nil {
			t.Fatal(err)
		}
		if !peer.HasCapability || len(peer.CapabilityValues) != 1 {
			t.Errorf("peer = %+v, want one capability value", peer)
		}
	})
}

func waitDialable(ctx context.Context, t *testing.T, client *tsnet.Server, addr netip.AddrPort) {
	t.Helper()
	for {
		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		c, err := client.Dial(dialCtx, "tcp", addr.String())
		cancel()
		if err == nil {
			_ = c.Close()
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s never became dialable: %v", addr, err)
		case <-time.After(200 * time.Millisecond):
		}
	}
}
