package proxy

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
	"golang.org/x/net/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
	reflectionpb "google.golang.org/grpc/reflection/grpc_reflection_v1"
	"google.golang.org/grpc/status"
)

func TestWebSocket(t *testing.T) {
	t.Parallel()
	echo := websocket.Server{
		// Accept any origin; the default handshake insists on one.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler: func(ws *websocket.Conn) {
			for {
				var msg string
				if websocket.Message.Receive(ws, &msg) != nil || websocket.Message.Send(ws, msg) != nil {
					return
				}
			}
		},
	}
	h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, echo)

	dial := func(host string) (*websocket.Conn, error) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: testTimeout}, "tcp", h.addr, h.tlsConfig(host, "http/1.1"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(testTimeout))
		cfg, err := websocket.NewConfig("wss://"+host+"/ws", "https://"+host)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Header.Set("X-Forwarded-For", "203.0.113.9")
		return websocket.NewClient(cfg, conn)
	}

	ws, err := dial(hostAllowed)
	if err != nil {
		t.Fatalf("websocket handshake through the proxy: %v", err)
	}
	for _, msg := range []string{"hello", "again", strings.Repeat("x", 70000)} {
		if err := websocket.Message.Send(ws, msg); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := websocket.Message.Receive(ws, &got); err != nil {
			t.Fatal(err)
		}
		if got != msg {
			t.Fatalf("echo of %d bytes came back as %d bytes", len(msg), len(got))
		}
	}

	hits := h.upstream.seen()
	if len(hits) != 1 {
		t.Fatalf("upstream saw %d requests, want 1", len(hits))
	}
	if got := hits[0]; got.Host != hostAllowed || got.SNI != hostAllowed || got.Proto != "HTTP/1.1" {
		t.Errorf("upstream Host %q, SNI %q, protocol %q", got.Host, got.SNI, got.Proto)
	}
	if xff := hits[0].Header.Values("X-Forwarded-For"); len(xff) != 1 || xff[0] != "127.0.0.1" {
		t.Errorf("X-Forwarded-For = %q", xff)
	}

	if _, err := dial(hostDenied); err == nil {
		t.Errorf("websocket handshake for a denied host succeeded")
	}
	if n := len(h.upstream.seen()); n != 1 {
		t.Errorf("upstream saw %d requests after the denied handshake, want still 1", n)
	}
}

func grpcUpstream() http.Handler {
	srv := grpc.NewServer()
	hs := health.NewServer()
	hs.SetServingStatus("svc", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(srv, hs)
	reflection.Register(srv)
	return srv
}

func (h *harness) grpcConn(t *testing.T, host string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///"+host+":443",
		grpc.WithTransportCredentials(credentials.NewTLS(h.tlsConfig(host))),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return h.dial(ctx, "tcp", "") }),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestGRPC(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, grpcUpstream())
	conn := h.grpcConn(t, hostAllowed)
	ctx := testContext(t)

	t.Run("unary", func(t *testing.T) {
		resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{Service: "svc"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			t.Errorf("status %v", resp.GetStatus())
		}
	})

	// The status of a failed call travels in trailers.
	t.Run("error status in trailers", func(t *testing.T) {
		_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{Service: "missing"})
		if status.Code(err) != codes.NotFound {
			t.Errorf("got %v, want NotFound", err)
		}
	})

	t.Run("server streaming", func(t *testing.T) {
		streamCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stream, err := healthpb.NewHealthClient(conn).Watch(streamCtx, &healthpb.HealthCheckRequest{Service: "svc"})
		if err != nil {
			t.Fatal(err)
		}
		// The stream stays open after the first message; receiving it
		// shows that messages are not held back until the stream ends.
		resp, err := stream.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			t.Errorf("status %v", resp.GetStatus())
		}
	})

	t.Run("bidirectional streaming", func(t *testing.T) {
		stream, err := reflectionpb.NewServerReflectionClient(conn).ServerReflectionInfo(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Each reply is read before the next request is sent, so both
		// directions have to flow while the stream is open.
		for i := range 3 {
			if err := stream.Send(&reflectionpb.ServerReflectionRequest{
				MessageRequest: &reflectionpb.ServerReflectionRequest_ListServices{},
			}); err != nil {
				t.Fatal(err)
			}
			resp, err := stream.Recv()
			if err != nil {
				t.Fatalf("round %d: %v", i, err)
			}
			if len(resp.GetListServicesResponse().GetService()) == 0 {
				t.Errorf("round %d: no services listed", i)
			}
		}
		if err := stream.CloseSend(); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Recv(); err != io.EOF {
			t.Errorf("after CloseSend: %v, want EOF", err)
		}
	})

	for _, got := range h.upstream.seen() {
		if got.Host != hostAllowed || got.SNI != hostAllowed || got.Proto != "HTTP/2.0" {
			t.Errorf("upstream Host %q, SNI %q, protocol %q", got.Host, got.SNI, got.Proto)
		}
	}

	t.Run("denied host", func(t *testing.T) {
		before := len(h.upstream.seen())
		_, err := healthpb.NewHealthClient(h.grpcConn(t, hostDenied)).Check(ctx, &healthpb.HealthCheckRequest{Service: "svc"})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("got %v, want PermissionDenied", err)
		}
		if n := len(h.upstream.seen()); n != before {
			t.Errorf("denied call reached the upstream")
		}
	})
}

// A streamed response (server-sent events, long polling) is passed on as it
// is produced, not when it is complete.
func TestStreamedResponseIsNotBuffered(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		http2 bool
	}{{"http1", false}, {"http2", true}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			next := make(chan struct{})
			h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					for i := range 3 {
						_, _ = fmt.Fprintf(w, "data: event %d\n\n", i)
						_ = http.NewResponseController(w).Flush()
						select {
						case <-next:
						case <-r.Context().Done():
							return
						}
					}
				}))

			req, err := http.NewRequestWithContext(testContext(t), http.MethodGet, "https://"+hostAllowed+"/events", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.client(t, tt.http2).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			lines := bufio.NewReader(resp.Body)
			for i := range 3 {
				// The upstream does not send event i+1 until told to,
				// which happens only after event i has been read here.
				line, err := lines.ReadString('\n')
				if err != nil {
					t.Fatalf("event %d: %v", i, err)
				}
				if want := fmt.Sprintf("data: event %d\n", i); line != want {
					t.Fatalf("got %q, want %q", line, want)
				}
				if _, err := lines.ReadString('\n'); err != nil {
					t.Fatal(err)
				}
				next <- struct{}{}
			}
		})
	}
}

// A request body is passed on while it is still being sent, and a large one
// arrives intact.
func TestUploadIsStreamed(t *testing.T) {
	t.Parallel()
	const (
		chunk  = 1 << 20
		chunks = 48
	)
	for _, tt := range []struct {
		name  string
		http2 bool
	}{{"http1", false}, {"http2", true}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			firstChunk := make(chan struct{})
			h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					sum := sha256.New()
					if _, err := io.CopyN(sum, r.Body, chunk); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					close(firstChunk)
					n, err := io.Copy(sum, r.Body)
					if err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					_, _ = fmt.Fprintf(w, "%d %s", n+chunk, hex.EncodeToString(sum.Sum(nil)))
				}))

			pr, pw := io.Pipe()
			want := sha256.New()
			go func() {
				data := make([]byte, chunk)
				for i := range chunks {
					for j := range data {
						data[j] = byte(i + j)
					}
					_, _ = want.Write(data)
					if _, err := pw.Write(data); err != nil {
						return
					}
					if i == 0 {
						// The rest is sent only once the upstream has
						// the first chunk: the proxy cannot have been
						// waiting for the whole body.
						select {
						case <-firstChunk:
						case <-time.After(testTimeout):
							_ = pw.CloseWithError(context.DeadlineExceeded)
							return
						}
					}
				}
				_ = pw.Close()
			}()

			req, err := http.NewRequestWithContext(testContext(t), http.MethodPost, "https://"+hostAllowed+"/upload", pr)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.client(t, tt.http2).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			wantBody := fmt.Sprintf("%d %s", chunk*chunks, hex.EncodeToString(want.Sum(nil)))
			if resp.StatusCode != http.StatusOK || string(body) != wantBody {
				t.Errorf("got %d %q, want 200 %q", resp.StatusCode, body, wantBody)
			}
		})
	}
}

// A response that takes long to start must not be cut off by the proxy.
func TestNoTimeoutsThatCutLongRequests(t *testing.T) {
	t.Parallel()
	tr := NewTransport("127.0.0.1:1", nil)
	if tr.ResponseHeaderTimeout != 0 {
		t.Errorf("ResponseHeaderTimeout = %v, want none", tr.ResponseHeaderTimeout)
	}
}

// switchingUpstream agrees to every protocol switch it is asked for, the way
// a permissive gateway might.
func switchingUpstream() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto := r.Header.Get("Upgrade")
		if proto == "" {
			_, _ = w.Write([]byte("upstream ok\n"))
			return
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", proto)
	})
}

// Only a WebSocket may switch protocols. After any switch the proxy relays
// bytes it does not read, so another protocol could carry requests for hosts
// that were never authorized.
func TestOnlyWebSocketUpgradeIsRelayed(t *testing.T) {
	t.Parallel()
	refused := []struct {
		name    string
		method  string
		headers []string
		// version defaults to HTTP/1.1.
		version string
	}{
		{name: "websocket over http/1.0", method: "GET", version: "HTTP/1.0",
			headers: []string{"Connection: Upgrade", "Upgrade: websocket"}},
		{name: "websocket without connection token", method: "GET", headers: []string{"Upgrade: websocket"}},
		{name: "websocket with another connection token", method: "GET",
			headers: []string{"Connection: keep-alive", "Upgrade: websocket"}},
		{name: "h2c", method: "GET", headers: []string{"Connection: Upgrade, HTTP2-Settings", "Upgrade: h2c", "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA"}},
		{name: "tls", method: "GET", headers: []string{"Connection: Upgrade", "Upgrade: TLS/1.3"}},
		{name: "unknown protocol", method: "GET", headers: []string{"Connection: Upgrade", "Upgrade: tunnel"}},
		{name: "websocket then another", method: "GET", headers: []string{"Connection: Upgrade", "Upgrade: websocket, h2c"}},
		{name: "another then websocket", method: "GET", headers: []string{"Connection: Upgrade", "Upgrade: h2c, websocket"}},
		{name: "two upgrade headers", method: "GET", headers: []string{"Connection: Upgrade", "Upgrade: websocket", "Upgrade: h2c"}},
		{name: "websocket twice", method: "GET", headers: []string{"Connection: Upgrade", "Upgrade: websocket", "Upgrade: websocket"}},
		{name: "websocket with version", method: "GET", headers: []string{"Connection: Upgrade", "Upgrade: websocket/13"}},
		{name: "upgrade without connection token", method: "GET", headers: []string{"Upgrade: h2c"}},
		{name: "connection token without upgrade", method: "GET", headers: []string{"Connection: Upgrade"}},
		{name: "connection token among others", method: "GET", headers: []string{"Connection: keep-alive, UPGRADE", "Upgrade: tunnel"}},
		{name: "empty upgrade", method: "GET", headers: []string{"Connection: Upgrade", "Upgrade:"}},
		{name: "websocket by post", method: "POST", headers: []string{"Connection: Upgrade", "Upgrade: websocket", "Content-Length: 0"}},
	}
	for _, mode := range []Mode{ModeEnforce, ModeLogOnly} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, harnessOpts{mode: mode, whoIs: grantHosts("*")}, switchingUpstream())
			for _, tt := range refused {
				version := cmp.Or(tt.version, "HTTP/1.1")
				raw := tt.method + " / " + version + "\r\nHost: " + hostAllowed + "\r\n" +
					strings.Join(tt.headers, "\r\n") + "\r\n\r\n"
				if status := rawHTTP1(t, h, raw).StatusCode; status != http.StatusBadRequest {
					t.Errorf("%s: status %d, want 400", tt.name, status)
				}
			}
			if hits := h.upstream.seen(); len(hits) != 0 {
				t.Errorf("upstream saw %d requests, want 0; first: %+v", len(hits), hits[0])
			}
			if got := h.count(decisionReject, reasonUnsupportedUpgrade); got != float64(len(refused)) {
				t.Errorf("reject counter = %v, want %d", got, len(refused))
			}

			// The same header over HTTP/2 is not a WebSocket either.
			resp := http2Exchange(t, h, hostAllowed, []hpack.HeaderField{
				{Name: ":method", Value: http.MethodGet},
				{Name: ":scheme", Value: "https"},
				{Name: ":authority", Value: hostAllowed},
				{Name: ":path", Value: "/"},
				{Name: "upgrade", Value: "websocket"},
			})
			if resp[":status"] == "200" || resp[":status"] == "101" {
				t.Errorf("HTTP/2 request with an upgrade header: status %s", resp[":status"])
			}
			if n := len(h.upstream.seen()); n != 0 {
				t.Errorf("upstream saw %d requests after the HTTP/2 attempt, want 0", n)
			}

			// A WebSocket, in any spelling, is relayed and switched.
			for _, spelling := range []string{"websocket", "WebSocket"} {
				raw := "GET /ws HTTP/1.1\r\nHost: " + hostAllowed + "\r\nConnection: keep-alive, Upgrade\r\nUpgrade: " + spelling + "\r\n\r\n"
				if status := rawHTTP1(t, h, raw).StatusCode; status != http.StatusSwitchingProtocols {
					t.Errorf("Upgrade: %s: status %d, want 101", spelling, status)
				}
			}
			if n := len(h.upstream.seen()); n != 2 {
				t.Errorf("upstream saw %d requests, want the 2 WebSocket handshakes", n)
			}
		})
	}
}
