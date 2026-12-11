package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/nomeaning777/shared-gateway-proxy/internal/authz"
)

func get(t *testing.T, c *http.Client, url string, edit func(*http.Request)) (status int, body string) {
	t.Helper()
	req, err := http.NewRequestWithContext(testContext(t), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(req)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func TestAllowedRequestIsRelayedWithAuthorizedHost(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		http2 bool
	}{{"http1", false}, {"http2", true}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var whoIsSrc netip.Addr
			h := newHarness(t, harnessOpts{whoIs: func(ctx context.Context, src netip.Addr) (*authz.Peer, error) {
				whoIsSrc = src
				return grantHosts(hostAllowed)(ctx, src)
			}}, http.HandlerFunc(ok))

			status, body := get(t, h.client(t, tt.http2), "https://"+hostAllowed+"/some/path?q=1&r=a%2Fb", nil)
			if status != http.StatusOK || body != "upstream ok\n" {
				t.Fatalf("got %d %q", status, body)
			}
			if whoIsSrc != netip.MustParseAddr("127.0.0.1") {
				t.Errorf("WhoIs asked about %v, want the connection's source", whoIsSrc)
			}
			hits := h.upstream.seen()
			if len(hits) != 1 {
				t.Fatalf("upstream saw %d requests, want 1", len(hits))
			}
			got := hits[0]
			if got.Host != hostAllowed || got.SNI != hostAllowed {
				t.Errorf("upstream Host %q, SNI %q; want both %q", got.Host, got.SNI, hostAllowed)
			}
			if got.Proto != "HTTP/2.0" {
				t.Errorf("upstream protocol %q, want HTTP/2.0", got.Proto)
			}
			if got.Path != "/some/path?q=1&r=a%2Fb" {
				t.Errorf("upstream path %q", got.Path)
			}
			if h.count(decisionAllow, string(authz.ReasonAllowed)) != 1 {
				t.Errorf("allow counter not incremented")
			}
		})
	}
}

func TestHostIsNormalizedBeforeUse(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(ok))
	c := h.client(t, false)

	for _, host := range []string{"APP.Example.Test", hostAllowed + ":443", hostAllowed + ".", "App.example.test.:8443"} {
		status, _ := get(t, c, "https://"+hostAllowed+"/", func(r *http.Request) { r.Host = host })
		if status != http.StatusOK {
			t.Errorf("Host %q: status %d, want 200", host, status)
		}
	}
	for _, got := range h.upstream.seen() {
		if got.Host != hostAllowed || got.SNI != hostAllowed {
			t.Errorf("upstream Host %q, SNI %q; want both %q", got.Host, got.SNI, hostAllowed)
		}
	}
	if n := len(h.upstream.seen()); n != 4 {
		t.Errorf("upstream saw %d requests, want 4", n)
	}
}

func TestForwardedHeadersFromClientAreReplaced(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		http2 bool
	}{{"http1", false}, {"http2", true}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(ok))
			status, _ := get(t, h.client(t, tt.http2), "https://"+hostAllowed+"/", func(r *http.Request) {
				r.Header["X-Forwarded-For"] = []string{"203.0.113.9", "10.0.0.1, 100.64.0.99"}
				r.Header.Set("Forwarded", "for=203.0.113.9;host=evil.example")
				r.Header.Set("X-Forwarded-Host", "evil.example")
				r.Header.Set("X-Forwarded-Proto", "http")
				r.Header.Set("X-Custom", "kept")
			})
			if status != http.StatusOK {
				t.Fatalf("status %d", status)
			}
			got := h.upstream.seen()[0].Header
			if xff := got.Values("X-Forwarded-For"); len(xff) != 1 || xff[0] != "127.0.0.1" {
				t.Errorf("X-Forwarded-For = %q, want only the connection's source", xff)
			}
			if v := got.Values("Forwarded"); len(v) != 0 {
				t.Errorf("Forwarded = %q, want none", v)
			}
			if v := got.Get("X-Forwarded-Host"); v != hostAllowed {
				t.Errorf("X-Forwarded-Host = %q", v)
			}
			if v := got.Get("X-Forwarded-Proto"); v != "https" {
				t.Errorf("X-Forwarded-Proto = %q", v)
			}
			if v := got.Get("X-Custom"); v != "kept" {
				t.Errorf("X-Custom = %q, want it passed through", v)
			}
		})
	}
}

// denialCases are the ways a request can fail authorization.
var denialCases = []struct {
	name   string
	whoIs  authz.WhoIsFunc
	reason authz.Reason
}{
	{name: "host not granted", whoIs: grantHosts(hostOther), reason: authz.ReasonHostNotAllowed},
	{
		name: "capability not granted",
		whoIs: func(context.Context, netip.Addr) (*authz.Peer, error) {
			return &authz.Peer{Node: "laptop"}, nil
		},
		reason: authz.ReasonNoCapability,
	},
	{name: "invalid capability", whoIs: grant(`{"hosts": ["*"], "unknown": true}`), reason: authz.ReasonInvalidCapability},
	{
		name:   "whois fails",
		whoIs:  func(context.Context, netip.Addr) (*authz.Peer, error) { return nil, errTestWhoIs },
		reason: authz.ReasonWhoIsFailed,
	},
}

func TestEnforceModeRefusesUnauthorizedRequests(t *testing.T) {
	t.Parallel()
	for _, tt := range denialCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, harnessOpts{mode: ModeEnforce, whoIs: tt.whoIs}, http.HandlerFunc(ok))
			status, body := get(t, h.client(t, true), "https://"+hostAllowed+"/", nil)
			if status != http.StatusForbidden {
				t.Fatalf("status %d, want 403", status)
			}
			if !strings.Contains(body, string(tt.reason)) || !strings.Contains(body, hostAllowed) {
				t.Errorf("body %q does not name the host and the reason %q", body, tt.reason)
			}
			if n := len(h.upstream.seen()); n != 0 {
				t.Errorf("upstream saw %d requests, want 0", n)
			}
			if h.count(decisionDeny, string(tt.reason)) != 1 {
				t.Errorf("deny counter for %q not incremented", tt.reason)
			}
			if !strings.Contains(h.logs.String(), `"msg":"request denied"`) {
				t.Errorf("denial not logged: %s", h.logs.String())
			}
		})
	}
}

func TestLogOnlyModeRelaysAndRecordsUnauthorizedRequests(t *testing.T) {
	t.Parallel()
	for _, tt := range denialCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, harnessOpts{mode: ModeLogOnly, whoIs: tt.whoIs}, http.HandlerFunc(ok))
			status, body := get(t, h.client(t, true), "https://"+hostAllowed+"/", nil)
			if status != http.StatusOK || body != "upstream ok\n" {
				t.Fatalf("got %d %q, want the upstream response", status, body)
			}
			if h.count(decisionWouldDeny, string(tt.reason)) != 1 {
				t.Errorf("would_deny counter for %q not incremented", tt.reason)
			}
			if h.count(decisionDeny, string(tt.reason)) != 0 || h.count(decisionAllow, string(authz.ReasonAllowed)) != 0 {
				t.Errorf("request counted as denied or allowed")
			}
			logs := h.logs.String()
			if !strings.Contains(logs, `"msg":"request would be denied"`) ||
				!strings.Contains(logs, fmt.Sprintf(`"reason":%q`, tt.reason)) ||
				!strings.Contains(logs, fmt.Sprintf(`"host":%q`, hostAllowed)) {
				t.Errorf("would-be denial not logged with reason and host: %s", logs)
			}
		})
	}
}

func TestLogOnlyModeCountsAuthorizedRequestsAsAllowed(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{mode: ModeLogOnly, whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(ok))
	if status, _ := get(t, h.client(t, true), "https://"+hostAllowed+"/", nil); status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if h.count(decisionAllow, string(authz.ReasonAllowed)) != 1 {
		t.Errorf("allow counter not incremented")
	}
	if strings.Contains(h.logs.String(), "would be denied") {
		t.Errorf("authorized request logged as a would-be denial")
	}
}

func TestInvalidRequestsAreRejectedInBothModes(t *testing.T) {
	t.Parallel()
	for _, mode := range []Mode{ModeEnforce, ModeLogOnly} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			h := newHarness(t, harnessOpts{mode: mode, whoIs: grantHosts("*")}, http.HandlerFunc(ok))
			c := h.client(t, false)
			for _, host := range []string{
				"[::1]:443", "app.example.test..", "a b", "*.example.test", "app.example.test,x",
				"127.0.0.1", "127.0.0.1:443", "10.43.1.10", "127.1", "0x7f000001", "[::ffff:127.0.0.1]",
				hostAllowed + ":", hostAllowed + ":0", hostAllowed + ":65536", hostAllowed + ":https",
			} {
				status, _ := get(t, c, "https://"+hostAllowed+"/", func(r *http.Request) { r.Host = host })
				if status != http.StatusBadRequest {
					t.Errorf("Host %q: status %d, want 400", host, status)
				}
			}
			connect := "CONNECT " + hostAllowed + ":443 HTTP/1.1\r\nHost: " + hostAllowed + ":443\r\n\r\n"
			if status := rawHTTP1(t, h, connect).StatusCode; status != http.StatusBadRequest {
				t.Errorf("CONNECT: status %d, want 400", status)
			}
			// net/http answers "OPTIONS *" itself; it must not be relayed.
			rawHTTP1(t, h, "OPTIONS * HTTP/1.1\r\nHost: "+hostAllowed+"\r\n\r\n")
			if n := len(h.upstream.seen()); n != 0 {
				t.Errorf("upstream saw %d requests, want 0", n)
			}
		})
	}
}

// rawHTTP1 sends raw bytes to the proxy and reads one response.
func rawHTTP1(t *testing.T, h *harness, raw string) *http.Response {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: testTimeout}, "tcp", h.addr, h.tlsConfig(hostAllowed, "http/1.1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, writeErr := io.WriteString(conn, raw); writeErr != nil {
		t.Fatal(writeErr)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// An absolute-form request target names a host of its own. The host the
// proxy authorizes must be the one the upstream then routes on.
func TestHTTP1AbsoluteFormTargetCannotBypassAuthorization(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(ok))

	resp := rawHTTP1(t, h, "GET https://"+hostDenied+"/x HTTP/1.1\r\nHost: "+hostAllowed+"\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("target for a denied host with an allowed Host header: status %d, want 403", resp.StatusCode)
	}
	if n := len(h.upstream.seen()); n != 0 {
		t.Fatalf("upstream saw %d requests, want 0", n)
	}

	resp = rawHTTP1(t, h, "GET https://"+hostAllowed+"/x HTTP/1.1\r\nHost: "+hostDenied+"\r\n\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("target for an allowed host: status %d, want 200", resp.StatusCode)
	}
	assertOnlyHost(t, h, hostAllowed)
}

// assertOnlyHost fails if the upstream saw a request whose Host, SNI or
// headers mention anything but host.
func assertOnlyHost(t *testing.T, h *harness, host string) {
	t.Helper()
	hits := h.upstream.seen()
	if len(hits) == 0 {
		t.Fatal("upstream saw no request")
	}
	for _, got := range hits {
		if got.Host != host || got.SNI != host {
			t.Errorf("upstream Host %q, SNI %q; want both %q", got.Host, got.SNI, host)
		}
		for name, vals := range got.Header {
			for _, v := range vals {
				if strings.Contains(v, hostDenied) {
					t.Errorf("upstream header %s = %q mentions the denied host", name, v)
				}
			}
		}
	}
}

// The acceptance case: one HTTP/2 connection carrying requests for granted
// and ungranted hosts. Each request is judged on its own.
func TestHTTP2ConnectionMixingHostsIsAuthorizedPerRequest(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(ok))

	// One connection, opened for the granted host, used for every request.
	tr := &http.Transport{
		DialContext:       h.dial,
		TLSClientConfig:   h.tlsConfig(hostAllowed),
		ForceAttemptHTTP2: true,
	}
	cc, err := tr.NewClientConn(testContext(t), "https", hostAllowed+":443")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()

	sequence := []string{hostAllowed, hostDenied, hostAllowed, hostDenied, hostDenied, hostAllowed}
	for i, host := range sequence {
		req, err := http.NewRequestWithContext(testContext(t), http.MethodGet, fmt.Sprintf("https://%s/%d", host, i), http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		want := http.StatusOK
		if host == hostDenied {
			want = http.StatusForbidden
		}
		if resp.StatusCode != want {
			t.Errorf("request %d for %s: status %d, want %d", i, host, resp.StatusCode, want)
		}
		if resp.ProtoMajor != 2 {
			t.Errorf("request %d used %s, want HTTP/2", i, resp.Proto)
		}
	}

	hits := h.upstream.seen()
	if len(hits) != 3 {
		t.Errorf("upstream saw %d requests, want the 3 for the granted host", len(hits))
	}
	assertOnlyHost(t, h, hostAllowed)
	if got := h.count(decisionDeny, string(authz.ReasonHostNotAllowed)); got != 3 {
		t.Errorf("deny counter = %v, want 3", got)
	}
}

// http2Exchange sends one HEADERS frame with exactly the given fields on a
// fresh HTTP/2 connection and returns the response's header fields.
func http2Exchange(t *testing.T, h *harness, sni string, fields []hpack.HeaderField) map[string]string {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: testTimeout}, "tcp", h.addr, h.tlsConfig(sni, "h2"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: 1, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true,
	}); err != nil {
		t.Fatal(err)
	}

	got := map[string]string{}
	dec := hpack.NewDecoder(4096, func(f hpack.HeaderField) { got[f.Name] = f.Value })
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("reading response: %v (fields so far: %v)", err, got)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := fr.WriteSettingsAck(); err != nil {
					t.Fatal(err)
				}
			}
		case *http2.HeadersFrame:
			if _, err := dec.Write(f.HeaderBlockFragment()); err != nil {
				t.Fatal(err)
			}
			return got
		case *http2.RSTStreamFrame:
			got[":status"] = "reset"
			return got
		case *http2.GoAwayFrame:
			got[":status"] = "goaway"
			return got
		}
	}
}

// HTTP/2 lets a client send both :authority and a Host header. Whichever the
// proxy authorizes, a disagreeing value must never reach the upstream.
func TestHTTP2AuthorityAndHostHeaderCannotDisagreeUpstream(t *testing.T) {
	t.Parallel()
	request := func(authority, hostHeader string) []hpack.HeaderField {
		return []hpack.HeaderField{
			{Name: ":method", Value: http.MethodGet},
			{Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: authority},
			{Name: ":path", Value: "/"},
			{Name: "host", Value: hostHeader},
		}
	}

	t.Run("denied authority with allowed host header", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(ok))
		resp := http2Exchange(t, h, hostAllowed, request(hostDenied, hostAllowed))
		if resp[":status"] == "200" {
			t.Errorf("request with a denied :authority was relayed")
		}
		if n := len(h.upstream.seen()); n != 0 {
			t.Errorf("upstream saw %d requests, want 0", n)
		}
	})

	t.Run("allowed authority with denied host header", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(ok))
		resp := http2Exchange(t, h, hostAllowed, request(hostAllowed, hostDenied))
		t.Logf("status %s", resp[":status"])
		if resp[":status"] == "200" {
			assertOnlyHost(t, h, hostAllowed)
		} else if n := len(h.upstream.seen()); n != 0 {
			t.Errorf("refused request still reached the upstream %d times", n)
		}
	})
}

// The TLS server name a client used does not authorize anything: only the
// Host of each request counts.
func TestClientSNIDoesNotAuthorize(t *testing.T) {
	t.Parallel()
	h := newHarness(t, harnessOpts{whoIs: grantHosts(hostAllowed)}, http.HandlerFunc(ok))
	resp := http2Exchange(t, h, hostAllowed, []hpack.HeaderField{
		{Name: ":method", Value: http.MethodGet},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: hostDenied},
		{Name: ":path", Value: "/"},
	})
	if resp[":status"] != "403" {
		t.Errorf("status %s, want 403", resp[":status"])
	}
	if n := len(h.upstream.seen()); n != 0 {
		t.Errorf("upstream saw %d requests, want 0", n)
	}
}

func TestUpstreamCertificateIsVerified(t *testing.T) {
	t.Parallel()
	t.Run("untrusted issuer", func(t *testing.T) {
		t.Parallel()
		other := newHarness(t, harnessOpts{whoIs: grantHosts("*")}, http.HandlerFunc(ok))
		cert := other.ca.Issue(t, "*.example.test")
		h := newHarness(t, harnessOpts{whoIs: grantHosts("*"), upstreamCert: &cert}, http.HandlerFunc(ok))
		if status, _ := get(t, h.client(t, true), "https://"+hostAllowed+"/", nil); status != http.StatusBadGateway {
			t.Errorf("status %d, want 502", status)
		}
		if n := len(h.upstream.seen()); n != 0 {
			t.Errorf("upstream saw %d requests, want 0", n)
		}
	})
	t.Run("certificate for another name", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t, harnessOpts{whoIs: grantHosts("*")}, http.HandlerFunc(ok))
		// The harness certificate covers *.example.test only.
		status, _ := get(t, h.client(t, true), "https://"+hostAllowed+"/", func(r *http.Request) { r.Host = "app.elsewhere.test" })
		if status != http.StatusBadGateway {
			t.Errorf("status %d, want 502", status)
		}
		if n := len(h.upstream.seen()); n != 0 {
			t.Errorf("upstream saw %d requests, want 0", n)
		}
	})
}
