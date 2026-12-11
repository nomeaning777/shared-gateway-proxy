// Package proxy authorizes each HTTP request by its Host and relays the
// permitted ones to the upstream gateway.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"

	"github.com/nomeaning777/shared-gateway-proxy/internal/authz"
)

// Mode selects what happens to a request that is not authorized.
type Mode string

const (
	// ModeEnforce refuses unauthorized requests with 403.
	ModeEnforce Mode = "enforce"
	// ModeLogOnly records the refusal but relays the request anyway.
	ModeLogOnly Mode = "log-only"
)

// ErrInvalidMode is returned by [ParseMode] for an unknown mode.
var ErrInvalidMode = errors.New("invalid mode")

// ParseMode parses the configuration value of a mode.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case ModeEnforce, ModeLogOnly:
		return m, nil
	default:
		return "", fmt.Errorf("%w: %q (want %q or %q)", ErrInvalidMode, s, ModeEnforce, ModeLogOnly)
	}
}

const (
	headerForwardedFor   = "X-Forwarded-For"
	headerForwardedHost  = "X-Forwarded-Host"
	headerForwardedProto = "X-Forwarded-Proto"

	reasonInvalidHost    = "invalid_host"
	reasonInvalidRequest = "invalid_request"
	reasonInvalidSource  = "invalid_source"

	reasonUnsupportedUpgrade = "unsupported_upgrade"

	headerConnection  = "Connection"
	headerUpgrade     = "Upgrade"
	tokenUpgrade      = "upgrade"
	protocolWebSocket = "websocket"

	schemeHTTPS = "https"
)

// Authorizer is the part of [authz.Authorizer] the handler needs.
type Authorizer interface {
	Authorize(ctx context.Context, src netip.Addr, host string) authz.Decision
}

// Config configures a [Handler].
type Config struct {
	Mode       Mode
	Authorizer Authorizer
	// Transport reaches the upstream gateway; see [NewTransport].
	Transport http.RoundTripper
	Metrics   *Metrics
	Logger    *slog.Logger
}

// Handler is the HTTP handler of the proxy.
type Handler struct {
	mode    Mode
	authz   Authorizer
	metrics *Metrics
	log     *slog.Logger
	relay   *httputil.ReverseProxy
}

// target is what an authorized request is relayed with.
type target struct {
	host string
	src  netip.Addr
}

type targetKey struct{}

// NewHandler returns a Handler for cfg.
func NewHandler(cfg Config) *Handler {
	h := &Handler{
		mode:    cfg.Mode,
		authz:   cfg.Authorizer,
		metrics: cfg.Metrics,
		log:     cfg.Logger,
	}
	h.relay = &httputil.ReverseProxy{
		Rewrite:   rewrite,
		Transport: cfg.Transport,
		// Negative means flush after every write: streamed responses are
		// passed on as they arrive.
		FlushInterval: -1,
		ErrorHandler:  h.upstreamError,
		ErrorLog:      slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
	}
	return h
}

// ServeHTTP authorizes the request by its source address and Host, then
// relays it. The check runs for every request, so requests for different hosts
// on one HTTP/2 connection are judged separately.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	src, err := sourceAddr(r)
	if err != nil {
		// Cannot happen for connections handed over by tsnet. Without a
		// source there is nothing to authorize, in either mode.
		h.reject(w, r, http.StatusForbidden, reasonInvalidSource)
		return
	}
	if !relayable(r) {
		h.reject(w, r, http.StatusBadRequest, reasonInvalidRequest)
		return
	}
	if !upgradeAllowed(r) {
		h.reject(w, r, http.StatusBadRequest, reasonUnsupportedUpgrade)
		return
	}
	host, err := authz.NormalizeHost(r.Host)
	if err != nil {
		h.reject(w, r, http.StatusBadRequest, reasonInvalidHost)
		return
	}

	d := h.authz.Authorize(r.Context(), src, host)
	switch {
	case d.Allowed:
		h.metrics.requests.WithLabelValues(decisionAllow, string(d.Reason)).Inc()
		h.log.LogAttrs(r.Context(), slog.LevelDebug, "request allowed", decisionAttrs(r, src, host, d)...)
	case h.mode == ModeLogOnly:
		h.metrics.requests.WithLabelValues(decisionWouldDeny, string(d.Reason)).Inc()
		h.log.LogAttrs(r.Context(), slog.LevelWarn, "request would be denied", decisionAttrs(r, src, host, d)...)
	default:
		h.metrics.requests.WithLabelValues(decisionDeny, string(d.Reason)).Inc()
		h.log.LogAttrs(r.Context(), slog.LevelWarn, "request denied", decisionAttrs(r, src, host, d)...)
		writeText(w, http.StatusForbidden, denyMessage(host, d.Reason))
		return
	}

	ctx := context.WithValue(r.Context(), targetKey{}, target{host: host, src: src})
	h.relay.ServeHTTP(w, r.WithContext(ctx))
}

// sourceAddr returns the tailnet address the connection came from.
func sourceAddr(r *http.Request) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	return ap.Addr().Unmap(), nil
}

// relayable reports whether the request has an ordinary origin-form or
// absolute-form target. CONNECT, "OPTIONS *" and opaque targets have no path
// that could be passed on unchanged.
func relayable(r *http.Request) bool {
	return r.Method != http.MethodConnect && r.URL.Opaque == "" && strings.HasPrefix(r.URL.Path, "/")
}

// upgradeAllowed reports whether the request either asks for no protocol
// switch or is a complete WebSocket handshake: HTTP/1.1, GET, the upgrade
// token in Connection and a single Upgrade header naming websocket. A request
// that carries only some of that is refused, not relayed as an ordinary one.
//
// After a switch the connection carries bytes the proxy no longer reads, so
// no later request on it would be authorized. A WebSocket stays within the
// one request that was authorized; any other protocol, or a list of them,
// could hand the client something else and is refused before it can reach
// the upstream.
func upgradeAllowed(r *http.Request) bool {
	upgrades := r.Header.Values(headerUpgrade)
	connectionUpgrade := hasToken(r.Header.Values(headerConnection), tokenUpgrade)
	if len(upgrades) == 0 && !connectionUpgrade {
		return true
	}
	return r.ProtoMajor == 1 && r.ProtoMinor == 1 && r.Method == http.MethodGet && connectionUpgrade &&
		len(upgrades) == 1 && strings.EqualFold(upgrades[0], protocolWebSocket)
}

// hasToken reports whether any of the comma separated header values contains
// token, ignoring case.
func hasToken(values []string, token string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// rewrite builds the upstream request. The host that was authorized becomes
// the URL host, which the transport uses as the TLS server name and the name
// to verify, and the Host header. Nothing the client sent can select another
// one.
func rewrite(pr *httputil.ProxyRequest) {
	t, ok := pr.In.Context().Value(targetKey{}).(target)
	if !ok {
		// ServeHTTP always sets it. Leave no usable destination behind.
		pr.Out.URL = &url.URL{}
		pr.Out.Host = ""
		return
	}
	in := pr.In.URL
	pr.Out.URL = &url.URL{
		Scheme:     schemeHTTPS,
		Host:       t.host,
		Path:       in.Path,
		RawPath:    in.RawPath,
		ForceQuery: in.ForceQuery,
		RawQuery:   in.RawQuery,
	}
	pr.Out.Host = t.host
	pr.Out.Header.Del("Host")

	// ReverseProxy has already dropped Forwarded and X-Forwarded-* as sent by
	// the client. The only address passed on is the one tsnet saw.
	pr.Out.Header.Set(headerForwardedFor, t.src.String())
	pr.Out.Header.Set(headerForwardedHost, t.host)
	pr.Out.Header.Set(headerForwardedProto, schemeHTTPS)
}

func (h *Handler) reject(w http.ResponseWriter, r *http.Request, status int, reason string) {
	h.metrics.requests.WithLabelValues(decisionReject, reason).Inc()
	h.log.LogAttrs(r.Context(), slog.LevelWarn, "request rejected",
		slog.String("reason", reason),
		slog.String("src", r.RemoteAddr),
		slog.String("host", r.Host),
		slog.String("method", r.Method),
	)
	writeText(w, status, fmt.Sprintf("shared-gateway-proxy: request rejected (%s)\n", reason))
}

func (h *Handler) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
		// The client went away; there is nobody to answer.
		return
	}
	h.metrics.upstreamErrors.Inc()
	h.log.LogAttrs(r.Context(), slog.LevelWarn, "upstream request failed",
		slog.String("host", r.Host),
		slog.String("method", r.Method),
		slog.String("error", err.Error()),
	)
	writeText(w, http.StatusBadGateway, "shared-gateway-proxy: upstream request failed\n")
}

func decisionAttrs(r *http.Request, src netip.Addr, host string, d authz.Decision) []slog.Attr {
	attrs := []slog.Attr{
		slog.String("reason", string(d.Reason)),
		slog.String("src", src.String()),
		slog.String("host", host),
		slog.String("method", r.Method),
		slog.String("path", r.URL.Path),
	}
	if d.Peer != nil {
		attrs = append(attrs,
			slog.String("node", d.Peer.Node),
			slog.String("user", d.Peer.User),
			slog.Any("tags", d.Peer.Tags),
		)
	}
	if d.Err != nil {
		attrs = append(attrs, slog.String("error", d.Err.Error()))
	}
	return attrs
}

func denyMessage(host string, reason authz.Reason) string {
	var why string
	switch reason {
	case authz.ReasonWhoIsFailed:
		why = "the source device could not be identified"
	case authz.ReasonNoCapability:
		why = "the tailnet policy grants this device no hosts on this gateway"
	case authz.ReasonInvalidCapability:
		why = "the tailnet policy grant for this device could not be understood"
	case authz.ReasonHostNotAllowed:
		why = "the tailnet policy does not grant this device access to this host"
	case authz.ReasonAllowed:
		why = "unexpected state"
	}
	return fmt.Sprintf("shared-gateway-proxy: access to %s denied: %s (%s)\n", host, why, reason)
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}
