// Package tsnode runs the proxy's tailnet node: it advertises the gateway's
// address as a subnet route and accepts the TCP connections sent to it.
package tsnode

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"

	"github.com/nomeaning777/shared-gateway-proxy/internal/authz"
)

// Config configures a [Node].
type Config struct {
	// Hostname is the node's name on the tailnet.
	Hostname string
	// Dir holds tsnet's files, and the node state unless Store is set.
	Dir string
	// Store, if set, persists the node state instead of Dir.
	Store ipn.StateStore
	// ControlURL overrides the coordination server; empty means the default.
	ControlURL string
	// AuthKey registers the node on first start. Empty means TS_AUTHKEY.
	AuthKey string
	// Port is the UDP port for direct connections; 0 picks one.
	Port uint16
	// AdvertiseTags are the ACL tags requested for the node.
	AdvertiseTags []string
	// Ephemeral removes the node from the tailnet when it goes away.
	Ephemeral bool
	// ServiceAddr is the gateway address taken over: its /32 (or /128) is
	// advertised, and its port is the only one accepted.
	ServiceAddr netip.AddrPort
	// Capability is the app capability that carries the allowed hosts.
	Capability string
	// Logf receives tsnet's backend logs; nil discards them.
	Logf logger.Logf
	// UserLogf receives tsnet's user-facing messages, such as a login URL.
	UserLogf logger.Logf
}

// Node is a running tailnet node.
type Node struct {
	srv        *tsnet.Server
	lc         *local.Client
	ln         *flowListener
	service    netip.AddrPort
	capability peercap.Cap
}

var errNoIdentity = errors.New("whois response has no node")

// Start brings the node up, advertises the route and starts accepting.
func Start(ctx context.Context, cfg *Config) (*Node, error) {
	srv := &tsnet.Server{
		Hostname:      cfg.Hostname,
		Dir:           cfg.Dir,
		Store:         cfg.Store,
		ControlURL:    cfg.ControlURL,
		AuthKey:       cfg.AuthKey,
		Port:          cfg.Port,
		AdvertiseTags: cfg.AdvertiseTags,
		Ephemeral:     cfg.Ephemeral,
		Logf:          cfg.Logf,
		UserLogf:      cfg.UserLogf,
	}
	n := &Node{
		srv:        srv,
		ln:         newFlowListener(cfg.ServiceAddr),
		service:    cfg.ServiceAddr,
		capability: peercap.Cap(cfg.Capability),
	}
	if err := n.start(ctx); err != nil {
		_ = srv.Close()
		return nil, err
	}
	return n, nil
}

func (n *Node) start(ctx context.Context) error {
	if _, err := n.srv.Up(ctx); err != nil {
		return fmt.Errorf("tsnet up: %w", err)
	}
	lc, err := n.srv.LocalClient()
	if err != nil {
		return fmt.Errorf("tsnet local client: %w", err)
	}
	n.lc = lc

	route := netip.PrefixFrom(n.service.Addr(), n.service.Addr().BitLen())
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{AdvertiseRoutes: []netip.Prefix{route}},
		AdvertiseRoutesSet: true,
	}); err != nil {
		return fmt.Errorf("advertise %s: %w", route, err)
	}

	// No tsnet listener is opened, so every TCP flow reaches this handler.
	n.srv.RegisterFallbackTCPHandler(n.handleFlow)
	return nil
}

// handleFlow accepts flows to the service port on the gateway address or on
// the node's own tailnet addresses. Everything else is refused.
func (n *Node) handleFlow(src, dst netip.AddrPort) (handler func(net.Conn), intercept bool) {
	ip4, ip6 := n.srv.TailscaleIPs()
	if !acceptsDst(dst, n.service, ip4, ip6) {
		return nil, false
	}
	return func(c net.Conn) {
		n.ln.deliver(newFlowConn(c, src, dst))
	}, true
}

// acceptsDst reports whether a flow to dst is one the proxy serves.
func acceptsDst(dst, service netip.AddrPort, self ...netip.Addr) bool {
	if dst.Port() != service.Port() {
		return false
	}
	addr := dst.Addr().Unmap()
	if addr == service.Addr().Unmap() {
		return true
	}
	for _, ip := range self {
		if ip.IsValid() && addr == ip.Unmap() {
			return true
		}
	}
	return false
}

// Listener returns the listener that yields the accepted connections. Their
// RemoteAddr is the tailnet address of the peer.
func (n *Node) Listener() net.Listener { return n.ln }

// TailscaleIPs returns the node's own tailnet addresses.
func (n *Node) TailscaleIPs() (ip4, ip6 netip.Addr) { return n.srv.TailscaleIPs() }

// WhoIs is an [authz.WhoIsFunc]. The capability values are the ones granted
// to the peer for this node: the grant's destination is the proxy itself, for
// connections to the gateway address as well.
func (n *Node) WhoIs(ctx context.Context, src netip.Addr) (*authz.Peer, error) {
	who, err := n.lc.WhoIs(ctx, src.String())
	if err != nil {
		return nil, err
	}
	if who == nil || who.Node == nil {
		return nil, errNoIdentity
	}
	peer := &authz.Peer{
		Node: who.Node.Name,
		Tags: who.Node.Tags,
	}
	if who.UserProfile != nil && !who.Node.IsTagged() {
		peer.User = who.UserProfile.LoginName
	}
	values, ok := who.CapMap[n.capability]
	peer.HasCapability = ok
	for _, v := range values {
		peer.CapabilityValues = append(peer.CapabilityValues, []byte(v))
	}
	return peer, nil
}

// Close shuts the node down.
func (n *Node) Close() error {
	_ = n.ln.Close()
	return n.srv.Close()
}
