package tsnode

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestAcceptsDst(t *testing.T) {
	t.Parallel()
	service := netip.MustParseAddrPort("10.43.1.10:443")
	self4 := netip.MustParseAddr("100.64.0.5")
	self6 := netip.MustParseAddr("fd7a:115c:a1e0::5")
	tests := []struct {
		dst  string
		want bool
	}{
		{"10.43.1.10:443", true},
		{"100.64.0.5:443", true},
		{"[fd7a:115c:a1e0::5]:443", true},
		{"[::ffff:10.43.1.10]:443", true},
		{"10.43.1.10:80", false},
		{"10.43.1.10:8443", false},
		{"100.64.0.5:80", false},
		{"100.64.0.5:22", false},
		{"10.43.1.11:443", false},
		{"10.43.0.1:443", false},
		{"100.64.0.6:443", false},
		{"[fd7a:115c:a1e0::6]:443", false},
	}
	for _, tt := range tests {
		if got := acceptsDst(netip.MustParseAddrPort(tt.dst), service, self4, self6); got != tt.want {
			t.Errorf("acceptsDst(%s) = %v, want %v", tt.dst, got, tt.want)
		}
	}
	// Before the node has addresses, only the service address is served.
	if acceptsDst(netip.MustParseAddrPort("0.0.0.0:443"), service, netip.Addr{}, netip.Addr{}) {
		t.Errorf("an unset own address matched a destination")
	}
}

func TestFlowListener(t *testing.T) {
	t.Parallel()
	ln := newFlowListener(netip.MustParseAddrPort("10.43.1.10:443"))
	src := netip.MustParseAddrPort("100.64.0.9:50000")
	dst := netip.MustParseAddrPort("10.43.1.10:443")

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go ln.deliver(newFlowConn(server, src, dst))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.RemoteAddr().String(); got != src.String() {
		t.Errorf("RemoteAddr = %s, want %s", got, src)
	}
	if got := c.LocalAddr().String(); got != dst.String() {
		t.Errorf("LocalAddr = %s, want %s", got, dst)
	}

	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close = %v, want net.ErrClosed", err)
	}

	// A flow that arrives after Close is closed, not leaked.
	late, peer := net.Pipe()
	ln.deliver(late)
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Errorf("connection delivered after Close was left open")
	}
}
