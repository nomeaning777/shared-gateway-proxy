package tsnode

import (
	"net"
	"net/netip"
	"sync"
)

// flowListener is a net.Listener fed by tsnet's fallback TCP handler.
type flowListener struct {
	addr  net.Addr
	conns chan net.Conn

	closeOnce sync.Once
	closed    chan struct{}
}

func newFlowListener(addr netip.AddrPort) *flowListener {
	return &flowListener{
		addr:   net.TCPAddrFromAddrPort(addr),
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

// deliver hands c to Accept, or closes it if the listener is closed.
func (l *flowListener) deliver(c net.Conn) {
	select {
	case l.conns <- c:
	case <-l.closed:
		_ = c.Close()
	}
}

func (l *flowListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *flowListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *flowListener) Addr() net.Addr { return l.addr }

// flowConn pins the addresses of a connection to the ones tsnet reported for
// the flow, so the source seen by the HTTP handler is the tailnet address the
// packets came from.
type flowConn struct {
	net.Conn

	remote net.Addr
	local  net.Addr
}

func newFlowConn(c net.Conn, src, dst netip.AddrPort) *flowConn {
	return &flowConn{
		Conn:   c,
		remote: net.TCPAddrFromAddrPort(src),
		local:  net.TCPAddrFromAddrPort(dst),
	}
}

func (c *flowConn) RemoteAddr() net.Addr { return c.remote }
func (c *flowConn) LocalAddr() net.Addr  { return c.local }
