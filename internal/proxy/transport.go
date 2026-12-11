package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"time"
)

const (
	dialTimeout         = 10 * time.Second
	dialKeepAlive       = 30 * time.Second
	tlsHandshakeTimeout = 10 * time.Second
	idleConnTimeout     = 90 * time.Second
	maxIdleConnsPerHost = 16
)

// NewTransport returns the transport used to reach the upstream gateway.
//
// Every connection goes to upstreamAddr, whatever host the request names. The
// request's host only selects the TLS server name, which is also the name the
// upstream certificate is verified against; rootCAs nil means the system roots.
// Connections are pooled per host, so a connection opened for one host is
// never reused for another.
//
// There is no response or overall timeout: long polling, server-sent events
// and large transfers must not be cut off.
func NewTransport(upstreamAddr string, rootCAs *x509.CertPool) *http.Transport {
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: dialKeepAlive}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, upstreamAddr)
		},
		TLSClientConfig:       &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		IdleConnTimeout:       idleConnTimeout,
		MaxIdleConnsPerHost:   maxIdleConnsPerHost,
		ExpectContinueTimeout: time.Second,
		// Pass compressed bodies through untouched.
		DisableCompression: true,
	}
}
