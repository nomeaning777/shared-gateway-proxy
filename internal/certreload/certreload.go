// Package certreload serves a TLS certificate from files and picks up
// replacements without a restart.
package certreload

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Reloader holds the current certificate of a key pair on disk.
type Reloader struct {
	certFile string
	keyFile  string
	log      *slog.Logger

	current atomic.Pointer[tls.Certificate]

	mu      sync.Mutex // guards the fields below
	certPEM []byte
	keyPEM  []byte
}

// New loads the key pair. It fails if the files cannot be used as they are.
func New(certFile, keyFile string, log *slog.Logger) (*Reloader, error) {
	r := &Reloader{certFile: certFile, keyFile: keyFile, log: log}
	if _, err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate is a [tls.Config.GetCertificate].
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.current.Load(), nil
}

// Reload reads the files again and reports whether the certificate changed.
// If they cannot be used, for instance because only one of the two has been
// replaced so far, the certificate in use stays.
func (r *Reloader) Reload() (bool, error) {
	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return false, fmt.Errorf("read certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return false, fmt.Errorf("read key: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if bytes.Equal(certPEM, r.certPEM) && bytes.Equal(keyPEM, r.keyPEM) {
		return false, nil
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return false, fmt.Errorf("parse key pair: %w", err)
	}
	r.current.Store(&cert)
	r.certPEM, r.keyPEM = certPEM, keyPEM
	return true, nil
}

// Run reloads every interval until ctx is done.
func (r *Reloader) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, err := r.Reload()
			switch {
			case err != nil:
				r.log.Warn("certificate reload failed; keeping the current one", slog.String("error", err.Error()))
			case changed:
				r.log.Info("certificate reloaded")
			}
		}
	}
}
