package certreload

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/nomeaning777/shared-gateway-proxy/internal/testca"
)

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// servedCert returns the leaf certificate a TLS server using r presents.
func servedCert(t *testing.T, r *Reloader, pool *x509.CertPool) *x509.Certificate {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: r.GetCertificate, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	}()
	conn, err := tls.DialWithDialer(&net.Dialer{}, "tcp", ln.Addr().String(),
		&tls.Config{RootCAs: pool, ServerName: "a.example.test", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().PeerCertificates[0]
}

func TestReloadPicksUpReplacedCertificate(t *testing.T) {
	t.Parallel()
	ca := testca.New(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	log := slog.New(slog.DiscardHandler)

	cert1, key1 := ca.IssuePEM(t, "*.example.test")
	write(t, certFile, cert1)
	write(t, keyFile, key1)
	r, err := New(certFile, keyFile, log)
	if err != nil {
		t.Fatal(err)
	}
	first := servedCert(t, r, ca.Pool())

	if changed, err := r.Reload(); err != nil || changed {
		t.Fatalf("Reload with unchanged files = %v, %v; want false, nil", changed, err)
	}

	// Only the certificate has been replaced: the pair does not match, so
	// the old certificate must stay in use.
	cert2, key2 := ca.IssuePEM(t, "*.example.test")
	write(t, certFile, cert2)
	if changed, err := r.Reload(); err == nil || changed {
		t.Fatalf("Reload with mismatched pair = %v, %v; want false, error", changed, err)
	}
	if got := servedCert(t, r, ca.Pool()); !got.Equal(first) {
		t.Fatal("certificate changed after a failed reload")
	}

	write(t, keyFile, key2)
	if changed, err := r.Reload(); err != nil || !changed {
		t.Fatalf("Reload with new pair = %v, %v; want true, nil", changed, err)
	}
	if got := servedCert(t, r, ca.Pool()); got.Equal(first) {
		t.Fatal("certificate did not change after reload")
	}

	// A file that disappears keeps the current certificate as well.
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if changed, err := r.Reload(); err == nil || changed {
		t.Fatalf("Reload with missing key = %v, %v; want false, error", changed, err)
	}
}

func TestNewFailsWithoutUsableCertificate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := New(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("New succeeded without files")
	}
}
