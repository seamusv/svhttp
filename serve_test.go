package svhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/net/http2"
)

func TestServeRejectsHTTPHandlerWithoutInsecureOptIn(t *testing.T) {
	s := NewServer()

	err := s.Serve(http.NotFoundHandler(), http.NotFoundHandler())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "HTTP user handler provided while insecure HTTP traffic is disabled; pass nil or enable WithAllowInsecureUserHTTP" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeRequiresTLSHandler(t *testing.T) {
	s := NewServer()

	err := s.Serve(nil, nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "TLS handler is required" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeTLSRequiresTLSHandler(t *testing.T) {
	s := NewServer()

	err := s.ServeTLS(nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "TLS handler is required" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeWithInsecureHTTPRequiresOptIn(t *testing.T) {
	s := NewServer()

	err := s.ServeWithInsecureHTTP(http.NotFoundHandler(), http.NotFoundHandler())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "HTTP user handler provided while insecure HTTP traffic is disabled; pass nil or enable WithAllowInsecureUserHTTP" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeRequiresHostPolicyWhenAutoCertEnabled(t *testing.T) {
	s := NewServer()

	err := s.Serve(http.NotFoundHandler(), nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "autocert host policy is required: configure WithHostPolicy or WithHostWhitelistHostPolicy, or enable WithAllowUnrestrictedAutoCertHostPolicy for local development" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeAllowsAutoCertWithoutHostPolicyWithExplicitOverride(t *testing.T) {
	s := NewServer(
		WithAllowUnrestrictedAutoCertHostPolicy(),
		WithHTTPAddr(freeTCPAddress(t)),
		WithHTTPSAddr(freeTCPAddress(t)),
	)

	assertServerRunsAndStopsCleanly(t, s, http.NotFoundHandler(), nil)
}

func TestServeAllowsAutoCertWithHostPolicy(t *testing.T) {
	s := NewServer(
		WithHostWhitelistHostPolicy("example.com"),
		WithHTTPAddr(freeTCPAddress(t)),
		WithHTTPSAddr(freeTCPAddress(t)),
	)

	assertServerRunsAndStopsCleanly(t, s, http.NotFoundHandler(), nil)
}

func TestServeRejectsH2CWithoutInsecureHTTPTraffic(t *testing.T) {
	s := NewServer(WithH2C())

	err := s.Serve(http.NotFoundHandler(), nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "h2c requires WithAllowInsecureUserHTTP" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeRejectsInsecureH2CWithoutInsecureHTTPTraffic(t *testing.T) {
	s := NewServer(WithInsecureH2C())

	err := s.Serve(http.NotFoundHandler(), nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "h2c requires WithAllowInsecureUserHTTP" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewTLSConfigUsesGoManagedDefaults(t *testing.T) {
	s := NewServer()
	cfg := s.newTLSConfig(nil)

	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected MinVersion %d, got %d", tls.VersionTLS12, cfg.MinVersion)
	}
	if len(cfg.NextProtos) != 3 {
		t.Fatalf("expected 3 NextProtos entries, got %d", len(cfg.NextProtos))
	}
	if cfg.NextProtos[0] != "h2" || cfg.NextProtos[1] != "http/1.1" || cfg.NextProtos[2] != acme.ALPNProto {
		t.Fatalf("unexpected NextProtos: %#v", cfg.NextProtos)
	}
	if cfg.CipherSuites != nil {
		t.Fatalf("expected CipherSuites to be nil (Go-managed defaults), got %#v", cfg.CipherSuites)
	}
	if cfg.CurvePreferences != nil {
		t.Fatalf("expected CurvePreferences to be nil (Go-managed defaults), got %#v", cfg.CurvePreferences)
	}
}

func TestResolveHTTPUserHandlerRedirectsToHTTPSDefaultPort(t *testing.T) {
	s := NewServer()
	h, err := s.resolveHTTPUserHandler(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/path?a=1", nil)
	req.Host = "example.com:80"
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected status %d, got %d", http.StatusPermanentRedirect, w.Code)
	}
	if location := w.Header().Get("Location"); location != "https://example.com/path?a=1" {
		t.Fatalf("unexpected redirect location: %s", location)
	}
}

func TestResolveHTTPUserHandlerRedirectsToCustomHTTPSPort(t *testing.T) {
	s := NewServer(WithHTTPSAddr(":8443"))
	h, err := s.resolveHTTPUserHandler(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/path?a=1", nil)
	req.Host = "example.com:8080"
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if w.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected status %d, got %d", http.StatusPermanentRedirect, w.Code)
	}
	if location := w.Header().Get("Location"); location != "https://example.com:8443/path?a=1" {
		t.Fatalf("unexpected redirect location: %s", location)
	}
}

func TestResolveHTTPUserHandlerAllowsInsecureHTTPWhenEnabled(t *testing.T) {
	s := NewServer(WithAllowInsecureUserHTTP())
	userHandlerCalled := false
	userHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userHandlerCalled = true
		w.WriteHeader(http.StatusNoContent)
	})

	h, err := s.resolveHTTPUserHandler(userHandler)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/path", nil)
	w := httptest.NewRecorder()

	h.ServeHTTP(w, req)

	if !userHandlerCalled {
		t.Fatal("expected insecure HTTP user handler to be called")
	}
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected status %d, got %d", http.StatusNoContent, w.Code)
	}
}

func TestResolveHTTPUserHandlerRequiresHandlerWhenInsecureHTTPTrafficEnabled(t *testing.T) {
	s := NewServer(WithAllowInsecureUserHTTP())

	_, err := s.resolveHTTPUserHandler(nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "HTTP user handler is required when WithAllowInsecureUserHTTP is enabled" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeWithoutAutoCertRequiresEmbeddedCertificates(t *testing.T) {
	s := NewServer(WithoutAutoCert())

	err := s.Serve(http.NotFoundHandler(), nil)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "no TLS certificate source configured: WithoutAutoCert requires at least one certificate loaded via WithEmbeddedCertificates, or remove WithoutAutoCert to use autocert" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestServeWithEmbeddedCertificatesAllowsTLSHandshake(t *testing.T) {
	httpAddr := freeTCPAddress(t)
	httpsAddr := freeTCPAddress(t)
	crtPEM, keyPEM := selfSignedCertificatePEM(t)

	certsFS := fstest.MapFS{
		"server.crt": &fstest.MapFile{Data: crtPEM},
		"server.key": &fstest.MapFile{Data: keyPEM},
	}

	s := NewServer(
		WithoutAutoCert(),
		WithEmbeddedCertificates(certsFS),
		WithHTTPAddr(httpAddr),
		WithHTTPSAddr(httpsAddr),
	)

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}), nil)
	}()

	t.Cleanup(func() {
		s.Close()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("server returned unexpected error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("timed out waiting for server shutdown")
		}
	})

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	t.Cleanup(client.CloseIdleConnections)

	url := "https://" + httpsAddr + "/health"
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("server returned unexpected error: %v", err)
			}
			t.Fatal("server stopped unexpectedly")
		default:
		}

		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("expected status %d, got %d", http.StatusNoContent, resp.StatusCode)
			}
			return
		}

		time.Sleep(25 * time.Millisecond)
	}

	t.Fatal("timed out waiting for successful TLS handshake")
}

func TestServeWithEmbeddedCertificatesAllowsTLS13Handshake(t *testing.T) {
	assertTLSHandshakeVersion(t, tls.VersionTLS13, tls.VersionTLS13)
}

func TestServeWithEmbeddedCertificatesAllowsTLS12Handshake(t *testing.T) {
	assertTLSHandshakeVersion(t, tls.VersionTLS12, tls.VersionTLS12)
}

func TestServeAllowsInsecureH2CWithExplicitOptIn(t *testing.T) {
	httpAddr := freeTCPAddress(t)
	httpsAddr := freeTCPAddress(t)
	crtPEM, keyPEM := selfSignedCertificatePEM(t)

	certsFS := fstest.MapFS{
		"server.crt": &fstest.MapFile{Data: crtPEM},
		"server.key": &fstest.MapFile{Data: keyPEM},
	}

	s := NewServer(
		WithoutAutoCert(),
		WithEmbeddedCertificates(certsFS),
		WithHTTPAddr(httpAddr),
		WithHTTPSAddr(httpsAddr),
		WithAllowInsecureUserHTTP(),
		WithInsecureH2C(),
	)

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Serve(http.NotFoundHandler(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
	}()

	t.Cleanup(func() {
		s.Close()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("server returned unexpected error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("timed out waiting for server shutdown")
		}
	})

	client := &http.Client{
		Transport: &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				dialer := &net.Dialer{}
				return dialer.DialContext(ctx, network, addr)
			},
		},
	}
	t.Cleanup(client.CloseIdleConnections)

	url := "http://" + httpAddr + "/h2c"
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("server returned unexpected error: %v", err)
			}
			t.Fatal("server stopped unexpectedly")
		default:
		}

		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("expected status %d, got %d", http.StatusNoContent, resp.StatusCode)
			}
			if resp.ProtoMajor != 2 {
				t.Fatalf("expected HTTP/2 response, got %s", resp.Proto)
			}
			return
		}

		time.Sleep(25 * time.Millisecond)
	}

	t.Fatal("timed out waiting for successful h2c request")
}

func assertServerRunsAndStopsCleanly(t *testing.T, s *Server, tlsHandler http.Handler, handler http.Handler) {
	t.Helper()

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Serve(tlsHandler, handler)
	}()

	select {
	case err := <-errCh:
		t.Fatalf("server exited before shutdown with error: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	s.Close()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("server returned unexpected error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server shutdown")
	}
}

func assertTLSHandshakeVersion(t *testing.T, minVersion uint16, maxVersion uint16) {
	t.Helper()

	httpAddr := freeTCPAddress(t)
	httpsAddr := freeTCPAddress(t)
	crtPEM, keyPEM := selfSignedCertificatePEM(t)

	certsFS := fstest.MapFS{
		"server.crt": &fstest.MapFile{Data: crtPEM},
		"server.key": &fstest.MapFile{Data: keyPEM},
	}

	s := NewServer(
		WithoutAutoCert(),
		WithEmbeddedCertificates(certsFS),
		WithHTTPAddr(httpAddr),
		WithHTTPSAddr(httpsAddr),
	)

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}), nil)
	}()

	t.Cleanup(func() {
		s.Close()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("server returned unexpected error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("timed out waiting for server shutdown")
		}
	})

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         minVersion,
				MaxVersion:         maxVersion,
			},
		},
	}
	t.Cleanup(client.CloseIdleConnections)

	url := "https://" + httpsAddr + "/tls-version"
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("server returned unexpected error: %v", err)
			}
			t.Fatal("server stopped unexpectedly")
		default:
		}

		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("expected status %d, got %d", http.StatusNoContent, resp.StatusCode)
			}
			if resp.TLS == nil {
				t.Fatal("expected TLS connection state to be present")
			}
			if resp.TLS.Version != minVersion {
				t.Fatalf("expected TLS version %d, got %d", minVersion, resp.TLS.Version)
			}
			return
		}

		time.Sleep(25 * time.Millisecond)
	}

	t.Fatal("timed out waiting for successful TLS handshake")
}

func freeTCPAddress(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve local address: %v", err)
	}

	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("failed to release local address %s: %v", addr, err)
	}

	return addr
}

func selfSignedCertificatePEM(t *testing.T) ([]byte, []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate private key: %v", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		t.Fatalf("failed to generate serial number: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "127.0.0.1",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if certPEM == nil {
		t.Fatal("failed to encode certificate PEM")
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal private key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if keyPEM == nil {
		t.Fatal("failed to encode private key PEM")
	}

	return certPEM, keyPEM
}
