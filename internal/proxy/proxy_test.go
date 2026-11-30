package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/verifier"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// startTunnel is a test helper that creates a tunnel pointing at backend and
// registers cleanup to stop it when the test finishes.
func startTunnel(t *testing.T, ctx context.Context, backendURL, token string) *Tunnel {
	t.Helper()
	tunnel, err := Start(ctx, "127.0.0.1:0", backendURL, token)
	if err != nil {
		t.Fatalf("Start tunnel: %v", err)
	}
	t.Cleanup(func() { _ = tunnel.Stop() })
	return tunnel
}

func TestBasicGET(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom", "test-value")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "hello from backend")
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnel := startTunnel(t, ctx, backend.URL, "")

	resp, err := http.Get("http://" + tunnel.Addr())
	if err != nil {
		t.Fatalf("GET through tunnel: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	body, _ := io.ReadAll(resp.Body)
	if got := string(body); got != "hello from backend" {
		t.Errorf("body = %q, want %q", got, "hello from backend")
	}
	if got := resp.Header.Get("X-Custom"); got != "test-value" {
		t.Errorf("X-Custom header = %q, want %q", got, "test-value")
	}
}

func TestPOSTWithBody(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		b, _ := io.ReadAll(r.Body)
		fmt.Fprint(w, "echo: "+string(b))
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnel := startTunnel(t, ctx, backend.URL, "")

	resp, err := http.Post(
		"http://"+tunnel.Addr(),
		"text/plain",
		strings.NewReader("request-payload"),
	)
	if err != nil {
		t.Fatalf("POST through tunnel: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(resp.Body)
	if got := string(body); got != "echo: request-payload" {
		t.Errorf("body = %q, want %q", got, "echo: request-payload")
	}
}

func TestPathJoining(t *testing.T) {
	tests := []struct {
		name       string
		remotePath string // appended to backend URL
		reqPath    string // path sent to the tunnel
		wantPath   string // path the backend should see
	}{
		{
			name:       "prefix with trailing slash",
			remotePath: "/v1/",
			reqPath:    "/chat",
			wantPath:   "/v1/chat",
		},
		{
			name:       "prefix without trailing slash",
			remotePath: "/v1",
			reqPath:    "/chat",
			wantPath:   "/v1/chat",
		},
		{
			name:       "no prefix",
			remotePath: "",
			reqPath:    "/healthz",
			wantPath:   "/healthz",
		},
		{
			name:       "nested prefix",
			remotePath: "/api/v2/",
			reqPath:    "/users/42",
			wantPath:   "/api/v2/users/42",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotPath string
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				w.WriteHeader(http.StatusOK)
			}))
			defer backend.Close()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			tunnel := startTunnel(t, ctx, backend.URL+tt.remotePath, "")

			resp, err := http.Get("http://" + tunnel.Addr() + tt.reqPath)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			_ = resp.Body.Close()

			if gotPath != tt.wantPath {
				t.Errorf("backend saw path %q, want %q", gotPath, tt.wantPath)
			}
		})
	}
}

func TestBearerTokenInjection(t *testing.T) {
	var gotAuth string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnel := startTunnel(t, ctx, backend.URL, "my-secret-token")

	resp, err := http.Get("http://" + tunnel.Addr())
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()

	want := "Bearer my-secret-token"
	if gotAuth != want {
		t.Errorf("Authorization = %q, want %q", gotAuth, want)
	}
}

func TestNoAuthHeaderWithoutToken(t *testing.T) {
	var hasAuth bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasAuth = r.Header["Authorization"]
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnel := startTunnel(t, ctx, backend.URL, "")

	resp, err := http.Get("http://" + tunnel.Addr())
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()

	if hasAuth {
		t.Error("Authorization header present when token is empty; want absent")
	}
}

func TestQueryParametersPreserved(t *testing.T) {
	var gotQuery string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnel := startTunnel(t, ctx, backend.URL, "")

	resp, err := http.Get("http://" + tunnel.Addr() + "/search?q=hello&page=2")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()

	if gotQuery != "q=hello&page=2" {
		t.Errorf("query = %q, want %q", gotQuery, "q=hello&page=2")
	}
}

func TestRequestHeadersForwarded(t *testing.T) {
	var gotHeader string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Request-ID")
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnel := startTunnel(t, ctx, backend.URL, "")

	req, err := http.NewRequest("GET", "http://"+tunnel.Addr(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Request-ID", "abc-123")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()

	if gotHeader != "abc-123" {
		t.Errorf("X-Request-ID = %q, want %q", gotHeader, "abc-123")
	}
}

func TestContextCancellation(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	tunnel, err := Start(ctx, "127.0.0.1:0", backend.URL, "")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Verify tunnel is operational.
	resp, err := http.Get("http://" + tunnel.Addr())
	if err != nil {
		t.Fatalf("GET before cancel: %v", err)
	}
	_ = resp.Body.Close()

	// Cancel the parent context; the tunnel should shut down.
	cancel()

	select {
	case <-tunnel.done:
	case <-time.After(10 * time.Second):
		t.Fatal("tunnel did not shut down within timeout")
	}

	// New connections should be refused.
	client := &http.Client{Timeout: 2 * time.Second}
	_, err = client.Get("http://" + tunnel.Addr())
	if err == nil {
		t.Error("expected error after context cancellation, got nil")
	}
}

func TestStopGraceful(t *testing.T) {
	// Backend that deliberately delays its response.
	started := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "done")
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnel, err := Start(ctx, "127.0.0.1:0", backend.URL, "")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Fire a request that will be in-flight when Stop is called.
	var respBody string
	var reqErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := http.Get("http://" + tunnel.Addr())
		if err != nil {
			reqErr = err
			return
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		respBody = string(b)
	}()

	// Wait until the backend has started processing.
	<-started

	// Initiate graceful shutdown while the request is still in-flight.
	_ = tunnel.Stop()
	<-done

	if reqErr != nil {
		t.Fatalf("in-flight request failed: %v", reqErr)
	}
	if respBody != "done" {
		t.Errorf("body = %q, want %q", respBody, "done")
	}
}

func TestConcurrentRequests(t *testing.T) {
	var count atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tunnel := startTunnel(t, ctx, backend.URL, "")

	const n = 50
	var wg sync.WaitGroup
	errs := make(chan error, n)

	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get("http://" + tunnel.Addr())
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = resp.Body.Close() }()
			_, _ = io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				errs <- fmt.Errorf("status %d", resp.StatusCode)
			}
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent request error: %v", err)
	}

	if got := count.Load(); got != int64(n) {
		t.Errorf("backend received %d requests, want %d", got, n)
	}
}

func TestH3TransportFallback(t *testing.T) {
	// Use an HTTPS backend so that the h3Transport attempts HTTP/3 first.
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "tls-ok")
	}))
	defer backend.Close()

	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}

	transport, _ := newH3Transport(target, Options{})
	// Trust the test server's self-signed certificate for the fallback.
	transport.fallback.TLSClientConfig = backend.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	defer func() { _ = transport.Close() }()

	req, err := http.NewRequest("GET", backend.URL, nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(resp.Body)
	if got := string(body); got != "tls-ok" {
		t.Errorf("body = %q, want %q", got, "tls-ok")
	}

	// After a failed HTTP/3 attempt the host should be cached.
	transport.mu.RLock()
	marked := transport.noH3[target.Host]
	transport.mu.RUnlock()
	if !marked {
		t.Error("host should be marked as noH3 after HTTP/3 failure")
	}

	// A second request should skip H3 and go straight to fallback.
	req2, _ := http.NewRequest("GET", backend.URL, nil)
	resp2, err := transport.RoundTrip(req2)
	if err != nil {
		t.Fatalf("second RoundTrip: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()
	body2, _ := io.ReadAll(resp2.Body)
	if got := string(body2); got != "tls-ok" {
		t.Errorf("second body = %q, want %q", got, "tls-ok")
	}
}

func TestH3TransportPlainHTTPSkipsQUIC(t *testing.T) {
	// Plain HTTP should never attempt HTTP/3.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "plain-ok")
	}))
	defer backend.Close()

	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}

	transport, _ := newH3Transport(target, Options{})
	defer func() { _ = transport.Close() }()

	req, err := http.NewRequest("GET", backend.URL, nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(resp.Body)
	if got := string(body); got != "plain-ok" {
		t.Errorf("body = %q, want %q", got, "plain-ok")
	}

	// Host should NOT be marked since HTTP/3 was never attempted.
	transport.mu.RLock()
	marked := transport.noH3[target.Host]
	transport.mu.RUnlock()
	if marked {
		t.Error("host should not be marked as noH3 for plain HTTP")
	}
}

// newTrustingTransport builds an h3Transport for backend with the given options,
// trusting the test server's self-signed certificate on the fallback path.
func newTrustingTransport(t *testing.T, backend *httptest.Server, opts Options) *h3Transport {
	t.Helper()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := newH3Transport(target, opts)
	if err != nil {
		t.Fatalf("newH3Transport: %v", err)
	}
	tr.fallback.TLSClientConfig = backend.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// TestPerRemoteAttestationMethods verifies each tunnel enforces its own remote's
// attestation method independently: AttestNone forwards, attest fails closed
// when the backend cannot attest, and a recognised but not-yet-implemented
// method blocks the request before it ever reaches the backend.
func TestPerRemoteAttestationMethods(t *testing.T) {
	// A backend that serves no attestation endpoint.
	var hits atomic.Int64
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "backend-ok")
	}))
	defer backend.Close()

	cases := []struct {
		name        string
		mode        config.AttestMode
		wantError   bool
		wantForward bool // whether the backend may see the request
	}{
		{"none forwards", config.AttestNone, false, true},
		{"attest fails closed without valid attestation", config.AttestEndpoint, true, true},
		{"ta-cert (unimplemented) blocks before forwarding", config.AttestTACert, true, false},
		{"cds-cert (unimplemented) blocks before forwarding", config.AttestCDSCert, true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			tr := newTrustingTransport(t, backend, Options{Remote: config.Remote{Mode: tc.mode}})
			req, _ := http.NewRequest("GET", backend.URL, nil)
			resp, err := tr.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if tc.wantError && err == nil {
				t.Fatalf("mode %q: expected fail-closed error, got nil response forwarded", tc.mode)
			}
			if !tc.wantError && err != nil {
				t.Fatalf("mode %q: expected forward, got error %v", tc.mode, err)
			}
			if !tc.wantForward && hits.Load() != 0 {
				t.Fatalf("mode %q: request reached the backend %d times; want it blocked at the proxy", tc.mode, hits.Load())
			}
		})
	}
}

// TestUnknownAttestationModeRejected ensures a config carrying an unrecognised
// (e.g. removed) attestation mode refuses to build a transport instead of
// silently forwarding unverified.
func TestUnknownAttestationModeRejected(t *testing.T) {
	target, _ := url.Parse("https://example.com")
	if _, err := newH3Transport(target, Options{Remote: config.Remote{Mode: "bogus-mode"}}); err == nil {
		t.Fatal("expected an error for an unrecognised attestation mode")
	}
}

func TestARemoteWithAPinOutsideAttestLBDoesNotStart(t *testing.T) {
	for _, mode := range []config.AttestMode{config.AttestNone, config.AttestTACert} {
		_, err := StartWithOptions(context.Background(), "127.0.0.1:0", "https://example.com", Options{
			Remote: config.Remote{Mode: mode, WorkloadName: "api"},
		})
		if err == nil || !strings.Contains(err.Error(), "--workload requires --mode attest-lb") {
			t.Errorf("mode %q with a workload pin: StartWithOptions = %v, want it refused", mode, err)
		}
	}
}

func TestInvalidRemoteURL(t *testing.T) {
	ctx := context.Background()
	_, err := Start(ctx, "127.0.0.1:0", "://bad-url", "")
	if err == nil {
		t.Fatal("expected error for invalid remote URL, got nil")
	}
}

// selfSignedCert makes a self-signed cert (also usable as its own CA) whose only
// SAN is dnsName — deliberately no IP SAN.
func selfSignedCert(t *testing.T, dnsName string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// TestUpstreamServerNameAndCustomCA covers an upstream (like a c8s LB reached by
// public IP) whose cert is issued by a private CA and whose SAN is an internal
// DNS name with no IP. The Remote.ServerName override + ExtraCAs trust anchor must
// let it connect; without either, TLS validation must fail closed.
func TestUpstreamServerNameAndCustomCA(t *testing.T) {
	const sanName = "c8s-tls-lb.c8s-system.svc"
	certPEM, keyPEM := selfSignedCert(t, sanName)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "tls-ok")
	}))
	backend.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	backend.StartTLS()
	defer backend.Close()

	target, err := url.Parse(backend.URL) // https://127.0.0.1:PORT — host has no matching SAN
	if err != nil {
		t.Fatal(err)
	}
	extraCAs := []config.Cert{{CommonName: sanName, PEM: string(certPEM)}}

	roundTrip := func(opts Options) error {
		tr, err := newH3Transport(target, opts)
		if err != nil {
			return err
		}
		defer func() { _ = tr.Close() }()
		req, _ := http.NewRequest("GET", backend.URL, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		if got := string(body); got != "tls-ok" {
			return fmt.Errorf("body = %q, want tls-ok", got)
		}
		return nil
	}

	// CA trusted + ServerName overridden -> connects.
	if err := roundTrip(Options{ExtraCAs: extraCAs, Remote: config.Remote{ServerName: sanName}}); err != nil {
		t.Fatalf("CA + server-name should connect: %v", err)
	}
	// No ServerName override -> validated against the dial host (127.0.0.1), which
	// the cert does not cover -> fails closed.
	if err := roundTrip(Options{ExtraCAs: extraCAs}); err == nil {
		t.Error("expected TLS failure without --server-name (cert has no IP SAN)")
	}
	// ServerName overridden but CA not trusted -> fails closed.
	if err := roundTrip(Options{Remote: config.Remote{ServerName: sanName}}); err == nil {
		t.Error("expected TLS failure without trusting the custom CA")
	}
}

// leafHashOf returns the SHA-256 of a certificate's full DER, the exact-leaf
// value attestation verdicts pin sessions to.
func leafHashOf(cert *x509.Certificate) [32]byte {
	return sha256.Sum256(cert.Raw)
}

// TestPinnedLeafVerifier unit-tests the handshake-time pin. It is built for one
// decided leaf and has no permissive branch: it accepts that certificate and
// refuses everything else before application data flows, whatever the verdict
// cache happens to hold at the time.
func TestPinnedLeafVerifier(t *testing.T) {
	parse := func(pemBytes []byte) *x509.Certificate {
		block, _ := pem.Decode(pemBytes)
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	pinnedPEM, pinnedKeyPEM := selfSignedCert(t, "pinned.example")
	otherPEM, _ := selfSignedCert(t, "other.example")
	pinned, other := parse(pinnedPEM), parse(otherPEM)

	verify := pinnedLeafVerifier(leafHashOf(pinned))

	state := func(cert *x509.Certificate) tls.ConnectionState {
		if cert == nil {
			return tls.ConnectionState{}
		}
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}

	if err := verify(state(pinned)); err != nil {
		t.Fatalf("pinned leaf: want handshake admitted, got %v", err)
	}
	if err := verify(state(other)); err == nil {
		t.Fatal("mismatched leaf: want handshake refused, got nil")
	}
	if err := verify(state(nil)); err == nil {
		t.Fatal("no peer certificate: want handshake refused, got nil")
	}

	// A different certificate over the SAME key must also be refused: the pin
	// is the exact leaf DER, not the SPKI.
	keyBlock, _ := pem.Decode(pinnedKeyPEM)
	keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pinnedKey := keyAny.(*ecdsa.PrivateKey)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "pinned.example"},
		DNSNames:     []string{"pinned.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	sameKeyDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &pinnedKey.PublicKey, pinnedKey)
	if err != nil {
		t.Fatal(err)
	}
	sameKey, err := x509.ParseCertificate(sameKeyDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(state(sameKey)); err == nil {
		t.Fatal("substituted certificate with the attested key: want handshake refused, got nil")
	}

	// The zero pin is not a wildcard. It cannot be reached from
	// roundTripEndpoint (a failed verdict returns before forwarding, and an
	// all-zero SHA-256 is not a certificate), but "no pin" must never read as
	// "any certificate".
	if err := pinnedLeafVerifier([32]byte{})(state(other)); err == nil {
		t.Fatal("zero pin: want handshake refused, got nil")
	}
}

// TestForwardingPinSurvivesCacheInvalidation is the regression for the
// fail-open race: the forwarding handshake used to re-read the shared verdict
// cache instead of using the pin its caller had already decided on, and
// returned nil — admitting ANY certificate — whenever that read came back
// stale. A concurrent request failing its response-time check
// (cache.Invalidate) or a TTL expiry at the boundary was enough to hit it,
// after which the bearer token and request body were written to an
// unattested peer.
//
// Reproduced deterministically here by invalidating the cache between the
// decision and the dial: the transport is built for backend A's leaf and then
// pointed at impostor B with the verdict already gone.
func TestForwardingPinSurvivesCacheInvalidation(t *testing.T) {
	attested := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "attested-ok")
	}))
	defer attested.Close()

	// httptest serves one shared certificate to every TLS server it starts, so
	// the impostor is given its own — otherwise it would present the very leaf
	// under test and prove nothing.
	impostorPEM, impostorKeyPEM := selfSignedCert(t, "impostor.example")
	impostorCert, err := tls.X509KeyPair(impostorPEM, impostorKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	var impostorHits atomic.Int32
	impostor := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		impostorHits.Add(1)
		fmt.Fprint(w, "impostor-ok")
	}))
	impostor.TLS = &tls.Config{Certificates: []tls.Certificate{impostorCert}}
	impostor.StartTLS()
	defer impostor.Close()

	target, err := url.Parse(impostor.URL) // the proxy is pointed at the impostor
	if err != nil {
		t.Fatal(err)
	}
	tr, err := newH3Transport(target, Options{
		Remote:           config.Remote{Mode: config.AttestEndpoint},
		ReattestInterval: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	pin := leafHashOf(attested.Certificate())
	tr.cache.RecordPass(tr.remoteKey, tr.cache.Now(), pin, time.Now().Add(time.Hour), nil)
	forwarding := tr.transportFor(pin)

	// The race: the verdict vanishes after the caller decided on it and before
	// the handshake runs.
	tr.cache.Invalidate(tr.remoteKey)

	req, _ := http.NewRequest("GET", impostor.URL, nil)
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := forwarding.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("request forwarded to an unattested peer after the verdict was invalidated")
	}
	if !strings.Contains(err.Error(), "does not match the attested leaf") {
		t.Fatalf("want the handshake pin error, got %v", err)
	}
	if got := impostorHits.Load(); got != 0 {
		t.Fatalf("%d request(s) reached the unattested backend; want 0", got)
	}
}

// TestAttestDialsPerAttestation pins that attest-lb never reuses a connection:
// after the router renews its certificate an open connection still shows the
// old leaf, and attesting on it would pin that leaf.
func TestAttestDialsPerAttestation(t *testing.T) {
	var dials atomic.Int32
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "try later", http.StatusBadGateway)
	}))
	backend.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			dials.Add(1)
		}
	}
	backend.StartTLS()
	defer backend.Close()

	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := newH3Transport(target, Options{
		Remote:           config.Remote{Mode: config.AttestEndpoint, Measurements: []string{strings.Repeat("a1", 48)}},
		ReattestInterval: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()

	for range 2 {
		if _, err := tr.ea.Attest(context.Background()); err == nil || !strings.Contains(err.Error(), "returned 502") {
			t.Fatalf("Attest() = %v, want the endpoint's 502", err)
		}
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("%d connection(s) for 2 attestations; want 2", got)
	}
}

// TestHandshakePinBlocksBeforeSend covers the leak-one-request gap: with a
// fresh verdict pinning a leaf that is NOT the upstream's, the request must be
// refused during the TLS handshake — zero bytes reach the backend — while a
// verdict pinning the upstream's actual leaf forwards normally over the same
// transport construction.
func TestHandshakePinBlocksBeforeSend(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "attested-ok")
	}))
	defer backend.Close()

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw})
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{
		Remote:           config.Remote{Mode: config.AttestEndpoint},
		ExtraCAs:         []config.Cert{{CommonName: "test-backend", PEM: string(leafPEM)}},
		ReattestInterval: time.Minute,
	}

	roundTrip := func(pin [32]byte) (string, error) {
		tr, err := newH3Transport(target, opts)
		if err != nil {
			t.Fatalf("newH3Transport: %v", err)
		}
		defer func() { _ = tr.Close() }()
		// Seed a fresh passing verdict directly so the round trip skips the
		// attester and exercises only the handshake-time pin.
		tr.cache.RecordPass(tr.remoteKey, tr.cache.Now(), pin, time.Now().Add(time.Hour), nil)
		req, _ := http.NewRequest("GET", backend.URL, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return string(body), nil
	}

	// Pin a leaf the upstream does not hold: the handshake must be refused and
	// the request must never reach the backend.
	if _, err := roundTrip([32]byte{0xde, 0xad}); err == nil {
		t.Fatal("mismatched pin: want a handshake error, got a forwarded response")
	} else if !strings.Contains(err.Error(), "does not match the attested leaf") {
		t.Fatalf("mismatched pin: want the handshake pin error, got %v", err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("mismatched pin: %d request(s) reached the backend; want 0", got)
	}

	// Pin the upstream's actual leaf: forwards normally.
	body, err := roundTrip(leafHashOf(backend.Certificate()))
	if err != nil {
		t.Fatalf("matching pin: %v", err)
	}
	if body != "attested-ok" {
		t.Fatalf("matching pin: body = %q, want attested-ok", body)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("matching pin: backend hits = %d, want 1", got)
	}
}

// blockingAttester returns verdict once release is closed, or the request's
// context error if that comes first. It closes entered when called.
type blockingAttester struct {
	entered, release chan struct{}
	verdict          *verifier.SessionVerdict
}

func (a *blockingAttester) Attest(ctx context.Context) (*verifier.SessionVerdict, error) {
	close(a.entered)
	select {
	case <-a.release:
		return a.verdict, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// TestAttestationVerdictOrdering checks how roundTripEndpoint records a
// verdict that races another: a pass superseded by a failure recorded from a
// later attestation is refused, and a cancelled request stops waiting without
// recording anything.
func TestAttestationVerdictOrdering(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	cert := backend.Certificate()

	for _, tc := range []struct {
		name string
		// during runs while Attest blocks; it returns whether to release it.
		during    func(tr *h3Transport, cancel context.CancelFunc) bool
		wantErr   string
		wantFresh bool // a verdict is cached afterwards
	}{
		{
			name: "pass superseded by a later failure",
			during: func(tr *h3Transport, _ context.CancelFunc) bool {
				tr.cache.RecordFailure(tr.remoteKey, tr.cache.Now().Add(time.Second), errors.New("later attestation failed"))
				return true
			},
			wantErr:   "attestation previously failed",
			wantFresh: true,
		},
		{
			name: "cancelled request",
			during: func(_ *h3Transport, cancel context.CancelFunc) bool {
				cancel()
				return false
			},
			wantErr: "context canceled",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			tr, err := newH3Transport(target, Options{
				Remote:           config.Remote{Mode: config.AttestEndpoint},
				ReattestInterval: time.Minute,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tr.Close() }()
			stub := &blockingAttester{
				entered: make(chan struct{}),
				release: make(chan struct{}),
				verdict: &verifier.SessionVerdict{LeafSHA256: leafHashOf(cert), LeafNotAfter: cert.NotAfter},
			}
			tr.ea = stub
			defer func() {
				// Let an attestation the cancelled request left running finish.
				select {
				case <-stub.release:
				default:
					close(stub.release)
				}
			}()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", backend.URL, nil)
			done := make(chan error, 1)
			go func() {
				resp, err := tr.RoundTrip(req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				done <- err
			}()
			<-stub.entered
			if tc.during(tr, cancel) {
				close(stub.release)
			}
			if err := <-done; err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("RoundTrip() = %v, want an error containing %q", err, tc.wantErr)
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("backend received %d requests, want 0", n)
			}
			if _, _, fresh, _ := tr.cache.FreshSession(tr.remoteKey); fresh != tc.wantFresh {
				t.Errorf("FreshSession() fresh = %v, want %v", fresh, tc.wantFresh)
			}
		})
	}
}

// stampAttester passes with cert's leaf, route and a stamp naming allowlist,
// counting its calls. A non-nil entered is closed by the first call, and a
// non-nil gate holds each call until it is closed.
type stampAttester struct {
	cert          *x509.Certificate
	allowlist     []byte
	route         string
	calls         atomic.Int32
	entered, gate chan struct{}
	partial       bool
}

func (a *stampAttester) Attest(context.Context) (*verifier.SessionVerdict, error) {
	if a.calls.Add(1) == 1 && a.entered != nil {
		close(a.entered)
	}
	if a.gate != nil {
		<-a.gate
	}
	return &verifier.SessionVerdict{
		LeafSHA256:   leafHashOf(a.cert),
		LeafNotAfter: a.cert.NotAfter,
		RouteDigest:  a.route,
		Stamp:        &armtls.MatchedWorkload{AllowlistDigest: a.allowlist},
		Partial:      a.partial,
		NotProven:    []string{"the route"},
	}, nil
}

// TestPartialVerdict: a Partial verdict is refused, unless the remote sets
// allow_partial.
func TestPartialVerdict(t *testing.T) {
	var hits atomic.Int32
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	for _, allow := range []bool{false, true} {
		tr, a := refusalTransport(t, backend, nil, "")
		tr.remote.AllowPartial, a.partial = allow, true
		req, _ := http.NewRequest("GET", backend.URL, nil)
		resp, err := tr.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if forwarded := err == nil; forwarded != allow {
			t.Errorf("allow_partial=%t: RoundTrip() over a Partial verdict = %v", allow, err)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("backend received %d requests, want 1", hits.Load())
	}
}

// TestExpectAllowlist: the verdict's stamp and route digests ride every
// forwarded request.
func TestExpectAllowlist(t *testing.T) {
	digest := bytes.Repeat([]byte{0x42}, 32)
	route := strings.Repeat("ab", 32)
	var seen, seenRoute atomic.Value
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Header.Get(expectAllowlistHeader))
		seenRoute.Store(r.Header.Get(expectRouteHeader))
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	tr, _ := refusalTransport(t, backend, digest, route)
	req, _ := http.NewRequest("GET", backend.URL, nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || seen.Load() != hex.EncodeToString(digest) || seenRoute.Load() != route {
		t.Fatalf("GET = %d with %s %q, %s %q, want 200 with %x, %s", resp.StatusCode, expectAllowlistHeader, seen.Load(), expectRouteHeader, seenRoute.Load(), digest, route)
	}
}

func refusalTransport(t *testing.T, backend *httptest.Server, allowlist []byte, route string) (*h3Transport, *stampAttester) {
	t.Helper()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := newH3Transport(target, Options{Remote: config.Remote{Mode: config.AttestEndpoint}, ReattestInterval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	a := &stampAttester{cert: backend.Certificate(), allowlist: allowlist, route: route}
	tr.ea = a
	return tr, a
}

// syncBuffer is a log sink safe for the attestation goroutine.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRouterRefusals: a 503 whose body is exactly router_digest_changed,
// route_digest_changed or binding_expired drops the verdict, and the request
// is sent once more under a new attestation. A second refused verdict in a
// row counts as a failed attestation: requests fail without attesting until
// the one-second backoff passes. routes_stale keeps the verdict and is logged
// once per verdict; any other response leaves the verdict alone.
func TestRouterRefusals(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		refusal      bool
		wantStaleLog int
	}{
		{"router digest changed", http.StatusServiceUnavailable, routerDigestChanged, true, 0},
		{"route digest changed", http.StatusServiceUnavailable, routeDigestChanged, true, 0},
		{"binding expired", http.StatusServiceUnavailable, bindingExpired, true, 0},
		{"routes stale", http.StatusServiceUnavailable, routesStale, false, 1},
		{"unrelated 503", http.StatusServiceUnavailable, "sessions_busy", false, 0},
		{"code with suffix", http.StatusServiceUnavailable, bindingExpired + ": soon", false, 0},
		{"code on 502", http.StatusBadGateway, bindingExpired, false, 0},
		{"200", http.StatusOK, bindingExpired, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := &syncBuffer{}
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			var refuse atomic.Bool
			backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if refuse.Load() {
					http.Error(w, tc.body, tc.status)
					return
				}
				fmt.Fprint(w, "ok")
			}))
			defer backend.Close()
			tr, a := refusalTransport(t, backend, bytes.Repeat([]byte{0x42}, 32), strings.Repeat("ab", 32))
			get := func() (int, error) {
				t.Helper()
				req, _ := http.NewRequest("GET", backend.URL, nil)
				resp, err := tr.RoundTrip(req)
				if err != nil {
					return 0, err
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if refuse.Load() && strings.TrimSpace(string(body)) != tc.body {
					t.Errorf("refused body = %q, want %q passed through", body, tc.body)
				}
				return resp.StatusCode, nil
			}
			attests := func(want int32) {
				t.Helper()
				if got := a.calls.Load(); got != want {
					t.Errorf("attestations = %d, want %d", got, want)
				}
			}

			refuse.Store(true)
			if code, err := get(); err != nil || code != tc.status {
				t.Fatalf("GET = %d, %v, want %d", code, err, tc.status)
			}
			if tc.refusal {
				attests(2)
				if _, err := get(); err == nil || !strings.Contains(err.Error(), "previously failed") {
					t.Fatalf("GET after two refused verdicts = %v, want the backoff", err)
				}
				attests(2)
				refuse.Store(false)
				time.Sleep(1100 * time.Millisecond)
			} else {
				if code, err := get(); err != nil || code != tc.status {
					t.Fatalf("GET = %d, %v, want %d", code, err, tc.status)
				}
				refuse.Store(false)
			}
			if code, err := get(); err != nil || code != http.StatusOK {
				t.Fatalf("GET = %d, %v, want 200", code, err)
			}
			if tc.refusal {
				attests(3)
			} else {
				attests(1)
			}
			if got := strings.Count(logs.String(), "code="+routesStale); got != tc.wantStaleLog {
				t.Errorf("routes_stale log lines = %d, want %d", got, tc.wantStaleLog)
			}
		})
	}
}

// TestReplayRecorderConcurrentReads: the transport reads the body on its own
// goroutine while the 503 is handled; snapshot is safe beside it (-race) and
// returns no body until EOF, and none past maxReplayBody.
func TestReplayRecorderConcurrentReads(t *testing.T) {
	for _, size := range []int{1 << 10, maxReplayBody + 1} {
		rec := &replayRecorder{r: io.NopCloser(io.LimitReader(neverEnding('p'), int64(size)))}
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 512)
			for {
				if _, err := rec.Read(buf); err != nil {
					return
				}
			}
		}()
		for running := true; running; {
			select {
			case <-done:
				running = false
			default:
			}
			if kept, ok := rec.snapshot(); ok && len(kept) != size {
				t.Fatalf("snapshot() = %d bytes before EOF, want none", len(kept))
			}
		}
		kept, ok := rec.snapshot()
		if want := size <= maxReplayBody; ok != want || (ok && len(kept) != size) {
			t.Errorf("size %d: snapshot() = %d bytes, %t, want %t", size, len(kept), ok, want)
		}
	}
}

type neverEnding byte

func (b neverEnding) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

// TestEarlyRefusalOfStreamingBody: a router that refuses without reading a
// body still being sent. The transport goes on reading the body while the 503
// is handled (run with -race), and the request is not sent again.
func TestEarlyRefusalOfStreamingBody(t *testing.T) {
	release := make(chan struct{})
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		w.Header().Set("Content-Length", strconv.Itoa(len(routerDigestChanged)))
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, routerDigestChanged)
		_ = rc.Flush()
		<-release
	}))
	defer backend.Close()
	defer close(release)
	tr, a := refusalTransport(t, backend, nil, strings.Repeat("ab", 32))
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		chunk := bytes.Repeat([]byte("p"), 64<<10)
		for {
			if _, err := pw.Write(chunk); err != nil {
				return
			}
		}
	}()
	req, _ := http.NewRequest("POST", backend.URL, pr)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() = %v", err)
	}
	_ = resp.Body.Close()
	_ = pr.Close()
	<-done
	if resp.StatusCode != http.StatusServiceUnavailable || a.calls.Load() != 1 {
		t.Fatalf("status %d after %d attestations, want the 503 passed through after 1", resp.StatusCode, a.calls.Load())
	}
}

// TestRefusedRequestIsRetried: a request the router refuses before forwarding
// is sent once more under a new attestation, with its body, unless the body
// cannot be sent again; nothing of the body is read before an attestation.
func TestRefusedRequestIsRetried(t *testing.T) {
	big := strings.Repeat("x", maxReplayBody+1)
	for _, tc := range []struct {
		name       string
		body       func() io.Reader // nil for none
		getBody    bool
		wantStatus int
		wantAttest int32
	}{
		{name: "no body", wantStatus: http.StatusOK, wantAttest: 2},
		{name: "streamed body", body: func() io.Reader { return io.NopCloser(strings.NewReader("prompt")) }, wantStatus: http.StatusOK, wantAttest: 2},
		{name: "GetBody", body: func() io.Reader { return strings.NewReader("prompt") }, getBody: true, wantStatus: http.StatusOK, wantAttest: 2},
		{name: "body too large to keep", body: func() io.Reader { return io.NopCloser(strings.NewReader(big)) }, wantStatus: http.StatusServiceUnavailable, wantAttest: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refused atomic.Bool
			var bodies sync.Map
			backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				if refused.CompareAndSwap(false, true) {
					http.Error(w, routerDigestChanged, http.StatusServiceUnavailable)
					return
				}
				bodies.Store(string(b), true)
				fmt.Fprint(w, "ok")
			}))
			defer backend.Close()
			tr, a := refusalTransport(t, backend, nil, strings.Repeat("ab", 32))
			var body io.Reader
			if tc.body != nil {
				body = tc.body()
			}
			req, _ := http.NewRequest("POST", backend.URL, body)
			if !tc.getBody {
				req.GetBody = nil
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip() = %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus || a.calls.Load() != tc.wantAttest {
				t.Fatalf("status %d after %d attestations, want %d after %d", resp.StatusCode, a.calls.Load(), tc.wantStatus, tc.wantAttest)
			}
			if tc.wantStatus == http.StatusOK && tc.body != nil {
				if _, ok := bodies.Load("prompt"); !ok {
					t.Errorf("the retried request did not carry the body")
				}
			}
		})
	}
}

// failingAttester fails its first fails attestations, then passes like a.
type failingAttester struct {
	*stampAttester
	fails int32
}

func (f *failingAttester) Attest(ctx context.Context) (*verifier.SessionVerdict, error) {
	if f.calls.Load() < f.fails {
		f.calls.Add(1)
		return nil, errors.New("the published chain does not name the leaf's policy yet")
	}
	return f.stampAttester.Attest(ctx)
}

// TestFailedAttestationRetriedSoon: a failed attestation refuses requests for
// one second, not the whole re-attestation interval.
func TestFailedAttestationRetriedSoon(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	tr, a := refusalTransport(t, backend, nil, "")
	tr.ea = &failingAttester{stampAttester: a, fails: 1}
	get := func() error {
		req, _ := http.NewRequest("GET", backend.URL, nil)
		resp, err := tr.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(); err == nil {
		t.Fatal("the request after a failed attestation was forwarded")
	}
	if err := get(); err == nil || !strings.Contains(err.Error(), "previously failed") {
		t.Fatalf("an immediate second request = %v, want the cached failure", err)
	}
	time.Sleep(1100 * time.Millisecond)
	if err := get(); err != nil {
		t.Fatalf("a request after the backoff = %v, want it forwarded under a new attestation", err)
	}
}

// rejectingAttester fails every attestation with err.
type rejectingAttester struct{ err error }

func (a rejectingAttester) Attest(context.Context) (*verifier.SessionVerdict, error) {
	return nil, a.err
}

func TestLogsNameTheRemoteWithoutURLCredentials(t *testing.T) {
	logs := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	var refusal atomic.Value
	refusal.Store("")
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := refusal.Load().(string); code != "" {
			http.Error(w, code, http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	const remoteURL = "https://user:userinfo-secret@lb.example/v1?key=query-secret"
	request := func(tr *h3Transport) {
		t.Helper()
		req, _ := http.NewRequest("GET", backend.URL, nil)
		if resp, err := tr.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	requireLogged := func(message string) {
		t.Helper()
		if !strings.Contains(logs.String(), message) {
			t.Fatalf("no %q line was logged:\n%s", message, logs.String())
		}
	}

	passing, _ := refusalTransport(t, backend, bytes.Repeat([]byte{0x42}, 32), strings.Repeat("ab", 32))
	passing.remote.Remote = remoteURL
	request(passing)
	requireLogged("attestation verified")
	refusal.Store(routesStale)
	request(passing)
	requireLogged("its route manifest is stale")
	refusal.Store(bindingExpired)
	request(passing)
	requireLogged("router refused the attested session")
	requireLogged("retrying the request under a new attestation")

	failing, _ := refusalTransport(t, backend, nil, "")
	failing.remote.Remote = remoteURL
	failing.ea = rejectingAttester{errors.New("evidence rejected")}
	request(failing)
	requireLogged("attestation verification failed")

	busy, _ := refusalTransport(t, backend, nil, "")
	busy.remote.Remote = remoteURL
	busy.ea = rejectingAttester{&verifier.CapacityError{StatusCode: http.StatusTooManyRequests}}
	request(busy)
	requireLogged("front door shedding load")

	partial, attester := refusalTransport(t, backend, nil, "")
	partial.remote.Remote = remoteURL
	attester.partial = true
	request(partial)
	requireLogged("attestation partial")

	outgoing, _ := http.NewRequest("GET", remoteURL, nil)
	proxyErrorHandler(httptest.NewRecorder(), outgoing, errors.New("upstream reset"))
	requireLogged("proxy error")

	for line := range strings.Lines(logs.String()) {
		if strings.Contains(line, "remote=") && !strings.Contains(strings.TrimSuffix(line, "\n")+" ", "remote=https://lb.example/v1 ") {
			t.Errorf("a log line names the remote by another form than https://lb.example/v1: %s", line)
		}
		if strings.Contains(line, "userinfo-secret") || strings.Contains(line, "query-secret") {
			t.Errorf("a log line repeats a credential from the remote URL: %s", line)
		}
	}
}

// TestConcurrentRequestsShareAttestation: requests that find no fresh verdict
// wait for one attestation rather than each starting their own, which would
// run into C8s's per-client attestation limit.
func TestConcurrentRequestsShareAttestation(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := newH3Transport(target, Options{Remote: config.Remote{Mode: config.AttestEndpoint}, ReattestInterval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()
	a := &stampAttester{cert: backend.Certificate(), entered: make(chan struct{}), gate: make(chan struct{})}
	tr.ea = a

	const n = 16
	errs := make(chan error, n)
	for range n {
		go func() {
			req, _ := http.NewRequest("GET", backend.URL, nil)
			resp, err := tr.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			errs <- err
		}()
	}
	<-a.entered
	close(a.gate)
	for range n {
		if err := <-errs; err != nil {
			t.Fatalf("RoundTrip() = %v", err)
		}
	}
	if got := a.calls.Load(); got != 1 {
		t.Fatalf("%d attestations for %d concurrent requests; want 1", got, n)
	}
}
