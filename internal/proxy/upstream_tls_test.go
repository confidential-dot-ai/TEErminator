package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

// TestUpstreamTLSConfigMergesCertsAddRoots pins the acme-staging wiring.
// The attest paths (check.go, allowlist.go, proxy.go) hand
// upstreamTLSConfig's RootCAs to NewEndpointAttester as the WebPKI roots
// used by the acme serving-leaf check. A regression that stops merging
// `certs add` roots — or stops forwarding the pool — would silently break
// ACME staging and other private-CA front doors, because the verifier then
// sees only the system trust store. The verifier package separately proves
// that a supplied roots pool makes an acme door with a private CA verify
// (TestAttestLBAcmeFrontDoor); this test pins the proxy side of the chain.
func TestUpstreamTLSConfigMergesCertsAddRoots(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	extraCAs := []config.Cert{{CommonName: "staging-root", PEM: string(pemBytes)}}

	target, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("with certs add, the added root verifies the serving leaf", func(t *testing.T) {
		cfg, err := upstreamTLSConfig(target, config.Remote{ServerName: "api.example.com"}, extraCAs)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.RootCAs == nil {
			t.Fatal("RootCAs is nil: certs add roots never reach the WebPKI check")
		}
		if cfg.ServerName != "api.example.com" {
			t.Fatalf("ServerName = %q, want the remote's override", cfg.ServerName)
		}
		// The pool built from the added root must verify the very certificate
		// it was built from: this is what verifyWebPKIChain does in acme mode.
		if _, err := ts.Certificate().Verify(x509.VerifyOptions{
			Roots:     cfg.RootCAs,
			DNSName:   "127.0.0.1",
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("serving leaf does not verify against the certs add pool: %v", err)
		}
	})

	t.Run("without certs add, RootCAs stays nil (system roots)", func(t *testing.T) {
		cfg, err := upstreamTLSConfig(target, config.Remote{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.RootCAs != nil {
			t.Fatal("RootCAs is set without certs add entries; a nil pool selects the system store in verifyWebPKIChain")
		}
		if cfg.ServerName != target.Hostname() {
			t.Fatalf("ServerName = %q, want the URL host by default", cfg.ServerName)
		}
	})
}

// TestStoredCAIsOneCertificate checks that a stored entry is trusted and
// pinned only as the single certificate `certs add` displayed: an entry
// holding more than that fails closed in both the trust pool and the pins.
func TestStoredCAIsOneCertificate(t *testing.T) {
	stored, storedKey := testCA(t, "stored")
	other, otherKey := testCA(t, "other")
	headered := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Note": "x"}, Bytes: stored.Raw})
	target := &url.URL{Scheme: "https", Host: "upstream.test"}

	for _, tc := range []struct {
		name    string
		pem     string
		wantErr bool
	}{
		{"one certificate", encodeCertPEM(stored), false},
		{"text before the block", "subject=CN = stored\n" + encodeCertPEM(stored), false},
		{"two certificates", encodeCertPEM(stored) + encodeCertPEM(other), true},
		{"headered first block", string(headered) + encodeCertPEM(other), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cas := []config.Cert{{CommonName: "stored", PEM: tc.pem}}
			tlsCfg, tlsErr := upstreamTLSConfig(target, config.Remote{}, cas)
			pins, pinErr := parseExtraCAs(cas)
			if (tlsErr != nil) != tc.wantErr || (pinErr != nil) != tc.wantErr {
				t.Fatalf("upstreamTLSConfig err = %v, parseExtraCAs err = %v, want error %v", tlsErr, pinErr, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if len(pins) != 1 || !pins[0].Equal(stored) {
				t.Errorf("parseExtraCAs pinned %d certificates, want only the stored one", len(pins))
			}
			verify := func(leaf *x509.Certificate) error {
				_, err := leaf.Verify(x509.VerifyOptions{Roots: tlsCfg.RootCAs, DNSName: "upstream.test"})
				return err
			}
			if err := verify(testLeaf(t, stored, storedKey)); err != nil {
				t.Errorf("leaf of the stored CA: %v, want it trusted", err)
			}
			if err := verify(testLeaf(t, other, otherKey)); err == nil {
				t.Error("leaf of a CA that is not stored verified, want it rejected")
			}
		})
	}
}

func testCA(t *testing.T, commonName string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"upstream.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func encodeCertPEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}
