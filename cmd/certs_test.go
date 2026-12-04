package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

// TestCertsAddStoresEachCertificate checks that `certs add` stores a bundle
// as one single-certificate entry per certificate, skips the ones already
// stored, and stores nothing when any certificate is refused.
func TestCertsAddStoresEachCertificate(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	a, b, c := namedCAPEM(t, "c8s Mesh CA"), namedCAPEM(t, "c8s Mesh CA"), namedCAPEM(t, "other CA")

	add := func(pemData string) error {
		file := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(file, []byte(pemData), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := newCertsAddCmd()
		cmd.SetArgs([]string{file})
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		return cmd.Execute()
	}
	stored := func() []config.Cert {
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Certs
	}

	if err := add(a + b); err != nil {
		t.Fatalf("certs add <two certificates> = %v", err)
	}
	certs := stored()
	if len(certs) != 2 {
		t.Fatalf("certs add <two certificates> stored %d entries, want 2", len(certs))
	}
	for i, want := range []string{a, b} {
		if certs[i].PEM != want {
			t.Errorf("entry %d PEM = %q, want the single certificate %q", i, certs[i].PEM, want)
		}
		if fp, _ := config.CertFingerprint([]byte(want)); certs[i].Fingerprint != fp {
			t.Errorf("entry %d fingerprint = %s, want %s", i, certs[i].Fingerprint, fp)
		}
	}

	if err := add(b + c + c); err != nil {
		t.Fatalf("certs add <bundle with one new certificate> = %v", err)
	}
	if certs := stored(); len(certs) != 3 || certs[2].PEM != c {
		t.Errorf("certs add <bundle with one new certificate> left %d entries, want the new one appended", len(certs))
	}

	if err := add(a + b); err == nil || !strings.Contains(err.Error(), "already stored") {
		t.Errorf("certs add <stored bundle> = %v, want an already stored error", err)
	}
	if err := add(namedCAPEM(t, "new CA") + namedCAPEM(t, "")); err == nil {
		t.Error("certs add <bundle with a certificate without a common name> = nil, want error")
	}
	if err := add(namedCAPEM(t, "new CA") + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"); err == nil {
		t.Error("certs add <certificate and private key> = nil, want error")
	}
	if n := len(stored()); n != 3 {
		t.Errorf("refused adds left %d entries, want 3", n)
	}
}

// TestCertsAddRefusesUnusableEntry checks that `certs add` does not report a
// certificate as already stored when its entry, written by an earlier
// version, holds the whole file.
func TestCertsAddRefusesUnusableEntry(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	bundle := namedCAPEM(t, "a") + namedCAPEM(t, "b")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.AddCert(config.Cert{CommonName: "a", PEM: bundle}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := newCertsAddCmd()
	cmd.SetArgs([]string{file})
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "certs rm") {
		t.Errorf("certs add <bundle stored as one entry> = %v, want an error asking to remove the entry", err)
	}
}

func namedCAPEM(t *testing.T, commonName string) string {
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
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
