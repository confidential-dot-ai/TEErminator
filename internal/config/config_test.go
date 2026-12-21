package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseAttestMode(t *testing.T) {
	for _, tc := range []struct {
		in         string
		mode       AttestMode
		normalized bool
		ok         bool
	}{
		{"", AttestNone, false, true},
		{"attest-lb", AttestEndpoint, false, true},
		{"attest", AttestEndpoint, true, true}, // legacy spelling
		{"ta-cert", AttestTACert, false, true},
		{"cds-cert", "", false, false},
		{"bogus", "", false, false},
	} {
		mode, normalized, ok := ParseAttestMode(tc.in)
		if mode != tc.mode || normalized != tc.normalized || ok != tc.ok {
			t.Errorf("ParseAttestMode(%q) = (%q, %v, %v), want (%q, %v, %v)",
				tc.in, mode, normalized, ok, tc.mode, tc.normalized, tc.ok)
		}
	}
}

// TestLoadNormalizesLegacyAttestMode: configs written before the endpoint split
// carry mode "attest"; Load must surface them as "attest-lb".
func TestLoadNormalizesLegacyAttestMode(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if err := os.MkdirAll(filepath.Join(dir, "teerminator"), 0o700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"remotes":[{"local":"127.0.0.1:8080","remote":"https://lb.example/","auth":"None","status":"Unknown","mode":"attest"}]}`)
	if err := os.WriteFile(filepath.Join(dir, "teerminator", "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Remotes) != 1 {
		t.Fatalf("remotes = %d, want 1", len(cfg.Remotes))
	}
	if got := cfg.Remotes[0].Mode; got != AttestEndpoint {
		t.Fatalf("mode = %q, want %q", got, AttestEndpoint)
	}
}

// TestLoadKeepsRemovedCDSCertModeAsWritten: a stored cds-cert is not read as
// ta-cert, so the proxy refuses it as a mode it does not know.
func TestLoadKeepsRemovedCDSCertModeAsWritten(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if err := os.MkdirAll(filepath.Join(dir, "teerminator"), 0o700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"remotes":[{"local":"127.0.0.1:8080","remote":"https://lb.example/","auth":"None","status":"Unknown","mode":"cds-cert"}]}`)
	if err := os.WriteFile(filepath.Join(dir, "teerminator", "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Remotes) != 1 || cfg.Remotes[0].Mode != "cds-cert" {
		t.Fatalf("remotes = %+v, want one remote still in mode cds-cert", cfg.Remotes)
	}
}

// TestTACertModeRoundTrip: the Trust Authority certificate mode loads and
// saves as written.
func TestTACertModeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if err := os.MkdirAll(filepath.Join(dir, "teerminator"), 0o700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"remotes":[{"local":"127.0.0.1:8080","remote":"https://lb.example/","mode":"ta-cert"}]}`)
	if err := os.WriteFile(filepath.Join(dir, "teerminator", "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Remotes[0].Mode; got != AttestTACert {
		t.Fatalf("Load() mode = %q, want %q", got, AttestTACert)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	again, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Remotes[0].Mode; got != AttestTACert {
		t.Errorf("Load() after Save() mode = %q, want %q", got, AttestTACert)
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	for _, tc := range []struct {
		name, raw, wantKey string
	}{
		{"misspelled remote key", `{"remotes":[{"local":"127.0.0.1:8080","remote":"https://lb.example/","mode":"attest-lb","routeDigests":["ab"]}]}`, "routeDigests"},
		{"misspelled route operator keys", `{"remotes":[{"local":"127.0.0.1:8080","remote":"https://lb.example/","mode":"attest-lb","route_operator_key":["k"]}]}`, "route_operator_key"},
		{"unknown top-level key", `{"remotes":[],"remote":[]}`, `"remote"`},
		{"trailing brace", `{"remotes":[]}}`, "trailing data"},
		{"trailing object", `{"remotes":[]} {}`, "trailing data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", dir)
			if err := os.MkdirAll(filepath.Join(dir, "teerminator"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "teerminator", "config.json"), []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.wantKey) {
				t.Fatalf("Load() = %v, want an error naming %s", err, tc.wantKey)
			}
		})
	}
}

// TestLoadAcceptsEveryWrittenKey round-trips a remote with every field set, so
// nothing Save writes is refused on the next Load.
func TestLoadAcceptsEveryWrittenKey(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfg := &Config{
		Remotes: []Remote{{
			Local: "127.0.0.1:8080", Remote: "https://lb.example/", Auth: AuthToken, Status: StatusVerified,
			Token: "t", Mode: AttestEndpoint, DiscoveryURL: "https://d", ServerName: "s",
			Measurements: []string{hex.EncodeToString(sha384("a1"))}, WorkloadName: "api", AllowlistPath: "/a", ImageManifestPath: "/i",
			ExpectedRTMR3: "r", MinTCB: &TCBFloor{Bootloader: 1}, TDXTCBStatus: []string{"UpToDate"},
			RouteDigests: []string{"ab"}, RouteOperatorKeys: []string{"k"},
			RouteFloor: "1:ab", OperatorPubkeyPath: "/o", RTMRs: []string{"1=ab"}, InitDataDigest: "cd", SandboxID: "sb", ComponentSets: []string{"0.43.0"},
			PinnedPolicies: []string{"sha256:ab"}, SigstoreTrustedRoot: "/t", TrustOperator: true, TrustOperatorKeys: []string{"k"}, StaticAllowlist: true, InitData: "x",
			TAImages: "/ta", OperatorKeys: []string{"k"}, AllowPartial: true,
			AllowedHosts: []string{"host.docker.internal"}, AllowedOrigins: []string{"http://localhost:3000"},
			Pin: &CertPin{SHA256: "h", NotAfter: "n", PEM: "p"},
		}},
		Certs: []Cert{{Fingerprint: "f", CommonName: "c", PEM: "p"}},
	}
	requireAllSet(t, reflect.ValueOf(cfg.Remotes[0]))
	requireAllSet(t, reflect.ValueOf(cfg.Certs[0]))
	requireAllSet(t, reflect.ValueOf(*cfg.Remotes[0].Pin))
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err != nil {
		t.Fatalf("Load() = %v, want the saved config to load", err)
	}
}

// requireAllSet fails for any zero field, so a field added later must join
// the round trip above.
func requireAllSet(t *testing.T, v reflect.Value) {
	t.Helper()
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			t.Errorf("%s.%s is unset; add it to TestLoadAcceptsEveryWrittenKey", v.Type().Name(), v.Type().Field(i).Name)
		}
	}
}

// caCertPEM makes a distinct self-signed CA with the given common name.
func caCertPEM(t *testing.T, commonName string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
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

func TestParseCertificates(t *testing.T) {
	a, b := caCertPEM(t, "a"), caCertPEM(t, "b")
	block, _ := pem.Decode([]byte(a))
	headered := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Note": "x"}, Bytes: block.Bytes}))
	key := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	malformed := "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"
	for _, tc := range []struct {
		name    string
		data    string
		want    int
		wantErr string
	}{
		{"one", a, 1, ""},
		{"bundle", a + b, 2, ""},
		{"text around blocks", "subject=CN = a\n" + a + "\ntrailer\n" + b + "\n", 2, ""},
		{"empty", "", 0, "no PEM certificate"},
		{"text only", "not a certificate\n", 0, "no PEM certificate"},
		{"headered block", headered, 0, "headers"},
		{"headered block after a good one", a + headered, 0, "headers"},
		{"private key", a + key, 0, "not a CERTIFICATE"},
		{"malformed block before a good one", malformed + a, 0, "malformed"},
		{"malformed block after a good one", a + malformed, 0, "malformed"},
		{"damaged BEGIN line before a good one", b[1:] + a, 0, "malformed"},
		{"damaged BEGIN line after a good one", a + b[1:], 0, "malformed"},
		{"unparseable certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", 0, "parsing certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certs, err := ParseCertificates([]byte(tc.data))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ParseCertificates() = %d certificates, %v, want error containing %q", len(certs), err, tc.wantErr)
				}
				return
			}
			if err != nil || len(certs) != tc.want {
				t.Fatalf("ParseCertificates() = %d certificates, %v, want %d", len(certs), err, tc.want)
			}
		})
	}
}

func TestCertCertificate(t *testing.T) {
	a, b := caCertPEM(t, "a"), caCertPEM(t, "b")
	if cert, err := (Cert{PEM: a}).Certificate(); err != nil || cert.Subject.CommonName != "a" {
		t.Errorf("Cert{one certificate}.Certificate() = %v, want certificate a", err)
	}
	if _, err := (Cert{PEM: a + b}).Certificate(); err == nil {
		t.Error("Cert{two certificates}.Certificate() = nil error, want error")
	}
}

// mustAddCert stores a cert the way `certs add` does, computing the
// fingerprint from the PEM, and returns the stored entry.
func mustAddCert(t *testing.T, cfg *Config, commonName, pemData string) Cert {
	t.Helper()
	fp, err := CertFingerprint([]byte(pemData))
	if err != nil {
		t.Fatal(err)
	}
	cert := Cert{Fingerprint: fp, CommonName: commonName, PEM: pemData}
	if err := cfg.AddCert(cert); err != nil {
		t.Fatalf("AddCert(%q) = %v, want nil", commonName, err)
	}
	return cert
}

// TestAddCertSameCommonName: every c8s cluster's mesh CA shares CN=c8s Mesh CA,
// so two distinct certs with the same CN must coexist; only an exact duplicate
// (same fingerprint) is rejected.
func TestAddCertSameCommonName(t *testing.T) {
	const cn = "c8s Mesh CA"
	cfg := &Config{}
	a := mustAddCert(t, cfg, cn, caCertPEM(t, cn))
	mustAddCert(t, cfg, cn, caCertPEM(t, cn))
	if len(cfg.Certs) != 2 {
		t.Fatalf("stored certs = %d, want 2", len(cfg.Certs))
	}

	if err := cfg.AddCert(a); err == nil {
		t.Error("AddCert(duplicate) = nil, want error")
	}
	// The duplicate check keys on the certificate, not the CN field.
	dup := a
	dup.CommonName = "renamed"
	if err := cfg.AddCert(dup); err == nil {
		t.Error("AddCert(duplicate under other name) = nil, want error")
	}
}

// TestAddCertComputesFingerprint: an entry stored without a fingerprint (e.g.
// by an embedding caller) gets one computed from the PEM.
func TestAddCertComputesFingerprint(t *testing.T) {
	cfg := &Config{}
	pemData := caCertPEM(t, "anchor")
	if err := cfg.AddCert(Cert{CommonName: "anchor", PEM: pemData}); err != nil {
		t.Fatal(err)
	}
	want, err := CertFingerprint([]byte(pemData))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Certs[0].Fingerprint; got != want {
		t.Errorf("stored fingerprint = %q, want %q", got, want)
	}
}

func TestFindCertsAndRemove(t *testing.T) {
	const cn = "c8s Mesh CA"
	cfg := &Config{}
	a := mustAddCert(t, cfg, cn, caCertPEM(t, cn))
	b := mustAddCert(t, cfg, cn, caCertPEM(t, cn))
	other := mustAddCert(t, cfg, "other CA", caCertPEM(t, "other CA"))

	if got := cfg.FindCerts(a.Fingerprint); len(got) != 1 || got[0].Fingerprint != a.Fingerprint {
		t.Errorf("FindCerts(full fingerprint) = %d certs, want exactly a", len(got))
	}
	prefix := a.Fingerprint[:12]
	if b.Fingerprint[:12] == prefix || other.Fingerprint[:12] == prefix {
		t.Fatal("fingerprint prefixes collide; regenerate")
	}
	if got := cfg.FindCerts(strings.ToUpper(prefix)); len(got) != 1 || got[0].Fingerprint != a.Fingerprint {
		t.Errorf("FindCerts(uppercase prefix) = %d certs, want exactly a", len(got))
	}
	if got := cfg.FindCerts(cn); len(got) != 2 {
		t.Errorf("FindCerts(shared CN) = %d certs, want 2", len(got))
	}
	if got := cfg.FindCerts("other CA"); len(got) != 1 || got[0].Fingerprint != other.Fingerprint {
		t.Errorf("FindCerts(unique CN) = %d certs, want exactly other", len(got))
	}
	if got := cfg.FindCerts("nope"); got != nil {
		t.Errorf("FindCerts(unknown) = %v, want nil", got)
	}

	if !cfg.RemoveCert(a.Fingerprint) {
		t.Fatal("RemoveCert(a) = false, want true")
	}
	if cfg.RemoveCert(a.Fingerprint) {
		t.Error("RemoveCert(a) twice = true, want false")
	}
	if len(cfg.Certs) != 2 {
		t.Fatalf("stored certs after removal = %d, want 2", len(cfg.Certs))
	}
}

// TestLoadMigratesCertFingerprints: a config written by the CN-keyed store has
// certs without fingerprints; Load must fill them in from the PEM.
func TestLoadMigratesCertFingerprints(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	if err := os.MkdirAll(filepath.Join(dir, "teerminator"), 0o700); err != nil {
		t.Fatal(err)
	}
	pemData := caCertPEM(t, "c8s Mesh CA")
	raw, err := json.Marshal(map[string]any{
		"remotes": []any{},
		"certs": []map[string]string{
			{"common_name": "c8s Mesh CA", "pem": pemData},
			{"common_name": "broken", "pem": "not a pem"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "teerminator", "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Certs) != 2 {
		t.Fatalf("certs = %d, want 2", len(cfg.Certs))
	}
	want, err := CertFingerprint([]byte(pemData))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Certs[0].Fingerprint; got != want {
		t.Errorf("migrated fingerprint = %q, want %q", got, want)
	}
	// An unparseable stored PEM must not make the config unloadable; its
	// entry stays, fingerprintless, removable by CN.
	if got := cfg.Certs[1].Fingerprint; got != "" {
		t.Errorf("fingerprint of unparseable cert = %q, want empty", got)
	}
	if got := cfg.FindCerts("broken"); len(got) != 1 {
		t.Errorf("FindCerts(broken) = %d certs, want 1", len(got))
	}
}

func sha384(seed string) []byte {
	sum := sha512.Sum384([]byte(seed))
	return sum[:]
}

func TestPrintableURL(t *testing.T) {
	for _, tc := range []struct{ remote, want string }{
		{"https://lb.example/v1", "https://lb.example/v1"},
		{"https://user:userinfo-secret@lb.example:8443/v1?key=query-secret#fragment-secret", "https://lb.example:8443/v1"},
		{"https://user:userinfo-secret@lb.example:port", MalformedURL},
		{"https://lb.example/models/a%2Fb?key=query-secret", "https://lb.example/models/a%2Fb"},
	} {
		if got := (Remote{Remote: tc.remote}).PrintableURL(); got != tc.want {
			t.Errorf("PrintableURL(%q) = %q, want %q", tc.remote, got, tc.want)
		}
	}
}

func TestParseRemoteURLErrorRepeatsNoPartOfTheURL(t *testing.T) {
	// Go's own error for this URL quotes ":hunter", the start of the password.
	_, err := ParseRemoteURL("https://user:hunter/two@lb.example/v1?key=query-secret")
	if err == nil {
		t.Fatal("ParseRemoteURL accepted a URL whose host has a non-numeric port")
	}
	for _, urlPart := range []string{"hunter", "two", "query-secret", "lb.example"} {
		if strings.Contains(err.Error(), urlPart) {
			t.Errorf("error %q repeats %q from the URL", err, urlPart)
		}
	}
}
