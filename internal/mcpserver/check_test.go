package mcpserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/proxy"
)

func TestCheckRemotesPairsEachResultWithItsRemote(t *testing.T) {
	ts, _ := countingTLSServer(t, okHandler)
	writeConfig(t, config.Config{
		Remotes: []config.Remote{
			{Local: "127.0.0.1:8080", Remote: ts.URL},
			{Local: "127.0.0.1:8081", Remote: ts.URL, Mode: "unknown-mode"},
		},
		Certs: []config.Cert{trustedCert(ts)},
	})

	var got checkOutput
	structured(t, call(t, connect(t), "check_remotes", nil), &got)

	statuses := map[string]config.TrustStatus{}
	for _, r := range got.Remotes {
		statuses[r.Local] = r.Status
	}
	want := map[string]config.TrustStatus{"127.0.0.1:8080": config.StatusUntrusted, "127.0.0.1:8081": config.StatusFailed}
	if len(got.Remotes) != len(want) || !maps.Equal(statuses, want) {
		t.Fatalf("check_remotes = %+v, want %v", got.Remotes, want)
	}
}

// TestCheckRemotesDialsOnlyTheSelectedRemote counts the connections each
// remote's server receives: a rejected call must dial neither.
func TestCheckRemotesDialsOnlyTheSelectedRemote(t *testing.T) {
	for _, tc := range []struct {
		name            string
		args            func(otherURL string) map[string]any
		wantErrorNaming string
		wantDialed      bool
	}{
		{"local selects one remote", func(string) map[string]any { return map[string]any{"local": "127.0.0.1:8080"} }, "", true},
		{"unknown local", func(string) map[string]any { return map[string]any{"local": "127.0.0.1:9999"} }, "127.0.0.1:8080, 127.0.0.1:8081", false},
		{"a remote URL argument", func(u string) map[string]any { return map[string]any{"remote": u} }, "remote", false},
		{"local with a remote URL argument", func(u string) map[string]any { return map[string]any{"local": "127.0.0.1:8080", "remote": u} }, "remote", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected, selectedDials := countingTLSServer(t, okHandler)
			other, otherDials := countingTLSServer(t, okHandler)
			writeConfig(t, config.Config{
				Remotes: []config.Remote{
					{Local: "127.0.0.1:8080", Remote: selected.URL},
					{Local: "127.0.0.1:8081", Remote: other.URL},
				},
				Certs: []config.Cert{trustedCert(selected)},
			})

			res := call(t, connect(t), "check_remotes", tc.args(other.URL))

			if tc.wantErrorNaming != "" && (!res.IsError || !strings.Contains(resultText(res), tc.wantErrorNaming)) {
				t.Errorf("result = %s, want a tool error naming %q", marshalled(t, res), tc.wantErrorNaming)
			}
			if tc.wantErrorNaming == "" {
				var got checkOutput
				structured(t, res, &got)
				if len(got.Remotes) != 1 || got.Remotes[0].Local != "127.0.0.1:8080" || got.Remotes[0].Status != config.StatusUntrusted {
					t.Errorf("check_remotes = %+v, want only 127.0.0.1:8080, Untrusted", got.Remotes)
				}
			}
			if dialed := selectedDials.Load() > 0; dialed != tc.wantDialed {
				t.Errorf("selected remote dialled = %v, want %v", dialed, tc.wantDialed)
			}
			if n := otherDials.Load(); n != 0 {
				t.Errorf("other remote dialled %d times, want 0", n)
			}
		})
	}
}

// TestCheckRemotesWithholdsTheNameOfAnUnusableCA stores two certificates in
// one entry, which the trust store refuses with an error about that entry.
func TestCheckRemotesWithholdsTheNameOfAnUnusableCA(t *testing.T) {
	ts, _ := countingTLSServer(t, okHandler)
	ca := trustedCert(ts)
	ca.CommonName = "canamemarker"
	ca.Fingerprint = strings.Repeat("ab", 32)
	ca.PEM += ca.PEM
	writeConfig(t, config.Config{
		Remotes: []config.Remote{{Local: "127.0.0.1:8080", Remote: ts.URL}},
		Certs:   []config.Cert{ca},
	})

	res := call(t, connect(t), "check_remotes", nil)

	if whole := marshalled(t, res); strings.Contains(whole, ca.CommonName) {
		t.Errorf("result contains the stored CA's name: %s", whole)
	}
	var got checkOutput
	structured(t, res, &got)
	if len(got.Remotes) != 1 || got.Remotes[0].Status != config.StatusFailed {
		t.Fatalf("check_remotes = %+v, want one Failed remote", got.Remotes)
	}
	detail := got.Remotes[0].UntrustedDetail
	for _, want := range []string{config.ShortFingerprint(ca.Fingerprint), "holds 2 certificates"} {
		if !strings.Contains(detail, want) {
			t.Errorf("untrusted_detail = %s, want it to contain %q", detail, want)
		}
	}
}

// TestCheckRemotesWithholdsTheNameOfACandidateCA stores a CA that has the name
// of the remote's issuer and another key: crypto/x509 names it in its error.
func TestCheckRemotesWithholdsTheNameOfACandidateCA(t *testing.T) {
	for name, subject := range map[string]pkix.Name{
		"common name":  {CommonName: `ca"namemarker`},
		"organization": {Organization: []string{"canamemarker"}},
	} {
		t.Run(name, func(t *testing.T) {
			issuer, issuerKey := newCA(t, subject)
			leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber: big.NewInt(2),
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
				IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
			}, issuer, &leafKey.PublicKey, issuerKey)
			if err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewUnstartedServer(okHandler)
			ts.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf}, PrivateKey: leafKey}}}
			ts.StartTLS()
			t.Cleanup(ts.Close)
			stored, _ := newCA(t, subject)
			writeConfig(t, config.Config{
				Remotes: []config.Remote{{Local: "127.0.0.1:8080", Remote: ts.URL}},
				Certs: []config.Cert{{
					CommonName: subject.CommonName,
					PEM:        string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stored.Raw})),
				}},
			})

			res := call(t, connect(t), "check_remotes", nil)

			if whole := marshalled(t, res); strings.Contains(whole, "namemarker") {
				t.Errorf("result contains the stored CA's name: %s", whole)
			}
			var got checkOutput
			structured(t, res, &got)
			if len(got.Remotes) != 1 || got.Remotes[0].Status != config.StatusFailed {
				t.Fatalf("check_remotes = %+v, want one Failed remote", got.Remotes)
			}
			// Without the candidate clause, this test would not exercise the leak.
			if detail := got.Remotes[0].UntrustedDetail; !strings.Contains(detail, "candidate authority certificate (name withheld)") {
				t.Errorf("untrusted_detail = %s, want the candidate CA with its name withheld", detail)
			}
		})
	}
}

func newCA(t *testing.T, subject pkix.Name) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		// Equal key IDs, so that only the signature tells the two CAs apart.
		SubjectKeyId: []byte{1},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

func TestCheckedRemotesCarryTheVerdictWarning(t *testing.T) {
	const warning = "the guest kernel is unmeasured"
	checked := checkedRemotes(
		[]config.Remote{{Local: "127.0.0.1:8080"}},
		[]proxy.CheckResult{{Status: config.StatusVerified, Detail: "measurement a1", Warning: warning}},
	)
	if got := checked[0]; got.Status != config.StatusVerified || got.Warning != warning {
		t.Errorf("checked remote = %+v, want Verified with warning %q", got, warning)
	}
}

// TestUntrustedDetailIsBoundedASCII has the remote choose a long non-ASCII
// attest-lb version, which the check's detail quotes back.
func TestUntrustedDetailIsBoundedASCII(t *testing.T) {
	// Mixed widths put a 1,000-byte cut inside a multi-byte character.
	version := strings.Repeat("é€😀", 1000)
	ts, _ := countingTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/c8s/attest-lb" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"version": version})
	}))
	digest := sha512.Sum384([]byte("a1"))
	writeConfig(t, config.Config{Remotes: []config.Remote{{
		Local:        "127.0.0.1:8080",
		Remote:       ts.URL,
		Mode:         config.AttestEndpoint,
		Measurements: []string{hex.EncodeToString(digest[:])},
	}}})

	res := call(t, connect(t), "check_remotes", nil)

	if whole := marshalled(t, res); !isASCII(whole) {
		t.Errorf("result carries raw remote text outside untrusted_detail: %s", whole)
	}
	var got checkOutput
	structured(t, res, &got)
	detail := got.Remotes[0].UntrustedDetail
	if got.Remotes[0].Status != config.StatusFailed || !isASCII(detail) {
		t.Fatalf("status %s, detail %q: want Failed with an ASCII detail", got.Remotes[0].Status, detail)
	}
	if got.Remotes[0].Warning != "" {
		t.Errorf("warning = %q, want none: the remote's text belongs in untrusted_detail", got.Remotes[0].Warning)
	}
	text, err := strconv.Unquote(detail)
	if err != nil {
		t.Fatalf("untrusted_detail %q is not a quoted string: %v", detail, err)
	}
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) != maxDetailRunes || !strings.Contains(text, "é€😀") {
		t.Fatalf("untrusted_detail holds %d runes (valid UTF-8 %v), want exactly %d whole runes of the remote's text",
			utf8.RuneCountInString(text), utf8.ValidString(text), maxDetailRunes)
	}
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
