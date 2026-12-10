package verifier

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/workloadname"
)

// matchedWorkloadASN1 builds stamps the C8s encoder refuses.
type matchedWorkloadASN1 struct {
	FormatVersion    int
	Name             string `asn1:"ia5"`
	AllowlistVersion string `asn1:"ia5"`
	AllowlistDigest  []byte
}

// goldenMatchedWorkloadDER is the one canonical encoding of
// {v1, "api", "7", 0x11*32} — shared with C8s (pkg/armtls) and c8s-verify-js
// so the parsers cannot drift.
const goldenMatchedWorkloadDER = "302d0201011603617069160137" +
	"04201111111111111111111111111111111111111111111111111111111111111111"

func goldenDigest() []byte {
	return bytes.Repeat([]byte{0x11}, sha256.Size)
}

func TestMatchedWorkloadGoldenVector(t *testing.T) {
	der, err := hex.DecodeString(goldenMatchedWorkloadDER)
	if err != nil {
		t.Fatal(err)
	}
	m, err := armtls.UnmarshalMatchedWorkload(der)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "api" || m.AllowlistVersion != "7" || !bytes.Equal(m.AllowlistDigest, goldenDigest()) {
		t.Fatalf("golden vector parsed to %+v", m)
	}

	// The C8s encoder must reproduce the golden bytes exactly (re-marshal
	// equality is also what enforces minimal DER on parse).
	reencoded, err := armtls.MarshalMatchedWorkloadExtension(&armtls.MatchedWorkload{Name: "api", AllowlistVersion: "7", AllowlistDigest: goldenDigest()})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(reencoded.Value); got != goldenMatchedWorkloadDER {
		t.Fatalf("re-encoded DER = %s, want %s", got, goldenMatchedWorkloadDER)
	}
}

func TestMatchedWorkloadRejectedBoundaries(t *testing.T) {
	golden, err := hex.DecodeString(goldenMatchedWorkloadDER)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(v matchedWorkloadASN1) []byte {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	// Non-minimal outer length (long form where short form is canonical).
	nonMinimal := append([]byte{0x30, 0x81, golden[1]}, golden[2:]...)

	for name, der := range map[string][]byte{
		"empty":                {},
		"truncated":            golden[:len(golden)-1],
		"trailing byte":        append(append([]byte(nil), golden...), 0x00),
		"unknown version 2":    marshal(matchedWorkloadASN1{2, "api", "7", goldenDigest()}),
		"version zero":         marshal(matchedWorkloadASN1{0, "api", "7", goldenDigest()}),
		"64-byte name":         marshal(matchedWorkloadASN1{1, strings.Repeat("a", 64), "7", goldenDigest()}),
		"empty name":           marshal(matchedWorkloadASN1{1, "", "7", goldenDigest()}),
		"name bad grammar":     marshal(matchedWorkloadASN1{1, ".api", "7", goldenDigest()}),
		"leading-zero version": marshal(matchedWorkloadASN1{1, "api", "07", goldenDigest()}),
		"zero version":         marshal(matchedWorkloadASN1{1, "api", "0", goldenDigest()}),
		"empty version":        marshal(matchedWorkloadASN1{1, "api", "", goldenDigest()}),
		"21-digit version":     marshal(matchedWorkloadASN1{1, "api", strings.Repeat("1", 21), goldenDigest()}),
		"name with newline":    marshal(matchedWorkloadASN1{1, "api\n", "7", goldenDigest()}),
		"name with NUL byte":   marshal(matchedWorkloadASN1{1, "api\x00", "7", goldenDigest()}),
		"31-byte digest":       marshal(matchedWorkloadASN1{1, "api", "7", goldenDigest()[:31]}),
		"33-byte digest":       marshal(matchedWorkloadASN1{1, "api", "7", append(goldenDigest(), 0x11)}),
		"non-minimal length":   nonMinimal,
		"not a sequence":       {0x02, 0x01, 0x01},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := armtls.UnmarshalMatchedWorkload(der); err == nil {
				t.Fatal("unmarshal accepted a rejected boundary")
			}
		})
	}

	// The 63-byte name boundary itself is legal.
	longest := marshal(matchedWorkloadASN1{1, strings.Repeat("a", 63), "7", goldenDigest()})
	if _, err := armtls.UnmarshalMatchedWorkload(longest); err != nil {
		t.Fatalf("63-byte name rejected: %v", err)
	}

	// So is the 20-digit version boundary.
	longestVersion := marshal(matchedWorkloadASN1{1, "api", strings.Repeat("1", 20), goldenDigest()})
	if _, err := armtls.UnmarshalMatchedWorkload(longestVersion); err != nil {
		t.Fatalf("20-digit version rejected: %v", err)
	}
}

func TestMatchedWorkloadRejectsNonCanonical(t *testing.T) {
	marshal := func(v any) []byte {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for name, der := range map[string][]byte{
		"UTF8String name": marshal(struct {
			FormatVersion    int
			Name             string `asn1:"utf8"`
			AllowlistVersion string `asn1:"ia5"`
			AllowlistDigest  []byte
		}{1, "api", "7", goldenDigest()}),
		"PrintableString version": marshal(struct {
			FormatVersion    int
			Name             string `asn1:"ia5"`
			AllowlistVersion string `asn1:"printable"`
			AllowlistDigest  []byte
		}{1, "api", "7", goldenDigest()}),
		"extra field": marshal(struct {
			FormatVersion    int
			Name             string `asn1:"ia5"`
			AllowlistVersion string `asn1:"ia5"`
			AllowlistDigest  []byte
			Extra            int
		}{1, "api", "7", goldenDigest(), 1}),
	} {
		t.Run(name, func(t *testing.T) {
			if m, err := armtls.UnmarshalMatchedWorkload(der); err == nil {
				t.Fatalf("unmarshal accepted %x as %+v", der, m)
			}
		})
	}
}

func TestMatchedWorkloadFromCert(t *testing.T) {
	golden, err := hex.DecodeString(goldenMatchedWorkloadDER)
	if err != nil {
		t.Fatal(err)
	}
	ext := pkix.Extension{Id: armtls.OIDMatchedWorkload, Value: golden}

	t.Run("absent is nil, no error", func(t *testing.T) {
		m, err := armtls.MatchedWorkloadFromCert(&x509.Certificate{})
		if err != nil || m != nil {
			t.Fatalf("m = %v, err = %v", m, err)
		}
	})
	t.Run("present parses", func(t *testing.T) {
		m, err := armtls.MatchedWorkloadFromCert(&x509.Certificate{Extensions: []pkix.Extension{ext}})
		if err != nil {
			t.Fatal(err)
		}
		if m == nil || m.Name != "api" {
			t.Fatalf("m = %+v", m)
		}
	})
	t.Run("duplicate fails closed", func(t *testing.T) {
		dup := &x509.Certificate{Extensions: []pkix.Extension{ext, ext}}
		if _, err := armtls.MatchedWorkloadFromCert(dup); err == nil {
			t.Fatal("duplicate extension accepted")
		}
	})
	t.Run("malformed fails closed", func(t *testing.T) {
		bad := pkix.Extension{Id: armtls.OIDMatchedWorkload, Value: golden[:len(golden)-1]}
		if _, err := armtls.MatchedWorkloadFromCert(&x509.Certificate{Extensions: []pkix.Extension{bad}}); err == nil {
			t.Fatal("malformed extension accepted")
		}
	})
}

func TestValidWorkloadName(t *testing.T) {
	for name, want := range map[string]bool{
		"api":                   true,
		"a":                     true,
		strings.Repeat("a", 63): true,
		"my.workload_v1-x":      true,
		"":                      false,
		strings.Repeat("a", 64): false,
		".api":                  false,
		"-api":                  false,
		"a b":                   false,
		"a/b":                   false,
		"_x":                    false,
		"api\n":                 false,
		"\napi":                 false,
		"a\xffb":                false,
		"\xff":                  false,
		"café":                  false,
		"a.":                    true,
	} {
		if got := workloadname.Valid(name); got != want {
			t.Errorf("workloadname.Valid(%q) = %v, want %v", name, got, want)
		}
	}
}
