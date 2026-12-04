package policylog

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func publicPEM(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestParseKeys(t *testing.T) {
	a, b := publicPEM(t, elliptic.P256()), publicPEM(t, elliptic.P256())
	for _, tc := range []struct {
		name   string
		bundle string
		keys   int
	}{
		{
			name:   "one key",
			bundle: a,
			keys:   1,
		},
		{
			name:   "two keys with whitespace",
			bundle: "\n" + a + "\n\n" + b + "  \n",
			keys:   2,
		},
		{
			name:   "P-384 key",
			bundle: a + publicPEM(t, elliptic.P384()),
		},
		{
			name: "empty",
		},
		{
			name:   "text before a block",
			bundle: "keys:\n" + a,
		},
		{
			name:   "text after a block",
			bundle: a + "end",
		},
		{
			name:   "other block type",
			bundle: strings.ReplaceAll(a, "PUBLIC KEY", "EC PUBLIC KEY"),
		},
		{
			name:   "block headers",
			bundle: strings.Replace(a, "-----\n", "-----\nProc-Type: 4,ENCRYPTED\n\n", 1),
		},
		{
			name:   "malformed BEGIN line before a block",
			bundle: "-----BEGIN junk\n" + a,
		},
		{
			name:   "block of bad base64 before a block",
			bundle: "-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n" + a,
		},
		{
			name:   "block without END before a block",
			bundle: "-----BEGIN PUBLIC KEY-----\nAAAA\n" + a,
		},
		{
			name:   "END of another type before a block",
			bundle: strings.Replace(a, "-----END PUBLIC KEY-----", "-----END OTHER KEY-----", 1) + b,
		},
		{
			name:   "text after the END dashes before a block",
			bundle: strings.Replace(a, "-----END PUBLIC KEY-----", "-----END PUBLIC KEY-----junk", 1) + b,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, err := ParseKeys([]byte(tc.bundle))
			if len(keys) != tc.keys || (tc.keys == 0) != (err != nil) {
				t.Errorf("ParseKeys(%q) = %d keys, %v; want %d keys", tc.bundle, len(keys), err, tc.keys)
			}
		})
	}
}

func TestParsePin(t *testing.T) {
	bundle := publicPEM(t, elliptic.P256())
	pin, err := NewPin("lane", []byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParsePin(pin.String()); err != nil || got != pin {
		t.Errorf("ParsePin(%q) = %v, %v; want %v", pin, got, err, pin)
	}
	digest := pin.String()[len("lane:"):]
	for _, s := range []string{
		"lane",
		"lane:" + strings.ToUpper(digest),
		"lane:" + digest[2:],
		"Lane:" + digest,
		"-lane:" + digest,
		":" + digest,
	} {
		if _, err := ParsePin(s); err == nil {
			t.Errorf("ParsePin(%q) succeeded", s)
		}
	}
	if _, err := NewPin("lane", []byte(publicPEM(t, elliptic.P384()))); err == nil {
		t.Error("NewPin pinned a P-384 key")
	}
	if _, err := NewPin("la_ne", []byte(bundle)); err == nil {
		t.Error("NewPin pinned a cluster name that is no RFC 1123 label")
	}
}

func TestKeySetDigestIgnoresOrderAndDuplicates(t *testing.T) {
	keys, err := ParseKeys([]byte(publicPEM(t, elliptic.P256()) + publicPEM(t, elliptic.P256())))
	if err != nil {
		t.Fatal(err)
	}
	want, err := KeySetDigest(keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		keys []*ecdsa.PublicKey
	}{
		{name: "reversed", keys: []*ecdsa.PublicKey{keys[1], keys[0]}},
		{name: "duplicated", keys: []*ecdsa.PublicKey{keys[0], keys[1], keys[0]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := KeySetDigest(tc.keys); err != nil || got != want {
				t.Errorf("KeySetDigest(%s) = %x, %v; want %x", tc.name, got, err, want)
			}
		})
	}
	if got, _ := KeySetDigest(keys[:1]); got == want {
		t.Errorf("KeySetDigest(one key) = KeySetDigest(two keys)")
	}
}

func TestParseRef(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	want := Ref{Seq: 8, Hash: [32]byte(bytes.Repeat([]byte{0xab}, 32))}
	if got, err := ParseRef("8:" + hash); err != nil || got != want {
		t.Errorf("ParseRef(8:%s) = %v, %v; want %v", hash, got, err, want)
	}
	if got := want.String(); got != "8:"+hash {
		t.Errorf("Ref.String() = %q, want 8:%s", got, hash)
	}
	for _, s := range []string{"8", "08:" + hash, "+8:" + hash, "-1:" + hash, "8:" + strings.ToUpper(hash), "8:" + hash[2:], ":" + hash} {
		if _, err := ParseRef(s); err == nil {
			t.Errorf("ParseRef(%q) succeeded", s)
		}
	}
}

func TestParseCAKey(t *testing.T) {
	ca := publicPEM(t, elliptic.P384())
	if _, err := ParseCAKey([]byte(ca)); err != nil {
		t.Fatalf("ParseCAKey(%q) = %v", ca, err)
	}
	for _, data := range []string{
		"mesh CA\n" + ca,
		ca + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"-----BEGIN junk\n" + ca,
		ca + ca,
	} {
		if _, err := ParseCAKey([]byte(data)); err == nil {
			t.Errorf("ParseCAKey(%q) succeeded", data)
		}
	}
}
