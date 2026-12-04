// Package policylog verifies the public policy log of a C8s Trust Authority
// replica set whose genesis names policy keys. A client pins the cluster name
// and the digest of the genesis policy key set, verifies the log from its
// genesis, and then checks a node's journal, a leaf's head stamp and its own
// floor against the verified log.
//
// The package reads only what a client needs: the envelope and linkage of
// every entry, the signature and manifest of every policy entry, and the
// payload members the manifest digests. Replicas check the rest. It is a port
// of the client side of the C8s pkg/cdschain package, held to it by the
// golden vectors in testdata, which are a verbatim copy of the C8s file.
package policylog

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const policyKeySetDomain = "c8s-policy-key-set-v1\x00"

// Pin is what a client trusts a cluster by: its name and the digest of the
// policy key set its genesis names.
type Pin struct {
	Cluster string
	Digest  [sha256.Size]byte
}

// ParsePin reads "<cluster>:<digest hex>".
func ParsePin(s string) (Pin, error) {
	cluster, digest, ok := strings.Cut(s, ":")
	if !ok {
		return Pin{}, fmt.Errorf("policy pin %q is not <cluster>:<digest>", s)
	}
	if err := checkCluster(cluster); err != nil {
		return Pin{}, err
	}
	d, err := parseHash(digest)
	if err != nil {
		return Pin{}, fmt.Errorf("policy pin digest: %w", err)
	}
	return Pin{Cluster: cluster, Digest: d}, nil
}

// NewPin pins cluster by the policy key set in keysPEM.
func NewPin(cluster string, keysPEM []byte) (Pin, error) {
	if err := checkCluster(cluster); err != nil {
		return Pin{}, err
	}
	keys, err := ParseKeys(keysPEM)
	if err != nil {
		return Pin{}, err
	}
	d, err := KeySetDigest(keys)
	return Pin{Cluster: cluster, Digest: d}, err
}

func (p Pin) String() string { return p.Cluster + ":" + hex.EncodeToString(p.Digest[:]) }

// KeySetDigest is the digest a pin and a manifest name a policy key set by:
// SHA-256 over the domain and the sorted, deduplicated SHA-256 of each key's
// SubjectPublicKeyInfo DER, so encoding, order and duplicates do not change it.
func KeySetDigest(keys []*ecdsa.PublicKey) ([sha256.Size]byte, error) {
	fingerprints := make([][]byte, 0, len(keys))
	for i, pub := range keys {
		if pub == nil {
			return [sha256.Size]byte{}, fmt.Errorf("key %d is nil", i)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("marshal key %d: %w", i, err)
		}
		fp := sha256.Sum256(der)
		fingerprints = append(fingerprints, fp[:])
	}
	slices.SortFunc(fingerprints, bytes.Compare)
	h := sha256.New()
	h.Write([]byte(policyKeySetDomain))
	for _, fp := range slices.CompactFunc(fingerprints, bytes.Equal) {
		h.Write(fp)
	}
	return [sha256.Size]byte(h.Sum(nil)), nil
}

// ParseKeys reads a policy key set: one or more PEM PUBLIC KEY blocks, each a
// P-256 ECDSA key, with only whitespace around them.
func ParseKeys(bundle []byte) ([]*ecdsa.PublicKey, error) {
	keys, err := parseBundle(bundle)
	if err != nil {
		return nil, fmt.Errorf("policy keys: %w", err)
	}
	for i, k := range keys {
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("policy key %d is on %s, not P-256", i, k.Curve.Params().Name)
		}
	}
	return keys, nil
}

// ParseCAKey reads the mesh CA key of a genesis: one PEM PUBLIC KEY block of
// an ECDSA key, with only whitespace around it.
func ParseCAKey(data []byte) (*ecdsa.PublicKey, error) {
	keys, err := parseBundle(data)
	if err != nil {
		return nil, fmt.Errorf("CA key: %w", err)
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("CA key: want one key, got %d", len(keys))
	}
	return keys[0], nil
}

func parseBundle(data []byte) ([]*ecdsa.PublicKey, error) {
	var keys []*ecdsa.PublicKey
	for rest := bytes.TrimSpace(data); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("data outside a PEM block")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 {
			return nil, errors.New("not a PEM PUBLIC KEY block")
		}
		// pem.Decode skips a malformed block and returns the next one.
		if bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("a malformed PEM block")
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("not an ECDSA key")
		}
		keys = append(keys, key)
		rest = bytes.TrimSpace(next)
	}
	if len(keys) == 0 {
		return nil, errors.New("no key")
	}
	return keys, nil
}

// checkCluster holds a cluster name to an RFC 1123 label, as a genesis does.
func checkCluster(name string) error {
	valid := len(name) > 0 && len(name) <= 63 && name[0] != '-' && name[len(name)-1] != '-'
	for _, c := range name {
		lower, digit := c >= 'a' && c <= 'z', c >= '0' && c <= '9'
		valid = valid && (lower || digit || c == '-')
	}
	if !valid {
		return fmt.Errorf("cluster %q is not an RFC 1123 label", name)
	}
	return nil
}

func parseHash(s string) ([sha256.Size]byte, error) {
	var h [sha256.Size]byte
	if len(s) != 2*len(h) || strings.ToLower(s) != s {
		return h, errors.New("a hash is 64 lowercase hex characters")
	}
	_, err := hex.Decode(h[:], []byte(s))
	return h, err
}
