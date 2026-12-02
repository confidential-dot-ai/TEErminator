package verifier

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/confidential-dot-ai/TEErminator/internal/policylog"
)

// oidHeadStamp identifies the head stamp: the policy log head the Trust
// Authority held when it issued the leaf.
//
//	1.3.6.1.4.1.66378.1.12 - log head stamp extension
var oidHeadStamp = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 66378, 1, 12}

// headStampASN1 is the DER encoding:
//
//	HeadStamp ::= SEQUENCE {
//	    seq  INTEGER,
//	    hash OCTET STRING (32)  -- the entry hash at seq
//	}
type headStampASN1 struct {
	Seq  *big.Int
	Hash []byte
}

// headStampFromCert reads the head stamp of a chain-verified leaf. A missing,
// repeated, critical or malformed stamp fails with stamp_unknown.
func headStampFromCert(cert *x509.Certificate) (policylog.Ref, error) {
	var value []byte
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidHeadStamp) {
			continue
		}
		if value != nil {
			return policylog.Ref{}, stampUnknown(errors.New("the leaf carries the head stamp twice"))
		}
		if ext.Critical {
			return policylog.Ref{}, stampUnknown(errors.New("the leaf's head stamp is marked critical"))
		}
		value = ext.Value
	}
	if value == nil {
		return policylog.Ref{}, stampUnknown(errors.New("the leaf carries no head stamp"))
	}
	var stamp headStampASN1
	rest, err := asn1.Unmarshal(value, &stamp)
	switch {
	case err != nil:
		return policylog.Ref{}, stampUnknown(fmt.Errorf("the head stamp is malformed: %w", err))
	case len(rest) > 0:
		return policylog.Ref{}, stampUnknown(errors.New("the head stamp has trailing data"))
	case stamp.Seq.Sign() < 0 || !stamp.Seq.IsUint64():
		return policylog.Ref{}, stampUnknown(fmt.Errorf("the head stamp seq %s is out of range", stamp.Seq))
	case len(stamp.Hash) != sha256.Size:
		return policylog.Ref{}, stampUnknown(fmt.Errorf("the head stamp hash is %d bytes, want %d", len(stamp.Hash), sha256.Size))
	}
	return policylog.Ref{Seq: stamp.Seq.Uint64(), Hash: [sha256.Size]byte(stamp.Hash)}, nil
}

func stampUnknown(err error) error {
	return &policylog.Error{Code: policylog.CodeStampUnknown, Err: err}
}
