package verifier

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
)

// oidSandboxID is the pod sandbox ID extension the Trust Authority stamps on a
// leaf whose requester presented a sandbox token.
var oidSandboxID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 66378, 1, 4}

// sandboxIDFromCert returns the certificate's sandbox ID, or "" when it
// carries none. It accepts any ASN.1 string type, where C8s's
// armtls.SandboxIDFromCert accepts only a canonical UTF8String. x509 already
// refuses a certificate carrying it twice.
func sandboxIDFromCert(cert *x509.Certificate) (string, error) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSandboxID) {
			continue
		}
		var id string
		rest, err := asn1.UnmarshalWithParams(ext.Value, &id, "ia5")
		if err != nil {
			return "", fmt.Errorf("unmarshal sandbox ID extension: %w", err)
		}
		if len(rest) > 0 {
			return "", fmt.Errorf("%d trailing bytes after sandbox ID extension", len(rest))
		}
		if !sandboxIDPattern.MatchString(id) {
			return "", fmt.Errorf("sandbox ID %q does not match %s", id, sandboxIDPattern)
		}
		return id, nil
	}
	return "", nil
}
