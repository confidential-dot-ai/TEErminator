package verifier

import (
	"crypto/x509"
	"fmt"
	"time"
)

// notBeforeSkew is the single documented clock-skew allowance: a
// certificate whose NotBefore is at most this far in the future is accepted, so
// a freshly rotated mesh CA/leaf remains usable by a client whose clock trails
// the cluster's. NotAfter has no allowance.
const notBeforeSkew = 5 * time.Minute

// verifyDirectChain requires cert to be DIRECTLY issued by ca and both to be
// within their validity windows (NotBefore softened by the one documented
// notBeforeSkew; NotAfter strict). This is deliberately chosen over
// x509.Verify with a pool of one: the protocol commits exactly one CA, so a
// chain through any uncommitted intermediate must fail — CheckSignatureFrom
// makes that structural while still enforcing the CA's BasicConstraints and
// KeyUsageCertSign — and Verify cannot express the single NotBefore skew
// without also shifting its NotAfter check. Name and EKU checks are irrelevant
// here: identity is bound by the transcript's hash commitments, not by names.
func verifyDirectChain(cert, ca *x509.Certificate, now time.Time) error {
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("does not chain to the committed mesh CA: %w", err)
	}
	if err := checkValidity(cert, now); err != nil {
		return err
	}
	if err := checkValidity(ca, now); err != nil {
		return fmt.Errorf("committed mesh CA: %w", err)
	}
	return nil
}

// verifyWebPKIChain verifies an ACME serving certificate after hardware
// evidence identifies the front-door mode. No application data is sent before
// this check. A nil roots pool selects the operating system trust store. It
// returns the roots the verified chains end in.
func verifyWebPKIChain(leaf *x509.Certificate, peers []*x509.Certificate, serverName string, roots *x509.CertPool, now time.Time) (anchors []*x509.Certificate, err error) {
	intermediates := x509.NewCertPool()
	for _, cert := range peers {
		intermediates.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return nil, fmt.Errorf(
			"WebPKI verification for %q failed: %w (hint: in acme mode, set --server-name to the public hostname on the certificate; for a staging or private ACME directory, add its root certificate with `certs add`)",
			serverName, err)
	}
	for _, chain := range chains {
		anchors = append(anchors, chain[len(chain)-1])
	}
	return anchors, nil
}

// checkValidity enforces the certificate validity window with the documented
// NotBefore skew allowance.
func checkValidity(cert *x509.Certificate, now time.Time) error {
	if now.Add(notBeforeSkew).Before(cert.NotBefore) {
		return fmt.Errorf("certificate is not yet valid (NotBefore %s, allowance %s)", cert.NotBefore.Format(time.RFC3339), notBeforeSkew)
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("certificate expired at %s", cert.NotAfter.Format(time.RFC3339))
	}
	return nil
}
