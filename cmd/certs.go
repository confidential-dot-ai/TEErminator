package cmd

import (
	"encoding/pem"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/spf13/cobra"
)

// newCertsCmd builds the `certs` command group and its subcommands.
func newCertsCmd() *cobra.Command {
	certsCmd := &cobra.Command{
		Use:   "certs",
		Short: "Manage trusted CA certificates",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load()
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}

			if len(cfg.Certs) == 0 {
				fmt.Println("No certificates configured.")
				return nil
			}

			for _, c := range cfg.Certs {
				fmt.Printf("%s (%s):\n", c.CommonName, config.ShortFingerprint(c.Fingerprint))
				fmt.Printf("    Fingerprint (SHA-256): %s\n", c.Fingerprint)
				cert, err := c.Certificate()
				if err != nil {
					fmt.Printf("    (unusable entry: %v; run `certs rm` on it and `certs add` the file again)\n\n", err)
					continue
				}
				fmt.Printf("    Issued To:\n")
				fmt.Printf("        Common Name:   %s\n", cert.Subject.CommonName)
				if len(cert.Subject.Organization) > 0 {
					fmt.Printf("        Organization:  %s\n", strings.Join(cert.Subject.Organization, ", "))
				}
				if len(cert.Subject.Country) > 0 {
					fmt.Printf("        Country:       %s\n", strings.Join(cert.Subject.Country, ", "))
				}
				fmt.Printf("    Issued By:\n")
				fmt.Printf("        Common Name:   %s\n", cert.Issuer.CommonName)
				if len(cert.Issuer.Organization) > 0 {
					fmt.Printf("        Organization:  %s\n", strings.Join(cert.Issuer.Organization, ", "))
				}
				if len(cert.Issuer.Country) > 0 {
					fmt.Printf("        Country:       %s\n", strings.Join(cert.Issuer.Country, ", "))
				}
				fmt.Printf("    Validity Period:\n")
				fmt.Printf("        Issued On:  %s\n", cert.NotBefore.Format("2006-01-02T15:04:05Z"))
				fmt.Printf("        Expires On: %s\n", cert.NotAfter.Format("2006-01-02T15:04:05Z"))
				fmt.Printf("    PEM-Encoding:\n")
				for _, line := range strings.Split(strings.TrimRight(c.PEM, "\n"), "\n") {
					fmt.Printf("        %s\n", line)
				}
				fmt.Println()
			}
			return nil
		},
	}
	certsCmd.AddCommand(newCertsAddCmd())
	certsCmd.AddCommand(newCertsRmCmd())
	return certsCmd
}

func newCertsAddCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "add <CA-PEM-file>",
		Short: "Add the trusted CA certificates in a PEM file, one entry per certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pemFile := args[0]

			data, err := os.ReadFile(pemFile)
			if err != nil {
				return fmt.Errorf("reading PEM file: %w", err)
			}

			certs, err := config.ParseCertificates(data)
			if err != nil {
				return fmt.Errorf("%s: %w", pemFile, err)
			}
			for i, cert := range certs {
				if cert.Subject.CommonName == "" {
					return fmt.Errorf("%s: certificate %d has no common name", pemFile, i+1)
				}
			}

			cfg, err := config.Load()
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}

			// A bundle is stored as one entry per certificate, so each trusted
			// certificate is listed and removable on its own. A re-read bundle
			// overlaps the stored one; only its new certificates are added.
			var report []string
			added := 0
			for _, cert := range certs {
				pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
				fingerprint, err := config.CertFingerprint(pemData)
				if err != nil {
					return err
				}
				commonName := cert.Subject.CommonName
				if i := slices.IndexFunc(cfg.Certs, func(c config.Cert) bool { return c.Fingerprint == fingerprint }); i >= 0 {
					if stored, err := cfg.Certs[i].Certificate(); err != nil || !stored.Equal(cert) {
						return fmt.Errorf("stored entry %q (fingerprint %s) is unusable; run `certs rm` on it and add %s again",
							cfg.Certs[i].CommonName, config.ShortFingerprint(fingerprint), pemFile)
					}
					report = append(report, fmt.Sprintf("Skipped certificate %q (fingerprint %s): already stored",
						commonName, config.ShortFingerprint(fingerprint)))
					continue
				}
				c := config.Cert{Fingerprint: fingerprint, CommonName: commonName, PEM: string(pemData)}
				if err := cfg.AddCert(c); err != nil {
					return err
				}
				report = append(report, fmt.Sprintf("Added certificate %q (fingerprint %s)",
					commonName, config.ShortFingerprint(fingerprint)))
				added++
			}
			if added == 0 {
				return fmt.Errorf("every certificate in %s is already stored", pemFile)
			}
			if err := cfg.Save(); err != nil {
				return fmt.Errorf("saving config: %w", err)
			}

			for _, line := range report {
				fmt.Println(line)
			}
			return nil
		},
	}
}

func newCertsRmCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rm <fingerprint|common-name>",
		Short: "Remove a trusted CA certificate by fingerprint (full or prefix) or common name",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sel := args[0]

			cfg, err := config.Load()
			if err != nil {
				return fmt.Errorf("loading config: %w", err)
			}

			matches := cfg.FindCerts(sel)
			if len(matches) == 0 {
				return fmt.Errorf("no certificate matches %q (see `certs` for fingerprints)", sel)
			}
			if len(matches) > 1 {
				var lines strings.Builder
				for _, m := range matches {
					fmt.Fprintf(&lines, "\n  %s  %s", m.Fingerprint, m.CommonName)
				}
				return fmt.Errorf("%q matches %d certificates; pass a fingerprint:%s", sel, len(matches), lines.String())
			}

			cfg.RemoveCert(matches[0].Fingerprint)
			if err := cfg.Save(); err != nil {
				return fmt.Errorf("saving config: %w", err)
			}

			fmt.Printf("Removed certificate %q (fingerprint %s)\n",
				matches[0].CommonName, config.ShortFingerprint(matches[0].Fingerprint))
			return nil
		},
	}
}
