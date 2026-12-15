package config

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type AuthType string

const (
	AuthNone  AuthType = "None"
	AuthToken AuthType = "Token"
	AuthMTLS  AuthType = "mTLS"
)

type TrustStatus string

const (
	StatusUnknown  TrustStatus = "Unknown"
	StatusVerified TrustStatus = "Verified"
	// StatusPartial is a passing attestation that leaves some claim unproven,
	// such as a measured policy history nothing judged. The proxy refuses to
	// forward unless the remote sets AllowPartial.
	StatusPartial   TrustStatus = "Partial"
	StatusUntrusted TrustStatus = "Untrusted"
	StatusFailed    TrustStatus = "Failed"
)

// AttestMode selects how a remote's TEE attestation is verified.
type AttestMode string

const (
	// AttestNone disables attestation verification (current default behaviour).
	AttestNone AttestMode = ""
	// AttestEndpoint fetches a fresh attest-lb attestation per TLS handshake
	// and pins the session to the exact attested serving leaf. The value was
	// renamed from the legacy "attest" (the retired pq=false query selector);
	// legacy configs are normalized at load time.
	AttestEndpoint AttestMode = "attest-lb"
	// legacyAttestEndpoint is the pre-attest-lb spelling, still accepted on
	// input and normalized to AttestEndpoint.
	legacyAttestEndpoint AttestMode = "attest"
	// AttestTACert fetches and pins the Trust Authority certificate before
	// trusting the connection.
	AttestTACert AttestMode = "ta-cert"
	// AttestCDSCert is the pre-rename spelling of AttestTACert. It stays
	// accepted and is stored as given, so older binaries still read it.
	AttestCDSCert AttestMode = "cds-cert"
)

// CertPin records a certificate pinned by a cds-cert bootstrap so later sessions
// trust the same cert without re-fetching.
type CertPin struct {
	SHA256   string `json:"sha256"`
	NotAfter string `json:"not_after,omitempty"`
	PEM      string `json:"pem,omitempty"`
}

// TCBFloor is a component-wise minimum AMD SEV-SNP TCB (`remote add --min-tcb`).
// Each component of the verified reported TCB must be at least its floor value.
type TCBFloor struct {
	Bootloader uint8 `json:"bootloader"`
	TEE        uint8 `json:"tee"`
	SNP        uint8 `json:"snp"`
	Microcode  uint8 `json:"microcode"`
}

type Remote struct {
	Local        string      `json:"local"`
	Remote       string      `json:"remote"`
	Auth         AuthType    `json:"auth"`
	Status       TrustStatus `json:"status"`
	Token        string      `json:"token,omitempty"`
	Mode         AttestMode  `json:"mode,omitempty"`
	DiscoveryURL string      `json:"discovery_url,omitempty"`
	// LocalKey is the key a local client presents to have Token sent for it.
	// A remote that stores a Token has one; see NewLocalKey.
	LocalKey string `json:"local_key,omitempty"`
	// ServerName overrides the TLS SNI / certificate name the upstream is
	// validated against, for when the --remote host has no matching SAN — e.g.
	// a LoadBalancer reached by raw IP whose cert only carries an internal DNS
	// SAN (`c8s-tls-lb.c8s-system.svc`). The connection still dials the URL host;
	// only the certificate identity is checked against this name (like
	// `curl --resolve <name>:<port>:<ip>`). Pair with a `certs add <ca.pem>`
	// trust anchor so the chain also verifies.
	ServerName   string   `json:"server_name,omitempty"`
	Measurements []string `json:"measurements,omitempty"` // accepted hex launch digests
	// WorkloadName pins the matched-workload stamp (OID …66378.1.5) the
	// committed mesh leaf must carry in attest-lb mode.
	WorkloadName string `json:"workload_name,omitempty"`
	// AllowlistPath points at a pinned canonical-allowlist JSON file. It is
	// hashed exactly as read (SHA-256 over the raw file bytes, never
	// reserialized) against the stamp's digest, and the stamped name must be a
	// key of its workloads map.
	AllowlistPath string `json:"allowlist_path,omitempty"`
	// ImageManifestPath points at a TDX image-pin manifest (JSON object with
	// mrtd, rtmr1, rtmr2, each 96 lowercase hex chars). All three registers are
	// compared byte-exactly against the verified claims — the launch digest
	// against MRTD included — so the manifest replaces Measurements rather than
	// adding to it; setting both is a configuration error. TDX evidence only —
	// with SNP evidence this pin is a policy error, never silently ignored.
	ImageManifestPath string `json:"image_manifest_path,omitempty"`
	// ExpectedRTMR3 pins TDX RTMR[3] as 96 lowercase hex chars: the bare
	// operator-key seed, which a node that measures its allowlist policies
	// extends once per policy (replayed from the bundle's list). A deployment
	// property, not a cluster identity: the host chooses which guest extends
	// the register, so this pin requires ImageManifestPath alongside it and is
	// a configuration error without one. TDX evidence only.
	ExpectedRTMR3 string `json:"expected_rtmr3,omitempty"`
	// MinTCB is the SNP TCB floor enforced on verified evidence. SNP evidence
	// only — with TDX evidence this pin is a policy error.
	MinTCB *TCBFloor `json:"min_tcb,omitempty"`
	// TDXTCBStatus lists the Intel TCB statuses accepted for TDX evidence
	// (e.g. UpToDate, SWHardeningNeeded). When set, each verification fetches
	// Intel PCS collateral and checks the PCK CRLs; when empty, TDX evidence is
	// verified offline. TDX evidence only — with SNP evidence this pin is a
	// policy error.
	TDXTCBStatus []string `json:"tdx_tcb_status,omitempty"`
	// RouteDigests pins the route manifest the router must attest, as 64
	// lowercase hex chars each; any one matching passes, so listing the old
	// and the new digest rides out a route change. Empty accepts any digest.
	RouteDigests []string `json:"route_digests,omitempty"`
	// RouteOperatorKeys holds PEM ECDSA public keys. When set, the client
	// fetches the router's published signed route manifest, verifies it under
	// one of these keys and requires its digest to equal the attested one.
	// Each entry is a bundle of one or more PUBLIC KEY blocks; `remote add`
	// writes one key per entry, and a key listed twice is harmless. Mutually
	// exclusive with RouteDigests.
	RouteOperatorKeys []string `json:"route_operator_keys,omitempty"`
	// RouteFloor is the "<revision>:<64 hex digest>" of the last signed route
	// manifest accepted, the starting floor of each tunnel: a published
	// manifest with a lower revision, or that revision with another digest,
	// fails. Requires RouteOperatorKeys.
	RouteFloor string `json:"route_floor,omitempty"`
	// OperatorPubkeyPath points at the operator public-key PEM the guest
	// initrd hashed. RTMR[3] is pinned to its seed, SHA-384(0x00*48 ||
	// SHA-384(file bytes)). Exclusive with ExpectedRTMR3; requires
	// ImageManifestPath. TDX evidence only.
	OperatorPubkeyPath string `json:"operator_pubkey_path,omitempty"`
	// RTMRs pins TDX runtime registers by hand as "<index>=<96 hex>", index
	// 1, 2 or 3. RTMR[1] and RTMR[2] are the image, so they exclude
	// ImageManifestPath; RTMR[3] is a third spelling of the seed and, like
	// ExpectedRTMR3, requires it. TDX evidence only.
	RTMRs []string `json:"rtmrs,omitempty"`
	// InitDataDigest pins the init-data binding the evidence commits (SNP
	// HOST_DATA, TDX MR_CONFIG_ID, PCR[8] on Azure), as 64 hex chars: the
	// SHA-256 of the init-data document.
	InitDataDigest string `json:"init_data_digest,omitempty"`
	// SandboxID pins the CRI pod sandbox ID CDS stamped on the committed mesh
	// leaf (OID 1.3.6.1.4.1.66378.1.4). CA-vouched, like WorkloadName.
	SandboxID string `json:"sandbox_id,omitempty"`
	// ComponentSets pins the component set the Trust Authority stamped on the
	// committed mesh leaf (OID 1.3.6.1.4.1.66378.1.11), each as
	// "<version>[@sha256:<64 hex>]"; any one matching passes. CA-vouched,
	// like WorkloadName.
	ComponentSets []string `json:"component_set,omitempty"`
	// PinnedPolicies is the set of allowlist policies the node may have
	// enforced: each entry is a "sha256:<64 hex>" digest or the path of an
	// allowlist document, hashed exactly as read. Every policy in the node's
	// replayed history, and the one the mesh leaf was issued under, must be
	// in the set. Exclusive with TrustOperator; requires an RTMR[3] seed.
	// An entry "seed:<release-statement.json>:<platform>" pins a C8s
	// release's allowlist seed; it requires SigstoreTrustedRoot.
	PinnedPolicies []string `json:"pinned_policies,omitempty"`
	// SigstoreTrustedRoot is the path of the Sigstore trusted_root.json the
	// release statements of seed: pinned policies verify under, offline.
	SigstoreTrustedRoot string `json:"sigstore_trusted_root,omitempty"`
	// TrustOperator accepts every policy in the node's replayed history, and
	// the one the mesh leaf was issued under, whose document CDS stores with
	// a write token signed under TrustOperatorKeys. Exclusive with
	// PinnedPolicies; requires an RTMR[3] seed and TrustOperatorKeys.
	TrustOperator bool `json:"trust_operator,omitempty"`
	// TrustOperatorKeys holds the PEM ECDSA public keys TrustOperator accepts
	// signatures from, one PUBLIC KEY block per entry.
	TrustOperatorKeys []string `json:"trust_operator_keys,omitempty"`
	// TAImages points at a measurements config of the Trust Authority images
	// the client accepts. The mesh CA, node images, allowlist, route digest
	// and accepted policy history are then derived on every attestation from
	// the chain and Trust Authority evidence the router publishes, so the
	// pins they replace are refused beside it. attest-lb only.
	TAImages string `json:"ta_images,omitempty"`
	// OperatorKeys holds the PEM ECDSA public keys of the operator whose
	// cluster a ta_images remote accepts, one PUBLIC KEY block per entry: the
	// chain's genesis must be signed by one of them. Required by TAImages.
	OperatorKeys []string `json:"operator_keys,omitempty"`
	// AllowPartial forwards over a Partial verdict, which is refused by
	// default.
	AllowPartial bool `json:"allow_partial,omitempty"`
	// AllowedHosts are the DNS names a request may be addressed to besides an IP address and localhost.
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
	// AllowedOrigins are the origins whose pages may call the proxy from a browser.
	AllowedOrigins []string `json:"allowed_origins,omitempty"`
	// StaticAllowlist and InitData belong to the removed sealed-mesh-CA
	// policy. They are still read so a config that sets them fails closed
	// instead of silently dropping the pin.
	StaticAllowlist bool     `json:"static_allowlist,omitempty"`
	InitData        string   `json:"init_data,omitempty"`
	Pin             *CertPin `json:"pin,omitempty"`
}

// NewLocalKey returns 32 random bytes, hex-encoded, for Remote.LocalKey.
func NewLocalKey() string {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails: it crashes the program instead
	return hex.EncodeToString(key)
}

// AddMissingLocalKeys gives a new local key to each remote that stores a
// token without one, as a config written before local keys does, and returns
// the local addresses of those remotes.
func (c *Config) AddMissingLocalKeys() []string {
	var added []string
	for i := range c.Remotes {
		if c.Remotes[i].Token != "" && c.Remotes[i].LocalKey == "" {
			c.Remotes[i].LocalKey = NewLocalKey()
			added = append(added, c.Remotes[i].Local)
		}
	}
	return added
}

// ParseAttestMode parses an attestation-mode string, normalizing the legacy
// "attest" spelling to AttestEndpoint ("attest-lb"). normalized reports that
// the legacy spelling was used; ok reports whether s is recognised at all.
func ParseAttestMode(s string) (mode AttestMode, normalized, ok bool) {
	switch AttestMode(s) {
	case legacyAttestEndpoint:
		return AttestEndpoint, true, true
	case AttestNone, AttestEndpoint, AttestTACert, AttestCDSCert:
		return AttestMode(s), false, true
	default:
		return "", false, false
	}
}

// Cert is a stored trust anchor, keyed by Fingerprint rather than CommonName:
// every c8s cluster's mesh CA carries the same subject (CN=c8s Mesh CA), so
// the store must hold any number of certificates sharing a common name.
type Cert struct {
	// Fingerprint is the lowercase hex SHA-256 of the certificate DER.
	// Configs written before fingerprint keying lack it; Load fills it in
	// from the PEM.
	Fingerprint string `json:"fingerprint,omitempty"`
	CommonName  string `json:"common_name"`
	PEM         string `json:"pem"`
}

// CertFingerprint returns the lowercase hex SHA-256 of the DER of the first
// certificate in pemData.
func CertFingerprint(pemData []byte) (string, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return "", errors.New("no PEM block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parsing certificate: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// ParseCertificates parses every PEM block in data as a certificate. Text
// outside blocks is ignored, as pem.Decode does. A malformed block, a block
// with headers or a block that is not a CERTIFICATE is an error rather than
// skipped, so the result holds every certificate a TLS trust pool would take
// from data. No certificate at all is an error.
func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	begin, end := []byte("-----BEGIN "), []byte("-----END ")
	var certs []*x509.Certificate
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if bytes.Contains(rest, begin) || bytes.Contains(rest, end) {
				return nil, errors.New("malformed PEM block")
			}
			break
		}
		// pem.Decode skips a malformed block and returns a later one.
		consumed := rest[:len(rest)-len(next)]
		if bytes.Count(consumed, begin) != 1 || bytes.Count(consumed, end) != 1 {
			return nil, errors.New("malformed PEM block")
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM block %q is not a CERTIFICATE", block.Type)
		}
		if len(block.Headers) > 0 {
			return nil, errors.New("CERTIFICATE block has PEM headers")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificate found")
	}
	return certs, nil
}

// Certificate parses the entry's PEM, which must hold exactly one
// certificate: the one `certs add` displayed and fingerprinted.
func (c Cert) Certificate() (*x509.Certificate, error) {
	certs, err := ParseCertificates([]byte(c.PEM))
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("holds %d certificates", len(certs))
	}
	return certs[0], nil
}

// ShortFingerprint abbreviates a fingerprint for display.
func ShortFingerprint(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}

type Config struct {
	Remotes []Remote `json:"remotes"`
	Certs   []Cert   `json:"certs,omitempty"`
}

// Path returns the location of the config file.
func Path() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "teerminator", "config.json"), nil
}

func Load() (*Config, error) {
	path, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, err
	}
	// Unknown keys are refused: a misspelled pin would otherwise load as unset.
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("parsing %s: trailing data after the config object", path)
	}
	// Normalize the legacy "attest" mode spelling to "attest-lb" so configs
	// written before the endpoint split keep working.
	for i := range cfg.Remotes {
		if cfg.Remotes[i].Mode == legacyAttestEndpoint {
			cfg.Remotes[i].Mode = AttestEndpoint
		}
		if err := cfg.Remotes[i].validateComponentSets(); err != nil {
			return nil, fmt.Errorf("%s: remote %s: %w", path, cfg.Remotes[i].Local, err)
		}
	}
	// Configs written before fingerprint keying store certs without one;
	// compute it from the PEM so lookup and dedup work. An unparseable PEM
	// keeps an empty fingerprint (and is flagged by `certs`) rather than
	// making the whole config unloadable.
	for i := range cfg.Certs {
		if cfg.Certs[i].Fingerprint != "" {
			continue
		}
		if fp, err := CertFingerprint([]byte(cfg.Certs[i].PEM)); err == nil {
			cfg.Certs[i].Fingerprint = fp
		}
	}
	return &cfg, nil
}

func (c *Config) Save() error {
	path, err := Path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func (c *Config) FindByLocal(local string) *Remote {
	for i := range c.Remotes {
		if c.Remotes[i].Local == local {
			return &c.Remotes[i]
		}
	}
	return nil
}

// FindByKey resolves a remote by either its 1-based index (as printed by
// `remote ls`) or its local address.
func (c *Config) FindByKey(key string) *Remote {
	if n, err := strconv.Atoi(key); err == nil {
		if n >= 1 && n <= len(c.Remotes) {
			return &c.Remotes[n-1]
		}
		return nil
	}
	return c.FindByLocal(key)
}

func (c *Config) AddRemote(r Remote) error {
	if c.FindByLocal(r.Local) != nil {
		return errors.New("a remote with that local address already exists")
	}
	c.Remotes = append(c.Remotes, r)
	return nil
}

func (c *Config) FindRemoteByName(name string) *Remote {
	for i := range c.Remotes {
		if c.Remotes[i].Local == name {
			return &c.Remotes[i]
		}
	}
	return nil
}

func (c *Config) RemoveRemote(local string) bool {
	for i, r := range c.Remotes {
		if r.Local == local {
			c.Remotes = append(c.Remotes[:i], c.Remotes[i+1:]...)
			return true
		}
	}
	return false
}

// AddCert stores a trust anchor. Certificates are keyed by fingerprint, so
// any number of them may share a common name; only an exact duplicate of an
// already-stored certificate is rejected. A missing fingerprint is computed
// from the PEM.
func (c *Config) AddCert(cert Cert) error {
	if cert.Fingerprint == "" {
		fp, err := CertFingerprint([]byte(cert.PEM))
		if err != nil {
			return err
		}
		cert.Fingerprint = fp
	}
	for _, existing := range c.Certs {
		if existing.Fingerprint == cert.Fingerprint {
			return fmt.Errorf("certificate %q is already stored (fingerprint %s)",
				cert.CommonName, ShortFingerprint(cert.Fingerprint))
		}
	}
	c.Certs = append(c.Certs, cert)
	return nil
}

// FindCerts returns the stored certificates selected by sel. A sel that is a
// case-insensitive prefix of at least one fingerprint selects those
// certificates; otherwise sel selects the certificates whose common name
// equals it exactly.
func (c *Config) FindCerts(sel string) []Cert {
	var byFingerprint, byName []Cert
	lower := strings.ToLower(sel)
	for _, cert := range c.Certs {
		if cert.Fingerprint != "" && strings.HasPrefix(cert.Fingerprint, lower) {
			byFingerprint = append(byFingerprint, cert)
		}
		if cert.CommonName == sel {
			byName = append(byName, cert)
		}
	}
	if len(byFingerprint) > 0 {
		return byFingerprint
	}
	return byName
}

// RemoveCert removes the certificate with exactly that fingerprint and
// reports whether one was stored.
func (c *Config) RemoveCert(fingerprint string) bool {
	for i, cert := range c.Certs {
		if cert.Fingerprint == fingerprint {
			c.Certs = append(c.Certs[:i], c.Certs[i+1:]...)
			return true
		}
	}
	return false
}
