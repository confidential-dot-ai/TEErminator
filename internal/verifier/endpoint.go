package verifier

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/routes"
	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/attestation/teeverify"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

// ErrNotImplemented is returned for attestation modes that are defined but not
// yet wired up; the proxy fails closed on them instead of forwarding.
var ErrNotImplemented = errors.New("attestation flow not implemented")

// Endpoint attestation (config.AttestEndpoint, "attest-lb") is the ordinary-TLS
// native-client protocol: after each new TLS handshake and before releasing
// application bytes, the proxy calls the LB's attest-lb endpoint with a fresh
// nonce. The returned hardware evidence binds that nonce, the exact serving
// leaf DER observed on this very connection, and the LB's mesh leaf and issuing
// mesh CA into report_data, and the mesh leaf key proves possession over the
// same transcript. The mesh CA is thereby DERIVED from the hardware-committed
// response — no out-of-band CA file is required. In ta mode, the serving leaf
// chains to that mesh CA. In acme mode, the serving leaf must pass WebPKI name
// and chain validation. In both modes, fresh hardware evidence binds the exact
// serving certificate observed on the connection.

// wellKnownAttestLB is the LB's ordinary-TLS attestation endpoint. It lives at
// the LB origin, independent of the remote's forwarding path.
const wellKnownAttestLB = "/.well-known/c8s/attest-lb"

// attestLBVersion is the binding identifier the attest-lb endpoint must return;
// any other response shape (including the retired "c8s-verify/v1" and the
// encrypted-session "c8s/attest-pq/v1") is rejected even if its evidence is
// otherwise valid — there is no endpoint negotiation or fallback.
const attestLBVersion = "c8s/attest-lb/v1"

// These are the only front-door modes that keep the serving key in the TEE.
// A webpki key is host-visible and is valid for attest-pq only.
const (
	frontDoorModeTA     = "ta"
	frontDoorModeWebPKI = "webpki"
	frontDoorModeACME   = "acme"
)

// proofAlgorithmECDSASHA384 is the only identity-proof algorithm accepted.
const proofAlgorithmECDSASHA384 = "ecdsa-sha384"

// notBeforeSkew is the single documented clock-skew allowance: a
// certificate whose NotBefore is at most this far in the future is accepted, so
// a freshly rotated mesh CA/leaf remains usable by a client whose clock trails
// the cluster's. NotAfter has no allowance.
const notBeforeSkew = 5 * time.Minute

// Trust modes a verdict can carry: deployment-class means the
// mesh CA was derived from the hardware-committed response; specific-cluster
// means it additionally byte-equals an operator-held anchor: a CA pinned with
// `certs add`, or for a ta_images remote the CA its Trust Authority's evidence
// binds on a chain whose genesis a pinned operator key signed.
const (
	TrustDeploymentClass = "deployment-class"
	TrustSpecificCluster = "specific-cluster"
)

// ProfileCAVouched is the workload-stamp guarantee label this client reports.
// TEErminator cannot see the deployment's enforcement profile (preventive vs
// observed), so it always reports the weaker generic label.
const ProfileCAVouched = "ca-vouched"

// SessionVerdict is the outcome of a session attestation. LeafSHA256 is the
// SHA-256 of the exact serving-leaf DER the evidence was bound to; the
// transport pins forwarded requests to a connection presenting that same
// certificate (not merely the same key) and re-attests otherwise.
type SessionVerdict struct {
	Measurement string
	// Platform is the TEE platform the verified evidence came from (the
	// attestation-go verifier's post-verification platform tag).
	Platform string
	// WorkloadName / AllowlistVersion are set only when a workload policy was
	// requested and verified against the committed mesh leaf's stamp.
	WorkloadName string
	// AllowlistVersion is the store's version counter as STAMPED on the mesh
	// leaf. It is CA-vouched (the stamp sits in the chain-verified leaf) but
	// UNVERIFIED against any served allowlist: `--allowlist` checks the stamped
	// digest against the pinned file's bytes, and a canonical-allowlist
	// document carries no version field to compare this counter with. Report it
	// as what the deployment claims, never as a checked fact — the document
	// behind the counter is what `allowlist fetch` checks.
	AllowlistVersion string
	// TrustMode is TrustDeploymentClass or TrustSpecificCluster.
	TrustMode string
	// Profile is always ProfileCAVouched (see the constant).
	Profile    string
	LeafSHA256 [32]byte
	// LeafNotAfter is the serving leaf's expiry. A verdict says nothing past
	// it — the certificate it is scoped to has stopped being valid — so the
	// verdict cache bounds reuse at min(ReattestInterval, LeafNotAfter) rather
	// than at the caller-settable interval alone.
	LeafNotAfter time.Time
	// RTMRsPinned lists the TDX runtime measurement registers this verdict
	// enforced, as "<index>:<hex>". On TDX the launch-digest allowlist covers
	// only MRTD (the TDVF firmware): without RTMR[1]/[2] the guest kernel and
	// rootfs are unverified, and without RTMR[3] the runtime chain is. A
	// verdict that proves neither must not look like one that proves both.
	RTMRsPinned []string
	// TCBFloor names the SNP TCB floor this verdict enforced (empty when no
	// --min-tcb pin is set).
	TCBFloor string
	// TDXTCBStatus is the least favourable Intel TCB status matched from the
	// collateral (empty when no --tdx-tcb-status policy is set).
	TDXTCBStatus string
	// Stamp is the matched-workload stamp carried by the chain-verified mesh
	// leaf, or nil when the leaf carries none. It is read on every attestation
	// and ENFORCED only when the remote pins a workload name or an allowlist
	// file, so a caller that needs the allowlist snapshot the match was decided
	// under (`allowlist fetch`) reads it off this verdict rather than running a
	// second handshake. It is CA-vouched, not hardware-attested: the hardware
	// evidence binds the mesh leaf into the transcript, and the mesh CA's
	// signature over that leaf is what vouches for the stamp inside it.
	Stamp *armtls.MatchedWorkload
	// RouteDigest is the attested route digest (64 lowercase hex): the route
	// manifest the router had applied when it admitted this handshake. Later
	// requests may be routed by a newer manifest without new evidence.
	RouteDigest string
	// RouteCheck is how RouteDigest was checked: RoutePinned,
	// RouteOperatorSigned or RouteUnverified.
	RouteCheck string
	// RouteRevision is the revision of the operator-signed manifest
	// RouteDigest names; zero unless RouteCheck is RouteOperatorSigned.
	RouteRevision uint64
	// MeasuredPolicies is the prefix of the node's measured-policy journal
	// that replays from the --expected-rtmr3 seed to the quoted RTMR[3], in
	// extend order. Empty when the register equals the seed or no seed is
	// pinned.
	MeasuredPolicies []string
	// PolicyCheck is how MeasuredPolicies and the mesh leaf's issuing policy
	// were judged: PolicyPinned, PolicyOperatorSigned, PolicyUnchecked, or
	// empty when nothing replayed and no check is configured.
	PolicyCheck string
	// Partial reports a passing verdict that leaves the claims in NotProven
	// unproven. The proxy refuses to forward on it unless the remote sets
	// AllowPartial, and status exits non-zero; callers report it as partial,
	// never as verified.
	Partial   bool
	NotProven []string
	// SandboxID is the CRI pod sandbox ID CDS stamped on the mesh leaf, ""
	// when it carries none. CA-vouched, like Stamp.
	SandboxID string
	// ComponentSet is the component set the Trust Authority stamped on the
	// mesh leaf, nil when it carries none. CA-vouched, like Stamp.
	ComponentSet *ComponentSet
	// Warning is a policy gap in an otherwise passing verdict — the MRTD-only
	// note for specific-cluster TDX remotes without an image pin.
	Warning string
}

// demote marks the verdict partial and names the claim it does not prove.
func (v *SessionVerdict) demote(notProven string) {
	v.Partial = true
	v.NotProven = append(v.NotProven, notProven)
}

// addWarning appends w to the verdict's warning, keeping any earlier one.
func (v *SessionVerdict) addWarning(w string) {
	if v.Warning != "" {
		v.Warning += "; "
	}
	v.Warning += w
}

// identityProof mirrors the attest-lb bundle's proof of possession by the mesh
// leaf key. All hashes and the signature are base64url without padding.
type identityProof struct {
	Algorithm    string `json:"algorithm"`
	LeafSHA256   string `json:"leaf_sha256"`
	MeshCASHA256 string `json:"mesh_ca_sha256"`
	Signature    string `json:"signature"`
}

// attestationBundle mirrors the relevant fields of the attest-lb response.
type attestationBundle struct {
	Version       string          `json:"version"`
	Platform      string          `json:"platform"`
	Nonce         string          `json:"nonce"`
	Evidence      json.RawMessage `json:"evidence"`
	TACertPEM     string          `json:"ta_cert_pem"`
	FrontDoorMode string          `json:"front_door_mode"`
	IdentityProof identityProof   `json:"identity_proof"`
	RouteDigest   string          `json:"route_digest"`
	// MeasuredPolicies is the node's journal of policy digests extended into
	// RTMR[3]. It is outside the transcript: only its replay authenticates it.
	MeasuredPolicies []string `json:"measured_policies"`
}

// EndpointAttester implements the attest-lb mode. baseURL is the LB origin
// (scheme://host); client must be the transport whose observed TLS state the
// proxy forwards over, so the serving leaf bound into the evidence is the one
// application traffic rides. pinnedCAs are the operator's `certs add`
// certificates: they are OPTIONAL — the mesh CA is derived from the
// hardware-committed response either way — but once set they pin it: the
// verdict is specific-cluster when one of them byte-equals the committed CA,
// and fails otherwise. A root that anchors an ACME serving leaf is not a pin.
type EndpointAttester struct {
	client      *http.Client
	attestURL   *url.URL
	remote      config.Remote
	pinnedCAs   []*x509.Certificate
	webPKIRoots *x509.CertPool
	// routeFloor is the last published manifest this attester accepted.
	// It lives as long as the attester, so a restart forgets it.
	routeFloor routes.Floor
	// signed caches the policy documents verified under the remote's
	// trust_operator_keys.
	signed signedPolicies
	// published is a ta_images remote's chain and Trust Authority evidence.
	published publishedState
}

// NewEndpointAttester builds an endpoint attester.
func NewEndpointAttester(baseURL string, client *http.Client, remote config.Remote, pinnedCAs []*x509.Certificate, webPKIRoots *x509.CertPool) (*EndpointAttester, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: parse base URL: %w", err)
	}
	u.Path = wellKnownAttestLB
	u.RawQuery = ""
	// The leaf the attester observes must be the leaf traffic rides, so the
	// fetch is not allowed to move: an on-path attacker who terminates it with
	// any certificate could otherwise redirect to the genuine LB, and the
	// client would attest — and pin — a host it was never configured to reach.
	// A redirect is surfaced as its own non-200 response instead. The client is
	// copied rather than mutated so a caller's shared client keeps its own
	// policy.
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	e := &EndpointAttester{
		client:      &c,
		attestURL:   u,
		remote:      remote,
		pinnedCAs:   pinnedCAs,
		webPKIRoots: webPKIRoots,
	}
	if remote.RouteFloor != "" {
		revision, digest, err := ParseRouteFloor(remote.RouteFloor)
		if err != nil {
			return nil, fmt.Errorf("attest-lb: route_floor: %w", err)
		}
		e.routeFloor.Set(revision, digest)
	}
	return e, nil
}

// attestDeadline bounds a whole Attest call, both attempts and every fetch,
// shared between them: twice the proxy's 30 s per-request timeout. A caller's
// shorter context deadline still applies.
const attestDeadline = 60 * time.Second

// Attest runs the per-handshake attest-lb verification and returns the verdict,
// or an error (fail closed). The checks run strictly in this order: serving
// leaf capture, bundle shape (version, nonce echo), served chain parsing and
// committed-CA selection, identity-proof field equality, hardware evidence over
// the recomputed transcript, proof of possession, mesh-leaf chain, serving-leaf
// trust, measurement policy, workload policy, policy history, route check. With operator keys
// the route publication is fetched alongside the handshake and checked last;
// a revision below the floor, or a digest no re-fetch reconciles, gets one
// more attestation on new connections.
func (e *EndpointAttester) Attest(ctx context.Context) (*SessionVerdict, error) {
	ctx, cancel := context.WithTimeout(ctx, attestDeadline)
	defer cancel()
	v, err := e.attest(ctx)
	if errors.Is(err, routes.ErrRollback) || errors.Is(err, errRouteMismatch) {
		// A revision below the floor, or a handshake and publication that
		// disagree, most likely means a replica that has not applied the
		// newest manifest yet. New connections may reach one that has.
		e.client.CloseIdleConnections()
		first := err
		if v, err = e.attest(ctx); err != nil {
			err = fmt.Errorf("%w; after attesting again on new connections: %w", first, err)
		}
	}
	if err != nil {
		if e.remote.TAImages != "" {
			// The router may have moved on, to a mesh CA the kept Trust
			// Authority evidence does not bind: the next attestation reads it
			// again.
			e.published.mu.Lock()
			e.published.issuedAt = time.Time{}
			e.published.mu.Unlock()
		}
		return nil, err
	}
	return v, nil
}

func (e *EndpointAttester) attest(ctx context.Context) (*SessionVerdict, error) {
	// Platform pins are resolved before any network round trip: a malformed
	// image manifest, RTMR[3] pin, or TCB floor is a configuration error. The
	// manifest is re-read per attestation so an updated file takes effect (the
	// verdict-cache key hashes its content, so a change also invalidates any
	// cached verdict).
	r, pinnedCAs := e.remote, e.pinnedCAs
	pins, err := loadPlatformPins(r)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: %w", err)
	}
	// A ta_images remote takes the mesh CA, node images, allowlist, route
	// digest and policy history from the chain instead of from its own pins.
	var derived *derivedPins
	if r.TAImages != "" {
		if derived, err = e.derivePins(ctx, pins); err != nil {
			return nil, fmt.Errorf("attest-lb: %w", err)
		}
		pins.nodes = derived.nodes.Images
		if derived.nodes.Family == teetypes.FamilyTDX && len(pins.tdxTCBStatuses) == 0 {
			pins.tdxTCBStatuses = defaultTDXTCBStatuses
		}
		// derivePins returned the CA only after the genesis verified under a
		// pinned operator key, so it is an operator-held anchor. A CA pinned
		// with certs add must still name it.
		if len(pinnedCAs) > 0 && !slices.ContainsFunc(pinnedCAs, derived.ca.Equal) {
			return nil, errors.New("attest-lb: the Trust Authority's mesh CA is none of the CAs pinned with certs add")
		}
		pinnedCAs = []*x509.Certificate{derived.ca}
		r.RouteDigests = []string{derived.routeDigest}
		r.PinnedPolicies = derived.policies
	}
	routeKeys, err := routeCheck(r)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: configuration error: %w", err)
	}
	history, err := loadHistoryPolicy(r)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: configuration error: %w", err)
	}
	var published <-chan publication
	if len(routeKeys) > 0 {
		pubCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		published = e.fetchPublication(pubCtx, routeKeys)
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("attest-lb: generate nonce: %w", err)
	}
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)

	u := *e.attestURL
	q := u.Query()
	q.Set("nonce", nonceB64)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: build request: %w", err)
	}
	resp, err := getRetrying(e.client, req)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: fetch attestation: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Error("error closing response Body", "error", err)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			// The front door is shedding load (429) or refusing new attested
			// sessions until its route manifest is fresh (503 routes_stale).
			// No attestation happened, so nothing is forwarded: surface the
			// upstream status and Retry-After to the client rather than
			// masking a retryable signal as a proxy failure.
			return nil, &CapacityError{
				StatusCode: resp.StatusCode,
				RetryAfter: resp.Header.Get("Retry-After"),
				Body:       body,
			}
		}
		return nil, fmt.Errorf("attest-lb: attestation endpoint returned %d: %s", resp.StatusCode, body)
	}

	// (a) The exact leaf on this connection is what the evidence must bind and
	// what the proxy pins forwarded traffic to.
	servingLeaf, err := servingLeafFromTLS(resp.TLS)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: %w", err)
	}

	// (b) Bundle shape: distinct binding identifier, exact nonce echo.
	var bundle attestationBundle
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&bundle); err != nil {
		return nil, fmt.Errorf("attest-lb: decode bundle: %w", err)
	}
	if bundle.Version != attestLBVersion {
		return nil, fmt.Errorf("attest-lb: response version %q does not match the required binding identifier %q (no cross-endpoint fallback)", bundle.Version, attestLBVersion)
	}
	if bundle.Nonce != nonceB64 {
		return nil, fmt.Errorf("attest-lb: nonce mismatch (LB echoed %q)", bundle.Nonce)
	}
	if !isTEEFrontDoorMode(bundle.FrontDoorMode) {
		return nil, fmt.Errorf("attest-lb: unsupported front_door_mode %q (want %q or %q; %q is attest-pq-only)", bundle.FrontDoorMode, frontDoorModeTA, frontDoorModeACME, frontDoorModeWebPKI)
	}
	// The served digest is read, not trusted: the transcript commits it, so a
	// forged value fails the evidence check below.
	if bundle.RouteDigest == "" {
		return nil, fmt.Errorf("attest-lb: bundle carries no route_digest; upgrade the c8s router to a release that serves it")
	}
	routeDigest, err := parseRouteDigest(bundle.RouteDigest)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: bundle: %w", err)
	}

	// (c) Served chain: first block is the mesh leaf; the committed CA is
	// selected among the remaining blocks by the proof's mesh_ca_sha256.
	if bundle.TACertPEM == "" {
		return nil, fmt.Errorf("attest-lb: bundle carries no ta_cert_pem; upgrade the front door to C8s v0.109 or later")
	}
	meshLeaf, servedCAs, err := parseTACertPEM(bundle.TACertPEM)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: %w", err)
	}
	committedCA, err := selectCommittedCA(servedCAs, bundle.IdentityProof.MeshCASHA256)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: %w", err)
	}

	// (d) Identity-proof fields must name exactly the parsed certificates.
	if bundle.IdentityProof.Algorithm != proofAlgorithmECDSASHA384 {
		return nil, fmt.Errorf("attest-lb: unsupported identity-proof algorithm %q (want %q)", bundle.IdentityProof.Algorithm, proofAlgorithmECDSASHA384)
	}
	leafHash, err := base64.RawURLEncoding.DecodeString(bundle.IdentityProof.LeafSHA256)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: decode identity_proof.leaf_sha256: %w", err)
	}
	meshLeafSum := sha256.Sum256(meshLeaf.Raw)
	if !bytes.Equal(leafHash, meshLeafSum[:]) {
		return nil, fmt.Errorf("attest-lb: identity_proof.leaf_sha256 does not match the served mesh leaf")
	}

	// (e) Recompute report_data from the CONNECTION's serving leaf, the parsed
	// mesh identity, and our nonce, and require the hardware evidence to bind
	// exactly it. A bundle relayed through any other serving leaf fails here
	// even when both leaves share an issuer.
	reportData := attestLBReportData(bundle.FrontDoorMode, nonce, servingLeaf.Raw, meshLeaf.Raw, committedCA.Raw, routeDigest[:])
	res, err := verifyEvidence(bundle, reportData[:], pins)
	if err != nil {
		return nil, err
	}
	measurement := res.Claims.LaunchDigest
	// The platform the policies dispatch on is the VERIFIED result's tag — the
	// verifier only returns it after the platform-specific signature chain
	// checked out — falling back to the bundle tag it dispatched on.
	platform := res.Platform
	if platform == "" {
		platform = teetypes.PlatformType(bundle.Platform)
	}

	// (f) Proof of possession: the mesh leaf key signs SHA-384(report_data).
	if err := verifyIdentityProof(meshLeaf, reportData[:], bundle.IdentityProof.Signature); err != nil {
		return nil, fmt.Errorf("attest-lb: %w", err)
	}

	// (g) The committed mesh identity must chain to the committed mesh CA.
	now := time.Now()
	if err := verifyDirectChain(meshLeaf, committedCA, now); err != nil {
		return nil, fmt.Errorf("attest-lb: mesh leaf: %w", err)
	}

	// (h) The serving-certificate trust rule depends on the front-door mode.
	// A ta leaf is issued by the mesh CA. An ACME leaf is issued by WebPKI,
	// while the fresh hardware evidence above binds its exact DER to this session.
	switch bundle.FrontDoorMode {
	case frontDoorModeTA:
		if err := verifyDirectChain(servingLeaf, committedCA, now); err != nil {
			return nil, fmt.Errorf("attest-lb: serving leaf: %w", err)
		}
	case frontDoorModeACME:
		serverName := r.ServerName
		if serverName == "" {
			serverName = e.attestURL.Hostname()
		}
		anchors, err := verifyWebPKIChain(servingLeaf, resp.TLS.PeerCertificates[1:], serverName, e.webPKIRoots, now)
		if err != nil {
			return nil, fmt.Errorf("attest-lb: ACME serving leaf: %w", err)
		}
		// A `certs add` root that anchors this serving leaf (an ACME staging
		// root) is WebPKI trust for the acme check, not a mesh-CA pin.
		pinnedCAs = slices.DeleteFunc(slices.Clone(pinnedCAs), func(c *x509.Certificate) bool {
			return slices.ContainsFunc(anchors, c.Equal)
		})
	}

	// (i) Measurement policy. Without an image manifest the launch-digest
	// allowlist is the whole of it, and an empty allowlist is a configuration
	// error, never a permissive default: nothing else in this flow pins WHAT
	// software the attested front door runs. With a manifest the allowlist is
	// not consulted at all — the launch digest is compared byte-exactly against
	// the manifest's MRTD in pins.enforce, alongside the RTMR[1]/[2] registers
	// of the same build tuple.
	if pins.image == nil && pins.nodes == nil {
		if err := checkMeasurement(measurement, r.Measurements); err != nil {
			return nil, err
		}
	}

	v := &SessionVerdict{
		Measurement:  measurement,
		Platform:     string(platform),
		TrustMode:    TrustDeploymentClass,
		Profile:      ProfileCAVouched,
		LeafSHA256:   sha256.Sum256(servingLeaf.Raw),
		LeafNotAfter: servingLeaf.NotAfter,
		RouteDigest:  bundle.RouteDigest,
	}

	// (i') Platform-complete pins: TDX runtime registers and the SNP TCB floor
	// are enforced on the verified claims, fail closed — including any pin set
	// against evidence from a platform it cannot apply to.
	if err := pins.enforce(platform, res, v, bundle.MeasuredPolicies); err != nil {
		return nil, fmt.Errorf("attest-lb: %w", err)
	}

	// (j) Matched-workload stamp, only after everything above: the mesh leaf's
	// chain to the committed CA is what vouches for it. It is READ on every
	// attestation — a present-but-damaged stamp is an error even unpinned, a
	// verifier must not read damage as absence — and ENFORCED only when the
	// remote pins a workload name or an allowlist file.
	stamp, err := armtls.MatchedWorkloadFromCert(meshLeaf)
	if err != nil {
		return nil, fmt.Errorf("attest-lb: workload policy: %w", err)
	}
	v.Stamp = stamp
	if v.SandboxID, err = sandboxIDFromCert(meshLeaf); err != nil {
		return nil, fmt.Errorf("attest-lb: sandbox ID: %w", err)
	}
	if want := r.SandboxID; want != "" && v.SandboxID != want {
		if v.SandboxID == "" {
			return nil, fmt.Errorf("attest-lb: sandbox ID pin %q set but the mesh leaf carries no sandbox ID", want)
		}
		return nil, fmt.Errorf("attest-lb: mesh leaf sandbox ID %q does not match the pinned %q", v.SandboxID, want)
	}
	if v.ComponentSet, err = componentSetFromCert(meshLeaf); err != nil {
		return nil, fmt.Errorf("attest-lb: component set: %w", err)
	}
	if err := checkComponentSetPins(v.ComponentSet, r.ComponentSets); err != nil {
		return nil, fmt.Errorf("attest-lb: %w", err)
	}
	allowlist, allowlistSource := []byte(nil), r.AllowlistPath
	if derived != nil {
		allowlist, allowlistSource = derived.allowlist, "from the chain"
	} else if allowlistSource != "" {
		if allowlist, err = readPinnedAllowlist(allowlistSource); err != nil {
			return nil, fmt.Errorf("attest-lb: workload policy: %w", err)
		}
	}
	// A ta_images remote always holds the stamp to the chain's allowlist.
	if derived != nil || r.WorkloadName != "" || allowlist != nil {
		if err := checkWorkloadPolicy(stamp, v.ComponentSet, r.WorkloadName, allowlist, allowlistSource); err != nil {
			return nil, fmt.Errorf("attest-lb: %w", err)
		}
		v.WorkloadName = stamp.Name
		v.AllowlistVersion = stamp.AllowlistVersion
	}

	// An operator CA pin upgrades the derived-CA verdict to specific-cluster
	// when the committed CA byte-equals it. With a pin set, any other CA is
	// another cluster: it fails rather than falling back to deployment-class.
	for _, pinned := range pinnedCAs {
		if bytes.Equal(pinned.Raw, committedCA.Raw) {
			v.TrustMode = TrustSpecificCluster
			break
		}
	}
	if derived != nil && v.TrustMode != TrustSpecificCluster {
		return nil, errors.New("attest-lb: the router's mesh CA is not the one the Trust Authority's evidence binds")
	}
	if len(pinnedCAs) > 0 && v.TrustMode != TrustSpecificCluster {
		return nil, errors.New("attest-lb: mesh_ca_not_pinned: the router's mesh CA is none of the CAs pinned with `certs add`")
	}

	// TDX completeness rule: MRTD (the only register the launch-digest
	// allowlist covers on TDX) measures just the TDVF firmware, so without an
	// image pin the guest kernel (RTMR[1]) and rootfs (RTMR[2]) are unmeasured.
	// A deployment-class verdict rests on that measurement policy alone and is
	// refused; a specific-cluster verdict additionally rests on the operator's
	// mesh-CA pin, so it passes with a prominent warning instead. SNP needs no
	// equivalent: its launch digest (with kernel-hashes) already covers
	// firmware, kernel, initrd, and cmdline. Keying on pins.image says exactly
	// "the full tuple was enforced": enforce above already failed the verdict
	// closed unless the launch digest byte-equalled this manifest's MRTD, so a
	// run that reaches here with a manifest matched all three registers.
	if isTDXPlatform(platform) && !pins.imagePinned() {
		if v.TrustMode == TrustDeploymentClass {
			return nil, fmt.Errorf("attest-lb: configuration error: deployment-class trust over TDX evidence needs an image pin — the measurement allowlist covers only MRTD, which measures the TDVF firmware, so the guest kernel and rootfs are unmeasured; pin the full MRTD+RTMR[1]+RTMR[2] tuple with `remote add --image-manifest`")
		}
		v.addWarning("TDX policy covers MRTD only — the guest kernel (RTMR[1]) and rootfs (RTMR[2]) are UNMEASURED by this policy; pin the full image tuple with `remote add --image-manifest`")
	}
	// The evidence binds this check's nonce, so the history is current.
	if err := e.judgePolicyHistory(ctx, v, history); err != nil {
		return nil, fmt.Errorf("attest-lb: %w", err)
	}
	// Last, so a mismatch reports a digest from an otherwise trusted router.
	switch {
	case len(routeKeys) > 0:
		s, err := e.checkPublishedRoutes(ctx, routeKeys, routeDigest, <-published)
		if err != nil {
			return nil, fmt.Errorf("attest-lb: %w", err)
		}
		v.RouteCheck, v.RouteRevision = RouteOperatorSigned, s.Manifest.Revision
	case len(r.RouteDigests) > 0:
		if err := checkRouteDigest(bundle.RouteDigest, r.RouteDigests); err != nil {
			return nil, fmt.Errorf("attest-lb: %w", err)
		}
		v.RouteCheck = RoutePinned
	default:
		v.RouteCheck = RouteUnverified
		v.demote("the route: no route digest or route operator key is pinned (--route-digest, --route-operator-key or --ta-images), so nothing proves where the router sends this traffic")
	}
	return v, nil
}

// isTDXPlatform reports whether the verified evidence came from an Intel TDX
// guest, whose launch digest (MRTD) covers only the TDVF firmware and whose
// runtime registers carry the rest of the image. The dstack platform, while
// TDX-based, is deliberately excluded: its claim layout is not covered by
// this policy, so TDX pins against it fail closed as cross-platform.
func isTDXPlatform(p teetypes.PlatformType) bool {
	switch p {
	case teetypes.PlatformTDX, teetypes.PlatformAzTDX, teetypes.PlatformGcpTDX:
		return true
	}
	return false
}

// isSNPPlatform reports whether the verified evidence came from an AMD SEV-SNP
// guest (whose report carries the four-component TCB the --min-tcb floor is
// defined over).
func isSNPPlatform(p teetypes.PlatformType) bool {
	switch p {
	case teetypes.PlatformSNP, teetypes.PlatformAzSNP, teetypes.PlatformGcpSNP:
		return true
	}
	return false
}

// enforce applies the platform pins to the verified claims, recording what was
// enforced in the verdict. It fails closed on any pin whose platform does not
// match the evidence, on absent or malformed claims, and on any mismatch —
// never an ignored option. measured is the bundle's measured-policy journal:
// an RTMR[3] pin replays it, and without one a listed journal leaves the
// verdict Partial.
func (p platformPins) enforce(platform teetypes.PlatformType, res *teetypes.VerificationResult, v *SessionVerdict, measured []string) error {
	if (p.image != nil || p.rtmr3 != nil || len(p.rtmrs) > 0) && !isTDXPlatform(platform) {
		return fmt.Errorf("a TDX pin (image manifest / RTMR pin / RTMR[3] seed) is set but the evidence platform is %q: runtime measurement registers exist only on TDX, so this policy cannot be enforced against %q evidence", platform, platform)
	}
	if p.minTCB != nil && !isSNPPlatform(platform) {
		return fmt.Errorf("an SNP TCB floor (min_tcb) is set but the evidence platform is %q: the four-component TCB exists only on SEV-SNP, so this policy cannot be enforced against %q evidence", platform, platform)
	}
	if len(p.tdxTCBStatuses) > 0 {
		if !isTDXPlatform(platform) {
			return fmt.Errorf("a TDX TCB status policy (tdx_tcb_status) is set but the evidence platform is %q: Intel TCB statuses exist only on TDX, so this policy cannot be enforced against %q evidence", platform, platform)
		}
		// attestation-go enforced the policy; requiring its report keeps the
		// verdict fail-closed if the option is ever not applied.
		if res.TCBStatus == nil || !slices.Contains(p.tdxTCBStatuses, res.TCBStatus.TCBStatus) {
			return fmt.Errorf("cannot enforce the TDX TCB status policy: the verifier reported no accepted TCB status")
		}
		v.TDXTCBStatus = string(res.TCBStatus.TCBStatus)
	}

	if p.image != nil {
		if err := checkImageMRTD(res, p.image); err != nil {
			return err
		}
	}

	check := func(idx int, meaning string, want []byte) error {
		if err := checkRTMR(res, idx, meaning, want); err != nil {
			return err
		}
		v.RTMRsPinned = append(v.RTMRsPinned, fmt.Sprintf("%d:%s", idx, hex.EncodeToString(want)))
		return nil
	}
	if p.image != nil {
		if err := check(1, "guest kernel", p.image.RTMR1[:]); err != nil {
			return err
		}
		if err := check(2, "guest rootfs", p.image.RTMR2[:]); err != nil {
			return err
		}
	}
	for idx, meaning := range []string{1: "guest kernel", 2: "guest rootfs"} {
		if want, ok := p.rtmrs[idx]; ok {
			if err := check(idx, meaning, want[:]); err != nil {
				return err
			}
		}
	}
	if p.nodes != nil {
		if err := enforceNodes(res, p.nodes, platform, measured, v); err != nil {
			return err
		}
	}
	// attestation-go compared the binding; requiring its report keeps the
	// verdict fail-closed if the parameter is ever not applied.
	if p.initData != nil && (res.InitDataMatch == nil || !*res.InitDataMatch) {
		return fmt.Errorf("cannot enforce the init-data pin: the verifier reported no init-data match")
	}
	if p.rtmr3 == nil && p.nodes == nil && len(measured) > 0 {
		if err := checkMeasuredPolicies(measured); err != nil {
			return err
		}
		reason := "no RTMR[3] seed is pinned (operator_pubkey_path, expected_rtmr3 or rtmrs 3=, beside image_manifest_path)"
		if !isTDXPlatform(platform) {
			reason = fmt.Sprintf("%q evidence has no RTMR[3] to replay them from", platform)
		}
		v.demote(fmt.Sprintf("the node's policy history: the evidence lists %d measured policies, but %s, so they were not replayed or judged", len(measured), reason))
	}
	if p.rtmr3 != nil {
		if len(measured) == 0 {
			if err := check(3, rtmr3Meaning, p.rtmr3[:]); err != nil {
				return err
			}
		} else {
			reg, err := replayRTMR3(res, *p.rtmr3, measured, v)
			if err != nil {
				return err
			}
			v.RTMRsPinned = append(v.RTMRsPinned, "3:"+hex.EncodeToString(reg[:]))
		}
	}
	if p.minTCB != nil {
		// The floor was already handed to attestation-go as
		// VerifyParams.MinTCB, so the verifier engine enforced it against both
		// the reported and current TCB; this recheck against the verified
		// claims keeps the policy fail-closed independently of the evidence
		// seam.
		if err := checkTCBFloor(res.Claims.TCB, p.minTCB); err != nil {
			return err
		}
		v.TCBFloor = fmt.Sprintf("bootloader=%d,tee=%d,snp=%d,microcode=%d",
			p.minTCB.Bootloader, p.minTCB.Tee, p.minTCB.Snp, p.minTCB.Microcode)
	}
	return nil
}

const rtmr3Meaning = "runtime operator-key/policy chain"

// maxMeasuredPolicies bounds the measured-policy journal a bundle may carry.
const maxMeasuredPolicies = 256

var canonicalPolicyDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// checkMeasuredPolicies rejects an oversized journal and any entry that is not
// a canonical digest.
func checkMeasuredPolicies(measured []string) error {
	if len(measured) > maxMeasuredPolicies {
		return fmt.Errorf("the bundle lists %d measured policies, more than %d", len(measured), maxMeasuredPolicies)
	}
	for _, d := range measured {
		if !canonicalPolicyDigest.MatchString(d) {
			return fmt.Errorf("measured policy %q is not sha256:<64 lowercase hex>", d)
		}
	}
	return nil
}

// replayRTMR3 accepts the quoted RTMR[3] when it equals seed, or seed
// extended with the first n entries of measured for some n, and records those
// n entries on the verdict. The journal is read after the quote, so it may
// run ahead of the register; any malformed or oversized journal fails closed.
func replayRTMR3(res *teetypes.VerificationResult, seed [RegisterSize]byte, measured []string, v *SessionVerdict) ([RegisterSize]byte, error) {
	if err := checkMeasuredPolicies(measured); err != nil {
		return seed, fmt.Errorf("cannot enforce the RTMR[3] pin: %w", err)
	}
	got, err := rtmrClaim(res, 3)
	if err != nil {
		return seed, err
	}
	reg := seed
	for n := 0; ; n++ {
		if bytes.Equal(got, reg[:]) {
			if n > 0 {
				v.MeasuredPolicies = slices.Clone(measured[:n])
			}
			return reg, nil
		}
		if n == len(measured) {
			return seed, fmt.Errorf("RTMR[3] (%s) is %x, expected %x, and the node's %d measured policies do not replay from it to that value", rtmr3Meaning, got, seed, len(measured))
		}
		reg = runtimemeasure.Extend(reg, runtimemeasure.Event(measured[n]))
	}
}

// enforceNodes requires the evidence to match one of nodes whole, and records
// the prefix of measured RTMR[3] proves on top of that image's launch binding:
// an approver key's seed, or SHA-384(0x00*48 || launch_file_digest) as the
// guest initrd extends it.
func enforceNodes(res *teetypes.VerificationResult, nodes []remote.ImagePin, platform teetypes.PlatformType, measured []string, v *SessionVerdict) error {
	if len(measured) > maxMeasuredPolicies {
		return fmt.Errorf("the bundle lists %d measured policies, more than %d", len(measured), maxMeasuredPolicies)
	}
	var proven []string
	images := slices.Clone(nodes)
	for i, img := range images {
		if img.Anchor != nil || (img.LaunchFileDigest != nil && !img.LaunchFileInInitData) {
			images[i].AcceptExtension = func(d string) error {
				proven = append(proven, d)
				return nil
			}
		}
	}
	if err := remote.EnforceImagesWithRuntimeLog(remote.VerifyResponse{Result: *res}, images, platform, measured); err != nil {
		return fmt.Errorf("the chain's node images: %w", err)
	}
	v.MeasuredPolicies = proven
	return nil
}

// checkImageMRTD compares the launch digest byte-exactly against the image
// manifest's MRTD. On TDX the launch digest IS the MRTD, and it comes out of
// the same build as RTMR[1]/[2]: comparing it exactly — rather than admitting
// it into an allowlist that may carry other digests — is what makes the
// manifest ONE image pin instead of three independent ones; otherwise a guest
// whose firmware differs from the manifest verifies while the kernel and
// rootfs registers stay pinned to the manifest.
func checkImageMRTD(res *teetypes.VerificationResult, image *ImagePins) error {
	mb, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(res.Claims.LaunchDigest)))
	if err != nil || len(mb) == 0 {
		return fmt.Errorf("cannot enforce the image pin: launch_digest is missing or malformed (%q)", res.Claims.LaunchDigest)
	}
	if !bytes.Equal(mb, image.MRTD[:]) {
		return fmt.Errorf("MRTD mismatch: launch measurement %s does not match the image manifest MRTD %s (a different guest firmware/image booted)",
			hex.EncodeToString(mb), hex.EncodeToString(image.MRTD[:]))
	}
	return nil
}

// checkRTMR compares one pinned TDX runtime register against the verified
// claims, failing closed on an absent or malformed claim.
func checkRTMR(res *teetypes.VerificationResult, idx int, meaning string, want []byte) error {
	got, err := rtmrClaim(res, idx)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("RTMR[%d] (%s) is %x, expected %x", idx, meaning, got, want)
	}
	return nil
}

// rtmrClaim reads TDX runtime register idx from the verified claims, failing
// closed on an absent or malformed claim.
func rtmrClaim(res *teetypes.VerificationResult, idx int) ([]byte, error) {
	key := fmt.Sprintf("rtmr_%d", idx)
	got, _ := res.Claims.PlatformData[key].(string)
	got = strings.ToLower(strings.TrimSpace(got))
	if got == "" {
		return nil, fmt.Errorf("cannot enforce the RTMR[%d] pin: the verified claims carry no %s", idx, key)
	}
	gb, err := hex.DecodeString(got)
	if err != nil || len(gb) != RegisterSize {
		return nil, fmt.Errorf("cannot enforce the RTMR[%d] pin: %s claim is malformed (%q)", idx, key, got)
	}
	return gb, nil
}

// checkTCBFloor compares the verified reported-TCB claims component-wise
// against the pinned floor, failing closed when a component claim is absent.
func checkTCBFloor(tcb teetypes.TcbInfo, floor *teetypes.SnpTcb) error {
	for _, c := range []struct {
		name string
		got  *uint8
		min  uint8
	}{
		{"bootloader", tcb.Bootloader, floor.Bootloader},
		{"tee", tcb.Tee, floor.Tee},
		{"snp", tcb.Snp, floor.Snp},
		{"microcode", tcb.Microcode, floor.Microcode},
	} {
		if c.got == nil {
			return fmt.Errorf("cannot enforce the TCB floor: the verified claims carry no %s TCB component", c.name)
		}
		if *c.got < c.min {
			return fmt.Errorf("TCB %s is %d, below the pinned minimum %d", c.name, *c.got, c.min)
		}
	}
	return nil
}

// isTEEFrontDoorMode reports whether mode keeps the public serving key inside
// the TEE. Only these modes can support the attest-lb transport binding.
func isTEEFrontDoorMode(mode string) bool {
	return mode == frontDoorModeTA || mode == frontDoorModeACME
}

// attestLBReportData is the normative attest-lb transcript hash:
//
//	report_data = SHA-384( LP("c8s/attest-lb/v1") || LP(front_door_mode) || LP(nonce) ||
//	    LP(SHA-256(serving_leaf_DER)) || LP(SHA-256(mesh_leaf_DER)) ||
//	    LP(SHA-256(mesh_CA_DER)) || LP(route_digest) )
//
// where LP(x) = uint32-big-endian(len(x)) || x and route_digest is the 32-byte
// SHA-256 of the applied route manifest. The serving-leaf hash covers the FULL
// certificate DER, not the SPKI, so a substituted certificate with the same key
// still fails.
func attestLBReportData(frontDoorMode string, nonce, servingLeafDER, meshLeafDER, meshCADER, routeDigest []byte) [48]byte {
	h := sha512.New384()
	lp := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	lp([]byte(attestLBVersion))
	lp([]byte(frontDoorMode))
	lp(nonce)
	servingSum := sha256.Sum256(servingLeafDER)
	lp(servingSum[:])
	meshSum := sha256.Sum256(meshLeafDER)
	lp(meshSum[:])
	caSum := sha256.Sum256(meshCADER)
	lp(caSum[:])
	lp(routeDigest)
	var out [48]byte
	h.Sum(out[:0])
	return out
}

// parseTACertPEM splits ta_cert_pem into the mesh leaf (first block) and the
// remaining served CA candidates.
func parseTACertPEM(pemChain string) (leaf *x509.Certificate, cas []*x509.Certificate, err error) {
	rest := []byte(pemChain)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("ta_cert_pem: unexpected %q PEM block", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("ta_cert_pem: parse certificate: %w", err)
		}
		if leaf == nil {
			leaf = cert
		} else {
			cas = append(cas, cert)
		}
	}
	if leaf == nil {
		return nil, nil, fmt.Errorf("ta_cert_pem contains no certificate")
	}
	if len(cas) == 0 {
		return nil, nil, fmt.Errorf("ta_cert_pem contains no issuing CA after the mesh leaf")
	}
	return leaf, cas, nil
}

// selectCommittedCA picks the served CA whose DER SHA-256 equals the proof's
// commitment (base64url, no padding). The commitment — not position in the
// chain — is what selects the CA, so a served-but-uncommitted CA can never
// become a trust anchor.
func selectCommittedCA(cas []*x509.Certificate, meshCASHA256 string) (*x509.Certificate, error) {
	want, err := base64.RawURLEncoding.DecodeString(meshCASHA256)
	if err != nil {
		return nil, fmt.Errorf("decode identity_proof.mesh_ca_sha256: %w", err)
	}
	if len(want) != sha256.Size {
		return nil, fmt.Errorf("identity_proof.mesh_ca_sha256 must be %d bytes, got %d", sha256.Size, len(want))
	}
	for _, ca := range cas {
		sum := sha256.Sum256(ca.Raw)
		if bytes.Equal(sum[:], want) {
			return ca, nil
		}
	}
	return nil, fmt.Errorf("no served CA matches identity_proof.mesh_ca_sha256")
}

// verifyIdentityProof checks the mesh leaf key's proof of possession: an
// ECDSA-SHA384 ASN.1 signature over SHA-384(report_data).
func verifyIdentityProof(meshLeaf *x509.Certificate, reportData []byte, sigB64 string) error {
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("decode identity_proof.signature: %w", err)
	}
	pub, ok := meshLeaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("mesh leaf public key is %T, want ECDSA", meshLeaf.PublicKey)
	}
	digest := sha512.Sum384(reportData)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return fmt.Errorf("identity proof signature does not verify with the mesh leaf key")
	}
	return nil
}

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

// checkWorkloadPolicy enforces the remote's workload pins against the stamp
// carried by the committed (chain-verified) mesh leaf, fail closed: with a pin
// set, an absent, mismatched, or unresolvable stamp is an error. stamp is nil
// when the leaf carries none (a malformed or duplicated one never reaches
// here — armtls.MatchedWorkloadFromCert already failed). workload is the pinned
// name, "" for none. With a pinned allowlist, raw read from source, its
// components section must also hold set, the leaf's component set.
func checkWorkloadPolicy(stamp *armtls.MatchedWorkload, set *ComponentSet, workload string, raw []byte, source string) error {
	if stamp == nil {
		return fmt.Errorf("workload policy: pin set but the mesh leaf carries no matched-workload stamp")
	}
	if workload != "" && stamp.Name != workload {
		return fmt.Errorf("workload policy: mesh leaf is stamped for workload %q, pinned %q", stamp.Name, workload)
	}
	if raw != nil {
		// Hash EXACTLY the bytes as read — canonical bytes only, never a
		// reserialization. This is the same check `allowlist fetch` runs over
		// the bytes the cluster serves, so both go through checkAllowlistBytes.
		doc, err := checkAllowlistBytes(raw, stamp, time.Now())
		if err != nil {
			var mismatch *AllowlistDigestMismatch
			if errors.As(err, &mismatch) {
				return fmt.Errorf("workload policy: stamped allowlist digest does not match the pinned allowlist file %s (stamped %s, file %s)",
					source, mismatch.stampedHex(), mismatch.servedHex())
			}
			return fmt.Errorf("workload policy: %w", err)
		}
		if err := doc.componentSetMismatch(set); err != nil {
			return fmt.Errorf("workload policy: pinned allowlist file %s: %w", source, err)
		}
	}
	return nil
}

// readPinnedAllowlist reads the pinned allowlist file EXACTLY as stored —
// canonical bytes only, never a reserialization — since every digest in this
// client is taken over those bytes.
func readPinnedAllowlist(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read pinned allowlist: %w", err)
	}
	return raw, nil
}

// verifyEvidence is the evidence-verification seam: production points at
// verifyEndpointEvidence; ordered-flow tests substitute a stub so the full
// attest-lb sequence runs without live hardware evidence.
var verifyEvidence = verifyEndpointEvidence

// verifyEndpointEvidence verifies the hardware evidence through the shared
// attestation-go verifier (teeverify dispatches on the bundle's platform tag)
// and requires that the evidence binds expectedReportData — the attest-lb
// transcript hash — directly in the report_data for bare-metal platforms, or
// in the AK-signed vTPM quote for the Azure ones. The SNP TCB floor, when set,
// is handed to the verifier engine (go-sev-guest validates it against the
// report's TCB fields). A TDX TCB status policy, when set, has the engine
// fetch Intel collateral and check the PCK CRLs and TCB statuses; without one,
// TDX verification is offline. Debug-launched guests are rejected by the
// engine unconditionally: VerifyParams.AllowDebug defaults to false and is
// never set here. All evidence parsing and cryptographic verification lives
// in attestation-go; only the binding anchor and the policies are computed
// here.
func verifyEndpointEvidence(b attestationBundle, expectedReportData []byte, pins platformPins) (*teetypes.VerificationResult, error) {
	raw, err := json.Marshal(teetypes.AttestationEvidence{
		Platform: teetypes.PlatformType(b.Platform),
		Evidence: b.Evidence,
	})
	if err != nil {
		return nil, fmt.Errorf("attest-lb: re-encode evidence: %w", err)
	}
	res, err := teeverify.VerifyWithOptions(raw, teetypes.VerifyParams{
		ExpectedReportData:   expectedReportData,
		ExpectedInitDataHash: pins.initData,
		MinTCB:               pins.minTCB,
	}, verifierOptions(pins))
	if err != nil {
		return nil, fmt.Errorf("attest-lb (%s): %w", b.Platform, err)
	}
	if err := checkVerificationResult(res, b.Platform); err != nil {
		return nil, err
	}
	return res, nil
}

// verifierOptions turns on Intel collateral (TCB info, QE identity, PCK CRLs)
// only when the remote sets a TDX TCB status policy; otherwise verification
// stays offline.
func verifierOptions(pins platformPins) teeverify.Options {
	if len(pins.tdxTCBStatuses) == 0 {
		return teeverify.Options{}
	}
	return teeverify.Options{TDX: tdx.Options{
		GetCollateral:       true,
		CheckRevocations:    true,
		Getter:              newIntelPCSGetter(),
		AcceptedTCBStatuses: pins.tdxTCBStatuses,
	}}
}

// checkVerificationResult asserts the verifier's own verdict fields rather than
// inferring them from a nil error. Every attestation-go platform path happens to
// return an error today when the hardware signature or the report-data binding
// fails, but that is a property of the current implementations, not of the
// interface: reading the fields keeps the client fail-closed across a refactor
// that starts reporting a failure in the result instead of in err.
func checkVerificationResult(res *teetypes.VerificationResult, platform string) error {
	if res == nil {
		return fmt.Errorf("attest-lb (%s): verifier returned no result", platform)
	}
	if !res.SignatureValid {
		return fmt.Errorf("attest-lb (%s): hardware signature on the evidence did not verify", platform)
	}
	// We always supply ExpectedReportData, so a nil ReportDataMatch means the
	// verifier never evaluated the binding — the transcript would be unchecked.
	if res.ReportDataMatch == nil || !*res.ReportDataMatch {
		return fmt.Errorf("attest-lb (%s): evidence does not bind the attest-lb transcript (report_data mismatch)", platform)
	}
	return nil
}

// servingLeafFromTLS returns the exact peer leaf certificate of the connection.
func servingLeafFromTLS(state *tls.ConnectionState) (*x509.Certificate, error) {
	if state == nil || len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no TLS peer certificate to bind the session to")
	}
	return state.PeerCertificates[0], nil
}

// parseMeasurement decodes one launch-digest allowlist entry, which must be a
// hex SHA-384 digest: any other length can never match a launch digest.
func parseMeasurement(entry string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(entry)))
	if err != nil || len(b) != sha512.Size384 {
		return nil, fmt.Errorf("--measurements entry %q is not a SHA-384 hex launch digest (%d hex chars)", entry, 2*sha512.Size384)
	}
	return b, nil
}

// ValidateMeasurements checks every launch-digest allowlist entry's syntax
// and returns the entries in stored form: trimmed and lowercase.
func ValidateMeasurements(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if _, err := parseMeasurement(e); err != nil {
			return nil, err
		}
		out = append(out, strings.ToLower(strings.TrimSpace(e)))
	}
	return out, nil
}

// checkMeasurement enforces the remote's launch-digest allowlist. In attest-lb
// mode an all-empty measurement policy is a configuration error, not a
// permissive default: nothing else in this flow pins WHAT
// software the attested front door runs. Both sides are compared as decoded
// bytes, so an entry that is not a launch digest at all — `--measurements ""`
// yields one such — is a configuration error rather than a value that could
// match a platform whose LaunchDigest claim came back empty.
func checkMeasurement(measurement string, allowed []string) error {
	if len(allowed) == 0 {
		return fmt.Errorf("attest-lb: empty measurement policy is a configuration error: pin the accepted launch digests with `remote add --measurements`")
	}
	want := make([][]byte, 0, len(allowed))
	for _, a := range allowed {
		b, err := parseMeasurement(a)
		if err != nil {
			return fmt.Errorf("attest-lb: configuration error: %w", err)
		}
		want = append(want, b)
	}
	m, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(measurement)))
	if err != nil || len(m) != sha512.Size384 {
		return fmt.Errorf("attest-lb: cannot enforce the measurement policy: launch_digest is missing or malformed (%q)", measurement)
	}
	for _, w := range want {
		if bytes.Equal(w, m) {
			return nil
		}
	}
	return fmt.Errorf("launch measurement %s is not in the allowlist", measurement)
}

// AllowlistSchema is the schema identifier a pinned canonical-allowlist
// document must carry.
const AllowlistSchema = "c8s.allowlist/v1"

// PinnedAllowlist is the parsed view of a pinned canonical-allowlist document.
// Parsing is only used to resolve workload names; the digest that matters is
// SHA-256 over the exact file bytes, never over a reserialization.
type PinnedAllowlist struct {
	Schema    string                     `json:"schema"`
	Workloads map[string]json.RawMessage `json:"workloads"`
	// Components are the document's component sets, keyed by version.
	Components map[string]documentComponentSet `json:"components,omitempty"`
}

// ParsePinnedAllowlist parses raw canonical-allowlist bytes and checks the
// schema identifier.
func ParsePinnedAllowlist(raw []byte) (*PinnedAllowlist, error) {
	var doc PinnedAllowlist
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("pinned allowlist: parse: %w", err)
	}
	if doc.Schema != AllowlistSchema {
		return nil, fmt.Errorf("pinned allowlist: schema %q is not %q", doc.Schema, AllowlistSchema)
	}
	return &doc, nil
}
