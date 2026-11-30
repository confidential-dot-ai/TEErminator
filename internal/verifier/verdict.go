package verifier

import (
	"time"

	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/armtls"
)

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
	// SandboxID is the CRI pod sandbox ID the Trust Authority stamped on the
	// mesh leaf, "" when it carries none. CA-vouched, like Stamp.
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
// INVARIANT: w holds no text the remote chose; MCP clients are told to trust it.
func (v *SessionVerdict) addWarning(w string) {
	if v.Warning != "" {
		v.Warning += "; "
	}
	v.Warning += w
}
