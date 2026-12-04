package verifier

// Verifying a remote from a policy pin. The client verifies the cluster's
// policy log under the pin and takes from it what it otherwise needs out of
// band: the node images and their RTMR[3] origin, the routes, the allowlist
// and the mesh CA. The Trust Authority stamps its log head into the mesh
// leaf, and the node's RTMR[3] proves the newest policy entry it adopted,
// its position.

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/policylog"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
)

const (
	// PolicyPolicySigned means the policy log, verified under the remote's
	// policy pin, names the allowlist the mesh leaf was issued under and
	// every position the node's RTMR[3] proves.
	PolicyPolicySigned = "policy-signed"
	// RoutePolicySigned means a policy entry of the verified log names the
	// attested route digest.
	RoutePolicySigned = "policy-signed"
)

// policyPin is how an attester verifies a policy-pinned remote.
type policyPin struct {
	pin policylog.Pin
	// seed is the remote's log_floor, nil without one.
	seed          *policylog.Ref
	allowUnproven bool
	floors        floorStore
	limits        LogLimits
	// retryDelay is how long Attest waits before it attests again when the
	// head stamp names an entry the fetched log does not hold, or the node is
	// behind the stamped head.
	retryDelay time.Duration
}

// logRetryDelay is how far a router's copy of the log, and a node, may trail
// the Trust Authority: each refreshes at most this often.
const logRetryDelay = 5 * time.Second

// newPolicyPin reads the policy pin of r, nil when r has none.
func newPolicyPin(r config.Remote) (*policyPin, error) {
	if r.PolicyPin == "" {
		return nil, nil
	}
	pin, err := policylog.ParsePin(r.PolicyPin)
	if err != nil {
		return nil, fmt.Errorf("policy_pin: %w", err)
	}
	p := &policyPin{pin: pin, allowUnproven: r.AllowUnprovenPosition, retryDelay: logRetryDelay}
	if r.LogFloor != "" {
		seed, err := policylog.ParseRef(r.LogFloor)
		if err != nil {
			return nil, fmt.Errorf("log_floor: %w", err)
		}
		p.seed = &seed
	}
	if p.floors.dir, err = config.StateDir(); err != nil {
		return nil, fmt.Errorf("policy_pin: locate the log floor: %w", err)
	}
	return p, nil
}

func (p *policyPin) fetchLog(ctx context.Context, client *http.Client, attestURL *url.URL) (*policylog.Log, error) {
	origin := &url.URL{Scheme: attestURL.Scheme, Host: attestURL.Host}
	return fetchLog(ctx, client, origin, p.pin, p.limits)
}

// pinnedEvidence is what the policy log checks read from a verified bundle.
type pinnedEvidence struct {
	res         *teetypes.VerificationResult
	platform    teetypes.PlatformType
	meshLeaf    *x509.Certificate
	committedCA *x509.Certificate
	measured    []string
	routeDigest [RouteDigestSize]byte
}

// checkPolicyLog checks verified evidence against the policy log, in order:
// the mesh CA, the router leaf's validity and head stamp, the node image and
// position, freshness, the stamped and attested documents, and the floor.
// It records the result on v and raises the stored floor last. Every refusal
// carries a policylog code.
func (e *EndpointAttester) checkPolicyLog(policyLog *policylog.Log, in pinnedEvidence, v *SessionVerdict) error {
	p := e.policy
	key, _ := in.committedCA.PublicKey.(*ecdsa.PublicKey) // CheckCA refuses nil
	if err := policyLog.CheckCA(key); err != nil {
		return err
	}
	if err := policylog.CheckLeaf(in.meshLeaf.NotBefore, in.meshLeaf.NotAfter, time.Now()); err != nil {
		return err
	}
	stamp, err := headStampFromCert(in.meshLeaf)
	if err != nil {
		return err
	}
	if err := policyLog.CheckStamp(stamp); err != nil {
		return err
	}
	images, err := policyLog.NodeImages(stamp)
	if err != nil {
		return err
	}
	image, lines, err := matchNodeImage(images, in.res, in.platform, in.measured)
	if err != nil {
		return err
	}
	proven := !isSNPPlatform(in.platform)
	var position policylog.Ref
	if proven {
		position, err = policyLog.Position(lines)
	} else {
		position, err = policyLog.UnprovenPosition(stamp, p.allowUnproven)
	}
	if err != nil {
		return err
	}
	if err := policyLog.CheckNodeImage(position.Seq, image); err != nil {
		return err
	}
	if err := policyLog.CheckFresh(position.Seq, stamp); err != nil {
		return err
	}
	if v.Stamp == nil {
		return &policylog.Error{Code: policylog.CodeStateMismatch, Err: errors.New("the mesh leaf carries no allowlist stamp to check against the log")}
	}
	if err := policyLog.CheckState(position.Seq, stamp, [sha256.Size]byte(v.Stamp.AllowlistDigest), in.routeDigest); err != nil {
		return err
	}
	stored, ok, err := p.floors.load(p.pin)
	if err != nil {
		return err
	}
	var floors []policylog.Ref
	if p.seed != nil {
		floors = append(floors, *p.seed)
	}
	if ok {
		floors = append(floors, stored)
	}
	for _, floor := range floors {
		if err := policyLog.CheckFloor(position.Seq, floor); err != nil {
			return err
		}
	}

	v.TrustMode = TrustSpecificCluster
	v.Cluster = policyLog.Cluster
	v.LogHead = policyLog.Head.String()
	v.Position = position.String()
	v.PositionProven = proven
	v.NodeImage = image.Name
	v.MeasuredPolicies = lines
	v.PolicyCheck = PolicyPolicySigned
	v.RouteCheck = RoutePolicySigned
	if !proven {
		v.addWarning("the node has no runtime register, so the Trust Authority's head stamp, not a register, vouches for its log position")
	}
	return p.floors.raise(p.pin, position)
}

// nodeImageMeasurements are the platform measurements of a node image.
type nodeImageMeasurements struct {
	Measurement *string   `json:"measurement"`
	MRTD        *string   `json:"mrtd"`
	RTMR        []*string `json:"rtmr"`
}

// matchNodeImage returns the image whose platform measurements the evidence
// matches and whose launch file its binding commits, with the journal lines
// that binding proves. A TDX image must pin RTMR[1] and RTMR[2], or it would
// pin the firmware alone.
func matchNodeImage(images []policylog.NodeImage, res *teetypes.VerificationResult, platform teetypes.PlatformType, measured []string) (policylog.NodeImage, []string, error) {
	if len(measured) > maxMeasuredPolicies {
		return policylog.NodeImage{}, nil, &policylog.Error{Code: policylog.CodeJournalUnmapped, Err: fmt.Errorf("the bundle lists %d measured policies, more than %d", len(measured), maxMeasuredPolicies)}
	}
	launch, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(res.Claims.LaunchDigest)))
	if err != nil || len(launch) == 0 {
		return policylog.NodeImage{}, nil, &policylog.Error{Code: policylog.CodeNodeImageDenied, Err: fmt.Errorf("the launch digest %q is malformed", res.Claims.LaunchDigest)}
	}
	reason := errors.New("no eligible node image has the evidence's platform measurements")
	for _, image := range images {
		if !measurementsMatch(image, res, platform, launch) {
			continue
		}
		k, err := runtimemeasure.MatchLaunchFileDigestPrefix(res, image.LaunchFileDigest, measured)
		if err != nil {
			reason = fmt.Errorf("node image %q: %w", image.Name, err)
			continue
		}
		return image, measured[:k:k], nil
	}
	return policylog.NodeImage{}, nil, &policylog.Error{Code: policylog.CodeNodeImageDenied, Err: reason}
}

func measurementsMatch(image policylog.NodeImage, res *teetypes.VerificationResult, platform teetypes.PlatformType, launch []byte) bool {
	var m nodeImageMeasurements
	if err := json.Unmarshal(image.Image, &m); err != nil {
		return false
	}
	equal := func(want *string, got []byte) bool {
		return want != nil && strings.EqualFold(*want, hex.EncodeToString(got))
	}
	switch {
	case image.TEE == "tdx" && isTDXPlatform(platform):
		if !equal(m.MRTD, launch) || len(m.RTMR) < 3 {
			return false
		}
		for idx := 1; idx <= 2; idx++ {
			got, err := rtmrClaim(res, idx)
			if err != nil || !equal(m.RTMR[idx], got) {
				return false
			}
		}
		return true
	case image.TEE == "sev-snp" && isSNPPlatform(platform):
		return equal(m.Measurement, launch)
	}
	return false
}

// evidenceInvalid tags an evidence or transcript failure on a policy-pinned
// remote, whose refusals each carry a code.
func (e *EndpointAttester) evidenceInvalid(err error) error {
	if e.policy == nil {
		return err
	}
	return &policylog.Error{Code: policylog.CodeEvidenceInvalid, Err: err}
}
