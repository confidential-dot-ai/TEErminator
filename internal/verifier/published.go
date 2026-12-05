package verifier

// Deriving a ta_images remote's pins from what its router publishes: the
// Trust Authority's chain and its evidence over the mesh CA key, as
// `c8s verify --ta-images` does. The attester keeps the chain and the verified
// evidence: each attestation applies only the entries after the kept head, and
// verifies new evidence once the kept one nears published.MaxAge.

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/routes"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/release"
)

// defaultTDXTCBStatuses are the Intel TCB statuses a ta_images remote accepts
// on TDX when it names none, as c8s verify --ta-images does.
var defaultTDXTCBStatuses = []teetypes.TdxTcbStatus{teetypes.TdxUpToDate}

// derivedPins are the inputs a ta_images remote takes from the chain instead
// of from files.
type derivedPins struct {
	// ca is the mesh CA certificate the Trust Authority's evidence binds.
	ca *x509.Certificate
	// nodes are the node images the chain certifies.
	nodes refvalues.ReferenceValues
	// allowlist is the allowlist the cluster serves now, never nil: the
	// newest policy entry's, or the Trust Authority's seed before the first.
	allowlist []byte
	// routeDigest is the hex SHA-256 of the chain's route manifest.
	routeDigest string
	// policies are the Trust Authority's seed and every allowlist of the chain.
	policies []string
}

// publishedState is the chain and the Trust Authority evidence an attester
// keeps between attestations.
type publishedState struct {
	mu    sync.Mutex
	chain published.Chain
	// ca is the CA certificate of the verified evidence, issuedAt its time.
	ca       *x509.Certificate
	issuedAt time.Time
}

// derivePins extends the kept chain from the router, verifies new Trust
// Authority evidence when the kept one is near published.MaxAge, and returns
// the pins the chain names.
func (e *EndpointAttester) derivePins(ctx context.Context, pins platformPins) (*derivedPins, error) {
	s := &e.published
	s.mu.Lock()
	defer s.mu.Unlock()
	get := func(ctx context.Context, url string) ([]byte, error) {
		body, err := e.fetch(ctx, url, maxPolicyBytes)
		switch {
		case !errors.Is(err, errPolicyNotFound):
			return body, err
		case strings.Contains(url, published.LogPath):
			return nil, fmt.Errorf("the router publishes no Trust Authority chain at %s (route publication off, or a C8s release older than v0.131.0)", url)
		default:
			return nil, fmt.Errorf("the router publishes no Trust Authority evidence at %s (a C8s release older than v0.131.0)", url)
		}
	}
	base := e.attestURL.Scheme + "://" + e.attestURL.Host
	if s.chain.State == nil {
		trusted, err := e.loadReleases()
		if err != nil {
			return nil, err
		}
		s.chain.Release = trusted
	}
	if err := s.chain.Extend(ctx, get, base); err != nil {
		return nil, fmt.Errorf("the published chain: %w", err)
	}
	var operators []*ecdsa.PublicKey
	for i, k := range e.remote.OperatorKeys {
		keys, err := routes.ParsePublicKeys([]byte(k))
		if err != nil {
			return nil, fmt.Errorf("operator_keys[%d]: %w", i, err)
		}
		operators = append(operators, keys...)
	}
	if err := s.chain.SignedBy(operators); err != nil {
		return nil, err
	}
	// Evidence older than MaxAge-RenewInterval is read and verified again, and
	// a failure fails the attestation, so the kept evidence is never used
	// past MaxAge.
	if time.Since(s.issuedAt) > published.MaxAge-published.RenewInterval {
		ca, issuedAt, err := e.verifyTAEvidence(ctx, get, base, pins.tdxTCBStatuses)
		if err != nil {
			return nil, err
		}
		s.ca, s.issuedAt = ca, issuedAt
	}
	state := s.chain.State
	if state.Nodes == "" {
		return nil, errors.New("the chain holds no nodes entry: no node image is pinned by it")
	}
	if state.Routes == nil {
		return nil, errors.New("the chain holds no routes entry: no route digest is pinned by it")
	}
	nodes, err := refvalues.Parse([]byte(state.Nodes))
	if err != nil {
		return nil, fmt.Errorf("the chain's nodes: %w", err)
	}
	for _, img := range nodes.Images {
		if nodes.Family == teetypes.FamilyTDX && (img.Registers[1] == nil || img.Registers[2] == nil) {
			return nil, fmt.Errorf("the chain's node image %q leaves RTMR[1] or RTMR[2] unpinned, and a TDX launch digest covers the firmware alone", img.Name)
		}
	}
	route := sha256.Sum256(state.Routes.Manifest)
	return &derivedPins{ca: s.ca, nodes: nodes, allowlist: s.chain.Allowlist, routeDigest: hex.EncodeToString(route[:]), policies: s.chain.Policies}, nil
}

// loadRelease verifies one release directory; tests replace it.
var loadRelease = release.Load

// loadReleases verifies the remote's releases for the TEE of its ta_images
// file and returns what they let the chain hold.
func (e *EndpointAttester) loadReleases() (published.Release, error) {
	images, err := refvalues.Load(e.remote.TAImages)
	if err != nil {
		return published.Release{}, fmt.Errorf("ta_images: %w", err)
	}
	var trusted published.Release
	for _, dir := range e.remote.Releases {
		r, err := loadRelease(dir, images.Family, e.remote.SigstoreTrustedRoot)
		if err != nil {
			return published.Release{}, fmt.Errorf("release %s: %w", dir, err)
		}
		trusted.Merge(r)
	}
	for _, path := range e.remote.AppReleases {
		digests, err := release.LoadImages(path, e.remote.AppReleaseIdentity, e.remote.SigstoreTrustedRoot)
		if err != nil {
			return published.Release{}, err
		}
		trusted.AddImages(digests...)
	}
	return trusted, nil
}

// verifyTAEvidence reads the Trust Authority's mesh CA evidence and verifies
// it against an accepted Trust Authority build whose image the ta_images file
// names, with Intel collateral on TDX: statuses, or defaultTDXTCBStatuses when
// empty. It returns the CA certificate the evidence binds and the evidence's
// time.
func (e *EndpointAttester) verifyTAEvidence(ctx context.Context, get published.Getter, base string, statuses []teetypes.TdxTcbStatus) (*x509.Certificate, time.Time, error) {
	images, err := refvalues.Load(e.remote.TAImages)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("ta_images: %w", err)
	}
	evidence, err := published.ReadCAEvidence(ctx, get, base)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("the Trust Authority's evidence: %w", err)
	}
	ca, reportData, err := evidence.Check(&e.published.chain, time.Now())
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("the Trust Authority's evidence: %w", err)
	}
	accepted := published.AcceptedImages(e.published.chain.State, images)
	if len(accepted) == 0 {
		return nil, time.Time{}, errors.New("no Trust Authority build the chain accepts runs an image ta_images names")
	}
	var envelope teetypes.AttestationEvidence
	if err := json.Unmarshal(evidence.Evidence, &envelope); err != nil {
		return nil, time.Time{}, fmt.Errorf("the Trust Authority's evidence: envelope: %w", err)
	}
	platform := teetypes.NormalizePlatform(string(envelope.Platform))
	taPins := platformPins{tdxTCBStatuses: statuses}
	if platform.Family() == teetypes.FamilyTDX && len(statuses) == 0 {
		taPins.tdxTCBStatuses = defaultTDXTCBStatuses
	}
	res, err := verifyEvidence(attestationBundle{Platform: string(envelope.Platform), Evidence: envelope.Evidence}, reportData, taPins)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("the Trust Authority's evidence: %w", err)
	}
	if err := remote.EnforceImages(remote.VerifyResponse{Result: *res}, accepted, platform); err != nil {
		return nil, time.Time{}, fmt.Errorf("the Trust Authority's evidence: %w", err)
	}
	return ca, time.Unix(evidence.IssuedAt, 0), nil
}
