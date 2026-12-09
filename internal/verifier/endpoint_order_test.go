package verifier

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

// orderSession is one attestation the order test runs. With only remote set,
// to measuredRemote(), it passes every check; each orderFault breaks one.
type orderSession struct {
	remote config.Remote
	claims stubClaims
	spec   bundleSpec

	stamp            *pkix.Extension  // matched-workload stamp; nil is the golden one
	extraStamps      []pkix.Extension // further mesh-leaf extensions
	foreignMeshCA    bool             // the mesh leaf is issued by another CA
	foreignServingCA bool             // the serving leaf is issued by another CA
	untrustedACME    bool             // acme front door under a WebPKI root the attester lacks
	pinUnrelatedCA   bool             // `certs add` holds a CA that is not the committed one
	status           int              // non-zero: the front door answers this status
	plainHTTP        bool             // the front door answers without TLS
	onFixture        []func(*lbFixture)
}

// orderFault breaks one check of an otherwise passing attestation. wantErr is
// text only that check reports.
type orderFault struct {
	check   string
	wantErr string
	apply   func(*testing.T, *orderSession)
}

func (s *orderSession) attest(t *testing.T) error {
	t.Helper()
	stubEvidenceClaims(t, s.claims)

	stamp := stampExt(t, "api", "7", sha256Of(defaultAllowlistRaw))
	if s.stamp != nil {
		stamp = *s.stamp
	}
	opts := fixtureOpts{stampExts: append([]pkix.Extension{stamp}, s.extraStamps...)}
	if s.foreignMeshCA {
		opts.meshCA = mintCA(t, "foreign-mesh-ca")
	}
	if s.foreignServingCA || s.untrustedACME {
		opts.servingCA = mintCA(t, "foreign-serving-ca")
	}
	var webPKIRoots *x509.CertPool
	if s.untrustedACME {
		webPKIRoots = x509.NewCertPool()
		webPKIRoots.AddCert(mintCA(t, "unrelated-webpki-root").cert)
	}
	f := newLBFixture(t, opts)
	for _, edit := range s.onFixture {
		edit(f)
	}

	frontDoor := f.newServer(t, s.spec)
	url := frontDoor.URL
	if s.status != 0 || s.plainHTTP {
		url = s.wrappedFrontDoor(t, frontDoor)
	}
	var pinnedCAs []*x509.Certificate
	if s.pinUnrelatedCA {
		pinnedCAs = []*x509.Certificate{mintCA(t, "unrelated-ca").cert}
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(transport.CloseIdleConnections)
	ea, err := NewEndpointAttester(url, &http.Client{Transport: transport}, s.remote, pinnedCAs, webPKIRoots)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ea.Attest(context.Background())
	return err
}

// wrappedFrontDoor serves the fixture's bundle with the session's status, or
// without TLS, and returns the URL to attest.
func (s *orderSession) wrappedFrontDoor(t *testing.T, frontDoor *httptest.Server) string {
	t.Helper()
	bundle := frontDoor.Config.Handler
	handler := bundle
	if s.status != 0 {
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			served := httptest.NewRecorder()
			bundle.ServeHTTP(served, r)
			w.WriteHeader(s.status)
			_, _ = w.Write(served.Body.Bytes())
		})
	}
	if s.plainHTTP {
		plain := httptest.NewServer(handler)
		t.Cleanup(plain.Close)
		return plain.URL
	}
	sameLeaf := httptest.NewUnstartedServer(handler)
	sameLeaf.TLS = frontDoor.TLS
	sameLeaf.StartTLS()
	t.Cleanup(sameLeaf.Close)
	return sameLeaf.URL
}

// TestAttestLBCheckOrder pins the order of the attest-lb checks. For each pair
// of checks that run one after the other, an attestation with the later fault
// alone reports the later check, and one with both faults reports the earlier.
// The labels (a) to (j) are the step comments in attest.
func TestAttestLBCheckOrder(t *testing.T) {
	text := func(s string) *string { return &s }
	otherPolicy := "sha256:" + strings.Repeat("ab", 32)

	badConfig := orderFault{"configuration", "configuration error: route_digest", func(_ *testing.T, s *orderSession) {
		s.remote.RouteDigests = []string{strings.Repeat("AB", RouteDigestSize)}
	}}
	non200 := orderFault{"response status", "attestation endpoint returned 502", func(_ *testing.T, s *orderSession) {
		s.status = http.StatusBadGateway
	}}
	noServingLeaf := orderFault{"(a) serving leaf", "no TLS peer certificate", func(_ *testing.T, s *orderSession) {
		s.plainHTTP = true
	}}
	oversize := orderFault{"(b) bundle size", "decode bundle", func(_ *testing.T, s *orderSession) {
		s.spec.evidence = func(reportData []byte) json.RawMessage {
			padded, _ := json.Marshal(map[string]string{
				"report_data": base64.RawURLEncoding.EncodeToString(reportData),
				"pad":         strings.Repeat("x", 1<<20),
			})
			return padded
		}
	}}
	version := orderFault{"(b) version", "does not match the required binding identifier", func(_ *testing.T, s *orderSession) {
		s.spec.version = "c8s-verify/v1"
	}}
	nonce := orderFault{"(b) nonce echo", "nonce mismatch", func(_ *testing.T, s *orderSession) {
		s.spec.echoNonce = "bm90LXRoZS1ub25jZQ"
	}}
	frontDoorMode := orderFault{"(b) front-door mode", "unsupported front_door_mode", func(_ *testing.T, s *orderSession) {
		s.spec.frontDoorMode = frontDoorModeWebPKI
	}}
	noRouteDigest := orderFault{"(b) route digest present", "no route_digest", func(_ *testing.T, s *orderSession) {
		s.spec.routeDigest = text("")
	}}
	badRouteDigest := orderFault{"(b) route digest syntax", "bundle: route digest", func(_ *testing.T, s *orderSession) {
		s.spec.routeDigest = text("zz")
	}}
	noChain := orderFault{"(c) served chain present", "no ta_cert_pem", func(_ *testing.T, s *orderSession) {
		s.spec.certField = certFieldBeforeV0109
	}}
	chainWithoutCA := orderFault{"(c) served chain holds a CA", "no issuing CA after the mesh leaf", func(_ *testing.T, s *orderSession) {
		s.onFixture = append(s.onFixture, func(f *lbFixture) { s.spec.taPEM = string(f.mesh.pem) })
	}}
	committedCANotServed := orderFault{"(c) committed CA", "no served CA matches", func(_ *testing.T, s *orderSession) {
		s.spec.meshCAHash = make([]byte, 32)
	}}
	proofAlgorithm := orderFault{"(d) proof algorithm", "unsupported identity-proof algorithm", func(_ *testing.T, s *orderSession) {
		s.spec.algorithm = "ecdsa-sha256"
	}}
	proofLeafHash := orderFault{"(d) proof leaf hash", "leaf_sha256 does not match", func(t *testing.T, s *orderSession) {
		s.onFixture = append(s.onFixture, func(f *lbFixture) {
			s.spec.taPEM = string(mintLeaf(t, f.ca, "mesh-leaf", nil).pem) + string(f.ca.pem)
		})
	}}
	evidence := orderFault{"(e) evidence", "stub evidence: report_data does not match", func(_ *testing.T, s *orderSession) {
		s.spec.evidence = func([]byte) json.RawMessage { return json.RawMessage(`{"report_data":""}`) }
	}}
	possession := orderFault{"(f) proof of possession", "identity proof signature", func(_ *testing.T, s *orderSession) {
		s.spec.breakSig = true
	}}
	meshLeafChain := orderFault{"(g) mesh-leaf chain", "attest-lb: mesh leaf:", func(_ *testing.T, s *orderSession) {
		s.foreignMeshCA = true
	}}
	taServingLeaf := orderFault{"(h) ta serving leaf", "attest-lb: serving leaf:", func(_ *testing.T, s *orderSession) {
		s.foreignServingCA = true
	}}
	acmeServingLeaf := orderFault{"(h) acme serving leaf", "attest-lb: ACME serving leaf:", func(_ *testing.T, s *orderSession) {
		s.untrustedACME = true
		s.spec.frontDoorMode = frontDoorModeACME
	}}
	launchDigest := orderFault{"(i) launch digest", "not in the allowlist", func(_ *testing.T, s *orderSession) {
		s.remote.Measurements = []string{launchDigestHex("deadbeef")}
	}}
	platformPin := orderFault{"(i') platform pin", "init-data pin", func(_ *testing.T, s *orderSession) {
		s.claims.initDataMatch = sha256Of([]byte("committed"))
		s.remote.InitDataDigest = hexOf(sha256Of([]byte("other")))
	}}
	damagedStamp := orderFault{"(j) matched-workload stamp", "attest-lb: workload policy: armtls", func(t *testing.T, s *orderSession) {
		golden := stampExt(t, "api", "7", sha256Of(defaultAllowlistRaw))
		s.stamp = &pkix.Extension{Id: golden.Id, Value: golden.Value[:len(golden.Value)-2]}
	}}
	damagedSandboxID := orderFault{"(j) sandbox ID", "attest-lb: sandbox ID:", func(t *testing.T, s *orderSession) {
		s.extraStamps = append(s.extraStamps, sandboxExt(t, "a b"))
	}}
	sandboxIDPin := orderFault{"(j) sandbox ID pin", "sandbox ID pin", func(_ *testing.T, s *orderSession) {
		s.remote.SandboxID = "abc123"
	}}
	damagedComponentSet := orderFault{"(j) component set", "attest-lb: component set:", func(t *testing.T, s *orderSession) {
		componentSetOID := componentSetExt(t, "0.43.0", make([]byte, 32)).Id
		s.extraStamps = append(s.extraStamps, pkix.Extension{Id: componentSetOID, Value: []byte{0x30, 0x00}})
	}}
	componentSetPin := orderFault{"(j) component set pin", "carries no component set", func(_ *testing.T, s *orderSession) {
		s.remote.ComponentSets = []string{"0.43.0"}
	}}
	allowlistFile := orderFault{"(j) pinned allowlist file", "read pinned allowlist", func(t *testing.T, s *orderSession) {
		s.remote.AllowlistPath = filepath.Join(t.TempDir(), "missing.json")
	}}
	workloadName := orderFault{"(j) workload name", `stamped for workload "api"`, func(_ *testing.T, s *orderSession) {
		s.remote.WorkloadName = "other"
	}}
	meshCAPin := orderFault{"mesh-CA pin", "mesh_ca_not_pinned", func(_ *testing.T, s *orderSession) {
		s.pinUnrelatedCA = true
	}}
	tdxCompleteness := orderFault{"TDX completeness", "deployment-class trust over TDX evidence", func(_ *testing.T, s *orderSession) {
		s.claims = tdxStubClaims()
		s.spec.platform = "tdx"
		s.remote.Measurements = []string{mrtdHex}
	}}
	// A TDX node whose RTMR[3] is still its seed measured no policy, so a
	// pinned policy history has nothing to judge.
	policyHistory := orderFault{"policy history", "policy_history_absent", func(t *testing.T, s *orderSession) {
		s.claims = tdxStubClaims()
		s.spec.platform = "tdx"
		s.remote.ImageManifestPath, s.remote.Measurements = pinManifest(t), nil
		s.remote.ExpectedRTMR3 = rtmr3Hex
		s.remote.PinnedPolicies = []string{otherPolicy}
	}}
	route := orderFault{"route", "the router attests", func(_ *testing.T, s *orderSession) {
		s.remote.RouteDigests = []string{strings.Repeat("6b", RouteDigestSize)}
	}}

	for _, pair := range [][2]orderFault{
		{badConfig, non200},
		{non200, noServingLeaf},
		{noServingLeaf, oversize},
		{oversize, version},
		{version, nonce},
		{nonce, frontDoorMode},
		{frontDoorMode, noRouteDigest},
		{frontDoorMode, badRouteDigest},
		{noRouteDigest, noChain},
		{badRouteDigest, noChain},
		{noChain, chainWithoutCA},
		{chainWithoutCA, committedCANotServed},
		{committedCANotServed, proofAlgorithm},
		{proofAlgorithm, proofLeafHash},
		{proofLeafHash, evidence},
		{evidence, possession},
		{possession, meshLeafChain},
		{meshLeafChain, taServingLeaf},
		{meshLeafChain, acmeServingLeaf},
		{taServingLeaf, launchDigest},
		{acmeServingLeaf, launchDigest},
		{launchDigest, platformPin},
		{platformPin, damagedStamp},
		{damagedStamp, damagedSandboxID},
		{damagedSandboxID, sandboxIDPin},
		{sandboxIDPin, damagedComponentSet},
		{damagedComponentSet, componentSetPin},
		{componentSetPin, allowlistFile},
		{allowlistFile, workloadName},
		{workloadName, meshCAPin},
		{meshCAPin, tdxCompleteness},
		// TDX completeness and the policy history cannot fail together: a
		// history pin needs an RTMR[3] seed, the seed needs an image
		// manifest, and a manifest satisfies completeness.
		{meshCAPin, policyHistory},
		{policyHistory, route},
	} {
		earlier, later := pair[0], pair[1]
		t.Run(earlier.check+" before "+later.check, func(t *testing.T) {
			laterAlone := &orderSession{remote: measuredRemote()}
			later.apply(t, laterAlone)
			if err := laterAlone.attest(t); err == nil || !strings.Contains(err.Error(), later.wantErr) {
				t.Fatalf("%s fault alone: Attest() = %v, want an error containing %q", later.check, err, later.wantErr)
			}
			both := &orderSession{remote: measuredRemote()}
			later.apply(t, both)
			earlier.apply(t, both)
			if err := both.attest(t); err == nil || !strings.Contains(err.Error(), earlier.wantErr) {
				t.Fatalf("both faults: Attest() = %v, want the %s error containing %q", err, earlier.check, earlier.wantErr)
			}
		})
	}
}
