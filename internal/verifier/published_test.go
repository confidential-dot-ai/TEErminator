package verifier

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/refvalues"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/allowlist"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/cdschain"
	"github.com/confidential-dot-ai/confidential-kubernetes/pkg/published"
)

var (
	taMRTD, taRTMR1, taRTMR2 = launchDigestHex("ta"), launchDigestHex("ta rtmr1"), launchDigestHex("ta rtmr2")
	nodeRTMR1, nodeRTMR2     = launchDigestHex("node rtmr1"), launchDigestHex("node rtmr2")
	nodeLaunchFileDigest     = sha512.Sum384([]byte("schemaVersion: c8s-worker/v1\n"))
)

// taLaunchFile is a Trust Authority launch file with an empty workloads seed.
const taLaunchFile = "schemaVersion: c8s-ta/v1\nworkloads: '{\"schema\":\"c8s.allowlist/v1\",\"workloads\":{}}'\n"

// taFixture is a router's chain and its Trust Authority's mesh CA evidence,
// published beside the lbFixture's attest-lb bundle.
type taFixture struct {
	lb       *lbFixture
	operator *ecdsa.PrivateKey
	entries  []cdschain.Entry
	evidence published.CAEvidence
	// taClaims are what the Trust Authority's evidence verifies to.
	taClaims map[string]any
	// measured is the node's measured-policy journal, rtmr3 the register it
	// quotes.
	measured []string
	rtmr3    [runtimemeasure.Size]byte
	// evidenceReads counts the reads of the evidence.
	evidenceReads int
	// missing is a path the router answers 404.
	missing string
	// tcbStatuses are the TDX TCB statuses each evidence was last verified
	// with, by attester: "ta" or "" for the router.
	tcbStatuses map[string][]teetypes.TdxTcbStatus
	// nodes is the chain's nodes entry, release what the remote's releases
	// admit.
	nodes   string
	release published.Release
}

// fixtureRelease is a release of the node images nodes names and the images
// of seed.
func fixtureRelease(t *testing.T, nodes string, seed []byte) published.Release {
	t.Helper()
	values, err := refvalues.Parse([]byte(nodes))
	if err != nil {
		t.Fatal(err)
	}
	r, err := published.NewRelease(nil, seed, []byte(`{"schema":"c8s.allowlist/v1","workloads":{}}`), values)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// newTAFixture builds a cluster whose genesis its operator signs and whose
// operator keys also list listed.
func newTAFixture(t *testing.T, listed ...*ecdsa.PublicKey) *taFixture {
	t.Helper()
	al, err := allowlist.ParseJSON(defaultAllowlistRaw)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := al.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	operator, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &taFixture{lb: newLBFixture(t, fixtureOpts{allowlistRaw: policy}), operator: operator, tcbStatuses: map[string][]teetypes.TdxTcbStatus{}}
	operatorPEM := publicKeyPEM(t, &operator.PublicKey)
	operatorKeys := operatorPEM
	for _, k := range listed {
		operatorKeys += publicKeyPEM(t, k)
	}
	caPEM, err := cdschain.PublicKeyPEM(f.lb.ca.cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	build := `{"schema_version":"2","tee":"tdx","measurements":[{"name":"ta","mrtd":"` + taMRTD + `","rtmr":[null,"` + taRTMR1 + `","` + taRTMR2 +
		`",null],"launch_file":` + strconv.Quote(taLaunchFile) + `}]}`
	genesis, _ := json.Marshal(cdschain.Genesis{Endpoints: []string{"ta.example:8443"}, Members: []string{operatorPEM}, OperatorKeys: operatorKeys,
		CAKey: caPEM, Accepted: []cdschain.Build{{Measurements: build, Version: "v1.0.0"}}})
	f.append(t, cdschain.TypeGenesis, json.RawMessage(genesis))
	nodes := `{"schema_version":"2","tee":"tdx","measurements":[{"name":"worker","mrtd":"` + launchDigestHex("a1") + `","rtmr":[null,"` + nodeRTMR1 + `","` +
		nodeRTMR2 + `",null],"launch_file_digest":"` + hex.EncodeToString(nodeLaunchFileDigest[:]) + `"}]}`
	f.append(t, cdschain.TypeNodes, cdschain.Nodes{Nodes: nodes})
	f.append(t, cdschain.TypePolicy, cdschain.Policy{Allowlist: policy})
	f.nodes, f.release = nodes, fixtureRelease(t, nodes, policy)
	orig := loadRelease
	t.Cleanup(func() { loadRelease = orig })
	loadRelease = func(string, teetypes.Family, string) (published.Release, error) { return f.release, nil }
	f.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: []byte("fixture route manifest")})

	launchDigest, err := runtimemeasure.LaunchFileDigest(teetypes.FamilyTDX, []byte(taLaunchFile))
	if err != nil {
		t.Fatal(err)
	}
	taRTMR3 := runtimemeasure.Extend(runtimemeasure.Zero, [runtimemeasure.Size]byte(launchDigest))
	f.taClaims = map[string]any{"rtmr_1": taRTMR1, "rtmr_2": taRTMR2, "rtmr_3": hex.EncodeToString(taRTMR3[:])}
	f.measured = []string{published.PolicyDigest(policy), published.PolicyDigest([]byte("a policy applied after the quote"))}
	f.rtmr3 = runtimemeasure.FromDigestsSeeded(runtimemeasure.Extend(runtimemeasure.Zero, nodeLaunchFileDigest), f.measured[:1])
	f.evidence = published.CAEvidence{Cluster: "lane", CACert: string(f.lb.ca.pem), IssuedAt: time.Now().Add(-time.Minute).Unix()}
	f.attestHead(t)
	return f
}

// append signs payload as the chain's next entry.
func (f *taFixture) append(t *testing.T, typ cdschain.Type, payload any) {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	body := cdschain.Body{Cluster: "lane", Seq: uint64(len(f.entries)), Type: typ, Payload: data}
	if len(f.entries) > 0 {
		body.Prev = f.entries[len(f.entries)-1].Hash()
	}
	e, err := cdschain.Sign(f.operator, body)
	if err != nil {
		t.Fatal(err)
	}
	f.entries = append(f.entries, e)
}

// attestHead has the Trust Authority attest the chain's current head.
func (f *taFixture) attestHead(t *testing.T) {
	t.Helper()
	last := f.entries[len(f.entries)-1]
	f.evidence.Genesis = f.entries[0].Hash()
	f.evidence.Head = published.HeadRef{Seq: uint64(len(f.entries) - 1), Hash: last.Hash()}
	reportData, err := published.ReportData(f.evidence.Cluster, f.lb.ca.cert.PublicKey, f.evidence.Genesis, f.evidence.Head, f.evidence.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	inner, _ := json.Marshal(map[string]string{"report_data": base64.RawURLEncoding.EncodeToString(reportData), "attester": "ta"})
	f.evidence.Evidence, _ = json.Marshal(teetypes.AttestationEvidence{Platform: teetypes.PlatformTDX, Evidence: inner})
}

// serve publishes the chain, two entries a page, and the evidence beside the
// attest-lb bundle.
func (f *taFixture) serve(t *testing.T) *httptest.Server {
	t.Helper()
	ts := f.lb.newServer(t, bundleSpec{platform: "tdx", measuredPolicies: f.measured, published: func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case f.missing:
			http.NotFound(w, r)
		case published.LogPath:
			from, _ := strconv.Atoi(r.URL.Query().Get("from"))
			end := min(len(f.entries), from+2)
			page := struct {
				Entries []cdschain.Entry `json:"entries"`
				Head    cdschain.Head    `json:"head"`
			}{Entries: []cdschain.Entry{}}
			if from < end {
				page.Entries = f.entries[from:end]
			}
			_ = json.NewEncoder(w).Encode(page)
		case published.CAEvidencePath:
			f.evidenceReads++
			_ = json.NewEncoder(w).Encode(f.evidence)
		default:
			http.NotFound(w, r)
		}
	}})
	return ts
}

// stubVerifier verifies the router's and the Trust Authority's evidence by
// report data alone, and returns the claims of the guest each comes from.
func (f *taFixture) stubVerifier(t *testing.T) {
	orig := verifyEvidence
	t.Cleanup(func() { verifyEvidence = orig })
	verifyEvidence = func(b attestationBundle, expected []byte, pins platformPins) (*teetypes.VerificationResult, error) {
		var ev struct {
			ReportData string `json:"report_data"`
			Attester   string `json:"attester"`
		}
		if err := json.Unmarshal(b.Evidence, &ev); err != nil {
			return nil, err
		}
		if got, _ := base64.RawURLEncoding.DecodeString(ev.ReportData); !bytes.Equal(got, expected) {
			return nil, errors.New("stub evidence: report_data mismatch")
		}
		f.tcbStatuses[ev.Attester] = pins.tdxTCBStatuses
		claims := teetypes.Claims{LaunchDigest: launchDigestHex("a1"),
			PlatformData: map[string]any{"rtmr_1": nodeRTMR1, "rtmr_2": nodeRTMR2, "rtmr_3": hex.EncodeToString(f.rtmr3[:])}}
		if ev.Attester == "ta" {
			claims = teetypes.Claims{LaunchDigest: taMRTD, PlatformData: f.taClaims}
		}
		return &teetypes.VerificationResult{SignatureValid: true, Platform: teetypes.PlatformType(b.Platform), Claims: claims,
			TCBStatus: &teetypes.DcapVerificationStatus{TCBStatus: teetypes.TdxUpToDate}}, nil
	}
}

func publicKeyPEM(t *testing.T, k *ecdsa.PublicKey) string {
	t.Helper()
	p, err := cdschain.PublicKeyPEM(k)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// taImagesRemote is an attest-lb remote whose ta_images file names the image
// of launch digest mrtd and that accepts the cluster of operator.
func taImagesRemote(t *testing.T, mrtd string, operator *ecdsa.PublicKey) config.Remote {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ta-images.json")
	doc := `{"schema_version":"1","tee":"tdx","measurements":[{"name":"ta","mrtd":"` + mrtd + `","rtmr":[null,"` + taRTMR1 + `","` + taRTMR2 + `",null]}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Remote{Mode: config.AttestEndpoint, TAImages: path, OperatorKeys: []string{publicKeyPEM(t, operator)},
		Releases: []string{"release"}, SigstoreTrustedRoot: "trusted_root.json"}
}

// A ta_images remote takes the mesh CA, node image, allowlist, route digest
// and policy history from the chain, and replays RTMR[3] from the node
// image's launch_file_digest.
func TestTAImagesDerivesPins(t *testing.T) {
	f := newTAFixture(t)
	f.stubVerifier(t)
	ea := newLBAttester(t, f.serve(t), taImagesRemote(t, taMRTD, &f.operator.PublicKey), nil)
	v, err := ea.Attest(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if v.Partial || v.TrustMode != TrustSpecificCluster || v.PolicyCheck != PolicyPinned || v.RouteCheck != RoutePinned || v.WorkloadName != "api" {
		t.Errorf("verdict = %+v; want a full specific-cluster verdict with pinned policies and route", v)
	}
	if !slices.Equal(v.MeasuredPolicies, f.measured[:1]) {
		t.Errorf("measured policies = %v, want the prefix RTMR[3] proves %v", v.MeasuredPolicies, f.measured[:1])
	}
	upToDate := []teetypes.TdxTcbStatus{teetypes.TdxUpToDate}
	if !slices.Equal(f.tcbStatuses["ta"], upToDate) || !slices.Equal(f.tcbStatuses[""], upToDate) {
		t.Errorf("TCB statuses = %v, want both quotes checked with UpToDate by default", f.tcbStatuses)
	}

	// The next attestation applies the new entries to the kept chain and
	// keeps the verified evidence: a new routes entry is the route digest
	// from then on.
	f.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: []byte("another route manifest")})
	if _, err := ea.Attest(t.Context()); err == nil || !strings.Contains(err.Error(), "route digest") {
		t.Fatalf("Attest() after a new routes entry = %v, want a route digest mismatch", err)
	}
	if f.evidenceReads != 1 {
		t.Errorf("evidence read %d times, want once while it is fresh", f.evidenceReads)
	}

	// Evidence near published.MaxAge is read and verified again.
	ea.published.issuedAt = ea.published.issuedAt.Add(-published.MaxAge)
	f.attestHead(t)
	if _, err := ea.Attest(t.Context()); err == nil || !strings.Contains(err.Error(), "route digest") || f.evidenceReads != 2 {
		t.Fatalf("Attest() with aged evidence = %v after %d evidence reads, want the evidence read again", err, f.evidenceReads)
	}

	// A router that serves another chain after the kept head fails.
	f.entries = f.entries[:len(f.entries)-1]
	f.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: []byte("a forked route manifest")})
	f.append(t, cdschain.TypeRoutes, cdschain.Routes{Manifest: []byte("fixture route manifest")})
	if _, err := ea.Attest(t.Context()); err == nil || !strings.Contains(err.Error(), "the published chain") {
		t.Fatalf("Attest() on a forked chain = %v, want it refused", err)
	}
}

// An explicit tdx_tcb_status holds both the Trust Authority's and the
// router's quote.
func TestTAImagesTDXTCBStatus(t *testing.T) {
	f := newTAFixture(t)
	f.stubVerifier(t)
	r := taImagesRemote(t, taMRTD, &f.operator.PublicKey)
	r.TDXTCBStatus = []string{"UpToDate", "SWHardeningNeeded"}
	if _, err := newLBAttester(t, f.serve(t), r, nil).Attest(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []teetypes.TdxTcbStatus{teetypes.TdxUpToDate, teetypes.TdxSWHardeningNeeded}
	if !slices.Equal(f.tcbStatuses["ta"], want) || !slices.Equal(f.tcbStatuses[""], want) {
		t.Errorf("TCB statuses = %v, want %v for both quotes", f.tcbStatuses, want)
	}
}

// Each input a ta_images remote rests on is refused when it does not hold.
func TestTAImagesRefuses(t *testing.T) {
	tests := []struct {
		name string
		edit func(*testing.T, *taFixture)
		mrtd string
		want string
	}{
		{name: "image not accepted", mrtd: launchDigestHex("other"), want: "no Trust Authority build"},
		{name: "another launch file", edit: func(_ *testing.T, f *taFixture) { f.taClaims["rtmr_3"] = strings.Repeat("00", 48) }, want: "expected launch binding"},
		{name: "another mesh CA", edit: func(t *testing.T, f *taFixture) {
			f.lb = newLBFixture(t, fixtureOpts{allowlistRaw: f.lb.allowlistRaw})
		}, want: "the router's mesh CA"},
		{name: "node not certified", edit: func(_ *testing.T, f *taFixture) { f.rtmr3 = [runtimemeasure.Size]byte{1} }, want: "the chain's node images"},
		{name: "history policy not in the chain", edit: func(_ *testing.T, f *taFixture) {
			f.measured = []string{published.PolicyDigest([]byte("a policy the chain never held"))}
			f.rtmr3 = runtimemeasure.FromDigestsSeeded(runtimemeasure.Extend(runtimemeasure.Zero, nodeLaunchFileDigest), f.measured)
		}, want: "policy_history_not_pinned"},
		{name: "stamp not the newest allowlist", edit: func(t *testing.T, f *taFixture) {
			newer, _ := json.Marshal(map[string]any{"schema": "c8s.allowlist/v1", "workloads": map[string]any{"api": map[string]any{"containers": []any{}}, "web": map[string]any{"containers": []any{}}}})
			al, err := allowlist.ParseJSON(newer)
			if err != nil {
				t.Fatal(err)
			}
			canonical, err := al.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			f.append(t, cdschain.TypePolicy, cdschain.Policy{Allowlist: canonical})
			f.attestHead(t)
		}, want: "stamped allowlist digest does not match"},
		{name: "node image of no release", edit: func(t *testing.T, f *taFixture) {
			f.release = fixtureRelease(t, strings.Replace(f.nodes, launchDigestHex("a1"), launchDigestHex("other"), 1), f.lb.allowlistRaw)
		}, want: "not a node image of a release you trust"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newTAFixture(t)
			if tt.edit != nil {
				tt.edit(t, f)
			}
			mrtd := taMRTD
			if tt.mrtd != "" {
				mrtd = tt.mrtd
			}
			f.stubVerifier(t)
			ea := newLBAttester(t, f.serve(t), taImagesRemote(t, mrtd, &f.operator.PublicKey), nil)
			if _, err := ea.Attest(t.Context()); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Attest() = %v, want an error naming %q", err, tt.want)
			}
		})
	}
}

// A ta_images remote accepts only a chain whose genesis an operator key it
// pins signed: another operator's cluster on the same Trust Authority image
// is refused, even when its genesis lists the pinned key.
func TestTAImagesOperatorKey(t *testing.T) {
	pinned, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]*taFixture{
		"another operator's cluster":       newTAFixture(t),
		"a genesis listing the pinned key": newTAFixture(t, &pinned.PublicKey),
	} {
		t.Run(name, func(t *testing.T) {
			f.stubVerifier(t)
			ea := newLBAttester(t, f.serve(t), taImagesRemote(t, taMRTD, &pinned.PublicKey), nil)
			if _, err := ea.Attest(t.Context()); err == nil || !strings.Contains(err.Error(), "signed by none of the operator keys") {
				t.Fatalf("Attest() = %v, want the chain refused", err)
			}
		})
	}
}

// A router that publishes no chain or evidence is named as such, and kept
// evidence past published.MaxAge is not used when no new evidence verifies.
func TestTAImagesUnpublished(t *testing.T) {
	f := newTAFixture(t)
	f.stubVerifier(t)
	ea := newLBAttester(t, f.serve(t), taImagesRemote(t, taMRTD, &f.operator.PublicKey), nil)
	if _, err := ea.Attest(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.missing = published.CAEvidencePath
	ea.published.issuedAt = time.Now().Add(-published.MaxAge - time.Minute)
	if _, err := ea.Attest(t.Context()); err == nil || !strings.Contains(err.Error(), "publishes no Trust Authority evidence") {
		t.Errorf("Attest() with evidence %s old and none served = %v, want it refused", published.MaxAge+time.Minute, err)
	}
	f.missing = published.LogPath
	if _, err := newLBAttester(t, f.serve(t), taImagesRemote(t, taMRTD, &f.operator.PublicKey), nil).Attest(t.Context()); err == nil || !strings.Contains(err.Error(), "publishes no Trust Authority chain") {
		t.Errorf("Attest() with no chain served = %v, want it named", err)
	}
}

// A CA pinned with certs add must be the one the Trust Authority's evidence
// binds.
func TestTAImagesCertsAdd(t *testing.T) {
	f := newTAFixture(t)
	f.stubVerifier(t)
	ts, r := f.serve(t), taImagesRemote(t, taMRTD, &f.operator.PublicKey)
	if _, err := newLBAttester(t, ts, r, []*x509.Certificate{f.lb.ca.cert}).Attest(t.Context()); err != nil {
		t.Errorf("Attest() with the cluster's CA pinned = %v", err)
	}
	other := mintCA(t, "other mesh CA")
	if _, err := newLBAttester(t, ts, r, []*x509.Certificate{other.cert}).Attest(t.Context()); err == nil || !strings.Contains(err.Error(), "none of the CAs pinned") {
		t.Errorf("Attest() with another CA pinned = %v, want it refused", err)
	}
}

// ta_images refuses the pins it derives.
func TestTAImagesRefusesDerivedPins(t *testing.T) {
	for _, r := range []config.Remote{
		{Measurements: []string{launchDigestHex("a1")}},
		{AllowlistPath: "/a"},
		{RouteDigests: []string{hex.EncodeToString(fixtureRouteDigest[:])}},
		{PinnedPolicies: []string{"sha256:" + strings.Repeat("ab", sha256.Size)}},
		{TrustOperator: true},
		{MinTCB: &config.TCBFloor{SNP: 1}},
	} {
		r.Mode, r.TAImages, r.OperatorKeys, r.Releases, r.SigstoreTrustedRoot = config.AttestEndpoint, "/ta.json", []string{"k"}, []string{"/r"}, "/root.json"
		if err := ValidatePinCombination(r); err == nil || !strings.Contains(err.Error(), "cannot be combined with --ta-images") {
			t.Errorf("ValidatePinCombination(%+v) = %v, want the derived pin refused", r, err)
		}
	}
	if err := ValidatePinCombination(config.Remote{Mode: config.AttestEndpoint, TAImages: "/ta.json", OperatorKeys: []string{"k"}, Releases: []string{"/r"}, SigstoreTrustedRoot: "/root.json"}); err != nil {
		t.Errorf("ValidatePinCombination(ta_images, its operator key and a release) = %v", err)
	}
	if err := ValidatePinCombination(config.Remote{Mode: config.AttestEndpoint, TAImages: "/ta.json", OperatorKeys: []string{"k"}}); err == nil || !strings.Contains(err.Error(), "requires --release") {
		t.Errorf("ValidatePinCombination(ta_images without a release) = %v, want it refused", err)
	}
	if err := ValidatePinCombination(config.Remote{Mode: config.AttestEndpoint, TAImages: "/ta.json"}); err == nil || !strings.Contains(err.Error(), "requires --operator-keys") {
		t.Errorf("ValidatePinCombination(ta_images without an operator key) = %v, want it refused", err)
	}
}
