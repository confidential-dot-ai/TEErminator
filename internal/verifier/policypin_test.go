package verifier

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/policylog"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
)

const (
	testEntryDomain = "c8s-cds-chain-entry-v1\x00"
	testSignDomain  = "c8s-cds-chain-sign-v1\x00"
)

// testLog writes a policy log the way a C8s replica set does, so the
// attest-lb flow can run against a cluster this test holds the keys of. The
// golden vectors hold no private key, so they cannot sign a leaf a log names.
type testLog struct {
	t         *testing.T
	cluster   string
	operator  *ecdsa.PrivateKey
	policyKey *ecdsa.PrivateKey
	entries   []testEntry
	docs      policylog.Documents
	// hint is the head every page names; default the log's head.
	hint *policylog.Ref
}

type testEntry struct {
	body, sig []byte
	hash      [sha256.Size]byte
}

func (e testEntry) ref(seq int) policylog.Ref { return policylog.Ref{Seq: uint64(seq), Hash: e.hash} }

func newKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func publicKeyPEM(t *testing.T, key *ecdsa.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newTestLog starts a log with a genesis naming caKey as the mesh CA.
func newTestLog(t *testing.T, cluster string, caKey *ecdsa.PublicKey) *testLog {
	t.Helper()
	return newTestLogWithKey(t, cluster, caKey, newKey(t, elliptic.P256()))
}

// newTestLogWithKey starts a log whose genesis names caKey as the mesh CA
// and policyKey as its one policy key.
func newTestLogWithKey(t *testing.T, cluster string, caKey *ecdsa.PublicKey, policyKey *ecdsa.PrivateKey) *testLog {
	t.Helper()
	l := &testLog{t: t, cluster: cluster, operator: newKey(t, elliptic.P256()), policyKey: policyKey}
	payload := mustMarshal(t, map[string]any{
		"endpoints":     []string{"a:1"},
		"members":       []string{publicKeyPEM(t, &newKey(t, elliptic.P256()).PublicKey)},
		"operator_keys": publicKeyPEM(t, &l.operator.PublicKey),
		"ca_key":        publicKeyPEM(t, caKey),
		"accepted":      []map[string]string{{"measurements": "ta build", "version": "v1"}},
		"policy_keys":   publicKeyPEM(t, &l.policyKey.PublicKey),
	})
	l.append(l.operator, "genesis", nil, payload)
	digest, err := policylog.KeySetDigest([]*ecdsa.PublicKey{&l.policyKey.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	l.docs = policylog.Documents{Accepted: l.entries[0].ref(0), PolicyKeys: digest}
	return l
}

func (l *testLog) pin() policylog.Pin {
	digest, err := policylog.KeySetDigest([]*ecdsa.PublicKey{&l.policyKey.PublicKey})
	if err != nil {
		l.t.Fatal(err)
	}
	return policylog.Pin{Cluster: l.cluster, Digest: digest}
}

func (l *testLog) append(key *ecdsa.PrivateKey, typ string, manifest, payload []byte) policylog.Ref {
	seq := len(l.entries)
	var prev [sha256.Size]byte
	if seq > 0 {
		prev = l.entries[seq-1].hash
	}
	body := fmt.Sprintf(`{"v":1,"cluster":%q,"seq":%d,"prev":"%x","type":%q,`, l.cluster, seq, prev, typ)
	if manifest != nil {
		body += `"manifest":` + string(manifest) + ","
	}
	body += `"payload":` + string(payload) + "}"
	digest := sha256.Sum256([]byte(testSignDomain + body))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		l.t.Fatal(err)
	}
	e := testEntry{body: []byte(body), sig: sig, hash: sha256.Sum256([]byte(testEntryDomain + body))}
	l.entries = append(l.entries, e)
	return e.ref(seq)
}

// allowlist appends a policy entry setting the allowlist to doc's bytes.
func (l *testLog) allowlist(doc []byte) policylog.Ref {
	l.docs.Allowlist = doc
	return l.signPolicy("policy", []byte(`{"allowlist":`+string(doc)+`}`))
}

func (l *testLog) routes(manifest []byte) policylog.Ref {
	l.docs.Routes = manifest
	return l.signPolicy("routes", mustMarshal(l.t, map[string]string{"manifest": base64.StdEncoding.EncodeToString(manifest)}))
}

func (l *testLog) nodes(document string) policylog.Ref {
	l.docs.Nodes = document
	return l.signPolicy("nodes", mustMarshal(l.t, map[string]string{"nodes": document}))
}

func (l *testLog) signPolicy(typ string, payload []byte) policylog.Ref {
	return l.append(l.policyKey, typ, mustMarshal(l.t, l.docs.Manifest()), payload)
}

// secret appends an operator entry, which a client checks for linkage only.
func (l *testLog) secret() policylog.Ref {
	return l.append(l.operator, "secret", nil, []byte(`{"path":"/app/db"}`))
}

func (l *testLog) head() policylog.Ref { return l.entries[len(l.entries)-1].ref(len(l.entries) - 1) }

func (l *testLog) event(r policylog.Ref) string { return policylog.EventLine(r.Hash) }

// page is the log page from from, up to 32 entries, as a router serves it.
func (l *testLog) page(from int) []byte {
	type entry struct {
		Body []byte `json:"body"`
		Sig  []byte `json:"sig"`
	}
	entries := []entry{}
	for i := from; i < len(l.entries) && i < from+32; i++ {
		entries = append(entries, entry{Body: l.entries[i].body, Sig: l.entries[i].sig})
	}
	head := l.head()
	if l.hint != nil {
		head = *l.hint
	}
	return mustMarshal(l.t, map[string]any{
		"entries": entries,
		"head":    map[string]any{"v": 1, "cluster": l.cluster, "seq": head.Seq, "hash": hex.EncodeToString(head.Hash[:])},
	})
}

// serve answers the log route from the log's current entries.
func (l *testLog) serve(fetches *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		from, err := strconv.Atoi(r.URL.Query().Get("from"))
		if err != nil {
			http.Error(w, "bad from", http.StatusBadRequest)
			return
		}
		if fetches != nil && from == 0 {
			fetches.Add(1)
		}
		_, _ = w.Write(l.page(from)) // the client sees a short body as a bad page
	}
}

func headStampExt(t *testing.T, r policylog.Ref) pkix.Extension {
	t.Helper()
	value, err := asn1.Marshal(headStampASN1{Seq: new(big.Int).SetUint64(r.Seq), Hash: r.Hash[:]})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidHeadStamp, Value: value}
}

var (
	pinnedAllowlist      = []byte(`{"schema":"c8s.allowlist/v1","workloads":{"api":{"containers":[]}}}`)
	pinnedLaunchFile     = "schemaVersion: c8s-worker/v1\nta:\n  chain: \"0:genesis\"\n"
	pinnedRouteManifest  = []byte("fixture route manifest")
	pinnedRegister       = strings.Repeat("b2", RegisterSize)
	pinnedSNPMeasurement = launchDigestHex("snp")
)

func tdxNodes(t *testing.T, name, mrtd string) string {
	t.Helper()
	image := map[string]any{
		"name":        name,
		"mrtd":        mrtd,
		"rtmr":        []any{nil, pinnedRegister, pinnedRegister, nil},
		"launch_file": pinnedLaunchFile,
	}
	return string(mustMarshal(t, map[string]any{"schema_version": "2", "tee": "tdx", "measurements": []any{image}}))
}

func snpNodes(t *testing.T) string {
	t.Helper()
	image := map[string]any{"name": "worker", "measurement": pinnedSNPMeasurement, "launch_file": pinnedLaunchFile}
	return string(mustMarshal(t, map[string]any{"schema_version": "2", "tee": "sev-snp", "measurements": []any{image}}))
}

// pinnedCluster is a policy-key cluster: its log and the leaves its Trust
// Authority issued.
type pinnedCluster struct {
	ca  *certAndKey
	log *testLog
	// policy, routes and nodes are the policy entries of the log; head is a
	// later operator entry.
	policy, routes, nodes, head policylog.Ref
}

func newPinnedCluster(t *testing.T, nodes string) *pinnedCluster {
	t.Helper()
	c := &pinnedCluster{ca: mintCA(t, "c8s Mesh CA")}
	c.log = newTestLog(t, "lane", c.ca.key.Public().(*ecdsa.PublicKey))
	c.policy = c.log.allowlist(pinnedAllowlist)
	c.routes = c.log.routes(pinnedRouteManifest)
	c.nodes = c.log.nodes(nodes)
	c.head = c.log.secret()
	return c
}

// leafOpts shapes the mesh leaf the router presents.
type leafOpts struct {
	stamp     *policylog.Ref // default: the log head
	noStamp   bool
	allowlist []byte // stamped allowlist bytes; default pinnedAllowlist
	span      time.Duration
	ca        *certAndKey // issuer; default the genesis CA
}

func (c *pinnedCluster) fixture(t *testing.T, opts leafOpts) *lbFixture {
	t.Helper()
	ca := opts.ca
	if ca == nil {
		ca = c.ca
	}
	allowlist := opts.allowlist
	if allowlist == nil {
		allowlist = pinnedAllowlist
	}
	digest := sha256.Sum256(allowlist)
	exts := []pkix.Extension{stampExt(t, "api", "2", digest[:])}
	if !opts.noStamp {
		stamp := c.log.head()
		if opts.stamp != nil {
			stamp = *opts.stamp
		}
		exts = append(exts, headStampExt(t, stamp))
	}
	span := opts.span
	if span == 0 {
		span = time.Minute
	}
	notBefore := time.Now().Add(-10 * time.Second)
	mesh := mintCert(t, &x509.Certificate{
		Subject:         pkix.Name{CommonName: "router"},
		NotBefore:       notBefore,
		NotAfter:        notBefore.Add(span),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: exts,
	}, ca, elliptic.P256())
	return &lbFixture{ca: ca, mesh: mesh, serving: mintLeaf(t, ca, "serving-leaf", nil), allowlistRaw: allowlist}
}

// tdxClaims are the claims of a TDX node of the cluster's image whose RTMR[3]
// extended lines.
func tdxClaims(lines []string) stubClaims {
	reg := runtimemeasure.FromDigestsSeeded(runtimemeasure.Seed([]byte(pinnedLaunchFile)), lines)
	return stubClaims{
		launchDigest: launchDigestHex("a1"),
		platformData: map[string]any{"rtmr_1": pinnedRegister, "rtmr_2": pinnedRegister, "rtmr_3": hex.EncodeToString(reg[:])},
	}
}

func snpClaims() stubClaims {
	hostData := sha256.Sum256([]byte(pinnedLaunchFile))
	return stubClaims{launchDigest: pinnedSNPMeasurement, initData: hostData[:]}
}

func pinnedRemote(pin policylog.Pin) config.Remote {
	return config.Remote{Mode: config.AttestEndpoint, PolicyPin: pin.String()}
}

// isolateState keeps the floor store in a directory of the test's own.
func isolateState(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
}

func TestAttestLBPolicyPinVerifies(t *testing.T) {
	isolateState(t)
	c := newPinnedCluster(t, tdxNodes(t, "worker", launchDigestHex("a1")))
	lines := []string{c.log.event(c.policy), c.log.event(c.routes), c.log.event(c.nodes)}
	stubEvidenceClaims(t, tdxClaims(lines))
	f := c.fixture(t, leafOpts{})
	ts := f.newServer(t, bundleSpec{platform: "tdx", measuredPolicies: lines, log: c.log.serve(nil)})

	v, err := newLBAttester(t, ts, pinnedRemote(c.log.pin()), nil).Attest(context.Background())
	if err != nil {
		t.Fatalf("Attest() = %v", err)
	}
	if v.Partial || v.Warning != "" {
		t.Errorf("Attest() partial %t (%q), warning %q; want a full verdict", v.Partial, v.NotProven, v.Warning)
	}
	want := SessionVerdict{
		Cluster:        "lane",
		LogHead:        c.head.String(),
		Position:       c.nodes.String(),
		PositionProven: true,
		NodeImage:      "worker",
		PolicyCheck:    PolicyPolicySigned,
		RouteCheck:     RoutePolicySigned,
		TrustMode:      TrustSpecificCluster,
	}
	got := SessionVerdict{
		Cluster: v.Cluster, LogHead: v.LogHead, Position: v.Position, PositionProven: v.PositionProven,
		NodeImage: v.NodeImage, PolicyCheck: v.PolicyCheck, RouteCheck: v.RouteCheck, TrustMode: v.TrustMode,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Attest() = %+v, want %+v", got, want)
	}
	stored, ok, err := (floorStore{dir: stateDir(t)}).load(c.log.pin())
	if err != nil || !ok || stored != c.nodes {
		t.Errorf("stored floor = %v, %t, %v; want %v", stored, ok, err, c.nodes)
	}
}

func stateDir(t *testing.T) string {
	t.Helper()
	dir, err := config.StateDir()
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestAttestLBPolicyPinRefuses runs one refusal per row, each with the code
// a client reports.
func TestAttestLBPolicyPinRefuses(t *testing.T) {
	tdx := tdxNodes(t, "worker", launchDigestHex("a1"))
	for _, tc := range []struct {
		name string
		// setup shapes the cluster and returns the remote, the leaf, the
		// journal and the claims; a nil journal is the cluster's policy
		// entries.
		setup func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims)
		nodes string
		log   func(c *pinnedCluster) http.HandlerFunc
		want  policylog.Code
		// attestations is how many bundles the client fetches; 0 skips the check.
		attestations int32
		breakProof   bool
	}{
		{
			name:       "proof_of_possession_fails",
			breakProof: true,
			want:       policylog.CodeEvidenceInvalid,
		},
		{
			name: "no_log",
			log:  func(*pinnedCluster) http.HandlerFunc { return http.NotFound },
			want: policylog.CodeLogUnavailable,
		},
		{
			name: "wrong_pin",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				pin := c.log.pin()
				pin.Digest[0] ^= 1
				return pinnedRemote(pin), leafOpts{}, nil, nil
			},
			want: policylog.CodeWrongPin,
		},
		{
			name: "mesh_ca_not_the_genesis_ca",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				return pinnedRemote(c.log.pin()), leafOpts{ca: mintCA(t, "c8s Mesh CA")}, nil, nil
			},
			want: policylog.CodeWrongCA,
		},
		{
			name: "leaf_valid_two_minutes",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				return pinnedRemote(c.log.pin()), leafOpts{span: 2 * time.Minute}, nil, nil
			},
			want: policylog.CodeLeafInvalid,
		},
		{
			name: "no_head_stamp",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				return pinnedRemote(c.log.pin()), leafOpts{noStamp: true}, nil, nil
			},
			// C8s retries every stamp_unknown.
			want:         policylog.CodeStampUnknown,
			attestations: 2,
		},
		{
			name: "stamp_names_no_entry",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				stamp := policylog.Ref{Seq: c.head.Seq + 1, Hash: c.head.Hash}
				return pinnedRemote(c.log.pin()), leafOpts{stamp: &stamp}, nil, nil
			},
			want:         policylog.CodeStampUnknown,
			attestations: 2,
		},
		{
			name: "stamp_before_the_first_policy_entry",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				genesis := c.log.entries[0].ref(0)
				return pinnedRemote(c.log.pin()), leafOpts{stamp: &genesis}, nil, nil
			},
			want: policylog.CodeStampUnknown,
		},
		{
			name: "no_nodes_entry_at_the_stamp",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				return pinnedRemote(c.log.pin()), leafOpts{stamp: &c.routes}, nil, nil
			},
			want: policylog.CodeNodeImageDenied,
		},
		{
			name:  "other_image",
			nodes: tdxNodes(t, "worker", launchDigestHex("other")),
			want:  policylog.CodeNodeImageDenied,
		},
		{
			name: "journal_proves_nothing",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				claims := tdxClaims(nil)
				return pinnedRemote(c.log.pin()), leafOpts{}, []string{}, &claims
			},
			want: policylog.CodeJournalEmpty,
		},
		{
			name: "journal_line_not_a_policy_entry",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				allowlist := sha256.Sum256(pinnedAllowlist)
				lines := []string{"sha256:" + hex.EncodeToString(allowlist[:])}
				claims := tdxClaims(lines)
				return pinnedRemote(c.log.pin()), leafOpts{}, lines, &claims
			},
			want: policylog.CodeJournalUnmapped,
		},
		{
			name: "node_behind_the_stamp",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				lines := []string{c.log.event(c.policy), c.log.event(c.routes), c.log.event(c.nodes)}
				newer := c.log.allowlist([]byte(`{"schema":"c8s.allowlist/v1","workloads":{}}`))
				claims := tdxClaims(lines)
				return pinnedRemote(c.log.pin()), leafOpts{stamp: &newer}, lines, &claims
			},
			want:         policylog.CodeNodeStale,
			attestations: 2,
		},
		{
			name: "stamped_allowlist_not_in_force",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				return pinnedRemote(c.log.pin()), leafOpts{allowlist: []byte(`{"schema":"c8s.allowlist/v1","workloads":{}}`)}, nil, nil
			},
			want: policylog.CodeStateMismatch,
		},
		{
			name: "position_below_the_log_floor",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				later := c.log.allowlist(pinnedAllowlist)
				r := pinnedRemote(c.log.pin())
				r.LogFloor = later.String()
				lines := []string{c.log.event(c.policy), c.log.event(c.routes), c.log.event(c.nodes)}
				claims := tdxClaims(lines)
				return r, leafOpts{stamp: &c.head}, lines, &claims
			},
			want: policylog.CodeBelowFloor,
		},
		{
			name: "log_floor_not_in_the_log",
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				r := pinnedRemote(c.log.pin())
				r.LogFloor = policylog.Ref{Seq: c.policy.Seq, Hash: c.routes.Hash}.String()
				return r, leafOpts{}, nil, nil
			},
			want: policylog.CodeBelowFloor,
		},
		{
			name:  "sev_snp_without_the_opt_in",
			nodes: snpNodes(t),
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				claims := snpClaims()
				return pinnedRemote(c.log.pin()), leafOpts{}, []string{}, &claims
			},
			want: policylog.CodePositionUnproven,
		},
		{
			// The image is matched first, as C8s does.
			name:  "sev_snp_other_image_without_the_opt_in",
			nodes: snpNodes(t),
			setup: func(t *testing.T, c *pinnedCluster) (config.Remote, leafOpts, []string, *stubClaims) {
				claims := snpClaims()
				claims.launchDigest = launchDigestHex("other")
				return pinnedRemote(c.log.pin()), leafOpts{}, []string{}, &claims
			},
			want: policylog.CodeNodeImageDenied,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateState(t)
			nodes := tc.nodes
			if nodes == "" {
				nodes = tdx
			}
			c := newPinnedCluster(t, nodes)
			remote, opts, lines, claims := pinnedRemote(c.log.pin()), leafOpts{}, []string(nil), (*stubClaims)(nil)
			if tc.setup != nil {
				remote, opts, lines, claims = tc.setup(t, c)
			}
			if lines == nil {
				lines = []string{c.log.event(c.policy), c.log.event(c.routes), c.log.event(c.nodes)}
			}
			if claims == nil {
				defaults := tdxClaims(lines)
				claims = &defaults
			}
			platform := "tdx"
			if claims.initData != nil {
				platform = "snp"
			}
			stubEvidenceClaims(t, *claims)
			logHandler := c.log.serve(nil)
			if tc.log != nil {
				logHandler = tc.log(c)
			}
			var attestations atomic.Int32
			count := func(r *http.Request) {
				if r.URL.Path == wellKnownAttestLB {
					attestations.Add(1)
				}
			}
			ts := c.fixture(t, opts).newServer(t, bundleSpec{platform: platform, measuredPolicies: lines, log: logHandler, observe: count, breakSig: tc.breakProof})
			_, err := newLBAttester(t, ts, remote, nil).Attest(context.Background())
			if got := policylog.CodeOf(err); got != tc.want {
				t.Errorf("Attest() = %v, want code %s", err, tc.want)
			}
			if tc.attestations != 0 && attestations.Load() != tc.attestations {
				t.Errorf("Attest() fetched %d bundles, want %d", attestations.Load(), tc.attestations)
			}
		})
	}
}

func TestAttestLBPolicyPinAcceptsSEVSNPWhenOptedIn(t *testing.T) {
	isolateState(t)
	c := newPinnedCluster(t, snpNodes(t))
	stubEvidenceClaims(t, snpClaims())
	ts := c.fixture(t, leafOpts{}).newServer(t, bundleSpec{platform: "snp", log: c.log.serve(nil)})
	remote := pinnedRemote(c.log.pin())
	remote.AllowUnprovenPosition = true

	v, err := newLBAttester(t, ts, remote, nil).Attest(context.Background())
	if err != nil {
		t.Fatalf("Attest() = %v", err)
	}
	if v.PositionProven || v.Position != c.nodes.String() {
		t.Errorf("Attest() position %s, proven %t; want %s, unproven", v.Position, v.PositionProven, c.nodes)
	}
	if !strings.Contains(v.Warning, "Trust Authority") {
		t.Errorf("Attest() warning = %q, want it to say the Trust Authority vouches for the position", v.Warning)
	}
}

// TestAttestLBPolicyPinRefetchesTheLogForANewerStamp serves a log that
// gains the stamped entry between the first fetch and the stamp check: the
// client waits the retry delay, then attests again with the log fetched anew.
func TestAttestLBPolicyPinRefetchesTheLogForANewerStamp(t *testing.T) {
	isolateState(t)
	c := newPinnedCluster(t, tdxNodes(t, "worker", launchDigestHex("a1")))
	lines := []string{c.log.event(c.policy), c.log.event(c.routes), c.log.event(c.nodes)}
	stubEvidenceClaims(t, tdxClaims(lines))
	served := *c.log
	stamp := c.log.secret()
	var fetches atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("from") == "0" {
			fetches.Add(1)
		}
		// The first fetch sees the log without the stamped entry.
		if fetches.Load() == 1 {
			served.serve(nil)(w, r)
			return
		}
		c.log.serve(nil)(w, r)
	}
	ts := c.fixture(t, leafOpts{stamp: &stamp}).newServer(t, bundleSpec{platform: "tdx", measuredPolicies: lines, log: handler})
	ea := newLBAttester(t, ts, pinnedRemote(c.log.pin()), nil)
	ea.policy.retryDelay = 100 * time.Millisecond

	start := time.Now()
	v, err := ea.Attest(context.Background())
	if err != nil {
		t.Fatalf("Attest() = %v", err)
	}
	if v.LogHead != stamp.String() || fetches.Load() != 2 {
		t.Errorf("Attest() log head %s after %d fetches, want %s after 2", v.LogHead, fetches.Load(), stamp)
	}
	if elapsed := time.Since(start); elapsed < ea.policy.retryDelay {
		t.Errorf("Attest() took %s, want at least the retry delay %s", elapsed, ea.policy.retryDelay)
	}
}

// TestAttestLBPolicyPinKeepsTheCodeWhenTheRetryRunsOutOfTime blocks the
// second log fetch past the caller's deadline: the stamp_unknown of the
// first attempt is reported, not the fetch the deadline cut short.
func TestAttestLBPolicyPinKeepsTheCodeWhenTheRetryRunsOutOfTime(t *testing.T) {
	isolateState(t)
	c := newPinnedCluster(t, tdxNodes(t, "worker", launchDigestHex("a1")))
	stubEvidenceClaims(t, tdxClaims([]string{c.log.event(c.policy), c.log.event(c.routes), c.log.event(c.nodes)}))
	stamp := policylog.Ref{Seq: c.head.Seq + 1, Hash: c.head.Hash}
	var fetches atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("from") == "0" && fetches.Add(1) > 1 {
			<-r.Context().Done()
			return
		}
		c.log.serve(nil)(w, r)
	}
	ts := c.fixture(t, leafOpts{stamp: &stamp}).newServer(t, bundleSpec{platform: "tdx", log: handler})
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	_, err := newLBAttester(t, ts, pinnedRemote(c.log.pin()), nil).Attest(ctx)
	if got := policylog.CodeOf(err); got != policylog.CodeStampUnknown || fetches.Load() != 2 {
		t.Errorf("Attest() after %d log fetches = %v, want stamp_unknown after 2", fetches.Load(), err)
	}
}

func TestNewEndpointAttesterPolicyPinRetryDelay(t *testing.T) {
	pin := policylog.Pin{Cluster: "lane"}
	ea, err := NewEndpointAttester("https://lb.example", &http.Client{}, pinnedRemote(pin), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A router refreshes its copy of the log, and a node reads it, every 5 s.
	if got := ea.policy.retryDelay; got != 5*time.Second {
		t.Errorf("NewEndpointAttester(policy pin) retry delay = %s, want 5s", got)
	}
}

// TestAttestLBPolicyPinChecksTheCAOfARefetchedLog serves, on the second
// fetch, another log under the same pin whose genesis names another mesh CA.
func TestAttestLBPolicyPinChecksTheCAOfARefetchedLog(t *testing.T) {
	isolateState(t)
	c := newPinnedCluster(t, tdxNodes(t, "worker", launchDigestHex("a1")))
	other := newTestLogWithKey(t, c.log.cluster, mintCA(t, "c8s Mesh CA").key.Public().(*ecdsa.PublicKey), c.log.policyKey)
	lines := []string{other.event(other.allowlist(pinnedAllowlist)), other.event(other.routes(pinnedRouteManifest)), other.event(other.nodes(tdxNodes(t, "worker", launchDigestHex("a1"))))}
	stamp := other.secret()
	stubEvidenceClaims(t, tdxClaims(lines))
	var fetches atomic.Int32
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("from") == "0" {
			fetches.Add(1)
		}
		if fetches.Load() == 1 {
			c.log.serve(nil)(w, r)
			return
		}
		other.serve(nil)(w, r)
	}
	ts := c.fixture(t, leafOpts{stamp: &stamp}).newServer(t, bundleSpec{platform: "tdx", measuredPolicies: lines, log: handler})

	_, err := newLBAttester(t, ts, pinnedRemote(c.log.pin()), nil).Attest(context.Background())
	if got := policylog.CodeOf(err); got != policylog.CodeWrongCA || fetches.Load() != 2 {
		t.Errorf("Attest() after %d log fetches = %v, want wrong_ca after 2", fetches.Load(), err)
	}
}

// TestFetchLogFollowsAStaleHeadHint serves pages whose head names an entry
// of the first page: the client reads on until a page holds no entry.
func TestFetchLogFollowsAStaleHeadHint(t *testing.T) {
	c := newPinnedCluster(t, tdxNodes(t, "worker", launchDigestHex("a1")))
	for range 40 {
		c.log.secret()
	}
	c.log.hint = &c.policy
	stubEvidence(t)
	ts := newLBFixture(t, fixtureOpts{}).newServer(t, bundleSpec{log: c.log.serve(nil)})
	ea := newLBAttester(t, ts, measuredRemote(), nil)
	l, err := fetchLog(context.Background(), ea.client, ea.attestURL, c.log.pin(), LogLimits{})
	if err != nil {
		t.Fatalf("fetchLog(stale hint) = %v", err)
	}
	if l.Head != c.log.head() {
		t.Errorf("fetchLog(stale hint) head = %s, want %s", l.Head, c.log.head())
	}
}

func TestAttestLBPolicyPinKeepsTheFloor(t *testing.T) {
	isolateState(t)
	c := newPinnedCluster(t, tdxNodes(t, "worker", launchDigestHex("a1")))
	lines := []string{c.log.event(c.policy), c.log.event(c.routes), c.log.event(c.nodes)}
	stubEvidenceClaims(t, tdxClaims(lines))
	store := floorStore{dir: stateDir(t)}
	later := c.log.allowlist(pinnedAllowlist)
	if err := store.raise(c.log.pin(), later); err != nil {
		t.Fatal(err)
	}
	ts := c.fixture(t, leafOpts{stamp: &c.head}).newServer(t, bundleSpec{platform: "tdx", measuredPolicies: lines, log: c.log.serve(nil)})

	_, err := newLBAttester(t, ts, pinnedRemote(c.log.pin()), nil).Attest(context.Background())
	if got := policylog.CodeOf(err); got != policylog.CodeBelowFloor {
		t.Errorf("Attest() below the stored floor = %v, want below_floor", err)
	}
	if stored, _, _ := store.load(c.log.pin()); stored != later {
		t.Errorf("stored floor = %v after a refusal, want %v kept", stored, later)
	}
}

// TestAttestLBPolicyPinVectorLog serves the golden vector log. Its CA key
// has no certificate this test can issue under, so verification reaches the
// CA check and stops there.
func TestAttestLBPolicyPinVectorLog(t *testing.T) {
	isolateState(t)
	var vectors struct {
		Pin   string   `json:"pin"`
		Pages []string `json:"pages"`
	}
	data, err := os.ReadFile("../policylog/testdata/policy_log_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	pin, err := policylog.ParsePin(vectors.Pin)
	if err != nil {
		t.Fatal(err)
	}
	// Each page starts where the one before it ends, and a router answers
	// past its head with null entries.
	pages := map[string]string{}
	from := 0
	var head json.RawMessage
	for _, page := range vectors.Pages {
		pages[strconv.Itoa(from)] = page
		var p struct {
			Entries []json.RawMessage
			Head    json.RawMessage
		}
		if err := json.Unmarshal([]byte(page), &p); err != nil {
			t.Fatal(err)
		}
		from += len(p.Entries)
		head = p.Head
	}
	end := strconv.Itoa(from)
	pages[end] = `{"entries":null,"head":` + string(head) + `}`
	var fetched []string
	serve := func(w http.ResponseWriter, r *http.Request) {
		from := r.URL.Query().Get("from")
		fetched = append(fetched, from)
		page, ok := pages[from]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(page)) // the client sees a short body as a bad page
	}
	stubEvidenceClaims(t, tdxClaims(nil))
	f := newLBFixture(t, fixtureOpts{})
	ts := f.newServer(t, bundleSpec{platform: "tdx", log: serve})

	_, err = newLBAttester(t, ts, pinnedRemote(pin), nil).Attest(context.Background())
	if got := policylog.CodeOf(err); got != policylog.CodeWrongCA {
		t.Errorf("Attest() against the vector log = %v, want wrong_ca", err)
	}
	if want := "0,5," + end; strings.Join(fetched, ",") != want {
		t.Errorf("fetched pages from %q, want %s", fetched, want)
	}
}

func TestFetchLogLimits(t *testing.T) {
	c := newPinnedCluster(t, tdxNodes(t, "worker", launchDigestHex("a1")))
	pageSize := int64(len(c.log.page(0)))
	// The fetch ends with the empty page past the head.
	total := pageSize + int64(len(c.log.page(len(c.log.entries))))
	for _, tc := range []struct {
		name   string
		limits LogLimits
		want   policylog.Code
	}{
		{name: "fits", limits: LogLimits{PageBytes: pageSize, TotalBytes: total}},
		{name: "page_over_the_page_limit", limits: LogLimits{PageBytes: pageSize - 1}, want: policylog.CodeLogInvalid},
		{name: "log_over_the_total_limit", limits: LogLimits{TotalBytes: total - 1}, want: policylog.CodeLogUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubEvidence(t)
			ts := newLBFixture(t, fixtureOpts{}).newServer(t, bundleSpec{log: c.log.serve(nil)})
			ea := newLBAttester(t, ts, measuredRemote(), nil)
			_, err := fetchLog(context.Background(), ea.client, ea.attestURL, c.log.pin(), tc.limits)
			if got := policylog.CodeOf(err); got != tc.want {
				t.Errorf("fetchLog(%+v) = %v, want code %q", tc.limits, err, tc.want)
			}
		})
	}
}

func TestFetchLogOfAnEmptyLog(t *testing.T) {
	stubEvidence(t)
	empty := func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"entries":null,"head":{"v":1,"cluster":"lane","seq":0,"hash":"` + strings.Repeat("0", 64) + `"}}`)) // the client sees a short body as a bad page
	}
	ts := newLBFixture(t, fixtureOpts{}).newServer(t, bundleSpec{log: empty})
	ea := newLBAttester(t, ts, measuredRemote(), nil)
	pin := policylog.Pin{Cluster: "lane"}
	if _, err := fetchLog(context.Background(), ea.client, ea.attestURL, pin, LogLimits{}); policylog.CodeOf(err) != policylog.CodeLogUnavailable {
		t.Errorf("fetchLog(empty log) = %v, want log_unavailable", err)
	}
}

func TestHeadStampFromCert(t *testing.T) {
	hash := sha256.Sum256([]byte("entry"))
	stamp := func(value any) []byte {
		b, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	valid := stamp(headStampASN1{Seq: big.NewInt(7), Hash: hash[:]})
	for _, tc := range []struct {
		name string
		exts []pkix.Extension
		want *policylog.Ref
	}{
		{name: "valid", exts: []pkix.Extension{{Id: oidHeadStamp, Value: valid}}, want: &policylog.Ref{Seq: 7, Hash: hash}},
		{name: "absent"},
		{name: "twice", exts: []pkix.Extension{{Id: oidHeadStamp, Value: valid}, {Id: oidHeadStamp, Value: valid}}},
		{name: "critical", exts: []pkix.Extension{{Id: oidHeadStamp, Critical: true, Value: valid}}},
		{name: "trailing_data", exts: []pkix.Extension{{Id: oidHeadStamp, Value: append(valid[:len(valid):len(valid)], 0)}}},
		{name: "negative_seq", exts: []pkix.Extension{{Id: oidHeadStamp, Value: stamp(headStampASN1{Seq: big.NewInt(-1), Hash: hash[:]})}}},
		{name: "seq_past_64_bits", exts: []pkix.Extension{{Id: oidHeadStamp, Value: stamp(headStampASN1{Seq: new(big.Int).Lsh(big.NewInt(1), 64), Hash: hash[:]})}}},
		{name: "short_hash", exts: []pkix.Extension{{Id: oidHeadStamp, Value: stamp(headStampASN1{Seq: big.NewInt(7), Hash: hash[:31]})}}},
		{name: "not_a_sequence", exts: []pkix.Extension{{Id: oidHeadStamp, Value: stamp(7)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// x509 refuses to parse a repeated extension, so the stamp is read
			// off the parsed form directly.
			got, err := headStampFromCert(&x509.Certificate{Extensions: tc.exts})
			if tc.want != nil {
				if err != nil || got != *tc.want {
					t.Errorf("headStampFromCert(%s) = %v, %v; want %v", tc.name, got, err, *tc.want)
				}
				return
			}
			if policylog.CodeOf(err) != policylog.CodeStampUnknown {
				t.Errorf("headStampFromCert(%s) = %v, %v; want stamp_unknown", tc.name, got, err)
			}
		})
	}
}

func TestFloorStoreOnlyRaises(t *testing.T) {
	store := floorStore{dir: t.TempDir()}
	pin := policylog.Pin{Cluster: "lane"}
	at := func(seq uint64) policylog.Ref { return policylog.Ref{Seq: seq, Hash: sha256.Sum256([]byte{byte(seq)})} }
	for _, tc := range []struct {
		name  string
		raise policylog.Ref
		want  policylog.Ref
	}{
		{name: "first", raise: at(5), want: at(5)},
		{name: "higher", raise: at(8), want: at(8)},
		{name: "lower", raise: at(6), want: at(8)},
	} {
		if err := store.raise(pin, tc.raise); err != nil {
			t.Fatalf("%s: raise(%v) = %v", tc.name, tc.raise, err)
		}
		if got, ok, err := store.load(pin); err != nil || !ok || got != tc.want {
			t.Errorf("%s: load() after raise(%v) = %v, %t, %v; want %v", tc.name, tc.raise, got, ok, err, tc.want)
		}
	}
	other := policylog.Pin{Cluster: "other"}
	if err := os.Rename(store.path(pin), store.path(other)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.load(other); err == nil {
		t.Error("load() of a floor file naming another pin succeeded")
	}
}

// TestFloorStoreRaiseHoldsTheLock checks that a raise reads the floor only
// once it holds the lock, so a higher floor written meanwhile is kept.
func TestFloorStoreRaiseHoldsTheLock(t *testing.T) {
	store := floorStore{dir: t.TempDir()}
	pin := policylog.Pin{Cluster: "lane"}
	at := func(seq uint64) policylog.Ref { return policylog.Ref{Seq: seq, Hash: sha256.Sum256([]byte{byte(seq)})} }
	if err := store.raise(pin, at(5)); err != nil {
		t.Fatal(err)
	}
	unlock, err := store.lock(pin)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- store.raise(pin, at(6)) }()
	select {
	case err := <-done:
		unlock()
		t.Fatalf("raise() = %v while another writer holds the lock, want it to wait", err)
	case <-time.After(200 * time.Millisecond):
	}
	data, err := json.Marshal(storedFloor{Pin: pin.String(), Floor: at(8).String()})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.write(pin, data); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatalf("raise() = %v", err)
	}
	if got, _, err := store.load(pin); err != nil || got != at(8) {
		t.Errorf("load() = %v, %v; want %v kept", got, err, at(8))
	}
}

func TestValidatePinCombinationWithAPolicyPin(t *testing.T) {
	pin := "lane:" + strings.Repeat("ab", 32)
	floor := "3:" + strings.Repeat("cd", 32)
	pinned := func(edit func(*config.Remote)) config.Remote {
		r := config.Remote{Mode: config.AttestEndpoint, PolicyPin: pin}
		edit(&r)
		return r
	}
	for _, tc := range []struct {
		name    string
		r       config.Remote
		wantErr string
	}{
		{name: "pin_alone", r: pinned(func(*config.Remote) {})},
		{name: "pin_with_a_floor_and_the_opt_in", r: pinned(func(r *config.Remote) { r.LogFloor, r.AllowUnprovenPosition = floor, true })},
		{name: "pin_with_leaf_and_tcb_pins", r: pinned(func(r *config.Remote) {
			r.WorkloadName, r.SandboxID, r.ComponentSets = "api", "sb", []string{"0.43.0"}
			r.MinTCB, r.TDXTCBStatus = &config.TCBFloor{SNP: 8}, []string{"UpToDate"}
		})},
		{name: "malformed_pin", r: pinned(func(r *config.Remote) { r.PolicyPin = "lane" }), wantErr: "--policy-pin"},
		{name: "malformed_floor", r: pinned(func(r *config.Remote) { r.LogFloor = "3" }), wantErr: "--log-floor"},
		{name: "floor_without_a_pin", r: config.Remote{LogFloor: floor}, wantErr: "require --policy-pin"},
		{name: "opt_in_without_a_pin", r: config.Remote{AllowUnprovenPosition: true}, wantErr: "require --policy-pin"},
		{name: "malformed_sandbox_id", r: pinned(func(r *config.Remote) { r.SandboxID = "a b" }), wantErr: "--sandbox-id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePinCombination(tc.r)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("ValidatePinCombination(%+v) = %v, want error %q", tc.r, err, tc.wantErr)
			}
		})
	}
	// Every pin the log yields is refused beside the pin, so none can be a fallback.
	for _, field := range []string{
		"Measurements", "ImageManifestPath", "ExpectedRTMR3", "OperatorPubkeyPath", "RTMRs", "InitDataDigest",
		"AllowlistPath", "RouteDigests", "RouteOperatorKeys", "RouteFloor", "PinnedPolicies",
		"SigstoreTrustedRoot", "TrustOperator", "TrustOperatorKeys",
	} {
		t.Run("pin_beside_"+field, func(t *testing.T) {
			r := setAlone(t, field)
			r.Mode, r.PolicyPin = config.AttestEndpoint, pin
			if err := ValidatePinCombination(r); err == nil || !strings.Contains(err.Error(), "cannot be combined with --policy-pin") {
				t.Errorf("ValidatePinCombination(policy pin and %s) = %v, want it refused", field, err)
			}
		})
	}
}
