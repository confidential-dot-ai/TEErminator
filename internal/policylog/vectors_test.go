package policylog_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/policylog"
	"github.com/confidential-dot-ai/TEErminator/internal/strictjson"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
)

// vectorsPath is a verbatim copy of the C8s pkg/policylog vector file; copy
// it again byte for byte whenever C8s regenerates it.
const (
	vectorsPath   = "testdata/policy_log_vectors.json"
	vectorsFormat = "c8s-policy-log-vectors/v1"
	signDomain    = "c8s-cds-chain-sign-v1\x00"
	entryDomain   = "c8s-cds-chain-entry-v1\x00"
)

type ref struct {
	Seq  uint64 `json:"seq"`
	Hash string `json:"hash"`
}

func (r ref) parse(t *testing.T) policylog.Ref {
	t.Helper()
	h, err := hex.DecodeString(r.Hash)
	if err != nil || len(h) != sha256.Size {
		t.Fatalf("vector hash %q is not 32 bytes of hex", r.Hash)
	}
	return policylog.Ref{Seq: r.Seq, Hash: [sha256.Size]byte(h)}
}

func toRef(r policylog.Ref) ref { return ref{Seq: r.Seq, Hash: hex.EncodeToString(r.Hash[:])} }

// vectors is the c8s-policy-log-vectors/v1 schema. Decoding refuses unknown
// members, so a new section fails here instead of going untested.
type vectors struct {
	Format        string              `json:"format"`
	Description   string              `json:"description"`
	ErrorCodes    []string            `json:"error_codes"`
	Cluster       string              `json:"cluster"`
	PolicyKeysPEM string              `json:"policy_keys_pem"`
	Pin           string              `json:"pin"`
	CAKeyPEM      string              `json:"ca_key_pem"`
	Signers       map[string]string   `json:"signers"`
	Pages         []string            `json:"pages"`
	Head          ref                 `json:"head"`
	Entries       []entryVector       `json:"entries"`
	Manifests     []manifestVector    `json:"manifests"`
	Documents     []documentsVector   `json:"documents"`
	Journal       []journalVector     `json:"journal"`
	RTMR3         rtmr3Vector         `json:"rtmr3"`
	Leaf          []leafVector        `json:"leaf"`
	Freshness     []freshnessVector   `json:"freshness"`
	State         []stateVector       `json:"state"`
	Floor         []floorVector       `json:"floor"`
	NodeImages    []nodeImagesVector  `json:"node_images"`
	NodeInForce   []nodeInForceVector `json:"node_image_in_force"`
	Unproven      []unprovenVector    `json:"unproven_position"`
	Invalid       []invalidVector     `json:"invalid"`
}

type entryVector struct {
	Seq    uint64 `json:"seq"`
	Type   string `json:"type"`
	Hash   string `json:"hash"`
	Signer string `json:"signer"`
	Event  string `json:"event"`
}

type manifestVector struct {
	Seq      uint64             `json:"seq"`
	Hash     string             `json:"hash"`
	Type     string             `json:"type"`
	Manifest policylog.Manifest `json:"manifest"`
}

type documentsVector struct {
	Seq            uint64            `json:"seq"`
	Allowlist      string            `json:"allowlist"`
	AllowlistB64   string            `json:"allowlist_b64"`
	Routes         string            `json:"routes"`
	RoutesB64      string            `json:"routes_b64"`
	Nodes          string            `json:"nodes"`
	NodesDocument  string            `json:"nodes_document"`
	Accepted       string            `json:"accepted"`
	AcceptedBuilds []policylog.Build `json:"accepted_builds"`
	PolicyKeys     string            `json:"policy_keys"`
}

type journalVector struct {
	Name     string   `json:"name"`
	Lines    []string `json:"lines"`
	Position *ref     `json:"position"`
	Error    string   `json:"error"`
}

type rtmr3Vector struct {
	Image            string   `json:"image"`
	LaunchFileB64    string   `json:"launch_file_b64"`
	LaunchFileDigest string   `json:"launch_file_digest"`
	Seed             string   `json:"seed"`
	Lines            []string `json:"lines"`
	RTMR3            string   `json:"rtmr3"`
	Position         ref      `json:"position"`
}

type leafVector struct {
	Name      string `json:"name"`
	NotBefore int64  `json:"not_before"`
	NotAfter  int64  `json:"not_after"`
	Now       int64  `json:"now"`
	Error     string `json:"error"`
}

type nodeImageVector struct {
	Name             string `json:"name"`
	TEE              string `json:"tee"`
	LaunchFileB64    string `json:"launch_file_b64"`
	LaunchFileDigest string `json:"launch_file_digest"`
	Origin           string `json:"origin"`
}

type nodeImagesVector struct {
	Name   string            `json:"name"`
	Stamp  ref               `json:"stamp"`
	Images []nodeImageVector `json:"images"`
	Error  string            `json:"error"`
}

type nodeInForceVector struct {
	Name     string `json:"name"`
	Stamp    ref    `json:"stamp"`
	Image    string `json:"image"`
	Position uint64 `json:"position"`
	Error    string `json:"error"`
}

type unprovenVector struct {
	Name     string `json:"name"`
	Stamp    ref    `json:"stamp"`
	OptedIn  bool   `json:"opted_in"`
	Position *ref   `json:"position"`
	Error    string `json:"error"`
}

type freshnessVector struct {
	Name     string `json:"name"`
	Position uint64 `json:"position"`
	Stamp    ref    `json:"stamp"`
	Error    string `json:"error"`
}

type stateVector struct {
	Name      string `json:"name"`
	Position  uint64 `json:"position"`
	Stamp     ref    `json:"stamp"`
	Allowlist string `json:"allowlist"`
	Routes    string `json:"routes"`
	Error     string `json:"error"`
}

type floorVector struct {
	Name     string `json:"name"`
	Position uint64 `json:"position"`
	Floor    ref    `json:"floor"`
	Error    string `json:"error"`
}

type invalidVector struct {
	Name  string   `json:"name"`
	Pin   string   `json:"pin"`
	Pages []string `json:"pages"`
	Error string   `json:"error"`
	// ReplicaAccepts is what the C8s replica code says of the entries; a
	// client cannot run it, so it is read and not checked.
	ReplicaAccepts bool `json:"replica_accepts"`
}

// errorCodes are every code this package reports, in the vectors' order.
var errorCodes = []policylog.Code{
	policylog.CodeLogUnavailable,
	policylog.CodeLogInvalid,
	policylog.CodeNoPolicyRole,
	policylog.CodeWrongPin,
	policylog.CodeEvidenceInvalid,
	policylog.CodeWrongCA,
	policylog.CodeLeafInvalid,
	policylog.CodeStampUnknown,
	policylog.CodeJournalEmpty,
	policylog.CodeJournalUnmapped,
	policylog.CodeNodeImageDenied,
	policylog.CodeNodeStale,
	policylog.CodeStateMismatch,
	policylog.CodeBelowFloor,
	policylog.CodePositionUnproven,
}

func code(err error) string { return string(policylog.CodeOf(err)) }

func loadVectors(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := strictjson.Validate(data); err != nil {
		t.Fatalf("%s: %v", vectorsPath, err)
	}
	var v vectors
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%s: %v", vectorsPath, err)
	}
	if v.Format != vectorsFormat {
		t.Fatalf("%s format = %q, want %q", vectorsPath, v.Format, vectorsFormat)
	}
	return v
}

func pagesOf(pages []string) [][]byte {
	out := make([][]byte, len(pages))
	for i, p := range pages {
		out[i] = []byte(p)
	}
	return out
}

// verified verifies the vectors' valid log.
func verified(t *testing.T, v vectors) (*policylog.Log, policylog.Pin) {
	t.Helper()
	pin, err := policylog.ParsePin(v.Pin)
	if err != nil {
		t.Fatalf("ParsePin(%q) = %v", v.Pin, err)
	}
	l, err := policylog.Verify(pin, pagesOf(v.Pages)...)
	if err != nil {
		t.Fatalf("Verify(valid log) = %v", err)
	}
	return l, pin
}

func TestVectorErrorCodes(t *testing.T) {
	v := loadVectors(t)
	var got []string
	for _, c := range errorCodes {
		got = append(got, string(c))
	}
	if !slices.Equal(got, v.ErrorCodes) {
		t.Errorf("error codes = %q, the vectors list %q", got, v.ErrorCodes)
	}
}

func TestVectorPinAndLog(t *testing.T) {
	v := loadVectors(t)
	l, pin := verified(t, v)
	if fromKeys, err := policylog.NewPin(v.Cluster, []byte(v.PolicyKeysPEM)); err != nil || fromKeys != pin {
		t.Errorf("NewPin(%s, policy_keys_pem) = %v, %v; want %v", v.Cluster, fromKeys, err, pin)
	}
	if pin.String() != v.Pin {
		t.Errorf("ParsePin(%q).String() = %q", v.Pin, pin.String())
	}
	if got := toRef(l.Head); got != v.Head {
		t.Errorf("verified head = %+v, want %+v", got, v.Head)
	}
	if l.Cluster != v.Cluster {
		t.Errorf("verified cluster = %q, want %q", l.Cluster, v.Cluster)
	}
	block, _ := pem.Decode([]byte(v.CAKeyPEM))
	if block == nil {
		t.Fatal("ca_key_pem holds no PEM block")
	}
	ca, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, ok := ca.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("ca_key_pem is a %T, want an ECDSA key", ca)
	}
	if err := l.CheckCA(caKey); err != nil {
		t.Errorf("CheckCA(genesis CA key) = %v", err)
	}
	if err := l.CheckCA(nil); code(err) != "wrong_ca" {
		t.Errorf("CheckCA(nil) = %v, want wrong_ca", err)
	}
}

// pageEntries reads the entries of the pages without verifying them.
func pageEntries(t *testing.T, pages []string) (bodies, sigs [][]byte) {
	t.Helper()
	for _, p := range pages {
		var page struct {
			Entries []struct {
				Body []byte `json:"body"`
				Sig  []byte `json:"sig"`
			} `json:"entries"`
		}
		if err := json.Unmarshal([]byte(p), &page); err != nil {
			t.Fatalf("page: %v", err)
		}
		for _, e := range page.Entries {
			bodies, sigs = append(bodies, e.Body), append(sigs, e.Sig)
		}
	}
	return bodies, sigs
}

func TestVectorEntries(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	bodies, sigs := pageEntries(t, v.Pages)
	if len(bodies) != len(v.Entries) {
		t.Fatalf("%d entries in the pages, %d entry vectors", len(bodies), len(v.Entries))
	}
	for i, want := range v.Entries {
		hash := sha256.Sum256(append([]byte(entryDomain), bodies[i]...))
		var body struct {
			Seq  uint64 `json:"seq"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal(bodies[i], &body); err != nil {
			t.Fatalf("entry %d body: %v", i, err)
		}
		if body.Seq != want.Seq || body.Type != want.Type || hex.EncodeToString(hash[:]) != want.Hash {
			t.Errorf("entry %d = %d %s %x, want %+v", i, body.Seq, body.Type, hash, want)
		}
		if !l.Holds(policylog.Ref{Seq: want.Seq, Hash: hash}) {
			t.Errorf("verified log does not hold entry %d", i)
		}
		signer, err := parseKey(v.Signers[want.Signer])
		if err != nil {
			t.Fatalf("signer %q: %v", want.Signer, err)
		}
		digest := sha256.Sum256(append([]byte(signDomain), bodies[i]...))
		if !ecdsa.VerifyASN1(signer, digest[:], sigs[i]) {
			t.Errorf("entry %d is not signed by %s", i, want.Signer)
		}
		event := ""
		if slices.ContainsFunc(l.Policy, func(e policylog.PolicyEntry) bool { return e.Seq == want.Seq }) {
			event = policylog.EventLine(hash)
		}
		if want.Event != event {
			t.Errorf("entry %d event = %q, want %q", i, event, want.Event)
		}
	}
}

func parseKey(pem string) (*ecdsa.PublicKey, error) {
	// The policy key parser takes P-256 only; signers include operator keys,
	// all of them P-256 in the vectors.
	keys, err := policylog.ParseKeys([]byte(pem))
	if err != nil {
		return nil, err
	}
	return keys[0], nil
}

func TestVectorManifests(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	var got []manifestVector
	for _, e := range l.Policy {
		got = append(got, manifestVector{Seq: e.Seq, Hash: hex.EncodeToString(e.Hash[:]), Type: e.Type, Manifest: e.Manifest})
	}
	if !slices.Equal(got, v.Manifests) {
		t.Errorf("policy entries = %+v, want %+v", got, v.Manifests)
	}
}

func TestVectorDocuments(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	for _, want := range v.Documents {
		d, ok := l.Documents(want.Seq)
		if !ok {
			t.Errorf("Documents(%d) is past the head", want.Seq)
			continue
		}
		m := d.Manifest()
		got := documentsVector{
			Seq:            want.Seq,
			Allowlist:      m.Allowlist,
			AllowlistB64:   base64.StdEncoding.EncodeToString(d.Allowlist),
			Routes:         m.Routes,
			RoutesB64:      base64.StdEncoding.EncodeToString(d.Routes),
			Nodes:          m.Nodes,
			NodesDocument:  d.Nodes,
			Accepted:       m.Accepted,
			AcceptedBuilds: d.AcceptedBuilds,
			PolicyKeys:     m.PolicyKeys,
		}
		// AcceptedBuilds makes the struct incomparable, so compare encodings.
		gotJSON, err1 := json.Marshal(got)
		wantJSON, err2 := json.Marshal(want)
		if err1 != nil || err2 != nil || !bytes.Equal(gotJSON, wantJSON) {
			t.Errorf("Documents(%d) = %s, want %s", want.Seq, gotJSON, wantJSON)
		}
	}
	if _, ok := l.Documents(l.Head.Seq + 1); ok {
		t.Errorf("Documents(%d) past the head succeeded", l.Head.Seq+1)
	}
}

func TestVectorJournal(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	for _, tc := range v.Journal {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := l.Position(tc.Lines)
			if code(err) != tc.Error {
				t.Errorf("Position(%q) = %v, want %q", tc.Lines, err, tc.Error)
			}
			if tc.Position != nil && toRef(got) != *tc.Position {
				t.Errorf("Position(%q) = %+v, want %+v", tc.Lines, toRef(got), *tc.Position)
			}
		})
	}
}

func TestVectorRTMR3(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	r := v.RTMR3
	file, err := base64.StdEncoding.DecodeString(r.LaunchFileB64)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum384(file)
	seed := runtimemeasure.Seed(file)
	if hex.EncodeToString(digest[:]) != r.LaunchFileDigest || hex.EncodeToString(seed[:]) != r.Seed {
		t.Errorf("launch file digest %x, seed %x; want %s, %s", digest, seed, r.LaunchFileDigest, r.Seed)
	}
	if got := runtimemeasure.FromDigestsSeeded(seed, r.Lines); hex.EncodeToString(got[:]) != r.RTMR3 {
		t.Errorf("replay of %q = %x, want %s", r.Lines, got, r.RTMR3)
	}
	if got, err := l.Position(r.Lines); err != nil || toRef(got) != r.Position {
		t.Errorf("Position(%q) = %+v, %v; want %+v", r.Lines, toRef(got), err, r.Position)
	}
	images, err := l.NodeImages(r.Position.parse(t))
	if err != nil {
		t.Fatalf("NodeImages(%+v) = %v", r.Position, err)
	}
	i := slices.IndexFunc(images, func(image policylog.NodeImage) bool { return image.Name == r.Image })
	if i < 0 || hex.EncodeToString(images[i].Origin) != r.Seed || !bytes.Equal(images[i].LaunchFile, file) {
		t.Errorf("NodeImages(%+v) holds no image %q with origin %s", r.Position, r.Image, r.Seed)
	}
}

func TestVectorLeaf(t *testing.T) {
	for _, tc := range loadVectors(t).Leaf {
		t.Run(tc.Name, func(t *testing.T) {
			notBefore, notAfter, now := time.Unix(tc.NotBefore, 0), time.Unix(tc.NotAfter, 0), time.Unix(tc.Now, 0)
			if err := policylog.CheckLeaf(notBefore, notAfter, now); code(err) != tc.Error {
				t.Errorf("CheckLeaf(%d, %d, %d) = %v, want %q", tc.NotBefore, tc.NotAfter, tc.Now, err, tc.Error)
			}
		})
	}
}

func TestVectorFreshness(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	for _, tc := range v.Freshness {
		t.Run(tc.Name, func(t *testing.T) {
			if err := l.CheckFresh(tc.Position, tc.Stamp.parse(t)); code(err) != tc.Error {
				t.Errorf("CheckFresh(%d, %+v) = %v, want %q", tc.Position, tc.Stamp, err, tc.Error)
			}
		})
	}
}

func TestVectorState(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	for _, tc := range v.State {
		t.Run(tc.Name, func(t *testing.T) {
			allowlist, err1 := hex.DecodeString(tc.Allowlist)
			routes, err2 := hex.DecodeString(tc.Routes)
			if err1 != nil || err2 != nil || len(allowlist) != sha256.Size || len(routes) != sha256.Size {
				t.Fatalf("digests %q, %q are not 32 bytes of hex", tc.Allowlist, tc.Routes)
			}
			err := l.CheckState(tc.Position, tc.Stamp.parse(t), [sha256.Size]byte(allowlist), [sha256.Size]byte(routes))
			if code(err) != tc.Error {
				t.Errorf("CheckState(%d, %+v, %s, %s) = %v, want %q", tc.Position, tc.Stamp, tc.Allowlist, tc.Routes, err, tc.Error)
			}
		})
	}
}

func TestVectorFloor(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	for _, tc := range v.Floor {
		t.Run(tc.Name, func(t *testing.T) {
			if err := l.CheckFloor(tc.Position, tc.Floor.parse(t)); code(err) != tc.Error {
				t.Errorf("CheckFloor(%d, %+v) = %v, want %q", tc.Position, tc.Floor, err, tc.Error)
			}
		})
	}
}

func TestVectorUnprovenPosition(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	for _, tc := range v.Unproven {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := l.UnprovenPosition(tc.Stamp.parse(t), tc.OptedIn)
			if code(err) != tc.Error {
				t.Errorf("UnprovenPosition(%+v, %t) = %v, want %q", tc.Stamp, tc.OptedIn, err, tc.Error)
			}
			if tc.Position != nil && toRef(got) != *tc.Position {
				t.Errorf("UnprovenPosition(%+v, %t) = %+v, want %+v", tc.Stamp, tc.OptedIn, toRef(got), *tc.Position)
			}
		})
	}
}

func TestVectorNodeImages(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	for _, tc := range v.NodeImages {
		t.Run(tc.Name, func(t *testing.T) {
			images, err := l.NodeImages(tc.Stamp.parse(t))
			if code(err) != tc.Error {
				t.Errorf("NodeImages(%+v) = %v, want %q", tc.Stamp, err, tc.Error)
			}
			var got []nodeImageVector
			for _, image := range images {
				got = append(got, nodeImageVector{
					Name:             image.Name,
					TEE:              image.TEE,
					LaunchFileB64:    base64.StdEncoding.EncodeToString(image.LaunchFile),
					LaunchFileDigest: hex.EncodeToString(image.LaunchFileDigest),
					Origin:           hex.EncodeToString(image.Origin),
				})
			}
			if !slices.Equal(got, tc.Images) {
				t.Errorf("NodeImages(%+v) = %+v, want %+v", tc.Stamp, got, tc.Images)
			}
		})
	}
}

func TestVectorNodeImageInForce(t *testing.T) {
	v := loadVectors(t)
	l, _ := verified(t, v)
	for _, tc := range v.NodeInForce {
		t.Run(tc.Name, func(t *testing.T) {
			images, err := l.NodeImages(tc.Stamp.parse(t))
			if err != nil {
				t.Fatalf("NodeImages(%+v) = %v", tc.Stamp, err)
			}
			i := slices.IndexFunc(images, func(image policylog.NodeImage) bool { return image.Name == tc.Image })
			if i < 0 {
				t.Fatalf("NodeImages(%+v) holds no image %q", tc.Stamp, tc.Image)
			}
			if err := l.CheckNodeImage(tc.Position, images[i]); code(err) != tc.Error {
				t.Errorf("CheckNodeImage(%d, %s) = %v, want %q", tc.Position, tc.Image, err, tc.Error)
			}
		})
	}
}

func TestVectorInvalidLogs(t *testing.T) {
	for _, tc := range loadVectors(t).Invalid {
		t.Run(tc.Name, func(t *testing.T) {
			pin, err := policylog.ParsePin(tc.Pin)
			if err != nil {
				t.Fatalf("ParsePin(%q) = %v", tc.Pin, err)
			}
			if _, err := policylog.Verify(pin, pagesOf(tc.Pages)...); code(err) != tc.Error {
				t.Errorf("Verify(%s) = %v, want %q", tc.Name, err, tc.Error)
			}
		})
	}
}
