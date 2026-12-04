package policylog

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"

	"github.com/confidential-dot-ai/TEErminator/internal/strictjson"
)

const (
	signDomain  = "c8s-cds-chain-sign-v1\x00"
	entryDomain = "c8s-cds-chain-entry-v1\x00"
)

// MaxBodyBytes bounds the signed body of one entry.
const MaxBodyBytes = 2 << 20

// policyTypes are the entry types under policy key authority.
var policyTypes = map[string]bool{
	"policy":      true,
	"routes":      true,
	"accepted":    true,
	"nodes":       true,
	"policy-keys": true,
}

// otherTypes are the entry types a client checks for linkage only.
var otherTypes = map[string]bool{
	"operator-keys": true,
	"member":        true,
	"secret":        true,
}

// Log is a verified log: every entry from the genesis to Head.
type Log struct {
	Cluster string
	Head    Ref
	// CAKey is the mesh CA public key the genesis names.
	CAKey *ecdsa.PublicKey
	// Policy is every policy entry, by increasing seq.
	Policy []PolicyEntry

	hashes  [][sha256.Size]byte
	genesis Documents
	// documents[i] are in force after Policy[i].
	documents []Documents
	events    map[string]int
}

// Verifier verifies a log page by page. The zero value is unusable; use
// NewVerifier.
type Verifier struct {
	pin  Pin
	log  Log
	keys []*ecdsa.PublicKey
	docs Documents
	err  error
}

// NewVerifier returns a verifier of the log pin names.
func NewVerifier(pin Pin) *Verifier {
	return &Verifier{pin: pin, log: Log{Cluster: pin.Cluster, events: map[string]int{}}}
}

// Next is the seq the next page starts at: the from parameter of the next
// fetch.
func (v *Verifier) Next() uint64 { return uint64(len(v.log.hashes)) }

// AddPage verifies one log page, whose entries continue the entries verified
// so far. An error is final: every later call returns it.
func (v *Verifier) AddPage(page []byte) error {
	if v.err == nil {
		v.err = v.addPage(page)
	}
	return v.err
}

// Log returns the verified log. It refuses a log with no entry
// (log_unavailable) or no policy entry (log_invalid): a client relies on the
// genesis only through a policy entry that follows it.
func (v *Verifier) Log() (*Log, error) {
	switch {
	case v.err != nil:
		return nil, v.err
	case len(v.log.hashes) == 0:
		return nil, fail(CodeLogUnavailable, "the log holds no entry")
	case len(v.log.Policy) == 0:
		return nil, fail(CodeLogInvalid, "the log holds no policy entry")
	}
	l := v.log
	l.events = maps.Clone(v.log.events)
	return &l, nil
}

// Verify verifies a whole log, given as its pages in order.
func Verify(pin Pin, pages ...[]byte) (*Log, error) {
	v := NewVerifier(pin)
	for _, p := range pages {
		if err := v.AddPage(p); err != nil {
			return nil, err
		}
	}
	return v.Log()
}

func (v *Verifier) addPage(page []byte) error {
	if err := strictjson.Validate(page); err != nil {
		return fail(CodeLogInvalid, "log page: %v", err)
	}
	fields, err := object(page, []string{"entries", "head"}, nil)
	if err != nil {
		return fail(CodeLogInvalid, "log page: %v", err)
	}
	// The head is that of the whole log the router holds, a hint: the
	// verified head is the last entry verified.
	head, err := object(fields["head"], []string{"v", "cluster", "seq", "hash"}, nil)
	if err != nil {
		return fail(CodeLogInvalid, "log page head: %v", err)
	}
	if string(head["v"]) != "1" {
		return fail(CodeLogInvalid, "log page head version %s, want 1", head["v"])
	}
	if cluster, err := str(head["cluster"]); err != nil || cluster != v.pin.Cluster {
		return fail(CodeLogInvalid, "log page of cluster %s, not %q", head["cluster"], v.pin.Cluster)
	}
	if _, err := parseRef(head); err != nil {
		return fail(CodeLogInvalid, "log page head: %v", err)
	}
	// A router answers a page past its head with "entries": null.
	var entries []json.RawMessage
	if string(fields["entries"]) != "null" {
		if err := json.Unmarshal(fields["entries"], &entries); err != nil || entries == nil {
			return fail(CodeLogInvalid, "log page entries are not an array")
		}
	}
	for _, raw := range entries {
		if err := v.add(raw); err != nil {
			return err
		}
	}
	return nil
}

func (v *Verifier) add(raw json.RawMessage) error {
	seq := v.Next()
	body, sig, err := parseEntry(raw)
	if err != nil {
		return fail(CodeLogInvalid, "entry %d: %v", seq, err)
	}
	b, err := v.parseBody(seq, body)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(append([]byte(entryDomain), body...))
	switch {
	case b.typ == "genesis":
		err = v.genesis(b, hash)
	case policyTypes[b.typ]:
		err = v.policy(b, body, sig, hash)
	case b.manifest != nil:
		err = fail(CodeLogInvalid, "a %s entry carries a manifest", b.typ)
	}
	if err != nil {
		return err
	}
	v.log.hashes = append(v.log.hashes, hash)
	v.log.Head = Ref{Seq: seq, Hash: hash}
	return nil
}

type body struct {
	seq      uint64
	typ      string
	manifest json.RawMessage
	payload  json.RawMessage
}

func parseEntry(raw json.RawMessage) (body, sig []byte, err error) {
	fields, err := object(raw, []string{"body", "sig"}, nil)
	if err != nil {
		return nil, nil, err
	}
	b, err := base64Field(fields["body"])
	if err != nil {
		return nil, nil, fmt.Errorf("body: %w", err)
	}
	if len(b) > MaxBodyBytes {
		return nil, nil, fmt.Errorf("body exceeds %d bytes", MaxBodyBytes)
	}
	s, err := base64Field(fields["sig"])
	if err != nil {
		return nil, nil, fmt.Errorf("sig: %w", err)
	}
	return b, s, nil
}

// parseBody checks the envelope of the body at seq: format, cluster, linkage
// and a known type.
func (v *Verifier) parseBody(seq uint64, data []byte) (body, error) {
	invalid := func(format string, args ...any) (body, error) {
		return body{}, fail(CodeLogInvalid, "entry %d: "+format, append([]any{seq}, args...)...)
	}
	if err := strictjson.Validate(data); err != nil {
		return invalid("body: %v", err)
	}
	fields, err := object(data, []string{"v", "cluster", "seq", "prev", "type", "payload"}, []string{"manifest"})
	if err != nil {
		return invalid("body: %v", err)
	}
	if string(fields["v"]) != "1" {
		return invalid("format version %s, want 1", fields["v"])
	}
	if cluster, err := str(fields["cluster"]); err != nil || cluster != v.pin.Cluster {
		return invalid("cluster %s, not %q", fields["cluster"], v.pin.Cluster)
	}
	var got uint64
	if err := json.Unmarshal(fields["seq"], &got); err != nil || got != seq {
		return invalid("seq %s, want %d", fields["seq"], seq)
	}
	prev, err := hashField(fields["prev"])
	var want [sha256.Size]byte
	if seq > 0 {
		want = v.log.hashes[seq-1]
	}
	if err != nil || prev != want {
		return invalid("prev %s does not name entry %d", fields["prev"], int64(seq)-1)
	}
	typ, err := str(fields["type"])
	if err != nil || !policyTypes[typ] && !otherTypes[typ] && typ != "genesis" {
		return invalid("unknown type %s", fields["type"])
	}
	if (typ == "genesis") != (seq == 0) {
		return invalid("a genesis is entry 0 and entry 0 a genesis")
	}
	return body{seq: seq, typ: typ, manifest: fields["manifest"], payload: fields["payload"]}, nil
}

func (v *Verifier) genesis(b body, hash [sha256.Size]byte) error {
	if b.manifest != nil {
		return fail(CodeLogInvalid, "the genesis carries a manifest")
	}
	fields, err := object(b.payload,
		[]string{"endpoints", "members", "operator_keys", "ca_key", "accepted"},
		// evidence is for a policy key holder to verify before its first
		// signature; a client does not read it.
		[]string{"policy_keys", "evidence"})
	if err != nil {
		return fail(CodeLogInvalid, "genesis: %v", err)
	}
	if _, ok := fields["policy_keys"]; !ok {
		return fail(CodeNoPolicyRole, "the genesis names no policy keys")
	}
	pem, err := str(fields["policy_keys"])
	if err != nil {
		return fail(CodeLogInvalid, "genesis policy keys: %v", err)
	}
	keys, err := ParseKeys([]byte(pem))
	if err != nil {
		return fail(CodeLogInvalid, "genesis: %v", err)
	}
	digest, err := KeySetDigest(keys)
	if err != nil {
		return fail(CodeLogInvalid, "genesis: %v", err)
	}
	if digest != v.pin.Digest {
		return fail(CodeWrongPin, "the genesis policy keys digest to %x, the pin names %x", digest, v.pin.Digest)
	}
	caPEM, err := str(fields["ca_key"])
	if err != nil {
		return fail(CodeLogInvalid, "genesis CA key: %v", err)
	}
	if v.log.CAKey, err = ParseCAKey([]byte(caPEM)); err != nil {
		return fail(CodeLogInvalid, "genesis: %v", err)
	}
	builds, err := parseBuilds(fields["accepted"])
	if err != nil {
		return fail(CodeLogInvalid, "genesis accepted builds: %v", err)
	}
	v.keys = keys
	v.docs = Documents{
		Accepted:       Ref{Seq: 0, Hash: hash},
		AcceptedBuilds: builds,
		PolicyKeys:     digest,
	}
	v.log.genesis = v.docs
	return nil
}

// policy verifies a policy entry under the keys in force before it, and its
// manifest against the documents in force after it.
func (v *Verifier) policy(b body, data, sig []byte, hash [sha256.Size]byte) error {
	invalid := func(format string, args ...any) error {
		return fail(CodeLogInvalid, "entry %d (%s): "+format, append([]any{b.seq, b.typ}, args...)...)
	}
	if b.manifest == nil {
		return invalid("no manifest")
	}
	var signed Manifest
	if err := json.Unmarshal(b.manifest, &signed); err != nil {
		return invalid("%v", err)
	}
	digest := sha256.Sum256(append([]byte(signDomain), data...))
	if !verifySignature(v.keys, digest[:], sig) {
		return invalid("not signed by a policy key in force")
	}
	docs, keys, err := apply(v.docs, b)
	if err != nil {
		return invalid("%v", err)
	}
	if b.typ == "accepted" {
		docs.Accepted = Ref{Seq: b.seq}
	}
	if want := docs.Manifest(); signed != want {
		return invalid("manifest %+v, the log yields %+v", signed, want)
	}
	if b.typ == "accepted" {
		docs.Accepted.Hash = hash
	}
	if keys != nil {
		v.keys = keys
	}
	v.docs = docs
	line := EventLine(hash)
	v.log.events[line] = len(v.log.Policy)
	v.log.Policy = append(v.log.Policy, PolicyEntry{Seq: b.seq, Hash: hash, Type: b.typ, Manifest: signed})
	v.log.documents = append(v.log.documents, docs)
	return nil
}

func verifySignature(keys []*ecdsa.PublicKey, digest, sig []byte) bool {
	for _, k := range keys {
		if ecdsa.VerifyASN1(k, digest, sig) {
			return true
		}
	}
	return false
}

// apply returns the documents in force after policy entry b, and the policy
// keys it sets, if it sets them.
func apply(docs Documents, b body) (Documents, []*ecdsa.PublicKey, error) {
	member := map[string]string{
		"policy":      "allowlist",
		"routes":      "manifest",
		"accepted":    "accepted",
		"nodes":       "nodes",
		"policy-keys": "keys",
	}[b.typ]
	var optional []string
	if b.typ == "routes" {
		optional = []string{"token"}
	}
	fields, err := object(b.payload, []string{member}, optional)
	if err != nil {
		return docs, nil, fmt.Errorf("payload: %w", err)
	}
	value := fields[member]
	switch b.typ {
	case "policy":
		// The allowlist digest is over these exact bytes, never re-encoded.
		if len(value) == 0 || value[0] != '{' {
			return docs, nil, errors.New("the allowlist is not a JSON object")
		}
		docs.Allowlist = value
	case "routes":
		if docs.Routes, err = base64Field(value); err == nil && len(docs.Routes) == 0 {
			err = errors.New("empty route manifest")
		}
	case "accepted":
		docs.AcceptedBuilds, err = parseBuilds(value)
	case "nodes":
		if docs.Nodes, err = str(value); err == nil && docs.Nodes == "" {
			err = errors.New("empty nodes document")
		}
	case "policy-keys":
		var pem string
		if pem, err = str(value); err != nil {
			break
		}
		var keys []*ecdsa.PublicKey
		if keys, err = ParseKeys([]byte(pem)); err != nil {
			break
		}
		if docs.PolicyKeys, err = KeySetDigest(keys); err != nil {
			break
		}
		return docs, keys, nil
	}
	return docs, nil, err
}

func parseBuilds(raw json.RawMessage) ([]Build, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil || len(items) == 0 {
		return nil, errors.New("not a non-empty array")
	}
	builds := make([]Build, len(items))
	for i, item := range items {
		fields, err := object(item, []string{"measurements", "version"}, nil)
		if err != nil {
			return nil, fmt.Errorf("build %d: %w", i, err)
		}
		if builds[i].Measurements, err = str(fields["measurements"]); err != nil {
			return nil, fmt.Errorf("build %d measurements: %w", i, err)
		}
		if builds[i].Version, err = str(fields["version"]); err != nil {
			return nil, fmt.Errorf("build %d version: %w", i, err)
		}
	}
	return builds, nil
}

// parseRef reads the seq and hash members of fields.
func parseRef(fields map[string]json.RawMessage) (Ref, error) {
	var r Ref
	var err error
	if err := json.Unmarshal(fields["seq"], &r.Seq); err != nil {
		return Ref{}, fmt.Errorf("seq: %w", err)
	}
	r.Hash, err = hashField(fields["hash"])
	return r, err
}

func hashField(raw json.RawMessage) ([sha256.Size]byte, error) {
	s, err := str(raw)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return parseHash(s)
}

func base64Field(raw json.RawMessage) ([]byte, error) {
	s, err := str(raw)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

// Documents returns the documents in force at seq, false when seq is past
// the head.
func (l *Log) Documents(seq uint64) (Documents, bool) {
	if seq > l.Head.Seq {
		return Documents{}, false
	}
	i, ok := l.newestAt(seq)
	if !ok {
		return l.genesis, true
	}
	return l.documents[i], true
}

// Holds reports whether the log holds r.
func (l *Log) Holds(r Ref) bool {
	return r.Seq < uint64(len(l.hashes)) && l.hashes[r.Seq] == r.Hash
}

// newestAt returns the index in Policy of the newest policy entry at or
// before seq.
func (l *Log) newestAt(seq uint64) (int, bool) {
	i := sort.Search(len(l.Policy), func(i int) bool { return l.Policy[i].Seq > seq })
	return i - 1, i > 0
}
