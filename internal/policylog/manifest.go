package policylog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Ref names one entry of a log.
type Ref struct {
	Seq  uint64
	Hash [sha256.Size]byte
}

// String is the "<seq>:<hash hex>" form a manifest and a floor use.
func (r Ref) String() string { return fmt.Sprintf("%d:%x", r.Seq, r.Hash) }

// ParseRef reads the "<seq>:<hash hex>" form String writes.
func ParseRef(s string) (Ref, error) {
	seq, hash, ok := strings.Cut(s, ":")
	if !ok {
		return Ref{}, fmt.Errorf("%q is not <seq>:<hash>", s)
	}
	n, err := strconv.ParseUint(seq, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != seq {
		return Ref{}, fmt.Errorf("%q: seq is not a decimal integer", s)
	}
	h, err := parseHash(hash)
	if err != nil {
		return Ref{}, fmt.Errorf("%q: %w", s, err)
	}
	return Ref{Seq: n, Hash: h}, nil
}

// Manifest is the cluster manifest a policy entry carries: the digests of
// the documents in force after the entry applies.
type Manifest struct {
	Allowlist  string `json:"allowlist"`
	Routes     string `json:"routes"`
	Nodes      string `json:"nodes"`
	Accepted   string `json:"accepted"`
	PolicyKeys string `json:"policy_keys"`
}

// UnmarshalJSON requires exactly the five members, by their exact names.
func (m *Manifest) UnmarshalJSON(data []byte) error {
	names := []string{"allowlist", "routes", "nodes", "accepted", "policy_keys"}
	fields, err := object(data, names, nil)
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	var values [5]string
	for i, name := range names {
		if values[i], err = str(fields[name]); err != nil {
			return fmt.Errorf("manifest %s: %w", name, err)
		}
	}
	*m = Manifest{
		Allowlist:  values[0],
		Routes:     values[1],
		Nodes:      values[2],
		Accepted:   values[3],
		PolicyKeys: values[4],
	}
	return nil
}

// Build is one accepted Trust Authority build.
type Build struct {
	Measurements string `json:"measurements"`
	Version      string `json:"version"`
}

// Documents are the documents in force at one position of a log. A nil or
// empty document is none in force: an entry never sets an empty one.
type Documents struct {
	// Allowlist is the canonical allowlist bytes exactly as the policy entry
	// body carries them.
	Allowlist []byte
	// Routes is the route manifest.
	Routes []byte
	// Nodes is the measurements document of the node images.
	Nodes string
	// Accepted names the entry that set AcceptedBuilds: the genesis or an
	// accepted entry.
	Accepted       Ref
	AcceptedBuilds []Build
	// PolicyKeys is the KeySetDigest of the policy keys in force.
	PolicyKeys [sha256.Size]byte
}

// Manifest is the manifest of a policy entry after which d is in force.
// INVARIANT: an accepted entry cannot name its own hash, which covers its
// manifest; its manifest names its seq with an all-zero hash.
func (d Documents) Manifest() Manifest {
	return Manifest{
		Allowlist:  digest(d.Allowlist),
		Routes:     digest(d.Routes),
		Nodes:      digest([]byte(d.Nodes)),
		Accepted:   d.Accepted.String(),
		PolicyKeys: "sha256:" + hex.EncodeToString(d.PolicyKeys[:]),
	}
}

func digest(document []byte) string {
	if len(document) == 0 {
		return ""
	}
	sum := sha256.Sum256(document)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// PolicyEntry is one verified policy entry and the manifest it signed.
type PolicyEntry struct {
	Seq      uint64
	Hash     [sha256.Size]byte
	Type     string
	Manifest Manifest
}

// Ref names the entry.
func (e PolicyEntry) Ref() Ref { return Ref{Seq: e.Seq, Hash: e.Hash} }

// object decodes data as one JSON object holding every required member and
// no member outside required and optional. Names match exactly, not
// case-insensitively as encoding/json matches them. Validate data with
// strictjson first: a map keeps the last of duplicate members.
func object(data []byte, required, optional []string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if len(data) == 0 || data[0] != '{' {
		return nil, fmt.Errorf("not a JSON object")
	}
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return nil, fmt.Errorf("member %q is missing", name)
		}
		known[name] = true
	}
	for _, name := range optional {
		known[name] = true
	}
	for name := range fields {
		if !known[name] {
			return nil, fmt.Errorf("unknown member %q", name)
		}
	}
	return fields, nil
}

func str(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", fmt.Errorf("not a JSON string")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}
