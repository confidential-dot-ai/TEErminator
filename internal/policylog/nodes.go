package policylog

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"fmt"

	"github.com/confidential-dot-ai/TEErminator/internal/strictjson"
)

// NodeImage is a node image a client may match a node's evidence against:
// an image of the nodes document that pins the platform measurements (on
// TDX, MRTD, RTMR[1] and RTMR[2]) and embeds its launch file, and fixes
// neither RTMR[3] nor an approver key.
type NodeImage struct {
	Name string
	// TEE is the document's family: "tdx" or "sev-snp".
	TEE string
	// Image is the image's object exactly as the document holds it, for the
	// caller's measurement check.
	Image json.RawMessage
	// LaunchFile is the launch file the image embeds. The image pins the
	// digest of these bytes.
	LaunchFile []byte
	// LaunchFileDigest is SHA-384 of LaunchFile on TDX and SHA-256, the
	// HOST_DATA, on SEV-SNP.
	LaunchFileDigest []byte
	// Origin is the RTMR[3] value before a node's first runtime extension:
	// SHA-384(48 zero bytes || LaunchFileDigest). Nil on SEV-SNP, which has
	// no runtime register.
	Origin []byte
}

// NodeImages returns the node images eligible at stamp, the head a Trust
// Authority stamped into a leaf: those of the nodes document in force there.
func (l *Log) NodeImages(stamp Ref) ([]NodeImage, error) {
	if _, err := l.stamped(stamp); err != nil {
		return nil, err
	}
	docs, _ := l.Documents(stamp.Seq)
	if docs.Nodes == "" {
		return nil, fail(CodeNodeImageDenied, "no nodes document is in force at head stamp %s", stamp)
	}
	images, err := nodeImages(docs.Nodes)
	if err != nil {
		return nil, fail(CodeNodeImageDenied, "nodes document at head stamp %s: %v", stamp, err)
	}
	if len(images) == 0 {
		return nil, fail(CodeNodeImageDenied, "no image of the nodes document at head stamp %s is eligible", stamp)
	}
	return images, nil
}

// CheckNodeImage requires image, the one the node's evidence matched, to be
// in the nodes document in force at position.
func (l *Log) CheckNodeImage(position uint64, image NodeImage) error {
	docs, ok := l.Documents(position)
	if ok && docs.Nodes != "" {
		images, err := nodeImages(docs.Nodes)
		for _, other := range images {
			if err == nil && other.TEE == image.TEE && bytes.Equal(other.Image, image.Image) {
				return nil
			}
		}
	}
	return fail(CodeNodeImageDenied, "image %q is not in force at position %d", image.Name, position)
}

// nodeImages returns the eligible images of a nodes document.
func nodeImages(document string) ([]NodeImage, error) {
	data := []byte(document)
	if err := strictjson.Validate(data); err != nil {
		return nil, err
	}
	fields, err := object(data, []string{"schema_version", "tee", "measurements"}, nil)
	if err != nil {
		return nil, err
	}
	tee, err := str(fields["tee"])
	if err != nil {
		return nil, fmt.Errorf("tee: %w", err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(fields["measurements"], &items); err != nil {
		return nil, fmt.Errorf("measurements: %w", err)
	}
	var images []NodeImage
	for i, item := range items {
		image, ok, err := nodeImage(tee, item)
		if err != nil {
			return nil, fmt.Errorf("measurements[%d]: %w", i, err)
		}
		if ok {
			images = append(images, image)
		}
	}
	return images, nil
}

// nodeImage reads one image, and reports whether it is eligible.
func nodeImage(tee string, item json.RawMessage) (NodeImage, bool, error) {
	fields, err := object(item, []string{"name"},
		[]string{"measurement", "mrtd", "rtmr", "approver_key", "launch_file", "launch_file_digest", "launch_file_field"})
	if err != nil {
		return NodeImage{}, false, err
	}
	name, err := str(fields["name"])
	if err != nil {
		return NodeImage{}, false, fmt.Errorf("name: %w", err)
	}
	image := NodeImage{Name: name, TEE: tee, Image: item}
	file, hasFile := fields["launch_file"]
	_, hasField := fields["launch_file_field"]
	_, hasApprover := fields["approver_key"]
	if !hasFile || hasField || hasApprover {
		return image, false, nil
	}
	launchFile, err := str(file)
	if err != nil || launchFile == "" {
		return NodeImage{}, false, fmt.Errorf("launch_file is not a non-empty string")
	}
	image.LaunchFile = []byte(launchFile)
	switch tee {
	case "tdx":
		fixed, err := fixesRTMR3(fields["rtmr"])
		if err != nil || fixed || fields["mrtd"] == nil {
			return image, false, err
		}
		identified, err := pinsGuestRTMRs(fields["rtmr"])
		if err != nil || !identified {
			return image, false, err
		}
		d := sha512.Sum384(image.LaunchFile)
		origin := sha512.Sum384(append(make([]byte, sha512.Size384), d[:]...))
		image.LaunchFileDigest, image.Origin = d[:], origin[:]
	case "sev-snp":
		if fields["measurement"] == nil {
			return image, false, nil
		}
		d := sha256.Sum256(image.LaunchFile)
		image.LaunchFileDigest = d[:]
	default:
		return image, false, nil
	}
	return image, true, nil
}

func fixesRTMR3(raw json.RawMessage) (bool, error) {
	if raw == nil {
		return false, nil
	}
	var registers []json.RawMessage
	if err := json.Unmarshal(raw, &registers); err != nil {
		return false, fmt.Errorf("rtmr: %w", err)
	}
	return len(registers) > 3 && string(registers[3]) != "null", nil
}

// pinsGuestRTMRs reports whether a TDX image pins RTMR[1] and RTMR[2], the
// registers that identify the guest kernel and command line: MRTD covers the
// firmware alone.
func pinsGuestRTMRs(raw json.RawMessage) (bool, error) {
	if raw == nil {
		return false, nil
	}
	var registers []json.RawMessage
	if err := json.Unmarshal(raw, &registers); err != nil {
		return false, fmt.Errorf("rtmr: %w", err)
	}
	return len(registers) > 2 && string(registers[1]) != "null" && string(registers[2]) != "null", nil
}
