package verifier

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/remote"
	"github.com/confidential-dot-ai/attestation-go/runtimemeasure"
)

// parseMeasurement decodes one launch-digest allowlist entry, which must be a
// hex SHA-384 digest: any other length can never match a launch digest.
func parseMeasurement(entry string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(entry)))
	if err != nil || len(b) != sha512.Size384 {
		return nil, fmt.Errorf("--measurements entry %q is not a SHA-384 hex launch digest (%d hex chars)", entry, 2*sha512.Size384)
	}
	return b, nil
}

// ValidateMeasurements checks every launch-digest allowlist entry's syntax
// and returns the entries in stored form: trimmed and lowercase.
func ValidateMeasurements(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if _, err := parseMeasurement(e); err != nil {
			return nil, err
		}
		out = append(out, strings.ToLower(strings.TrimSpace(e)))
	}
	return out, nil
}

// checkMeasurement enforces the remote's launch-digest allowlist. In attest-lb
// mode an all-empty measurement policy is a configuration error, not a
// permissive default: nothing else in this flow pins WHAT
// software the attested front door runs. Both sides are compared as decoded
// bytes, so an entry that is not a launch digest at all — `--measurements ""`
// yields one such — is a configuration error rather than a value that could
// match a platform whose LaunchDigest claim came back empty.
func checkMeasurement(measurement string, allowed []string) error {
	if len(allowed) == 0 {
		return fmt.Errorf("attest-lb: empty measurement policy is a configuration error: pin the accepted launch digests with `remote add --measurements`")
	}
	want := make([][]byte, 0, len(allowed))
	for _, a := range allowed {
		b, err := parseMeasurement(a)
		if err != nil {
			return fmt.Errorf("attest-lb: configuration error: %w", err)
		}
		want = append(want, b)
	}
	m, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(measurement)))
	if err != nil || len(m) != sha512.Size384 {
		return fmt.Errorf("attest-lb: cannot enforce the measurement policy: launch_digest is missing or malformed (%q)", measurement)
	}
	for _, w := range want {
		if bytes.Equal(w, m) {
			return nil
		}
	}
	return fmt.Errorf("launch measurement %s is not in the allowlist", measurement)
}

// isTDXPlatform reports whether the verified evidence came from an Intel TDX
// guest, whose launch digest (MRTD) covers only the TDVF firmware and whose
// runtime registers carry the rest of the image. The dstack platform, while
// TDX-based, is deliberately excluded: its claim layout is not covered by
// this policy, so TDX pins against it fail closed as cross-platform.
func isTDXPlatform(p teetypes.PlatformType) bool {
	switch p {
	case teetypes.PlatformTDX, teetypes.PlatformAzTDX, teetypes.PlatformGcpTDX:
		return true
	}
	return false
}

// isSNPPlatform reports whether the verified evidence came from an AMD SEV-SNP
// guest (whose report carries the four-component TCB the --min-tcb floor is
// defined over).
func isSNPPlatform(p teetypes.PlatformType) bool {
	switch p {
	case teetypes.PlatformSNP, teetypes.PlatformAzSNP, teetypes.PlatformGcpSNP:
		return true
	}
	return false
}

// enforce applies the platform pins to the verified claims, recording what was
// enforced in the verdict. It fails closed on any pin whose platform does not
// match the evidence, on absent or malformed claims, and on any mismatch —
// never an ignored option. measured is the bundle's measured-policy journal:
// an RTMR[3] pin replays it, and without one a listed journal leaves the
// verdict Partial.
func (p platformPins) enforce(platform teetypes.PlatformType, res *teetypes.VerificationResult, v *SessionVerdict, measured []string) error {
	if (p.image != nil || p.rtmr3 != nil || len(p.rtmrs) > 0) && !isTDXPlatform(platform) {
		return fmt.Errorf("a TDX pin (image manifest / RTMR pin / RTMR[3] seed) is set but the evidence platform is %q: runtime measurement registers exist only on TDX, so this policy cannot be enforced against %q evidence", platform, platform)
	}
	if p.minTCB != nil && !isSNPPlatform(platform) {
		return fmt.Errorf("an SNP TCB floor (min_tcb) is set but the evidence platform is %q: the four-component TCB exists only on SEV-SNP, so this policy cannot be enforced against %q evidence", platform, platform)
	}
	if len(p.tdxTCBStatuses) > 0 {
		if !isTDXPlatform(platform) {
			return fmt.Errorf("a TDX TCB status policy (tdx_tcb_status) is set but the evidence platform is %q: Intel TCB statuses exist only on TDX, so this policy cannot be enforced against %q evidence", platform, platform)
		}
		// attestation-go enforced the policy; requiring its report keeps the
		// verdict fail-closed if the option is ever not applied.
		if res.TCBStatus == nil || !slices.Contains(p.tdxTCBStatuses, res.TCBStatus.TCBStatus) {
			return fmt.Errorf("cannot enforce the TDX TCB status policy: the verifier reported no accepted TCB status")
		}
		v.TDXTCBStatus = string(res.TCBStatus.TCBStatus)
	}

	if p.image != nil {
		if err := checkImageMRTD(res, p.image); err != nil {
			return err
		}
	}

	check := func(idx int, meaning string, want []byte) error {
		if err := checkRTMR(res, idx, meaning, want); err != nil {
			return err
		}
		v.RTMRsPinned = append(v.RTMRsPinned, fmt.Sprintf("%d:%s", idx, hex.EncodeToString(want)))
		return nil
	}
	if p.image != nil {
		if err := check(1, "guest kernel", p.image.RTMR1[:]); err != nil {
			return err
		}
		if err := check(2, "guest rootfs", p.image.RTMR2[:]); err != nil {
			return err
		}
	}
	for idx, meaning := range []string{1: "guest kernel", 2: "guest rootfs"} {
		if want, ok := p.rtmrs[idx]; ok {
			if err := check(idx, meaning, want[:]); err != nil {
				return err
			}
		}
	}
	if p.nodes != nil {
		if err := enforceNodes(res, p.nodes, platform, measured, v); err != nil {
			return err
		}
	}
	// attestation-go compared the binding; requiring its report keeps the
	// verdict fail-closed if the parameter is ever not applied.
	if p.initData != nil && (res.InitDataMatch == nil || !*res.InitDataMatch) {
		return fmt.Errorf("cannot enforce the init-data pin: the verifier reported no init-data match")
	}
	if p.rtmr3 == nil && p.nodes == nil && len(measured) > 0 {
		if err := checkMeasuredPolicies(measured); err != nil {
			return err
		}
		reason := "no RTMR[3] seed is pinned (operator_pubkey_path, expected_rtmr3 or rtmrs 3=, beside image_manifest_path)"
		if !isTDXPlatform(platform) {
			reason = fmt.Sprintf("%q evidence has no RTMR[3] to replay them from", platform)
		}
		v.demote(fmt.Sprintf("the node's policy history: the evidence lists %d measured policies, but %s, so they were not replayed or judged", len(measured), reason))
	}
	if p.rtmr3 != nil {
		if len(measured) == 0 {
			if err := check(3, rtmr3Meaning, p.rtmr3[:]); err != nil {
				return err
			}
		} else {
			reg, err := replayRTMR3(res, *p.rtmr3, measured, v)
			if err != nil {
				return err
			}
			v.RTMRsPinned = append(v.RTMRsPinned, "3:"+hex.EncodeToString(reg[:]))
		}
	}
	if p.minTCB != nil {
		// The floor was already handed to attestation-go as
		// VerifyParams.MinTCB, so the verifier engine enforced it against both
		// the reported and current TCB; this recheck against the verified
		// claims keeps the policy fail-closed independently of the evidence
		// seam.
		if err := checkTCBFloor(res.Claims.TCB, p.minTCB); err != nil {
			return err
		}
		v.TCBFloor = fmt.Sprintf("bootloader=%d,tee=%d,snp=%d,microcode=%d",
			p.minTCB.Bootloader, p.minTCB.Tee, p.minTCB.Snp, p.minTCB.Microcode)
	}
	return nil
}

const rtmr3Meaning = "runtime operator-key/policy chain"

// maxMeasuredPolicies bounds the measured-policy journal a bundle may carry.
const maxMeasuredPolicies = 256

var canonicalPolicyDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// checkMeasuredPolicies rejects an oversized journal and any entry that is not
// a canonical digest.
func checkMeasuredPolicies(measured []string) error {
	if len(measured) > maxMeasuredPolicies {
		return fmt.Errorf("the bundle lists %d measured policies, more than %d", len(measured), maxMeasuredPolicies)
	}
	for _, d := range measured {
		if !canonicalPolicyDigest.MatchString(d) {
			return fmt.Errorf("measured policy %q is not sha256:<64 lowercase hex>", d)
		}
	}
	return nil
}

// replayRTMR3 accepts the quoted RTMR[3] when it equals seed, or seed
// extended with the first n entries of measured for some n, and records those
// n entries on the verdict. The journal is read after the quote, so it may
// run ahead of the register; any malformed or oversized journal fails closed.
func replayRTMR3(res *teetypes.VerificationResult, seed [RegisterSize]byte, measured []string, v *SessionVerdict) ([RegisterSize]byte, error) {
	if err := checkMeasuredPolicies(measured); err != nil {
		return seed, fmt.Errorf("cannot enforce the RTMR[3] pin: %w", err)
	}
	got, err := rtmrClaim(res, 3)
	if err != nil {
		return seed, err
	}
	reg := seed
	for n := 0; ; n++ {
		if bytes.Equal(got, reg[:]) {
			if n > 0 {
				v.MeasuredPolicies = slices.Clone(measured[:n])
			}
			return reg, nil
		}
		if n == len(measured) {
			return seed, fmt.Errorf("RTMR[3] (%s) is %x, expected %x, and the node's %d measured policies do not replay from it to that value", rtmr3Meaning, got, seed, len(measured))
		}
		reg = runtimemeasure.Extend(reg, runtimemeasure.Event(measured[n]))
	}
}

// enforceNodes requires the evidence to match one of nodes whole, and records
// the prefix of measured RTMR[3] proves on top of that image's launch binding:
// an approver key's seed, or SHA-384(0x00*48 || launch_file_digest) as the
// guest initrd extends it.
func enforceNodes(res *teetypes.VerificationResult, nodes []remote.ImagePin, platform teetypes.PlatformType, measured []string, v *SessionVerdict) error {
	if len(measured) > maxMeasuredPolicies {
		return fmt.Errorf("the bundle lists %d measured policies, more than %d", len(measured), maxMeasuredPolicies)
	}
	var proven []string
	images := slices.Clone(nodes)
	for i, img := range images {
		if img.Anchor != nil || (img.LaunchFileDigest != nil && !img.LaunchFileInInitData) {
			images[i].AcceptExtension = func(d string) error {
				proven = append(proven, d)
				return nil
			}
		}
	}
	if err := remote.EnforceImagesWithRuntimeLog(remote.VerifyResponse{Result: *res}, images, platform, measured); err != nil {
		return fmt.Errorf("the chain's node images: %w", err)
	}
	v.MeasuredPolicies = proven
	return nil
}

// checkImageMRTD compares the launch digest byte-exactly against the image
// manifest's MRTD. On TDX the launch digest IS the MRTD, and it comes out of
// the same build as RTMR[1]/[2]: comparing it exactly — rather than admitting
// it into an allowlist that may carry other digests — is what makes the
// manifest ONE image pin instead of three independent ones; otherwise a guest
// whose firmware differs from the manifest verifies while the kernel and
// rootfs registers stay pinned to the manifest.
func checkImageMRTD(res *teetypes.VerificationResult, image *ImagePins) error {
	mb, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(res.Claims.LaunchDigest)))
	if err != nil || len(mb) == 0 {
		return fmt.Errorf("cannot enforce the image pin: launch_digest is missing or malformed (%q)", res.Claims.LaunchDigest)
	}
	if !bytes.Equal(mb, image.MRTD[:]) {
		return fmt.Errorf("MRTD mismatch: launch measurement %s does not match the image manifest MRTD %s (a different guest firmware/image booted)",
			hex.EncodeToString(mb), hex.EncodeToString(image.MRTD[:]))
	}
	return nil
}

// checkRTMR compares one pinned TDX runtime register against the verified
// claims, failing closed on an absent or malformed claim.
func checkRTMR(res *teetypes.VerificationResult, idx int, meaning string, want []byte) error {
	got, err := rtmrClaim(res, idx)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("RTMR[%d] (%s) is %x, expected %x", idx, meaning, got, want)
	}
	return nil
}

// rtmrClaim reads TDX runtime register idx from the verified claims, failing
// closed on an absent or malformed claim.
func rtmrClaim(res *teetypes.VerificationResult, idx int) ([]byte, error) {
	key := fmt.Sprintf("rtmr_%d", idx)
	got, _ := res.Claims.PlatformData[key].(string)
	got = strings.ToLower(strings.TrimSpace(got))
	if got == "" {
		return nil, fmt.Errorf("cannot enforce the RTMR[%d] pin: the verified claims carry no %s", idx, key)
	}
	gb, err := hex.DecodeString(got)
	if err != nil || len(gb) != RegisterSize {
		return nil, fmt.Errorf("cannot enforce the RTMR[%d] pin: %s claim is malformed (%q)", idx, key, got)
	}
	return gb, nil
}

// checkTCBFloor compares the verified reported-TCB claims component-wise
// against the pinned floor, failing closed when a component claim is absent.
func checkTCBFloor(tcb teetypes.TcbInfo, floor *teetypes.SnpTcb) error {
	for _, c := range []struct {
		name string
		got  *uint8
		min  uint8
	}{
		{"bootloader", tcb.Bootloader, floor.Bootloader},
		{"tee", tcb.Tee, floor.Tee},
		{"snp", tcb.Snp, floor.Snp},
		{"microcode", tcb.Microcode, floor.Microcode},
	} {
		if c.got == nil {
			return fmt.Errorf("cannot enforce the TCB floor: the verified claims carry no %s TCB component", c.name)
		}
		if *c.got < c.min {
			return fmt.Errorf("TCB %s is %d, below the pinned minimum %d", c.name, *c.got, c.min)
		}
	}
	return nil
}

// checkTDXCompleteness applies the TDX completeness rule.
// INVARIANT: platform is the verified one and v.TrustMode is final.
//
// TDX completeness rule: MRTD (the only register the launch-digest
// allowlist covers on TDX) measures just the TDVF firmware, so without an
// image pin the guest kernel (RTMR[1]) and rootfs (RTMR[2]) are unmeasured.
// A deployment-class verdict rests on that measurement policy alone and is
// refused; a specific-cluster verdict additionally rests on the operator's
// mesh-CA pin, so it passes with a prominent warning instead. SNP needs no
// equivalent: its launch digest (with kernel-hashes) already covers
// firmware, kernel, initrd, and cmdline. Keying on pins.image says exactly
// "the full tuple was enforced": enforce already failed the verdict
// closed unless the launch digest byte-equalled this manifest's MRTD, so a
// run that reaches here with a manifest matched all three registers.
func checkTDXCompleteness(platform teetypes.PlatformType, pins platformPins, v *SessionVerdict) error {
	if isTDXPlatform(platform) && !pins.imagePinned() {
		if v.TrustMode == TrustDeploymentClass {
			return fmt.Errorf("attest-lb: configuration error: deployment-class trust over TDX evidence needs an image pin — the measurement allowlist covers only MRTD, which measures the TDVF firmware, so the guest kernel and rootfs are unmeasured; pin the full MRTD+RTMR[1]+RTMR[2] tuple with `remote add --image-manifest`")
		}
		v.addWarning("TDX policy covers MRTD only — the guest kernel (RTMR[1]) and rootfs (RTMR[2]) are UNMEASURED by this policy; pin the full image tuple with `remote add --image-manifest`")
	}
	return nil
}
