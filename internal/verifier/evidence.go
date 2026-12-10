package verifier

import (
	"encoding/json"
	"fmt"

	"github.com/confidential-dot-ai/attestation-go/attestation/tdx"
	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
	"github.com/confidential-dot-ai/attestation-go/attestation/teeverify"
)

// verifyEvidence is the evidence-verification seam: production points at
// verifyEndpointEvidence; ordered-flow tests substitute a stub so the full
// attest-lb sequence runs without live hardware evidence.
var verifyEvidence = verifyEndpointEvidence

// verifyEndpointEvidence verifies the hardware evidence through the shared
// attestation-go verifier (teeverify dispatches on the bundle's platform tag)
// and requires that the evidence binds expectedReportData — the attest-lb
// transcript hash — directly in the report_data for bare-metal platforms, or
// in the AK-signed vTPM quote for the Azure ones. The SNP TCB floor, when set,
// is handed to the verifier engine (go-sev-guest validates it against the
// report's TCB fields). A TDX TCB status policy, when set, has the engine
// fetch Intel collateral and check the PCK CRLs and TCB statuses; without one,
// TDX verification is offline. Debug-launched guests are rejected by the
// engine unconditionally: VerifyParams.AllowDebug defaults to false and is
// never set here. All evidence parsing and cryptographic verification lives
// in attestation-go; only the binding anchor and the policies are computed
// here.
func verifyEndpointEvidence(b attestationBundle, expectedReportData []byte, pins platformPins) (*teetypes.VerificationResult, error) {
	raw, err := json.Marshal(teetypes.AttestationEvidence{
		Platform: teetypes.PlatformType(b.Platform),
		Evidence: b.Evidence,
	})
	if err != nil {
		return nil, fmt.Errorf("attest-lb: re-encode evidence: %w", err)
	}
	res, err := teeverify.VerifyWithOptions(raw, teetypes.VerifyParams{
		ExpectedReportData:   expectedReportData,
		ExpectedInitDataHash: pins.initData,
		MinTCB:               pins.minTCB,
	}, verifierOptions(pins))
	if err != nil {
		return nil, fmt.Errorf("attest-lb (%s): %w", b.Platform, err)
	}
	if err := checkVerificationResult(res, b.Platform); err != nil {
		return nil, err
	}
	return res, nil
}

// verifierOptions turns on Intel collateral (TCB info, QE identity, PCK CRLs)
// only when the remote sets a TDX TCB status policy; otherwise verification
// stays offline.
func verifierOptions(pins platformPins) teeverify.Options {
	if len(pins.tdxTCBStatuses) == 0 {
		return teeverify.Options{}
	}
	return teeverify.Options{TDX: tdx.Options{
		GetCollateral:       true,
		CheckRevocations:    true,
		Getter:              newIntelPCSGetter(),
		AcceptedTCBStatuses: pins.tdxTCBStatuses,
	}}
}

// checkVerificationResult asserts the verifier's own verdict fields rather than
// inferring them from a nil error. Every attestation-go platform path happens to
// return an error today when the hardware signature or the report-data binding
// fails, but that is a property of the current implementations, not of the
// interface: reading the fields keeps the client fail-closed across a refactor
// that starts reporting a failure in the result instead of in err.
func checkVerificationResult(res *teetypes.VerificationResult, platform string) error {
	if res == nil {
		return fmt.Errorf("attest-lb (%s): verifier returned no result", platform)
	}
	if !res.SignatureValid {
		return fmt.Errorf("attest-lb (%s): hardware signature on the evidence did not verify", platform)
	}
	// We always supply ExpectedReportData, so a nil ReportDataMatch means the
	// verifier never evaluated the binding — the transcript would be unchecked.
	if res.ReportDataMatch == nil || !*res.ReportDataMatch {
		return fmt.Errorf("attest-lb (%s): evidence does not bind the attest-lb transcript (report_data mismatch)", platform)
	}
	return nil
}
