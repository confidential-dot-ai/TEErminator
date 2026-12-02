package proxy

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/verifier"
)

// CheckResult is the outcome of a live trust check for one remote.
type CheckResult struct {
	Status config.TrustStatus
	// Detail explains the status: measurement, workload, trust mode, the
	// stamped allowlist version (a claim, labelled as one), and any enforced
	// platform pins (TDX runtime registers, SNP TCB floor) for StatusVerified,
	// plus what is not proven for StatusPartial, the failure reason for
	// StatusFailed.
	Detail string
	// Warning is a passing verdict's policy gap, in TEErminator's own words.
	Warning string
}

// Line is the detail followed by the warning, as one line for a terminal.
func (r CheckResult) Line() string {
	if r.Warning == "" {
		return r.Detail
	}
	return r.Detail + " — WARNING: " + r.Warning
}

func failed(detail string) CheckResult {
	return CheckResult{Status: config.StatusFailed, Detail: detail}
}

// CheckRemote actively determines the remote's trust status right now, using
// the same trust construction the proxy forwards over:
//   - AttestEndpoint: run the full attest-lb verification; Verified on
//     success, Partial when it passed but left a property unproven (such
//     as an unjudged policy history), Failed otherwise.
//   - AttestNone: probe the remote over its validated TLS; Untrusted when
//     reachable (nothing attests the workload), Failed when not.
//   - ta-cert: Failed — the proxy blocks traffic for it.
//   - an unknown mode: Failed — the proxy does not start the remote.
//   - a pin outside attest-lb: Failed — the proxy does not start the remote.
func CheckRemote(ctx context.Context, r config.Remote, extraCAs []config.Cert) CheckResult {
	target, err := config.ParseRemoteURL(r.Remote)
	if err != nil {
		return failed(fmt.Sprintf("invalid remote URL: %v", err))
	}
	if err := verifier.RequireAttestLBForPins(r); err != nil {
		return failed(err.Error() + ": the proxy does not start this remote")
	}
	origin := target.Scheme + "://" + target.Host

	switch r.Mode {
	case config.AttestEndpoint:
		pinnedCAs, err := parseExtraCAs(extraCAs)
		if err != nil {
			return failed(err.Error())
		}
		// Capture the serving leaf first. In ta front-door mode the serving leaf
		// must chain to the committed mesh CA. In acme mode WebPKI verification proves only
		// the certificate's name and issuance — the TEE proof comes from the
		// hardware evidence, which binds the exact serving leaf and the
		// front-door mode into the attested transcript (host-visible `webpki`
		// secrets are rejected there). No application bytes are sent on this
		// probe.
		webPKITLS, err := upstreamTLSConfig(target, r, extraCAs)
		if err != nil {
			return failed(err.Error())
		}
		attestTLS := webPKITLS.Clone()
		attestTLS.InsecureSkipVerify = true // trust is checked after the mode is attested
		tr := &http.Transport{TLSClientConfig: attestTLS}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}
		ea, err := verifier.NewEndpointAttester(origin, client, r, pinnedCAs, webPKITLS.RootCAs)
		if err != nil {
			return failed(err.Error())
		}
		v, err := ea.Attest(ctx)
		if err != nil {
			return failed(err.Error())
		}
		return verdictResult(v, r.Local)
	case config.AttestNone:
		tlsCfg, err := upstreamTLSConfig(target, r, extraCAs)
		if err != nil {
			return failed(err.Error())
		}
		tr := &http.Transport{TLSClientConfig: tlsCfg}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, CheckRedirect: doNotFollowRedirects}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, origin, nil)
		if err != nil {
			return failed(err.Error())
		}
		resp, err := client.Do(req)
		if err != nil {
			return failed(err.Error())
		}
		_ = resp.Body.Close()
		// Reachable over validated TLS, but nothing attests the workload.
		return CheckResult{Status: config.StatusUntrusted}
	case config.AttestTACert:
		return failed(fmt.Sprintf("attestation mode %q is not implemented: the proxy blocks all traffic for this remote", r.Mode))
	default:
		return failed(fmt.Sprintf("unknown attestation mode %q: the proxy does not start this remote", r.Mode))
	}
}

// INVARIANT: a check contacts only the configured remote.
func doNotFollowRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// CheckAll runs CheckRemote for every remote concurrently and returns the
// results in the order of remotes.
func CheckAll(ctx context.Context, remotes []config.Remote, extraCAs []config.Cert) []CheckResult {
	results := make([]CheckResult, len(remotes))
	var wg sync.WaitGroup
	for i := range remotes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = CheckRemote(ctx, remotes[i], extraCAs)
		}()
	}
	wg.Wait()
	return results
}

// verdictResult reports a passing attest-lb verdict: Partial when it leaves a
// property unproven, Verified otherwise. local names the remote in the hint.
func verdictResult(v *verifier.SessionVerdict, local string) CheckResult {
	workload := v.WorkloadName
	if workload == "" {
		workload = "unnamed"
	}
	detail := fmt.Sprintf("measurement %s, workload %s, trust %s (%s)",
		v.Measurement, workload, v.TrustMode, v.Profile)
	// The version counter is what the deployment CLAIMS, read off the
	// stamp; nothing here checked a document against it. Say so, and name
	// the command that does check one, so the claim is not read as a fact.
	if v.AllowlistVersion != "" {
		detail += fmt.Sprintf(", allowlist version %s (claimed by the stamp — `allowlist fetch %s` checks the document behind it)",
			v.AllowlistVersion, local)
	}
	if len(v.RTMRsPinned) > 0 {
		detail += ", rtmrs pinned " + strings.Join(v.RTMRsPinned, " ")
	}
	if len(v.MeasuredPolicies) > 0 {
		detail += ", measured policies " + strings.Join(v.MeasuredPolicies, " ")
	}
	if v.PolicyCheck != "" {
		detail += ", policy history " + v.PolicyCheck
	}
	if v.SandboxID != "" {
		detail += ", sandbox " + v.SandboxID
	}
	if v.ComponentSet != nil {
		detail += fmt.Sprintf(", component set %s (%s)", v.ComponentSet, verifier.ProfileCAVouched)
	}
	if v.TCBFloor != "" {
		detail += ", tcb floor " + v.TCBFloor
	}
	if v.TDXTCBStatus != "" {
		detail += ", tdx tcb status " + v.TDXTCBStatus
	}
	detail += fmt.Sprintf(", route digest %s (%s", v.RouteDigest, v.RouteCheck)
	if v.RouteRevision != 0 {
		detail += fmt.Sprintf(", revision %d", v.RouteRevision)
	}
	detail += ")"
	if v.Cluster != "" {
		detail += fmt.Sprintf(", cluster %s, policy log head %s, node image %s at position %s", v.Cluster, v.LogHead, v.NodeImage, v.Position)
		if v.PositionProven {
			detail += " (proven by RTMR[3])"
		} else {
			detail += " (vouched for by the Trust Authority, not a register)"
		}
	}
	status := config.StatusVerified
	if v.Partial {
		status = config.StatusPartial
		detail += " — NOT PROVEN: " + strings.Join(v.NotProven, "; ")
	}
	return CheckResult{Status: status, Detail: detail, Warning: v.Warning}
}
