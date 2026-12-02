package proxy

import (
	"context"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/verifier"
)

// caFor returns the test server's self-signed certificate as an ExtraCAs entry,
// so CheckRemote validates the server the way `certs add` would.
func caFor(t *testing.T, ts *httptest.Server) []config.Cert {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	return []config.Cert{{CommonName: "test-ca", PEM: string(pemBytes)}}
}

func TestCheckRemote(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	cas := caFor(t, backend)

	// A closed port: reserve one with a listener, then free it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "https://" + ln.Addr().String()
	_ = ln.Close()

	t.Run("no mode, reachable -> Untrusted", func(t *testing.T) {
		res := CheckRemote(ctx, config.Remote{Remote: backend.URL}, cas)
		if res.Status != config.StatusUntrusted {
			t.Fatalf("status = %s (%s), want Untrusted", res.Status, res.Detail)
		}
	})

	t.Run("no mode, untrusted CA -> Failed", func(t *testing.T) {
		res := CheckRemote(ctx, config.Remote{Remote: backend.URL}, nil)
		if res.Status != config.StatusFailed {
			t.Fatalf("status = %s, want Failed on TLS validation", res.Status)
		}
	})

	t.Run("no mode, unreachable -> Failed", func(t *testing.T) {
		res := CheckRemote(ctx, config.Remote{Remote: deadURL}, cas)
		if res.Status != config.StatusFailed {
			t.Fatalf("status = %s, want Failed", res.Status)
		}
	})

	t.Run("no mode, redirecting -> Untrusted, and the target is not contacted", func(t *testing.T) {
		var targetHits atomic.Int32
		redirectTarget := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			targetHits.Add(1)
		}))
		defer redirectTarget.Close()
		redirecting := httptest.NewTLSServer(http.RedirectHandler(redirectTarget.URL, http.StatusFound))
		defer redirecting.Close()

		res := CheckRemote(ctx, config.Remote{Remote: redirecting.URL}, caFor(t, redirecting))
		if res.Status != config.StatusUntrusted {
			t.Errorf("status = %s (%s), want Untrusted: the remote answered", res.Status, res.Detail)
		}
		if n := targetHits.Load(); n != 0 {
			t.Errorf("the redirect target received %d requests, want 0", n)
		}
	})

	t.Run("no mode, with a pin -> Failed, and the remote is not contacted", func(t *testing.T) {
		var hits atomic.Int32
		pinned := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		defer pinned.Close()

		res := CheckRemote(ctx, config.Remote{Remote: pinned.URL, WorkloadName: "api"}, caFor(t, pinned))
		if res.Status != config.StatusFailed || !strings.Contains(res.Detail, "--workload requires --mode attest-lb") {
			t.Errorf("status = %s (%s), want Failed naming the pin that needs attest-lb", res.Status, res.Detail)
		}
		if n := hits.Load(); n != 0 {
			t.Errorf("the remote received %d requests, want 0", n)
		}
	})

	t.Run("attest, backend cannot attest -> Failed", func(t *testing.T) {
		res := CheckRemote(ctx, config.Remote{Remote: backend.URL, Mode: config.AttestEndpoint}, cas)
		if res.Status != config.StatusFailed {
			t.Fatalf("status = %s, want Failed", res.Status)
		}
		if res.Detail == "" {
			t.Fatal("want a failure detail explaining the attestation error")
		}
	})

	t.Run("ta-cert (unimplemented) -> Failed", func(t *testing.T) {
		res := CheckRemote(ctx, config.Remote{Remote: backend.URL, Mode: config.AttestTACert}, cas)
		if res.Status != config.StatusFailed || !strings.Contains(res.Detail, "not implemented") {
			t.Fatalf("status = %s (%s), want Failed with a not-implemented detail", res.Status, res.Detail)
		}
	})

	t.Run("unknown mode -> Failed, named as unknown", func(t *testing.T) {
		res := CheckRemote(ctx, config.Remote{Remote: backend.URL, Mode: "cds-cert"}, cas)
		if res.Status != config.StatusFailed || !strings.Contains(res.Detail, `unknown attestation mode "cds-cert"`) {
			t.Fatalf("status = %s (%s), want Failed naming the unknown mode", res.Status, res.Detail)
		}
	})

	t.Run("invalid URL -> Failed", func(t *testing.T) {
		res := CheckRemote(ctx, config.Remote{Remote: "://bad"}, cas)
		if res.Status != config.StatusFailed {
			t.Fatalf("status = %s, want Failed", res.Status)
		}
	})

	t.Run("invalid URL -> the detail leaves the URL out", func(t *testing.T) {
		res := CheckRemote(ctx, config.Remote{Remote: "https://user:userinfo-secret@lb.example:port"}, cas)
		if res.Status != config.StatusFailed || strings.Contains(res.Detail, "userinfo-secret") {
			t.Fatalf("status = %s (%s), want Failed without the URL's userinfo", res.Status, res.Detail)
		}
	})
}

func TestVerdictResult(t *testing.T) {
	v := &verifier.SessionVerdict{Measurement: "a1", TrustMode: verifier.TrustDeploymentClass, MeasuredPolicies: []string{"sha256:ab"}, PolicyCheck: verifier.PolicyUnchecked}
	if got := verdictResult(v, "127.0.0.1:8080"); got.Status != config.StatusVerified {
		t.Errorf("verdictResult(full) status = %s, want %s", got.Status, config.StatusVerified)
	}
	v.Warning = "the guest kernel is unmeasured"
	warned := verdictResult(v, "127.0.0.1:8080")
	if warned.Status != config.StatusVerified || warned.Warning != v.Warning || strings.Contains(warned.Detail, v.Warning) {
		t.Errorf("verdictResult(warned) = %+v, want Verified with the warning in its own field only", warned)
	}
	if line := warned.Line(); !strings.HasSuffix(line, " — WARNING: "+v.Warning) {
		t.Errorf("Line() = %q, want the detail followed by the warning", line)
	}
	v.Partial, v.NotProven = true, []string{"the node's policy history"}
	got := verdictResult(v, "127.0.0.1:8080")
	if got.Status != config.StatusPartial || !strings.Contains(got.Detail, "NOT PROVEN: the node's policy history") || !strings.Contains(got.Detail, "policy history unchecked") {
		t.Errorf("verdictResult(partial) = %+v, want Partial naming what is not proven", got)
	}
	if got.Warning != v.Warning {
		t.Errorf("verdictResult(partial) warning = %q, want %q", got.Warning, v.Warning)
	}
}

func TestVerdictResultComponentSet(t *testing.T) {
	set := &verifier.ComponentSet{Version: "0.43.0", Digest: make([]byte, 32)}
	for _, tc := range []struct {
		name string
		set  *verifier.ComponentSet
		want string
	}{
		{"absent", nil, ""},
		{"present", set, ", component set 0.43.0 sha256:" + strings.Repeat("00", 32) + " (ca-vouched)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := verdictResult(&verifier.SessionVerdict{Measurement: "a1", ComponentSet: tc.set}, "127.0.0.1:8080").Detail
			if tc.want == "" && strings.Contains(got, "component set") || !strings.Contains(got, tc.want) {
				t.Errorf("verdictResult(%v).Detail = %q, want it to contain %q", tc.set, got, tc.want)
			}
		})
	}
}

func TestVerdictResultNamesThePolicyLogPosition(t *testing.T) {
	for _, tc := range []struct {
		name   string
		proven bool
		want   string
	}{
		{name: "proven", proven: true, want: "position 8:ab (proven by RTMR[3])"},
		{name: "unproven", want: "position 8:ab (vouched for by the Trust Authority, not a register)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &verifier.SessionVerdict{Cluster: "lane", LogHead: "9:cd", Position: "8:ab", PositionProven: tc.proven, NodeImage: "worker"}
			got := verdictResult(v, "127.0.0.1:8080").Detail
			if !strings.Contains(got, "cluster lane, policy log head 9:cd, node image worker at "+tc.want) {
				t.Errorf("verdictResult(%s).Detail = %q, want the cluster, head and %q", tc.name, got, tc.want)
			}
		})
	}
}
