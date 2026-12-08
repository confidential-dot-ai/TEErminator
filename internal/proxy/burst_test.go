package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/verifier"
)

var errBoom = errors.New("boom: attestation verification failed")

// capacityAttester fails every attestation with a CapacityError, standing in
// for an attest-lb endpoint that is shedding load (429/503). calls counts how
// many attestations actually ran, so a test can assert the cached-failure
// backoff served a second request without re-attesting.
type capacityAttester struct {
	status     int
	retryAfter string
	calls      atomic.Int32
}

func (a *capacityAttester) Attest(context.Context) (*verifier.SessionVerdict, error) {
	a.calls.Add(1)
	return nil, &verifier.CapacityError{StatusCode: a.status, RetryAfter: a.retryAfter}
}

// errAttester fails every attestation with a plain (non-capacity) error.
type errAttester struct{ err error }

func (a *errAttester) Attest(context.Context) (*verifier.SessionVerdict, error) {
	return nil, a.err
}

// attestedProxy wraps an h3Transport in the same ReverseProxy production
// builds, so a test exercises the real ErrorHandler on the real round trip.
func attestedProxy(t *testing.T, backend *httptest.Server, ea attester) *httptest.Server {
	t.Helper()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := newH3Transport(target, Options{Remote: config.Remote{Mode: config.AttestEndpoint}, ReattestInterval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tr.ea = ea
	t.Cleanup(func() { _ = tr.Close() })
	rp := &httputil.ReverseProxy{
		Rewrite:      func(r *httputil.ProxyRequest) { r.SetURL(target) },
		Transport:    tr,
		ErrorHandler: proxyErrorHandler,
	}
	front := httptest.NewServer(rp)
	t.Cleanup(front.Close)
	return front
}

// TestBurstUpstream429PassesThrough reproduces the burst bug: when the
// attest-lb endpoint sheds load with a 429, the proxy must pass the 429 (and
// its Retry-After) through to the client, not convert it to a bare 502. The
// passthrough is the upstream's own signal relayed, so it carries no
// proxy-side header. The second request, inside the failure-backoff window,
// replays the cached CapacityError without re-attesting and still passes the
// 429 through (not a generic "previously failed" 502).
func TestBurstUpstream429PassesThrough(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()
	ca := &capacityAttester{status: http.StatusTooManyRequests, retryAfter: "3"}
	front := attestedProxy(t, backend, ca)

	for _, label := range []string{"fresh", "cached-backoff"} {
		resp, err := http.Get(front.URL)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Errorf("%s: status = %d, want 429 (upstream capacity passed through, never a 502)", label, resp.StatusCode)
		}
		if got := resp.Header.Get("Retry-After"); got != "3" {
			t.Errorf("%s: Retry-After = %q, want %q", label, got, "3")
		}
		if got := resp.Header.Get(proxyGeneratedHeader); got != "" {
			t.Errorf("%s: %s = %q, want absent on an upstream capacity passthrough", label, proxyGeneratedHeader, got)
		}
		if len(body) == 0 {
			t.Errorf("%s: body is empty; the response must carry a body", label)
		}
	}
	if got := ca.calls.Load(); got != 1 {
		t.Errorf("attestations = %d, want 1 (the second request must replay the cached capacity refusal, not re-attest)", got)
	}
}

// TestBurstProxyErrorHasBodyAndHeader reproduces the other half of the burst
// bug: a proxy-side failure (here a non-capacity attestation failure) must
// fail closed as a 502 that carries a body and the proxy-side header, never a
// bare empty-body 502.
func TestBurstProxyErrorHasBodyAndHeader(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()
	front := attestedProxy(t, backend, &errAttester{err: errBoom})

	resp, err := http.Get(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	if resp.Header.Get(proxyGeneratedHeader) != "true" {
		t.Errorf("%s header missing on a proxy-side error", proxyGeneratedHeader)
	}
	if len(body) == 0 {
		t.Error("bare 502 with empty body: a proxy-side error must carry a body")
	}
}

// TestForwardTransportPooledForBursts locks in the pool sizing: the default
// MaxIdleConnsPerHost of 2 is what forces a fresh dial per concurrent request
// to one front door, and that connection churn is what the burst turned into
// reset handshakes (bare 502s).
func TestForwardTransportPooledForBursts(t *testing.T) {
	target, _ := url.Parse("https://example.invalid")
	tr, err := newH3Transport(target, Options{Remote: config.Remote{Mode: config.AttestEndpoint}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Close() }()
	if tr.fallback.MaxIdleConnsPerHost < 128 {
		t.Errorf("MaxIdleConnsPerHost = %d, want >= 128 so a burst of concurrent sessions reuses connections instead of re-dialing", tr.fallback.MaxIdleConnsPerHost)
	}
}
