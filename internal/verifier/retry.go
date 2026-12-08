package verifier

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

// CapacityError is the attest-lb endpoint shedding load: a 429, or a 503
// (including routes_stale), still returned after getRetrying's bounded retries
// are exhausted or its Retry-After asked for longer than maxRetryWait. No
// attestation happened, so no traffic is forwarded; the proxy surfaces
// StatusCode and RetryAfter to the client rather than masking a retryable
// upstream signal as a bare 502.
type CapacityError struct {
	StatusCode int
	RetryAfter string
	Body       []byte
}

func (e *CapacityError) Error() string {
	// Preserve the routes_stale diagnostic a 503 carries: attesting again does
	// not help until the router's route manifest is fresh, and direct callers
	// (proxy.Check) surface this message.
	if e.StatusCode == http.StatusServiceUnavailable && bytes.Contains(e.Body, []byte("routes_stale")) {
		return "attest-lb: the ingress refuses new attested sessions until its route manifest is fresh again (routes_stale)"
	}
	return fmt.Sprintf("attest-lb: front door shedding load (status %d, retry-after %q)", e.StatusCode, e.RetryAfter)
}

// A router answers 429 or 503 while it sheds load. Each GET the attester makes
// is retried up to maxFetchRetries times, after the response's Retry-After or
// one second, unless Retry-After asks for longer than maxRetryWait.
const (
	maxFetchRetries = 2
	maxRetryWait    = 5 * time.Second
)

// getRetrying sends the body-less GET req with client, retrying a 429 or 503.
// A 503 routes_stale is returned at once: it lasts until the router's route
// manifest is fresh again.
func getRetrying(client *http.Client, req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		resp, err := client.Do(req)
		if err != nil || attempt == maxFetchRetries ||
			(resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable) {
			return resp, err
		}
		head, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		wait, ok := retryWait(resp.Header.Get("Retry-After"))
		if !ok || bytes.Contains(head, []byte("routes_stale")) {
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
			return resp, nil
		}
		_ = resp.Body.Close()
		slog.Info("router busy; retrying", "url", req.URL.Redacted(), "status", resp.StatusCode, "after", wait)
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(wait):
		}
	}
}

// retryWait parses a Retry-After value, in seconds or as an HTTP date. ok is
// false when it asks for longer than maxRetryWait.
func retryWait(value string) (wait time.Duration, ok bool) {
	switch secs, err := strconv.Atoi(value); {
	case value == "":
		wait = time.Second
	case err == nil:
		wait = time.Duration(secs) * time.Second
	default:
		at, err := http.ParseTime(value)
		if err != nil {
			wait = time.Second
		} else {
			wait = time.Until(at)
		}
	}
	return max(wait, 0), wait <= maxRetryWait
}
