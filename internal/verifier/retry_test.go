package verifier

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestGetRetrying: a 429 or 503 is retried after Retry-After, at most
// maxFetchRetries times; a longer Retry-After and routes_stale are not.
func TestGetRetrying(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		retryAfter string
		body       string
		failures   int32
		wantStatus int
		wantCalls  int32
	}{
		{name: "429 then 200", status: http.StatusTooManyRequests, retryAfter: "0", failures: 1, wantStatus: http.StatusOK, wantCalls: 2},
		{name: "503 twice then 200", status: http.StatusServiceUnavailable, retryAfter: "0", failures: 2, wantStatus: http.StatusOK, wantCalls: 3},
		{name: "503 until the retries run out", status: http.StatusServiceUnavailable, retryAfter: "0", failures: 9, wantStatus: http.StatusServiceUnavailable, wantCalls: 3},
		{name: "Retry-After too long", status: http.StatusServiceUnavailable, retryAfter: "60", failures: 1, wantStatus: http.StatusServiceUnavailable, wantCalls: 1},
		{name: "routes_stale", status: http.StatusServiceUnavailable, retryAfter: "0", body: `{"error":"routes_stale"}`, failures: 1, wantStatus: http.StatusServiceUnavailable, wantCalls: 1},
		{name: "500", status: http.StatusInternalServerError, failures: 1, wantStatus: http.StatusInternalServerError, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) <= tc.failures {
					w.Header().Set("Retry-After", tc.retryAfter)
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
					return
				}
				fmt.Fprint(w, "ok")
			}))
			defer ts.Close()
			req, _ := http.NewRequest(http.MethodGet, ts.URL, nil)
			resp, err := getRetrying(ts.Client(), req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus || calls.Load() != tc.wantCalls {
				t.Fatalf("status %d after %d calls, want %d after %d", resp.StatusCode, calls.Load(), tc.wantStatus, tc.wantCalls)
			}
			if tc.body != "" && string(body) != tc.body {
				t.Errorf("body = %q, want %q passed through", body, tc.body)
			}
		})
	}
}

func TestRetryWait(t *testing.T) {
	for value, want := range map[string]time.Duration{"": time.Second, "0": 0, "3": 3 * time.Second, "junk": time.Second} {
		if got, ok := retryWait(value); got != want || !ok {
			t.Errorf("retryWait(%q) = %s, %t, want %s, true", value, got, ok, want)
		}
	}
	if _, ok := retryWait("6"); ok {
		t.Error("retryWait(6) is within maxRetryWait")
	}
	if got, ok := retryWait(time.Now().Add(-time.Minute).UTC().Format(http.TimeFormat)); got != 0 || !ok {
		t.Errorf("retryWait(a past date) = %s, %t, want 0, true", got, ok)
	}
}
