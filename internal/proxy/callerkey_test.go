package proxy

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
)

// credentialsReceived keeps the credential headers of each request a stand-in remote receives.
type credentialsReceived struct {
	mu   sync.Mutex
	kept []http.Header
}

func (c *credentialsReceived) keep(_ http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := http.Header{}
	for _, header := range callerCredentialHeaders {
		if values := r.Header.Values(header); len(values) > 0 {
			kept[header] = values
		}
	}
	c.kept = append(c.kept, kept)
}

func (c *credentialsReceived) soFar() []http.Header {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]http.Header(nil), c.kept...)
}

func send(t *testing.T, tunnel *Tunnel, headers http.Header) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+tunnel.Addr()+"/v1/messages?beta=true", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = headers
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestACallerWithoutTheLocalKeyIsRefused(t *testing.T) {
	var received credentialsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")

	for name, headers := range map[string]http.Header{
		"no credential":                 {},
		"a wrong Bearer":                {"Authorization": {"Bearer wrong-key"}},
		"a wrong x-api-key":             {"X-Api-Key": {"wrong-key"}},
		"the key with Basic":            {"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+testLocalKey))}},
		"the key without a scheme":      {"Authorization": {testLocalKey}},
		"the key in another header":     {"Api-Key": {testLocalKey}},
		"the key with a trailing space": {"X-Api-Key": {testLocalKey + "x"}},
		"an OPTIONS without an Origin":  {"Access-Control-Request-Method": {"POST"}},
	} {
		if status := send(t, tunnel, headers); status != http.StatusUnauthorized {
			t.Errorf("a request with %s = %d, want %d", name, status, http.StatusUnauthorized)
		}
	}
	if got := received.soFar(); len(got) != 0 {
		t.Errorf("the remote received %d requests without the local key, want none", len(got))
	}
}

func TestTheLocalKeyIsReplacedWithTheStoredToken(t *testing.T) {
	var received credentialsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "stored-token")

	for name, headers := range map[string]http.Header{
		"Authorization: Bearer": {"Authorization": {"Bearer " + testLocalKey}},
		"Authorization: bearer": {"Authorization": {"bearer " + testLocalKey}},
		"x-api-key":             {"X-Api-Key": {testLocalKey}},
		"x-api-key and other credentials": {
			"X-Api-Key": {testLocalKey}, "Authorization": {"Bearer caller-token"}, "Cookie": {"session=caller"}, "X-Goog-Api-Key": {"caller-key"},
		},
		"x-api-key, with Connection naming Authorization": {"X-Api-Key": {testLocalKey}, "Connection": {"Authorization"}},
	} {
		if status := send(t, tunnel, headers); status != http.StatusOK {
			t.Errorf("a request with the local key in %s = %d, want %d", name, status, http.StatusOK)
		}
	}
	got := received.soFar()
	if len(got) != 5 {
		t.Fatalf("the remote received %d requests, want 5", len(got))
	}
	for _, headers := range got {
		if want := (http.Header{"Authorization": {"Bearer stored-token"}}); !equalHeaders(headers, want) {
			t.Errorf("the remote received credentials %v, want only %v", headers, want)
		}
	}
}

func TestACallerCredentialPassesThroughWithoutAStoredToken(t *testing.T) {
	var received credentialsReceived
	backend := httptest.NewServer(http.HandlerFunc(received.keep))
	defer backend.Close()
	tunnel := startTunnel(t, context.Background(), backend.URL, "")

	sent := http.Header{"Authorization": {"Bearer caller-token"}, "X-Api-Key": {"caller-key"}}
	if status := send(t, tunnel, sent.Clone()); status != http.StatusOK {
		t.Fatalf("a request to a remote without a token = %d, want %d", status, http.StatusOK)
	}
	if got := received.soFar(); len(got) != 1 || !equalHeaders(got[0], sent) {
		t.Errorf("the remote received credentials %v, want %v", got, sent)
	}
}

func equalHeaders(got, want http.Header) bool {
	if len(got) != len(want) {
		return false
	}
	for name, values := range want {
		if strings.Join(got.Values(name), "\n") != strings.Join(values, "\n") {
			return false
		}
	}
	return true
}

func TestATunnelDoesNotStartWithATokenAndNoLocalKey(t *testing.T) {
	tunnel, err := StartWithOptions(context.Background(), "127.0.0.1:0", "https://remote.example", Options{Remote: config.Remote{Token: "stored-token"}})
	if err == nil {
		_ = tunnel.Stop()
		t.Fatal("a tunnel started for a remote with a token and no local key")
	}
	if strings.Contains(err.Error(), "stored-token") {
		t.Errorf("the error %q contains the token", err)
	}
}
