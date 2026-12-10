package verifier

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fetchLog is a client transport that records, in order, each request sent
// and each response body closed.
type fetchLog struct {
	transport http.RoundTripper
	mu        sync.Mutex
	events    []string
}

func newFetchLogClient(transport *http.Transport) (*http.Client, *fetchLog) {
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	log := &fetchLog{transport: transport}
	return &http.Client{Transport: log}, log
}

func (l *fetchLog) record(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *fetchLog) RoundTrip(req *http.Request) (*http.Response, error) {
	l.record("GET " + req.URL.Path)
	resp, err := l.transport.RoundTrip(req)
	if err == nil {
		resp.Body = &closeRecorder{ReadCloser: resp.Body, closed: func() { l.record("close " + req.URL.Path) }}
	}
	return resp, err
}

type closeRecorder struct {
	io.ReadCloser
	closed func()
}

func (b *closeRecorder) Close() error {
	b.closed()
	return b.ReadCloser.Close()
}

func TestAttestLBNon200ClosesBody(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		capacity bool // the refusal is a CapacityError
	}{
		{"bad gateway", http.StatusBadGateway, "boom", false},
		{"routes stale", http.StatusServiceUnavailable, "routes_stale", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frontDoor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, tc.body, tc.status)
			}))
			t.Cleanup(frontDoor.Close)
			client, log := newFetchLogClient(&http.Transport{})
			ea, err := NewEndpointAttester(frontDoor.URL, client, measuredRemote(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ea.Attest(context.Background())
			var capacity *CapacityError
			if err == nil || errors.As(err, &capacity) != tc.capacity {
				t.Fatalf("Attest() = %v, want a refusal, a CapacityError: %v", err, tc.capacity)
			}
			if want := []string{"GET " + wellKnownAttestLB, "close " + wellKnownAttestLB}; !slices.Equal(log.events, want) {
				t.Errorf("fetches = %q, want %q", log.events, want)
			}
		})
	}
}

// TestAttestLBBodyOpenUntilAttestReturns pins which connections the later
// fetches of one attestation can reuse: the attest-lb response stays open
// while the policy history and the route publication are fetched.
func TestAttestLBBodyOpenUntilAttestReturns(t *testing.T) {
	operatorKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	assertAttestLBBodyClosedLast := func(t *testing.T, log *fetchLog, laterFetch string) {
		t.Helper()
		fetchedLater := slices.ContainsFunc(log.events, func(event string) bool {
			return strings.HasPrefix(event, "GET "+laterFetch)
		})
		if !fetchedLater {
			t.Fatalf("fetches = %q, want a fetch of %s", log.events, laterFetch)
		}
		if closed := slices.Index(log.events, "close "+wellKnownAttestLB); closed != len(log.events)-1 {
			t.Errorf("fetches = %q, want the attest-lb body closed once, after every other fetch", log.events)
		}
	}

	t.Run("policy history", func(t *testing.T) {
		node := newHistoryNode(t, defaultAllowlistRaw)
		claims := tdxStubClaims()
		claims.platformData["rtmr_3"] = node.rtmr3
		stubEvidenceClaims(t, claims)
		f := newLBFixture(t, fixtureOpts{})
		frontDoor := f.newServer(t, bundleSpec{
			platform:         "tdx",
			measuredPolicies: node.history,
			objects:          signer{node: node, key: operatorKey}.serve(t),
		})
		r := node.remote(t)
		r.TrustOperator, r.TrustOperatorKeys = true, []string{operatorKeyPEM(t, operatorKey)}
		client, log := newFetchLogClient(&http.Transport{})
		ea, err := NewEndpointAttester(frontDoor.URL, client, r, []*x509.Certificate{f.ca.cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ea.Attest(context.Background()); err != nil {
			t.Fatal(err)
		}
		assertAttestLBBodyClosedLast(t, log, allowlistObjects)
	})

	// The first publication names another manifest than the router attests,
	// so the route check fetches it again at the end of the attestation.
	t.Run("route publication re-fetch", func(t *testing.T) {
		stubEvidence(t)
		const host = "app.example"
		published, attested := routeManifest(12, host, "a"), routeManifest(13, host, "a")
		publications := &publisher{responses: []string{
			signRoutes(t, operatorKey, published, published),
			signRoutes(t, operatorKey, attested, attested),
		}}
		f := newLBFixture(t, fixtureOpts{})
		frontDoor := routedServer(t, f, attested, publications)
		r := measuredRemote()
		r.RouteOperatorKeys = []string{operatorKeyPEM(t, operatorKey)}
		client, log := newFetchLogClient(&http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, frontDoor.Listener.Addr().String())
			},
		})
		ea, err := NewEndpointAttester("https://"+host, client, r, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		v, err := ea.Attest(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := publications.count(); got != 2 || v.RouteRevision != 13 {
			t.Fatalf("publication fetches = %d, accepted revision = %d, want 2 fetches and revision 13", got, v.RouteRevision)
		}
		assertAttestLBBodyClosedLast(t, log, "/.well-known/c8s/routes")
	})
}
