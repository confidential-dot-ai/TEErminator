package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/confidential-dot-ai/TEErminator/internal/config"
	"github.com/confidential-dot-ai/TEErminator/internal/verifier"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// The verdict's stamp and route digests, and a c8s router's 503 bodies
// (C8s pkg/types/error_codes.go): the first three ask the client to attest
// again; routes_stale refuses new sessions until the ingress catches up.
const (
	expectAllowlistHeader = "X-C8s-Expect-Allowlist"
	expectRouteHeader     = "X-C8s-Expect-Route"
	routerDigestChanged   = "router_digest_changed"
	routeDigestChanged    = "route_digest_changed"
	bindingExpired        = "binding_expired"
	routesStale           = "routes_stale"
)

// Options configures attestation enforcement for a tunnel.
type Options struct {
	// Remote is the full per-remote policy for this tunnel. Each tunnel enforces
	// its own remote's Mode/Measurements/DiscoveryURL/Pin independently of every
	// other tunnel, so TEErminator can front multiple attested backends at once
	// with a different attestation method per backend.
	Remote config.Remote
	// ReattestInterval is how long a successful verdict is reused before the next
	// request re-attests. Zero means re-verify on every request.
	ReattestInterval time.Duration
	// ExtraCAs are additional trust anchors (from `certs add`) appended to the
	// system roots when validating the upstream TLS certificate. This is what
	// lets TEErminator front a backend served by a private CA (e.g. a c8s mesh
	// CA) instead of a publicly-trusted one.
	ExtraCAs []config.Cert
}

// Tunnel is a running HTTP reverse proxy that forwards requests to a remote host.
type Tunnel struct {
	addr      string
	server    *http.Server
	transport *h3Transport
	cancel    context.CancelFunc
	done      chan struct{}
}

// Addr returns the network address the tunnel is listening on.
func (t *Tunnel) Addr() string { return t.addr }

// Start opens an HTTP listener on localAddr and reverse-proxies requests to
// remoteURL. Incoming request paths are joined with the path component of
// remoteURL so that, e.g., a request to /chat hitting a tunnel configured with
// https://api.example.com/v1/ is forwarded to https://api.example.com/v1/chat.
//
// If token is non-empty it is sent as a Bearer token in the Authorization
// header of every outgoing request.
//
// The provided context controls the tunnel lifetime: cancelling it initiates a
// graceful shutdown that lets in-flight requests finish for up to 5 seconds.
func Start(ctx context.Context, localAddr, remoteURL, token string) (*Tunnel, error) {
	return StartWithOptions(ctx, localAddr, remoteURL, Options{Remote: config.Remote{Token: token}})
}

// proxyGeneratedHeader labels a response TEErminator generates for a proxy-side
// failure (a 502), as opposed to a status passed through from the attested
// upstream. A client uses it to tell a proxy fault from an upstream signal: an
// upstream capacity passthrough (429/503) is identified by its status and
// Retry-After and deliberately does NOT carry this header.
const proxyGeneratedHeader = "X-TEErminator-Proxy-Error"

// proxyErrorHandler replaces httputil.ReverseProxy's default, which writes a
// bare 502 with no body. A CapacityError (the front door shedding load before
// any attestation) is passed through with its upstream status and Retry-After,
// never converted to a 502; it is the upstream's own signal relayed, so it
// carries no proxy-side header. Every other proxy-side failure fails closed as
// a 502 that carries a body and the proxy-side header, so it is never an empty,
// unattributable 502.
func proxyErrorHandler(rw http.ResponseWriter, req *http.Request, err error) {
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	var capErr *verifier.CapacityError
	if errors.As(err, &capErr) {
		if capErr.RetryAfter != "" {
			rw.Header().Set("Retry-After", capErr.RetryAfter)
		}
		rw.WriteHeader(capErr.StatusCode)
		fmt.Fprintf(rw, "upstream front door is shedding load (status %d); the attested session was not established, retry\n", capErr.StatusCode)
		return
	}
	// The outgoing URL carries the remote's query, which can hold credentials.
	slog.Warn("proxy error", "host", req.URL.Host, "path", req.URL.Path, "error", err)
	rw.Header().Set(proxyGeneratedHeader, "true")
	rw.WriteHeader(http.StatusBadGateway)
	fmt.Fprintf(rw, "TEErminator could not complete the attested request: %v\n", err)
}

// StartWithOptions is Start with explicit attestation enforcement options.
func StartWithOptions(ctx context.Context, localAddr, remoteURL string, opts Options) (*Tunnel, error) {
	target, err := config.ParseRemoteURL(remoteURL)
	if err != nil {
		return nil, fmt.Errorf("parsing remote URL: %w", err)
	}

	// localAddr may be a full URL (e.g. "http://localhost:8081") or a bare
	// host:port. Normalise to host:port so net.Listen accepts it.
	if parsed, err := url.Parse(localAddr); err == nil && parsed.Host != "" {
		localAddr = parsed.Host
	}

	// INVARIANT: a tunnel runs only with allowed hosts and origins that remote add accepts, also after a hand edit of the config.
	if err := ValidateAllowedHosts(opts.Remote.AllowedHosts); err != nil {
		return nil, err
	}
	if err := ValidateAllowedOrigins(opts.Remote.AllowedOrigins); err != nil {
		return nil, err
	}

	transport, err := newH3Transport(target, opts)
	if err != nil {
		return nil, err
	}

	token := opts.Remote.Token
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = target.Host

			if token != "" {
				r.Out.Header.Set("Authorization", "Bearer "+token)
			}
		},
		Transport:    transport,
		ErrorHandler: proxyErrorHandler,
	}

	// watchCtx is derived from the parent; cancelling it (or the parent)
	// triggers the graceful-shutdown goroutine below.  We intentionally do
	// NOT pass it as BaseContext so that in-flight request contexts are not
	// cancelled before Shutdown has a chance to drain them.
	watchCtx, watchCancel := context.WithCancel(ctx)

	server := &http.Server{
		Handler: forAllowedHostsOnly(opts.Remote.AllowedHosts, forNonBrowsersOrAllowedOrigins(opts.Remote.AllowedOrigins, rp)),
	}

	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		watchCancel()
		return nil, err
	}

	t := &Tunnel{
		addr:      ln.Addr().String(),
		server:    server,
		transport: transport,
		cancel:    watchCancel,
		done:      make(chan struct{}),
	}

	go func() {
		defer close(t.done)
		if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("proxy: server %s: %v", localAddr, err)
		}
	}()

	go func() {
		<-watchCtx.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("proxy: shutdown %s: %v", localAddr, err)
		}
	}()

	return t, nil
}

// Stop gracefully shuts down the tunnel, waiting for active requests to
// complete (up to 5 seconds) before forcefully closing connections.
func (t *Tunnel) Stop() error {
	t.cancel()
	<-t.done
	return t.transport.Close()
}

// h3Transport tries HTTP/3 (QUIC) first and falls back to standard HTTPS/HTTP.
// A per-host cache remembers hosts where HTTP/3 failed so that subsequent
// requests skip the QUIC attempt and go directly through the fallback.
// attester is the per-handshake attestation the transport gates on; tests
// replace it to control timing.
type attester interface {
	Attest(ctx context.Context) (*verifier.SessionVerdict, error)
}

type h3Transport struct {
	h3       *http3.Transport
	fallback *http.Transport

	// attestation enforcement (per-remote, independent of other tunnels)
	remote    config.Remote
	ea        attester // attest-lb mode: active per-handshake attester
	blocked   error    // set for recognised-but-unimplemented modes: fail closed without forwarding
	cache     *verifier.SessionCache
	remoteKey string

	mu   sync.RWMutex
	noH3 map[string]bool

	// pinnedMu guards pinned, the per-leaf forwarding transports built by
	// transportFor. Keying the connection pool by pin is what makes the
	// handshake check answerable from the request alone: a pooled connection
	// can only ever be reused by a request that decided on the same leaf.
	pinnedMu sync.Mutex
	pinned   map[[32]byte]*http.Transport

	// attestMu guards attesting, the attestation requests currently share.
	attestMu  sync.Mutex
	attesting *attestCall

	// staleMu guards staleLogged, the verdict routes_stale was last logged
	// for, so the log fires once per verdict rather than per request.
	staleMu     sync.Mutex
	staleLogged *verifier.Expect
}

// upstreamTLSConfig builds the TLS client config used to validate an upstream:
// the certificate is checked against the remote's ServerName override when set
// (otherwise the URL host — the override covers backends reached by an IP or
// any name whose certificate only carries a different SAN), and operator-added
// CAs (`certs add`) are appended to the system trust store so a
// privately-issued upstream cert (e.g. c8s mesh CA) verifies. With no extra
// CAs, RootCAs stays nil and the system roots are used unchanged.
func upstreamTLSConfig(target *url.URL, remote config.Remote, extraCAs []config.Cert) (*tls.Config, error) {
	serverName := target.Hostname()
	if remote.ServerName != "" {
		serverName = remote.ServerName
	}
	tlsCfg := &tls.Config{
		ServerName: serverName,
	}
	if len(extraCAs) > 0 {
		cas, err := parseExtraCAs(extraCAs)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		for _, ca := range cas {
			pool.AddCert(ca)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

// parseExtraCAs parses every `certs add` entry into its certificate. In
// attest-lb mode, once any is present, each is a mesh-CA pin: a committed CA
// that byte-equals one of them makes the verdict specific-cluster, and any
// other committed CA fails (mesh_ca_not_pinned). A root that anchors the ACME
// serving leaf of the attested connection is WebPKI trust and is excluded.
// These certificates are also the trust pool's extra roots, so each entry must
// hold exactly the one certificate `certs add` displayed.
func parseExtraCAs(extraCAs []config.Cert) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, c := range extraCAs {
		cert, err := c.Certificate()
		if err != nil {
			name := fmt.Sprintf("%q", c.CommonName)
			if c.Fingerprint != "" {
				name += " (" + config.ShortFingerprint(c.Fingerprint) + ")"
			}
			return nil, fmt.Errorf("trust store: stored CA %s: %w; run `certs rm` on it and `certs add` the file again", name, err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func newH3Transport(target *url.URL, opts Options) (*h3Transport, error) {
	if err := verifier.RequireAttestLBForPins(opts.Remote); err != nil {
		return nil, err
	}
	tlsCfg, err := upstreamTLSConfig(target, opts.Remote, opts.ExtraCAs)
	if err != nil {
		return nil, err
	}

	var (
		ea        attester
		blocked   error
		cache     *verifier.SessionCache
		remoteKey = target.Host
	)
	// Attested traffic forwards over the fallback transport, so that is where
	// the handshake-time leaf pin lives: refusing a mismatched leaf during the
	// handshake means no request bytes (body, bearer token) are ever written
	// to an endpoint other than the attested one.
	fallbackTLS := tlsCfg.Clone()

	switch opts.Remote.Mode {
	case config.AttestNone:
		// No attestation: plain forwarding over WebPKI/system-pool trust.
	case config.AttestEndpoint:
		pinnedCAs, err := parseExtraCAs(opts.ExtraCAs)
		if err != nil {
			return nil, err
		}
		// The cache key covers the endpoint mode and every policy pin, so a
		// verdict cached under one policy can never authorize another.
		files, err := verifier.PinnedFileDigests(opts.Remote)
		if err != nil {
			return nil, fmt.Errorf("attest-lb: %w", err)
		}
		remoteKey = verifier.RemoteKey(target.Host, opts.Remote, files, pinnedCAs)
		cache = verifier.NewSessionCache(opts.ReattestInterval)

		// The first handshake captures the serving leaf before its attested mode
		// is known. No application bytes flow before verification. The verifier
		// then requires a mesh-CA chain in cds mode, or WebPKI name and chain
		// validation in acme mode, and binds the exact serving-leaf DER into
		// fresh hardware evidence (roundTripEndpoint).
		// Forwarding handshakes additionally carry the decided leaf pin
		// (transportFor). WebPKI/system-pool verification stays in force for
		// every mode not gated by an attest-lb verdict.
		attestTLS := &tls.Config{
			ServerName:         tlsCfg.ServerName,
			RootCAs:            tlsCfg.RootCAs,
			InsecureSkipVerify: true, // replaced by the attest-lb hardware binding above
		}
		fallbackTLS = attestTLS.Clone()

		// The attester fetches the bundle itself, over a transport built with
		// the same trust construction the proxy forwards over, so the leaf it
		// observes (and the evidence binds) is the one traffic rides. Each
		// attestation dials anew: a reused connection keeps showing the leaf
		// from before a renewal, and the verdict would pin that old leaf.
		attestClient := &http.Client{
			Transport: &http.Transport{TLSClientConfig: attestTLS.Clone(), DisableKeepAlives: true},
			Timeout:   30 * time.Second,
		}
		baseURL := target.Scheme + "://" + target.Host
		ea, err = verifier.NewEndpointAttester(baseURL, attestClient, opts.Remote, pinnedCAs, tlsCfg.RootCAs)
		if err != nil {
			return nil, err
		}
	case config.AttestTACert, config.AttestCDSCert:
		// Recognised but not yet implemented: block every request rather than
		// forwarding it to an unverified backend.
		blocked = fmt.Errorf("%w: %s (use the c8s-verify-js browser client for this flow today)",
			verifier.ErrNotImplemented, opts.Remote.Mode)
	default:
		return nil, fmt.Errorf("unknown attestation mode %q", opts.Remote.Mode)
	}

	return &h3Transport{
		h3: &http3.Transport{
			TLSClientConfig: tlsCfg,
			// Cap the QUIC handshake so an upstream that doesn't speak HTTP/3
			// (no UDP listener) fails fast and falls back to TCP, instead of
			// blocking forwarding for the full default ~5s handshake timeout.
			QUICConfig: &quic.Config{HandshakeIdleTimeout: 2 * time.Second},
		},
		fallback: &http.Transport{
			TLSClientConfig:   fallbackTLS,
			ForceAttemptHTTP2: true,
			// Sized for bursts of concurrent attested sessions to one front
			// door: the default MaxIdleConnsPerHost of 2 forces a dial per
			// request once more than two run at once, and that connection
			// churn is what turns a burst into dial/reset errors (bare 502s).
			// MaxConnsPerHost stays unlimited so concurrency is never queued
			// behind a cap.
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 256,
			IdleConnTimeout:     90 * time.Second,
		},
		remote:    opts.Remote,
		ea:        ea,
		blocked:   blocked,
		cache:     cache,
		remoteKey: remoteKey,
		noH3:      make(map[string]bool),
		pinned:    make(map[[32]byte]*http.Transport),
	}, nil
}

// RoundTrip tries HTTP/3 first; on failure it marks the host and falls back to
// standard HTTP/1.1 or HTTP/2. A failed HTTP/3 attempt closes the request body,
// so HTTP/3 is tried only when the body can be sent again (see do).
//
// Attestation handling is driven entirely by this remote's configured Mode:
//   - AttestNone: forward without attestation.
//   - AttestEndpoint: attest the session against the remote's
//     attestation endpoint before forwarding, and pin traffic to the attested
//     TLS leaf.
//   - any recognised-but-unimplemented mode: fail closed without ever
//     forwarding the request to the unverified backend.
func (t *h3Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Host

	if t.ea != nil {
		return t.roundTripEndpoint(req, host)
	}
	if t.blocked != nil {
		return nil, fmt.Errorf("attestation mode %q for %s: %w", t.remote.Mode, host, t.blocked)
	}
	return t.do(req, host)
}

// do performs the actual HTTP/3-then-fallback round trip without any attestation
// handling. HTTP/3 is skipped for a body that cannot be replayed: a known
// length up to maxReplayBody is buffered first, anything else goes straight to
// the fallback. Once the request headers were written over HTTP/3 the upstream
// may have processed the request, so only a request safe to repeat falls back
// then.
func (t *h3Transport) do(req *http.Request, host string) (*http.Response, error) {
	t.mu.RLock()
	skip := t.noH3[host]
	t.mu.RUnlock()
	if skip || req.URL.Scheme != "https" {
		return t.fallback.RoundTrip(req)
	}

	req, replayable, err := withReplayableBody(req)
	if err != nil {
		return nil, err
	}
	if !replayable {
		return t.fallback.RoundTrip(req)
	}
	// quic-go retries only an attempt the upstream did not process, so each
	// attempt starts unsent.
	var sent atomic.Bool
	trace := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GetConn:      func(string) { sent.Store(false) },
		WroteHeaders: func() { sent.Store(true) },
	})
	resp, err := t.h3.RoundTrip(req.WithContext(trace))
	if err == nil {
		return resp, nil
	}
	t.mu.Lock()
	t.noH3[host] = true
	t.mu.Unlock()
	if sent.Load() && !idempotent(req) {
		return nil, fmt.Errorf("HTTP/3 request failed after it may have been sent; not sending it again: %w", err)
	}

	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, fmt.Errorf("rebuilding the request body for the fallback: %w", err)
		}
		req = req.Clone(req.Context())
		req.Body = body
	}
	return t.fallback.RoundTrip(req)
}

// idempotent reports whether req may be sent twice, by the rule net/http
// applies before retrying a request on a new connection.
func idempotent(req *http.Request) bool {
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	_, ok := req.Header["Idempotency-Key"]
	_, xok := req.Header["X-Idempotency-Key"]
	return ok || xok
}

// withReplayableBody returns req with a body that GetBody can rebuild, and
// whether it has one. A body of unknown length or larger than maxReplayBody is
// left untouched and reported as not replayable.
func withReplayableBody(req *http.Request) (*http.Request, bool, error) {
	if req.Body == nil || req.Body == http.NoBody || req.GetBody != nil {
		return req, true, nil
	}
	if req.ContentLength <= 0 || req.ContentLength > maxReplayBody {
		return req, false, nil
	}
	buf, err := io.ReadAll(io.LimitReader(req.Body, req.ContentLength))
	_ = req.Body.Close() // read whole or failed already; a close error adds nothing
	if err != nil {
		return nil, false, fmt.Errorf("reading the request body: %w", err)
	}
	if int64(len(buf)) != req.ContentLength {
		return nil, false, fmt.Errorf("reading the request body: got %d bytes, want %d", len(buf), req.ContentLength)
	}
	req = req.Clone(req.Context())
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buf)), nil }
	req.Body, _ = req.GetBody()
	return req, true, nil
}

// roundTripEndpoint is the AttestEndpoint path: attest the session against the
// LB's /.well-known/c8s/attest-lb endpoint, then forward over the attested
// upstream TLS. The verdict is scoped to the exact attested serving leaf:
// forwarded traffic must run on a connection presenting the same certificate
// DER, otherwise the session re-attests.
func (t *h3Transport) roundTripEndpoint(req *http.Request, host string) (*http.Response, error) {
	// The body is recorded as the first attempt sends it, never read ahead:
	// nothing of it is read before an attestation passes.
	var rec *replayRecorder
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		rec = &replayRecorder{r: req.Body}
		req = req.Clone(req.Context())
		req.Body = rec
	}
	resp, refused, err := t.forwardAttested(req, host)
	if !refused {
		return resp, err
	}
	// The router refused the session before forwarding the request, so it is
	// sent once more, under a new attestation, when its body can be sent again.
	var body io.ReadCloser
	switch {
	case rec != nil:
		// The transport may still be reading the body when the 503
		// arrives: only a body read whole is sent again.
		kept, ok := rec.snapshot()
		if !ok {
			return resp, nil
		}
		body = io.NopCloser(bytes.NewReader(kept))
	case req.GetBody != nil:
		if body, err = req.GetBody(); err != nil {
			return resp, nil
		}
	}
	_ = resp.Body.Close()
	retry := req.Clone(req.Context())
	if body != nil {
		retry.Body = body
	}
	slog.Info("retrying the request under a new attestation", "mode", t.remote.Mode, "remote", t.remote.PrintableURL())
	resp, _, err = t.forwardAttested(retry, host)
	return resp, err
}

// maxReplayBody is the largest request body kept so a request can be sent
// again: after the router refuses it before forwarding, or after a failed
// HTTP/3 attempt.
const maxReplayBody = 1 << 20

// replayRecorder keeps what is read from r, up to maxReplayBody bytes. The
// transport reads it on its own goroutine, which can still run after the
// response arrived, hence mu.
type replayRecorder struct {
	r        io.ReadCloser
	mu       sync.Mutex
	buf      bytes.Buffer
	eof      bool
	overflow bool
}

func (c *replayRecorder) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.overflow:
	case c.buf.Len()+n > maxReplayBody:
		c.overflow = true
		c.buf = bytes.Buffer{}
	default:
		c.buf.Write(p[:n])
	}
	if err == io.EOF {
		c.eof = true
	}
	return n, err
}

func (c *replayRecorder) Close() error { return c.r.Close() }

// snapshot returns a copy of the body when it was read whole and kept.
func (c *replayRecorder) snapshot() ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.eof || c.overflow {
		return nil, false
	}
	return bytes.Clone(c.buf.Bytes()), true
}

// forwardAttested forwards req under the current verdict. refused reports a
// 503 by which the router refused the attested session before forwarding:
// the verdict is dropped and resp is that 503.
func (t *h3Transport) forwardAttested(req *http.Request, host string) (resp *http.Response, refused bool, err error) {
	leaf, expect, err := t.verdict(req.Context())
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", host, err)
	}
	if leaf == ([32]byte{}) {
		// Unreachable via either branch above, and deliberately fatal rather
		// than defensive: forwarding without a decided pin is the one thing
		// this path must never do.
		return nil, false, fmt.Errorf("attestation binding for %s: no attested leaf to pin the forwarding handshake to", host)
	}

	// Forward over a transport pinned to THIS request's decided leaf (HTTP/1.1
	// or H2, so resp.TLS reliably carries the peer leaf; attested sessions do
	// not use HTTP/3). The pin travels with the transport rather than being
	// re-read from the cache during the handshake, so a concurrent Invalidate
	// or TTL expiry cannot turn this request's handshake permissive between the
	// verdict call above and the dial below.
	out := req.Clone(req.Context())
	out.Header.Del(expectAllowlistHeader)
	out.Header.Del(expectRouteHeader)
	if expect != nil && expect.Allowlist != nil {
		out.Header.Set(expectAllowlistHeader, hex.EncodeToString(expect.Allowlist))
	}
	if expect != nil && expect.Route != "" {
		out.Header.Set(expectRouteHeader, expect.Route)
	}
	resp, err = t.transportFor(leaf).RoundTrip(out)
	if err != nil || resp == nil {
		return resp, false, err
	}

	// Pin: the serving connection must present the exact attested leaf. A
	// swapped or rotated upstream leaf forces re-attestation rather than silent
	// reuse. New connections are already refused at handshake time
	// (pinnedLeafVerifier); this response-time check is the belt to that
	// braces.
	if !sessionLeafMatches(resp, leaf) {
		_ = resp.Body.Close()
		t.cache.Invalidate(t.remoteKey)
		t.dropPinned(leaf)
		slog.Warn("upstream TLS leaf changed since attestation; dropping response",
			"mode", t.remote.Mode, "remote", t.remote.PrintableURL(), "path", req.URL.Path)
		return nil, false, fmt.Errorf("attestation binding broken for %s: upstream TLS leaf changed (re-attest required)", host)
	}
	if expect == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.cache.Forwarded(t.remoteKey)
		return resp, false, nil
	}
	head, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	switch code := string(bytes.TrimSpace(head)); code {
	case routerDigestChanged, routeDigestChanged, bindingExpired:
		// The router renewed, applied another route manifest, or lapsed this
		// connection's binding, and forwarded nothing: the next request
		// re-attests. A refusal of a verdict already replaced leaves the new
		// one alone.
		refused = true
		if !t.cache.InvalidateVerdict(t.remoteKey, expect) {
			break
		}
		t.dropPinned(leaf)
		slog.Info("router refused the attested session; re-attesting",
			"mode", t.remote.Mode, "remote", t.remote.PrintableURL(), "code", code)
	case routesStale:
		// Attesting again cannot help while the route manifest is stale.
		t.logStale(expect)
	}
	return resp, refused, nil
}

func (t *h3Transport) logStale(expect *verifier.Expect) {
	t.staleMu.Lock()
	defer t.staleMu.Unlock()
	if t.staleLogged == expect {
		return
	}
	t.staleLogged = expect
	slog.Warn("router refuses new attested sessions: its route manifest is stale",
		"mode", t.remote.Mode, "remote", t.remote.PrintableURL(), "code", routesStale)
}

// attestCall is one attestation shared by the requests that wait for it.
type attestCall struct {
	done   chan struct{}
	leaf   [32]byte
	expect *verifier.Expect
	err    error
}

// verdict returns the leaf and expected digests a request forwards under: the
// cached verdict while fresh, otherwise the outcome of one attestation shared
// by every request that arrives while it runs. C8s limits attestations per
// client, so one per waiting request would get 429s after the verdict expires.
// A request that gives up stops waiting without cancelling the attestation.
func (t *h3Transport) verdict(ctx context.Context) ([32]byte, *verifier.Expect, error) {
	t.attestMu.Lock()
	leaf, expect, fresh, ok := t.cache.FreshSession(t.remoteKey)
	if fresh {
		t.attestMu.Unlock()
		if !ok {
			// Replay a cached capacity refusal (an upstream 429/503) so the
			// backoff window passes the same status through rather than a
			// generic failure that the ErrorHandler would turn into a 502.
			// Other cached failures keep the generic message.
			if cached := t.cache.FailureError(t.remoteKey); cached != nil {
				var capErr *verifier.CapacityError
				if errors.As(cached, &capErr) {
					return [32]byte{}, nil, cached
				}
			}
			return [32]byte{}, nil, fmt.Errorf("attestation previously failed for %s", t.remoteKey)
		}
		return leaf, expect, nil
	}
	c := t.attesting
	if c == nil {
		c = &attestCall{done: make(chan struct{})}
		t.attesting = c
		go func() {
			c.leaf, c.expect, c.err = t.attest(context.WithoutCancel(ctx))
			t.attestMu.Lock()
			t.attesting = nil
			t.attestMu.Unlock()
			close(c.done)
		}()
	}
	t.attestMu.Unlock()
	select {
	case <-c.done:
		return c.leaf, c.expect, c.err
	case <-ctx.Done():
		return [32]byte{}, nil, ctx.Err()
	}
}

// attest runs one attestation and records its verdict.
func (t *h3Transport) attest(ctx context.Context) ([32]byte, *verifier.Expect, error) {
	started := t.cache.Now()
	v, err := t.ea.Attest(ctx)
	if err != nil {
		t.cache.RecordFailure(t.remoteKey, started, err)
		var capErr *verifier.CapacityError
		if errors.As(err, &capErr) {
			// Not a verification failure: the front door is busy. The error is
			// returned unwrapped so the proxy's ErrorHandler can pass the
			// upstream status and Retry-After through to the client.
			slog.Info("front door shedding load; passing the status through",
				"mode", t.remote.Mode, "remote", t.remote.PrintableURL(),
				"status", capErr.StatusCode, "retry_after", capErr.RetryAfter)
			return [32]byte{}, nil, err
		}
		slog.Warn("attestation verification failed; refusing to forward",
			"mode", t.remote.Mode, "remote", t.remote.PrintableURL(), "error", err)
		return [32]byte{}, nil, fmt.Errorf("attestation verification failed: %w", err)
	}
	if v.Partial && !t.remote.AllowPartial {
		err := fmt.Errorf("the verdict is Partial and allow_partial is not set; not proven: %s", strings.Join(v.NotProven, "; "))
		t.cache.RecordFailure(t.remoteKey, started, err)
		slog.Warn("attestation partial; refusing to forward", "mode", t.remote.Mode, "remote", t.remote.PrintableURL(), "not_proven", v.NotProven)
		return [32]byte{}, nil, err
	}
	expect := &verifier.Expect{Route: v.RouteDigest}
	if v.Stamp != nil {
		expect.Allowlist = v.Stamp.AllowlistDigest
	}
	if !t.cache.RecordPass(t.remoteKey, started, v.LeafSHA256, v.LeafNotAfter, expect) {
		// A later attestation failed: refuse. A later pass leaves this
		// verified leaf usable.
		if _, _, fresh, ok := t.cache.FreshSession(t.remoteKey); fresh && !ok {
			return [32]byte{}, nil, fmt.Errorf("attestation previously failed for %s", t.remoteKey)
		}
	}
	attrs := []any{"mode", t.remote.Mode, "remote", t.remote.PrintableURL(),
		"measurement", v.Measurement, "trust", v.TrustMode, "route_digest", v.RouteDigest, "route_check", v.RouteCheck, "route_revision", v.RouteRevision,
		"policy_check", v.PolicyCheck, "partial", v.Partial, "not_proven", v.NotProven}
	if v.ComponentSet != nil {
		attrs = append(attrs, "component_set", v.ComponentSet.String()+" ("+verifier.ProfileCAVouched+")")
	}
	slog.Info("attestation verified", attrs...)
	return v.LeafSHA256, expect, nil
}

// transportFor returns the forwarding transport for one attested leaf,
// building it on first use by cloning the base fallback transport (so the
// remote's SNI, timeouts and any operator trust anchors carry over) and
// replacing its handshake check with a pin on exactly that leaf. Transports are
// kept per leaf so a pooled connection is only ever reused by a request that
// decided on the same certificate.
func (t *h3Transport) transportFor(leaf [32]byte) *http.Transport {
	t.pinnedMu.Lock()
	defer t.pinnedMu.Unlock()
	if tr, ok := t.pinned[leaf]; ok {
		return tr
	}
	tr := t.fallback.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.VerifyConnection = pinnedLeafVerifier(leaf)
	t.pinned[leaf] = tr
	return tr
}

// dropPinned retires the transport for a leaf that is no longer attested,
// closing its pooled connections so nothing survives the invalidation.
func (t *h3Transport) dropPinned(leaf [32]byte) {
	t.pinnedMu.Lock()
	tr, ok := t.pinned[leaf]
	delete(t.pinned, leaf)
	t.pinnedMu.Unlock()
	if ok {
		tr.CloseIdleConnections()
	}
}

// pinnedLeafVerifier is the handshake-time check for one decided leaf: every
// new TLS handshake (VerifyConnection also runs on resumptions) must present
// that exact certificate DER — not merely the same key, so a substituted
// certificate reusing the attested key fails — aborting before any application
// data is written. It compares against the pin its caller decided on and has no
// permissive branch: there is no cache state that can make it admit a
// certificate it was not built for.
func pinnedLeafVerifier(leaf [32]byte) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("attestation binding: upstream presented no certificate")
		}
		got := sha256.Sum256(cs.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(got[:], leaf[:]) != 1 {
			return fmt.Errorf("attestation binding: upstream TLS leaf does not match the attested leaf certificate (re-attest required)")
		}
		return nil
	}
}

// sessionLeafMatches reports whether the response's TLS peer leaf DER equals
// the attested one (constant-time).
func sessionLeafMatches(resp *http.Response, want [32]byte) bool {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return false
	}
	got := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

// Close releases resources held by the H3, fallback and per-leaf transports.
func (t *h3Transport) Close() error {
	t.pinnedMu.Lock()
	for leaf, tr := range t.pinned {
		tr.CloseIdleConnections()
		delete(t.pinned, leaf)
	}
	t.pinnedMu.Unlock()
	if err := t.h3.Close(); err != nil {
		return err
	}
	t.fallback.CloseIdleConnections()
	return nil
}
