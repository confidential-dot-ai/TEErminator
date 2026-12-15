package proxy

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
)

// logged writes one line per request with no header value, body or token: the caller is the fingerprint of the local key it presented, or none.
// It hands each connection a protocol switch takes over to upgraded.
func logged(remoteName, localKey string, upgraded *upgradedConns, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller := "none"
		if presentsLocalKey(r, localKey) {
			caller = fingerprintOf(localKey)
		}
		recorder := &statusRecorder{ResponseWriter: w, upgraded: upgraded}
		// Deferred, so a reply the proxy aborts with a panic is logged too.
		defer func() {
			slog.Info("request", "remote", remoteName, "method", r.Method, "path", r.URL.Path, "status", recorder.statusSent(), "caller", caller)
		}()
		next.ServeHTTP(recorder, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status   int
	upgraded *upgradedConns
}

func (s *statusRecorder) WriteHeader(status int) {
	if s.status == 0 && status >= http.StatusOK {
		s.status = status
	}
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusRecorder) Write(body []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(body)
}

// Unwrap lets http.ResponseController reach Flush, which a streamed reply needs.
func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// Hijack takes over the connection for a protocol switch, which writes its 101 itself.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffered, err := http.NewResponseController(s.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	s.status = http.StatusSwitchingProtocols
	return s.upgraded.add(conn), buffered, nil
}

func (s *statusRecorder) statusSent() int {
	if s.status == 0 {
		return http.StatusOK
	}
	return s.status
}

// fingerprintOf names a local key in logs without revealing it.
func fingerprintOf(localKey string) string {
	sum := sha256.Sum256([]byte(localKey))
	return hex.EncodeToString(sum[:6])
}
