package proxy

import (
	"context"
	"crypto/subtle"
	"net/http"
	"net/http/httputil"
	"strings"
)

// callerCredentialHeaders are the headers an SDK or a browser puts a credential in. None of them goes upstream from a remote that stores a token.
var callerCredentialHeaders = []string{"Authorization", "Proxy-Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "Cookie"}

// INVARIANT: the stored token goes only with a request that presents the remote's local key, and the local key never goes upstream.
func forCallersWithTheLocalKey(token, localKey string, forward http.Handler) http.Handler {
	if token == "" {
		return forward
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presentsTheKey := presentsLocalKey(r, localKey)
		// A browser sends a CORS preflight without credentials; it goes upstream without the token.
		if !presentsTheKey && !isCORSPreflight(r) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "TEErminator forwards a request for this remote only with its local key, sent as Authorization: Bearer <key> or x-api-key: <key>", http.StatusUnauthorized)
			return
		}
		ctx := r.Context()
		if presentsTheKey {
			ctx = context.WithValue(ctx, storedTokenKey{}, token)
		}
		r = r.Clone(ctx)
		for _, header := range callerCredentialHeaders {
			r.Header.Del(header)
		}
		forward.ServeHTTP(w, r)
	})
}

type storedTokenKey struct{}

// setStoredToken runs in Rewrite, after ReverseProxy has dropped the headers that Connection names, so a caller cannot have the token dropped.
func setStoredToken(r *httputil.ProxyRequest) {
	if token, ok := r.In.Context().Value(storedTokenKey{}).(string); ok {
		r.Out.Header.Set("Authorization", "Bearer "+token)
	}
}

func presentsLocalKey(r *http.Request, localKey string) bool {
	if localKey == "" {
		return false
	}
	presented := r.Header.Values("X-Api-Key")
	for _, authorization := range r.Header.Values("Authorization") {
		if scheme, credential, ok := strings.Cut(authorization, " "); ok && strings.EqualFold(scheme, "Bearer") {
			presented = append(presented, credential)
		}
	}
	for _, key := range presented {
		if subtle.ConstantTimeCompare([]byte(key), []byte(localKey)) == 1 {
			return true
		}
	}
	return false
}

// The origin rule has already refused an Origin the operator did not allow.
func isCORSPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && carries(r, "Origin") && carries(r, "Access-Control-Request-Method")
}
