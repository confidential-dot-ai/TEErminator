package proxy

import (
	"net/http"
	"net/url"
	"strings"
)

// INVARIANT: a forwarded request stays under the remote's base path, whether the upstream resolves its path raw or decoded.
func forPathsUnderTheBaseOnly(forward http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || !strings.HasPrefix(r.RequestURI, "/") {
			http.Error(w, "TEErminator forwards only a request whose target is a path, such as /v1/models", http.StatusBadRequest)
			return
		}
		// EscapedPath re-encodes a path with a character such as '|', which turns "%2F" into "/", so the path as sent is checked too.
		rawPath, _, _ := strings.Cut(r.RequestURI, "?")
		if !staysUnderTheBase(rawPath) || !staysUnderTheBase(r.URL.EscapedPath()) {
			http.Error(w, "TEErminator does not forward a path with a . or .. segment, an encoded slash or a backslash", http.StatusBadRequest)
			return
		}
		forward.ServeHTTP(w, r)
	})
}

// The upstream may decode the path before it splits it into segments, and may take a backslash as a slash.
func staysUnderTheBase(escapedPath string) bool {
	for _, segment := range strings.Split(escapedPath, "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || isDotSegment(decoded) || strings.ContainsAny(decoded, `/\`) {
			return false
		}
	}
	return true
}

// Some servers drop the parameters after a ';' before they resolve a segment, so "..;x" counts as "..".
func isDotSegment(segment string) bool {
	name, _, _ := strings.Cut(segment, ";")
	return name == "." || name == ".."
}
