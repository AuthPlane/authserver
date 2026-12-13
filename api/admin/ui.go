package admin

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"

	webadmin "github.com/authplane/authserver/web/admin"
)

// inlineScriptRe matches every <script ...>...</script> block in the embedded
// HTML. The single-file build inlines two: the anti-flash theme script and the
// app's module bundle. Bundlers escape "</script" inside script text, so the
// non-greedy match ends at the real closing tag.
var inlineScriptRe = regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`)

// scriptSrcAttrRe detects an external script (src=...), which 'self' covers
// and which needs no hash.
var scriptSrcAttrRe = regexp.MustCompile(`(?i)\bsrc\s*=`)

// inlineScriptCSPSources returns a CSP 'sha256-...' source for every inline
// script in html, so script-src can allow exactly those scripts and never
// needs 'unsafe-inline'.
func inlineScriptCSPSources(html []byte) []string {
	var out []string
	for _, m := range inlineScriptRe.FindAllSubmatch(html, -1) {
		if scriptSrcAttrRe.Match(m[1]) {
			continue
		}
		h := sha256.Sum256(m[2])
		out = append(out, "'sha256-"+base64.StdEncoding.EncodeToString(h[:])+"'")
	}
	return out
}

// adminUICSP builds the console's Content-Security-Policy for html.
func adminUICSP(html []byte) string {
	scriptSrc := "'self'"
	if hashes := inlineScriptCSPSources(html); len(hashes) > 0 {
		scriptSrc += " " + strings.Join(hashes, " ")
	}
	return "default-src 'self'; " +
		"script-src " + scriptSrc + "; " +
		"style-src 'self' 'unsafe-inline'; " +
		"connect-src 'self'; " +
		"img-src 'self' data:; " +
		"font-src 'self' data:"
}

// registerUIRoutes serves the embedded admin SPA.
// These routes are NOT protected by API key middleware — the SPA manages
// its own auth via the /admin/auth/verify endpoint.
func registerUIRoutes(mux *http.ServeMux) {
	// The policy is computed once at startup from the embedded HTML: every
	// inline script is allowed by its hash, never by 'unsafe-inline'.
	csp := adminUICSP(webadmin.DistHTML)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(webadmin.DistHTML)
	})

	// Subtree pattern — matches /admin/ui/ and all sub-paths.
	mux.Handle("GET /admin/ui/", handler)
}
