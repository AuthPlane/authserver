package admin

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	webadmin "github.com/authplane/authserver/web/admin"
)

func scriptSrcDirective(t *testing.T, csp string) string {
	t.Helper()
	for _, d := range strings.Split(csp, ";") {
		d = strings.TrimSpace(d)
		if strings.HasPrefix(d, "script-src ") {
			return d
		}
	}
	t.Fatalf("no script-src in %q", csp)
	return ""
}

// The embedded console must run under a script-src that allows its inline
// scripts by hash only. A regex that silently stops matching used to fall
// back to 'unsafe-inline'.
func TestAdminUICSP_EmbeddedHTMLHashesEveryInlineScript(t *testing.T) {
	csp := adminUICSP(webadmin.DistHTML)
	scriptSrc := scriptSrcDirective(t, csp)
	if strings.Contains(scriptSrc, "unsafe-inline") {
		t.Fatalf("script-src must not allow 'unsafe-inline': %s", scriptSrc)
	}
	html := string(webadmin.DistHTML)
	// Script text can contain "<script>" (React does), but never a real
	// closing tag, so closing tags count the script elements.
	closes := strings.Count(html, "</script>")
	hashes := inlineScriptCSPSources(webadmin.DistHTML)
	if closes == 0 || len(hashes) != closes {
		t.Fatalf("%d script elements but %d hashes", closes, len(hashes))
	}
	for _, h := range hashes {
		if !strings.Contains(scriptSrc, h) {
			t.Errorf("hash %s missing from %s", h, scriptSrc)
		}
	}
	if !strings.Contains(csp, "font-src 'self' data:") {
		t.Errorf("bundled data: fonts need font-src data: %s", csp)
	}
}

func TestInlineScriptCSPSources_HashesContentAndSkipsExternal(t *testing.T) {
	a := "if (i < 2) { x = 1 }"
	b := "import('x')"
	html := []byte(`<html><script>` + a + `</script><script src="/app.js"></script>` +
		"<script type=\"module\" crossorigin>\n" + b + "\n</script></html>")
	want := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	got := inlineScriptCSPSources(html)
	if len(got) != 2 || got[0] != want(a) || got[1] != want("\n"+b+"\n") {
		t.Fatalf("got %v, want [%s %s]", got, want(a), want("\n"+b+"\n"))
	}
	if s := adminUICSP([]byte("<html></html>")); !strings.Contains(s, "script-src 'self';") {
		t.Errorf("no inline scripts must give script-src 'self' only: %s", s)
	}
}
