// Package brand gives the dashboard the gateway's own name and marks (decision
// 7: the upstream product name is not used). It works only through upstream's
// extension points: the page-shell rewriter and the branding endpoint the
// dashboard already asks for. Element ids, script variables and wire
// identifiers are left alone, since upstream code relies on them.
//
// gateway-check-names: replaces-upstream-name
package brand

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"

	"github.com/valyala/fasthttp"
)

// ProductName is how the gateway names itself in the dashboard.
const ProductName = "Gateway"

// Asset paths served by Routes.
const (
	LogoPath = "/api/gw/branding/logo.svg"
	IconPath = "/api/gw/branding/icon.svg"
)

// Logo is a neutral wordmark; Icon a neutral mark. Both are original artwork.
var Logo = []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="180" height="40" viewBox="0 0 180 40" role="img" aria-label="Gateway">` +
	`<rect x="2" y="6" width="28" height="28" rx="7" fill="#2563eb"/>` +
	`<path d="M10 20h12M16 14v12" stroke="#fff" stroke-width="3" stroke-linecap="round"/>` +
	`<text x="40" y="27" font-family="Inter,Segoe UI,Helvetica,Arial,sans-serif" font-size="20" font-weight="600" fill="#2563eb">Gateway</text></svg>`)

var Icon = []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32" role="img" aria-label="Gateway">` +
	`<rect x="2" y="2" width="28" height="28" rx="7" fill="#2563eb"/>` +
	`<path d="M10 16h12M16 10v12" stroke="#fff" stroke-width="3" stroke-linecap="round"/></svg>`)

// shellReplacements change only visible text, images and outbound links in
// the dashboard's page shell.
var shellReplacements = []struct{ from, to []byte }{
	{[]byte("<title>Bifrost</title>"), []byte("<title>" + ProductName + "</title>")},
	{[]byte(`"Bifrost is upgrading"`), []byte(`"` + ProductName + ` is upgrading"`)},
	{[]byte(`"Bifrost couldn't load"`), []byte(`"` + ProductName + ` couldn't load"`)},
	{[]byte(`"A new version of Bifrost is being rolled out.`), []byte(`"A new version of the gateway is being rolled out.`)},
	{[]byte(`"Bifrost is still upgrading.`), []byte(`"The gateway is still upgrading.`)},
	{[]byte(`src="/bifrost-logo.webp"`), []byte(`src="` + LogoPath + `"`)},
	{[]byte(`src="/bifrost-logo-dark.webp"`), []byte(`src="` + LogoPath + `"`)},
	{[]byte(`href="/favicon.ico"`), []byte(`href="` + IconPath + `"`)},
	// The upgrade screen builds its markup with unquoted attributes.
	{[]byte(`src=/bifrost-logo.webp`), []byte(`src=` + LogoPath)},
	{[]byte(`src=/bifrost-logo-dark.webp`), []byte(`src=` + LogoPath)},
	{[]byte(`alt=Bifrost`), []byte(`alt=` + ProductName)},
}

// prefetch links to the upstream project's website are dropped: the
// dashboard has no reason to contact it.
var prefetch = regexp.MustCompile(`(?m)^\s*<link rel="(dns-prefetch|preconnect)" href="https://getbifrost\.ai"\s*/>\s*\n`)

// inlineScript matches the shell's own inline scripts (those without src).
var inlineScript = regexp.MustCompile(`(?s)<script(?:\s+type="[^"]*")?>(.*?)</script>`)

// contentPolicy lets the dashboard load and contact nothing but the gateway
// itself. The shell's inline scripts are allowed by hash, so injected ones
// don't run. Images are limited too: logs show text written by models and
// callers, and an image link in it could carry data out. Styles stay open to
// inline use, which the UI libraries need.
func contentPolicy(shell []byte) string {
	var b strings.Builder
	b.WriteString("default-src 'self'; script-src 'self'")
	for _, m := range inlineScript.FindAllSubmatch(shell, -1) {
		sum := sha256.Sum256(m[1])
		b.WriteString(" 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'")
	}
	b.WriteString("; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; media-src 'self' data: blob:; " +
		"worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
	return b.String()
}

// RewriteShell is an upstream handlers.ShellRewriter. It also sets the
// page's content security policy, which depends on the final markup.
func RewriteShell(ctx *fasthttp.RequestCtx, data []byte) []byte {
	out := prefetch.ReplaceAll(data, nil)
	for _, r := range shellReplacements {
		out = bytes.ReplaceAll(out, r.from, r.to)
	}
	if ctx != nil {
		ctx.Response.Header.Set("Content-Security-Policy", contentPolicy(out))
	}
	return out
}

// Routes are public: the login page shows the logo before anyone signs in.
func Routes(basePath string) map[string]fasthttp.RequestHandler {
	svg := func(b []byte) fasthttp.RequestHandler {
		return func(ctx *fasthttp.RequestCtx) {
			ctx.SetContentType("image/svg+xml")
			ctx.Response.Header.Set("Cache-Control", "public, max-age=86400")
			ctx.Response.Header.Set("X-Content-Type-Options", "nosniff")
			ctx.Response.Header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
			ctx.SetBody(b)
		}
	}
	return map[string]fasthttp.RequestHandler{
		"GET /api/branding": func(ctx *fasthttp.RequestCtx) {
			ctx.SetContentType("application/json")
			ctx.Response.Header.Set("Cache-Control", "no-store")
			ctx.SetBodyString(`{"enabled":true,"has_logo":true,"has_icon":true,"logo_url":"` + LogoPath + `","icon_url":"` + IconPath + `"}`)
		},
		"GET " + LogoPath: svg(Logo),
		"GET " + IconPath: svg(Icon),
	}
}
