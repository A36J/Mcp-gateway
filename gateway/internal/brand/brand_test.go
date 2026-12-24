package brand

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/valyala/fasthttp"
)

// The rewrite must apply to upstream's real page shell.
func TestRewriteShell(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(here), "../../../ui/index.html"))
	if err != nil {
		t.Fatal(err)
	}
	out := string(RewriteShell(nil, src))
	for _, want := range []string{"<title>Gateway</title>", `src="` + LogoPath + `"`, `href="` + IconPath + `"`, "Gateway is upgrading"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, gone := range []string{"<title>Bifrost</title>", "getbifrost.ai\"", "Bifrost is upgrading", "/bifrost-logo"} {
		if strings.Contains(out, gone) {
			t.Errorf("still contains %q", gone)
		}
	}
	// Element ids and script variables upstream relies on are untouched.
	if !strings.Contains(out, `id="bifrost-shell"`) || !strings.Contains(out, "__bifrostBooted") {
		t.Error("rewrite touched ids or script variables")
	}
}

// The policy allows the shell's inline scripts by hash and nothing else inline.
func TestShellPolicy(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(here), "../../../ui/index.html"))
	if err != nil {
		t.Fatal(err)
	}
	var ctx fasthttp.RequestCtx
	out := RewriteShell(&ctx, src)
	csp := string(ctx.Response.Header.Peek("Content-Security-Policy"))
	inline := strings.Count(string(out), "<script>")
	if inline == 0 || strings.Count(csp, "'sha256-") != inline {
		t.Errorf("%d inline scripts, policy %q", inline, csp)
	}
	script, _, _ := strings.Cut(strings.SplitN(csp, "script-src", 2)[1], ";")
	if strings.Contains(script, "unsafe") || strings.Contains(csp, "http") {
		t.Errorf("policy too open: %q", csp)
	}
}
