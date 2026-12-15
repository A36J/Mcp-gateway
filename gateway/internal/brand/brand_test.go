package brand

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
