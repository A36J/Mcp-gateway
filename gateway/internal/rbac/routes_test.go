package rbac

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

// publicOrOverridden are routes the auth layer serves itself or passes to
// upstream as public; they never reach the RBAC check.
var publicOrOverridden = []string{
	"/api/session/is-auth-enabled", "/api/session/login", "/api/session/logout", "/api/session/setup",
	"/api/version", "/api/oauth/callback", "/api/oauth/client-metadata.json",
}

func isPublic(path string) bool {
	if slices.Contains(publicOrOverridden, path) {
		return true
	}
	for _, p := range []string{"/api/dev/", "/api/skills/serve/", "/api/scim/oauth/"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// Every management route upstream registers must map to a permission whose
// resource is in the catalogue (or Self). A new upstream route fails this
// test until it is classified.
func TestEveryUpstreamRouteIsClassified(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(here), "../../../transports/bifrost-http")
	files, _ := filepath.Glob(filepath.Join(root, "handlers", "*.go"))
	more, _ := filepath.Glob(filepath.Join(root, "server", "*.go"))
	files = append(files, more...)
	re := regexp.MustCompile(`\.(GET|POST|PUT|DELETE|PATCH|HEAD)\("(/api[^"]*)"`)
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			method, path := m[1], m[2]
			if isPublic(path) {
				continue
			}
			seen++
			// Route patterns use {name} placeholders; substitute a value.
			concrete := regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "x")
			p, ok := Lookup(method, concrete)
			if !ok {
				t.Errorf("%s %s is not classified (%s)", method, path, filepath.Base(f))
				continue
			}
			if p.Resource != Self && !slices.Contains(store.Resources, p.Resource) {
				t.Errorf("%s %s maps to unknown resource %q", method, path, p.Resource)
			}
		}
	}
	if seen < 200 {
		t.Fatalf("only %d upstream management routes found; the scan is broken", seen)
	}
}

func TestLookupOperations(t *testing.T) {
	cases := []struct {
		method, path, res, op string
	}{
		{"GET", "/api/providers", "ModelProvider", "View"},
		{"POST", "/api/providers", "ModelProvider", "Create"},
		{"PUT", "/api/providers/openai", "ModelProvider", "Update"},
		{"DELETE", "/api/providers/openai", "ModelProvider", "Delete"},
		{"GET", "/api/logs/histogram", "Logs", "View"},
		{"GET", "/api/logs/search", "Logs", "View"},
		{"POST", "/api/agents/inspect", "AgentGateway", "View"}, // a preview, not a create
		{"POST", "/api/agents/my-agent/inspect", "AgentGateway", "View"},
		{"POST", "/api/relays/usage-preview", "Relays", "View"},
		// Names chosen by users never turn a write into a read (P2a review B1).
		{"DELETE", "/api/agents/search-bot", "AgentGateway", "Delete"},
		{"PUT", "/api/agents/stats", "AgentGateway", "Update"},
		{"DELETE", "/api/relays/dashboard-api", "Relays", "Delete"},
		{"PUT", "/api/plugins/statsd", "Plugins", "Update"},
		{"DELETE", "/api/plugins/inspector", "Plugins", "Delete"},
		{"DELETE", "/api/mcp/client/searchx", "MCPGateway", "Delete"},
		{"DELETE", "/api/skills/download-tool", "SkillsRepository", "Delete"},
		{"POST", "/api/logs/histogram", "Logs", "Create"},
		{"GET", "/api/governance/audit-logs/export", "AuditLogs", "Download"},
		{"POST", "/api/governance/access-profiles/3/propagate", "AccessProfiles", "Create"},
		{"GET", "/api/governance/users/u1/access-profiles", "AccessProfiles", "View"},
		{"DELETE", "/api/users/u1/access-profiles/3", "AccessProfiles", "Delete"},
		{"GET", "/api/governance/users/u1/limits", "AccessProfiles", "View"},
		{"POST", "/api/governance/users/u1/virtual-keys", "VirtualKeys", "Create"},
		{"PUT", "/api/governance/users/u1/role", "Users", "Update"},
		{"GET", "/api/governance/users/me/limits", Self, "View"},
		{"PUT", "/api/governance/teams/t1/access-profile", "Teams", "Update"},
		{"GET", "/api/audit-logs/x/verify", "AuditLogs", "View"},
		{"POST", "/api/logs/recalculate-cost", "Logs", "Update"},
		{"DELETE", "/api/logs", "Logs", "Delete"},
		{"GET", "/api/mcp/virtual-mcps", "VirtualMCPs", "View"},
		{"GET", "/api/mcp/clients", "MCPGateway", "View"},
		{"POST", "/api/governance/budgets/reset", "Governance", "Create"},
		{"GET", "/api/governance/users/me/limits", Self, "View"},
		{"GET", "/api/session/me", Self, "View"},
		{"POST", "/api/gw/identity-providers", "UserProvisioning", "Create"},
		{"GET", "/api/warp/conversations", "WarpSession", "View"},
		{"GET", "/api/oauth2/sessions", Self, "View"}, // DAC scopes it to the caller
		{"PUT", "/api/warp/config", "Warp", "Update"},
	}
	for _, c := range cases {
		p, ok := Lookup(c.method, c.path)
		if !ok || p.Resource != c.res || p.Operation != c.op {
			t.Errorf("%s %s = %+v %v; want %s:%s", c.method, c.path, p, ok, c.res, c.op)
		}
	}
	if _, ok := Lookup("GET", "/api/brand-new-upstream-thing"); ok {
		t.Error("unknown route must not be classified")
	}
}
