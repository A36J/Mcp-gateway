// Package rbac maps every management route to the permission it needs and
// checks callers against their role (notes/research/01-upstream-enterprise-spec.md §5).
// Routes the table doesn't know are denied: a new upstream route stays
// closed until someone classifies it.
package rbac

import (
	"strings"
)

// Self marks routes any signed-in caller may use for themselves (their own
// session, their own consent sessions); the handler scopes them to the caller.
const Self = "Self"

// Permission is what a route needs.
type Permission struct {
	Resource  string // a catalogue resource, or Self
	Operation string // View, Create, Update, Delete, Download, Reveal, ...
}

// rule maps a path prefix to a resource. Op, when set, overrides the
// method-derived operation; Methods, when set, limits the rule to them.
type rule struct {
	prefix  string
	exact   bool
	methods []string
	res     string
	op      string
}

// The table is ordered: the first matching rule wins, so specific prefixes
// come before general ones.
var table = []rule{
	// The caller's own things.
	{prefix: "/api/session/me", exact: true, res: Self, op: "View"},
	{prefix: "/api/session/ws-ticket", exact: true, res: Self, op: "View"},
	{prefix: "/api/governance/users/me/", res: Self, op: "View"},
	{prefix: "/api/governance/users/me", exact: true, res: Self, op: "View"},
	{prefix: "/api/oauth/per-user/", res: Self},
	{prefix: "/api/oauth2/consent", res: Self},
	// Upstream doesn't filter OAuth2 grants by caller; DAC limits Self
	// routes to the caller's own rows (all-data callers see everyone's).
	{prefix: "/api/oauth2/sessions", res: Self},
	{prefix: "/api/gw/me", exact: true, res: Self, op: "View"},
	{prefix: "/api/users/me/", res: Self, op: "View"}, // legacy alias of /api/governance/users/me/
	{prefix: "/api/gw/api-keys", res: Self},

	// The MCP server endpoint: tool use, like inference.
	{prefix: "/v1/mcp", res: "Inference", op: "View"},

	// Gateway identity administration.
	{prefix: "/api/gw/identity-providers", res: "UserProvisioning"},
	{prefix: "/api/gw/users", res: "Users"},
	{prefix: "/api/gw/view-as", exact: true, res: "Users", op: "ViewAs"},
	{prefix: "/api/gw/roles", res: "RBAC"},

	// Logs (reads are often POSTs with a query body).
	{prefix: "/api/logs/user-agent-mappings", res: "Settings"},
	{prefix: "/api/logs/recalculate-cost", res: "Logs", op: "Update"},
	{prefix: "/api/logs", res: "Logs"},
	{prefix: "/api/mcp-logs", res: "MCPLogs"},
	{prefix: "/api/relay-logs", res: "RelayLogs"},
	{prefix: "/api/agents/history", res: "AgentLogs"},

	// Gateway configuration.
	{prefix: "/api/providers", res: "ModelProvider"},
	{prefix: "/api/keys", res: "ModelProvider"},
	{prefix: "/api/models", res: "ModelProvider"},
	{prefix: "/api/pricing", res: "ModelProvider", op: "Update"},
	{prefix: "/api/governance/virtual-keys", res: "VirtualKeys"},
	{prefix: "/api/governance/teams", res: "Teams"},
	{prefix: "/api/governance/customers", res: "Customers"},
	{prefix: "/api/governance/business-units", res: "BusinessUnits"},
	{prefix: "/api/governance/users", res: "Users"},
	{prefix: "/api/governance/rbac", res: "RBAC"},
	{prefix: "/api/governance/", res: "Governance"}, // budgets, rate limits, model configs, pricing overrides, provider governance
	{prefix: "/api/mcp/virtual-mcps", res: "VirtualMCPs"},
	{prefix: "/api/mcp/", res: "MCPGateway"},
	{prefix: "/api/oauth/config", res: "MCPGateway"},
	{prefix: "/api/agents", res: "AgentGateway"},
	{prefix: "/api/relays", res: "Relays"},
	{prefix: "/api/plugins", res: "Plugins"},
	{prefix: "/api/prompt-repo", res: "PromptRepository"},
	{prefix: "/api/skills", res: "SkillsRepository"},
	{prefix: "/api/feature-flags", res: "FeatureFlags"},
	{prefix: "/api/notifications", res: "Notifications"},
	{prefix: "/api/sidekiq", res: "BackgroundJobs"},
	{prefix: "/api/warp/chat", res: "WarpSession"},
	{prefix: "/api/warp/conversations", res: "WarpSession"},
	{prefix: "/api/warp", res: "Warp"},
	{prefix: "/api/cache", res: "Settings", op: "Update"},
	{prefix: "/api/config", res: "Settings"},
	{prefix: "/api/proxy-config", res: "Settings"},
	{prefix: "/api/rss", res: "Settings"},
	{prefix: "/api/webhooks", res: "Settings"},
	{prefix: "/api/branding", res: "Settings"},

	// Legacy aliases of the enterprise user, team and RBAC API.
	{prefix: "/api/users", res: "Users"},
	{prefix: "/api/teams", res: "Teams"},
	{prefix: "/api/customers", res: "Customers"},
	{prefix: "/api/roles", res: "RBAC"},
	{prefix: "/api/resources", exact: true, res: "RBAC"},
	{prefix: "/api/operations", exact: true, res: "RBAC"},
	{prefix: "/api/permissions", exact: true, res: "RBAC"},
}

// readSuffixes are query endpoints that use POST but only read.
var readSegments = []string{"/histogram", "/stats", "/filterdata", "/search", "/rankings", "/dashboard", "/top-endpoints", "/inspect", "/usage-preview", "/openapi-spec"}

// methodOperation is the operation an HTTP method implies.
func methodOperation(method string) string {
	switch method {
	case "GET", "HEAD", "OPTIONS":
		return "View"
	case "POST":
		return "Create"
	case "PUT", "PATCH":
		return "Update"
	case "DELETE":
		return "Delete"
	}
	return ""
}

// Lookup returns the permission a management request needs. ok is false
// for routes the table doesn't know, which callers must deny.
func Lookup(method, path string) (Permission, bool) {
	for _, r := range table {
		if r.exact && path != r.prefix {
			continue
		}
		if !r.exact && !strings.HasPrefix(path, r.prefix) {
			continue
		}
		op := r.op
		if op == "" {
			op = methodOperation(method)
			for _, seg := range readSegments {
				if strings.Contains(path, seg) {
					op = "View"
					break
				}
			}
			if strings.HasSuffix(path, "/export") || strings.Contains(path, "/download") {
				op = "Download"
			}
		}
		if op == "" {
			return Permission{}, false
		}
		return Permission{Resource: r.res, Operation: op}, true
	}
	return Permission{}, false
}
