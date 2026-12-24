// Package rbac maps every management route to the permission it needs and
// checks callers against their role (notes/research/01-upstream-enterprise-spec.md §5).
// Routes the table doesn't know are denied: a new upstream route stays
// closed until someone classifies it.
package rbac

import (
	"slices"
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

var readMethods = []string{"GET", "HEAD"}
var writeMethods = []string{"POST", "PUT", "PATCH"}

// The table is ordered: the first matching rule wins, so specific prefixes
// come before general ones.
var table = []rule{
	// The caller's own things.
	{prefix: "/api/session/me", exact: true, res: Self, op: "View", methods: readMethods},
	{prefix: "/api/session/ws-ticket", exact: true, res: Self, op: "View"},
	{prefix: "/api/governance/users/me/client-keys", res: Self}, // the caller's own app keys
	{prefix: "/api/governance/users/me/", res: Self, op: "View", methods: readMethods},
	{prefix: "/api/governance/users/me", exact: true, res: Self, op: "View", methods: readMethods},
	{prefix: "/api/oauth/per-user/", res: Self},
	{prefix: "/api/oauth2/consent", res: Self},
	// Upstream doesn't filter OAuth2 grants by caller; DAC limits Self
	// routes to the caller's own rows (all-data callers see everyone's).
	{prefix: "/api/oauth2/sessions", res: Self},
	{prefix: "/api/gw/me", exact: true, res: Self, op: "View", methods: readMethods},
	{prefix: "/api/users/me/", res: Self, op: "View", methods: readMethods}, // legacy alias of /api/governance/users/me/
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
	{prefix: "/api/session-transcripts", res: "Logs"}, // the handler checks MCPLogs too
	{prefix: "/api/mcp-logs", res: "MCPLogs"},
	{prefix: "/api/relay-logs", res: "RelayLogs"},
	{prefix: "/api/agents/history", res: "AgentLogs"},

	// Rules for agents on people's computers, and what they reported.
	{prefix: "/api/client-rules/events", res: "Inventory"},
	{prefix: "/api/client-rules", exact: true, res: "EdgeConfig"},

	// Gateway configuration.
	{prefix: "/api/providers", res: "ModelProvider"},
	{prefix: "/api/keys", res: "ModelProvider"},
	{prefix: "/api/models", res: "ModelProvider"},
	{prefix: "/api/pricing", res: "ModelProvider", op: "Update"},
	{prefix: "/api/governance/virtual-keys", res: "VirtualKeys"},
	{prefix: "/api/governance/teams", res: "Teams"},
	{prefix: "/api/governance/customers", res: "Customers"},
	{prefix: "/api/governance/business-units", res: "BusinessUnits"},
	// A user's profiles, limits and keys ("*" matches one segment).
	// Assigning a profile to a user changes the user's access: Update,
	// not Create (the spec's mapping).
	{prefix: "/api/governance/users/*/access-profiles", res: "AccessProfiles", op: "Update", methods: writeMethods},
	{prefix: "/api/governance/users/*/access-profiles", res: "AccessProfiles"},
	{prefix: "/api/governance/users/*/limits", res: "AccessProfiles", op: "View", methods: readMethods},
	{prefix: "/api/governance/users/*/virtual-keys", res: "VirtualKeys"},
	{prefix: "/api/governance/access-profiles", res: "AccessProfiles"},
	{prefix: "/api/access-profiles", res: "AccessProfiles"},
	{prefix: "/api/users/*/access-profiles", res: "AccessProfiles", op: "Update", methods: writeMethods},
	{prefix: "/api/users/*/access-profiles", res: "AccessProfiles"},
	{prefix: "/api/users/*/limits", res: "AccessProfiles", op: "View", methods: readMethods},
	{prefix: "/api/users/*/virtual-keys", res: "VirtualKeys"},
	{prefix: "/api/governance/users", res: "Users"},
	{prefix: "/api/governance/rbac", res: "RBAC"},
	{prefix: "/api/governance/audit-logs", res: "AuditLogs"},
	{prefix: "/api/audit-logs", res: "AuditLogs"},
	{prefix: "/api/governance/", res: "Governance"}, // budgets, rate limits, model configs, pricing overrides, provider governance
	{prefix: "/api/guardrails/rules", res: "GuardrailRules"},
	{prefix: "/api/guardrails", res: "GuardrailsProviders"},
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

// readPosts are the upstream POST routes that only read (previews and
// inspections). Matched exactly: a name chosen by a user (an agent called
// "search-bot") must never turn a write into a read.
var readPosts = map[string]bool{
	"/api/agents/inspect":        true,
	"/api/mcp/openapi/preview":   true,
	"/api/relays/openapi-spec":   true,
	"/api/relays/usage-preview":  true,
	"/api/guardrails/rules/test": true,
	"/api/guardrails/regex/test": true,
}

func isReadPost(path string) bool {
	if readPosts[path] {
		return true
	}
	// /api/agents/{name}/inspect
	segs := strings.Split(strings.Trim(path, "/"), "/")
	return len(segs) == 4 && segs[0] == "api" && segs[1] == "agents" && segs[3] == "inspect"
}

// isDownload reports GET routes that export or download data.
func isDownload(path string) bool {
	last := path[strings.LastIndex(path, "/")+1:]
	return last == "export" || last == "download" || strings.HasPrefix(last, "download.")
}

// MethodOperation is the operation an HTTP method implies.
func MethodOperation(method string) string { return methodOperation(method) }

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

// hasPrefix is strings.HasPrefix where a "*" segment of prefix matches any
// one non-empty segment of path.
func hasPrefix(path, prefix string) bool {
	if !strings.Contains(prefix, "*") {
		return strings.HasPrefix(path, prefix)
	}
	ps, xs := strings.Split(prefix, "/"), strings.Split(path, "/")
	if len(xs) < len(ps) {
		return false
	}
	for i, p := range ps {
		if p == "*" {
			if xs[i] == "" {
				return false
			}
			continue
		}
		if i == len(ps)-1 {
			if !strings.HasPrefix(xs[i], p) {
				return false
			}
			continue
		}
		if xs[i] != p {
			return false
		}
	}
	return true
}

// Lookup returns the permission a management request needs. ok is false
// for routes the table doesn't know, which callers must deny.
func Lookup(method, path string) (Permission, bool) {
	for _, r := range table {
		if r.exact && path != r.prefix {
			continue
		}
		if !r.exact && !hasPrefix(path, r.prefix) {
			continue
		}
		if len(r.methods) > 0 && !slices.Contains(r.methods, method) {
			continue
		}
		op := r.op
		if op == "" {
			op = methodOperation(method)
			switch {
			case method == "POST" && isReadPost(path):
				op = "View"
			case (method == "GET" || method == "HEAD") && isDownload(path):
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
