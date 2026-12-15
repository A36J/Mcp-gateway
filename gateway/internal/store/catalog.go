package store

import "slices"

// Resources is the permission catalogue's resource list. It is the dashboard's
// RbacResource enum (ui/app/_fallbacks/enterprise/lib/contexts/rbacContext.tsx),
// so the backend and the dashboard name resources the same way. A test keeps
// the two in sync.
var Resources = []string{
	"GuardrailsConfig", "GuardrailsProviders", "GuardrailRules", "UserProvisioning", "Cluster",
	"Settings", "Users", "Logs", "Observability", "Dashboard", "VirtualKeys", "ModelProvider",
	"Plugins", "MCPGateway", "AgentGateway", "AgentLogs", "Relays", "RelayLogs", "MCPToolGroups",
	"VirtualMCPs", "MCPLogs", "AdaptiveRouter", "AuditLogs", "Customers", "BusinessUnits", "Teams",
	"RBAC", "Governance", "Routers", "PromptRepository", "PromptDeploymentStrategy",
	"AccessProfiles", "Projects", "APIKeys", "Inference", "Metrics", "FeatureFlags",
	"CircuitBreaker", "Devices", "Inventory", "EdgeConfig", "SkillsRepository", "Notifications",
	"Warp", "WarpSession", "BackgroundJobs", "Alerting", "Datasheet", "FinOps",
}

// Operations.
const (
	OpView             = "View"
	OpCreate           = "Create"
	OpUpdate           = "Update"
	OpDelete           = "Delete"
	OpDownload         = "Download"
	OpReveal           = "Reveal"
	OpCreateStandalone = "CreateStandalone"
	OpViewAs           = "ViewAs"
)

// specialOps are the operations a resource has beyond View/Create/Update/Delete.
var specialOps = map[string][]string{
	"AuditLogs":   {OpDownload},
	"Logs":        {OpReveal, OpDownload},
	"MCPLogs":     {OpReveal},
	"VirtualKeys": {OpCreateStandalone},
	"Users":       {OpViewAs},
}

// PermissionPair is one catalogue entry.
type PermissionPair struct{ Resource, Operation string }

// Catalogue lists every (resource, operation) pair in a stable order. IDs
// are assigned in this order on first seed and never reused.
func Catalogue() []PermissionPair {
	var out []PermissionPair
	for _, r := range Resources {
		for _, op := range []string{OpView, OpCreate, OpUpdate, OpDelete} {
			out = append(out, PermissionPair{r, op})
		}
		for _, op := range specialOps[r] {
			out = append(out, PermissionPair{r, op})
		}
	}
	return out
}

// System role names and their default data access scope.
const (
	RoleAdmin     = "Admin"
	RoleDeveloper = "Developer"
	RoleViewer    = "Viewer"
)

// adminOnly resources: only Admin gets any permission on them by default.
// Holding write access here is effectively admin power (role editing,
// identity configuration, admin API keys, audit trail).
var adminOnly = []string{"RBAC", "UserProvisioning", "AuditLogs", "APIKeys", "BackgroundJobs"}

// developerWrites are the technical resources Developer can create, update
// and delete. Everything else Developer can only view.
var developerWrites = []string{
	"ModelProvider", "Plugins", "VirtualKeys", "MCPGateway", "MCPToolGroups", "VirtualMCPs",
	"Relays", "Routers", "PromptRepository", "PromptDeploymentStrategy", "GuardrailsConfig",
	"GuardrailRules", "GuardrailsProviders", "AgentGateway", "SkillsRepository", "Inference",
}

// SystemRole describes a seeded role.
type SystemRole struct {
	Name, Description, DAC string
	Grants                 func(PermissionPair) bool
}

// SystemRoles are seeded on first start. Their permissions can be edited
// afterwards; they cannot be deleted.
var SystemRoles = []SystemRole{
	{
		Name: RoleAdmin, Description: "Full access to every resource and operation.", DAC: "all-data",
		Grants: func(PermissionPair) bool { return true },
	},
	{
		Name: RoleDeveloper, Description: "Manages technical resources; views logs and the rest.", DAC: "team-data",
		Grants: func(p PermissionPair) bool {
			if slices.Contains(adminOnly, p.Resource) {
				return false
			}
			switch p.Operation {
			case OpView:
				return true
			case OpCreate, OpUpdate, OpDelete, OpCreateStandalone:
				return slices.Contains(developerWrites, p.Resource)
			}
			return false
		},
	},
	{
		Name: RoleViewer, Description: "Read-only access.", DAC: "own-data",
		Grants: func(p PermissionPair) bool {
			return p.Operation == OpView && !slices.Contains(adminOnly, p.Resource)
		},
	},
}
