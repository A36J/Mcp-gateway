// Package store holds the gateway's own tables (all prefixed gw_) and their
// migrations. Upstream tables are never altered; see
// notes/research/06-data-model.md for the design these models follow.
package store

import (
	"time"
)

// IdentityProvider is one configured OIDC provider (06 §1). At most one is
// enabled in v1.
type IdentityProvider struct {
	ID      string `gorm:"primaryKey;type:varchar(64)"`
	Name    string `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_idp_name"`
	Type    string `gorm:"type:varchar(32);not null"` // generic | keycloak
	Enabled bool   `gorm:"not null;default:false"`

	IssuerURL string `gorm:"type:text"` // generic; derived for keycloak
	ServerURL string `gorm:"type:text"` // keycloak
	Realm     string `gorm:"type:varchar(255)"`

	ClientID        string `gorm:"type:varchar(512);not null"`
	ClientSecretEnc string `gorm:"type:text"` // sealed with SealSecret; never returned by the API
	Audience        string `gorm:"type:varchar(512)"`
	Scopes          string `gorm:"type:text"` // space-separated; default "openid profile email offline_access"

	TokenSource    string `gorm:"type:varchar(32);not null;default:'id_token'"` // id_token | access_token
	UserIDClaim    string `gorm:"type:varchar(255);not null;default:'sub'"`
	EmailClaim     string `gorm:"type:varchar(255);not null;default:'email'"`
	NameClaim      string `gorm:"type:varchar(255);not null;default:'name'"`
	RoleClaim      string `gorm:"type:varchar(255)"` // used when there are no role rules
	RoleResolution string `gorm:"type:varchar(64);not null;default:'highest_permission_count'"`

	MinSessionDurationSeconds int    `gorm:"not null;default:1800"`
	TrustedNetworks           string `gorm:"type:text"` // JSON list of {cidr, description}

	CreatedBy *string `gorm:"type:varchar(64)"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (IdentityProvider) TableName() string { return "gw_identity_providers" }

// MappingRule is one IdP attribute mapping rule (06 §1).
type MappingRule struct {
	ID         string `gorm:"primaryKey;type:varchar(64)"`
	ProviderID string `gorm:"type:varchar(64);not null;index:idx_gw_rules_provider"`
	Kind       string `gorm:"type:varchar(32);not null"` // role | team | business_unit | access_profile
	Position   int    `gorm:"not null;default:0"`
	Attribute  string `gorm:"type:varchar(512);not null"`
	Operator   string `gorm:"type:varchar(16);not null;default:'equals'"` // equals | contains | any
	Value      string `gorm:"type:text"`
	Target     string `gorm:"type:varchar(255);not null"` // role, team, BU or profile name
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

func (MappingRule) TableName() string { return "gw_idp_mapping_rules" }

// User is a person (or service account) known to the gateway.
type User struct {
	ID               string `gorm:"primaryKey;type:varchar(64)"`
	Email            string `gorm:"type:varchar(320);not null;uniqueIndex:idx_gw_users_email"` // stored lower-cased
	Name             string `gorm:"type:varchar(255)"`
	RoleID           *uint  `gorm:"index:idx_gw_users_role"`
	RoleSource       string `gorm:"type:varchar(16);not null;default:'manual'"` // idp | manual
	Status           string `gorm:"type:varchar(16);not null;default:'active'"` // active | disabled
	IsServiceAccount bool   `gorm:"not null;default:false"`
	IsLocalAdmin     bool   `gorm:"not null;default:false"`
	// PasswordHash is set only for the break-glass local admin
	// (framework/encrypt.Hash: bcrypt, or PBKDF2 in FIPS mode).
	PasswordHash          string `gorm:"type:text"`
	DisableContentLogging *bool
	LastLoginAt           *time.Time
	CreatedBy             *string `gorm:"type:varchar(64)"`
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

func (User) TableName() string { return "gw_users" }

// UserIdentity links a user to a subject at a provider.
type UserIdentity struct {
	ID         string `gorm:"primaryKey;type:varchar(64)"`
	UserID     string `gorm:"type:varchar(64);not null;index:idx_gw_identities_user"`
	ProviderID string `gorm:"type:varchar(64);not null;uniqueIndex:idx_gw_identities_subject"`
	Subject    string `gorm:"type:varchar(512);not null;uniqueIndex:idx_gw_identities_subject"`
	CreatedAt  time.Time
}

func (UserIdentity) TableName() string { return "gw_user_identities" }

// UserAttributes is the attribute memory: the last value the provider sent
// for every claim path the rules read.
type UserAttributes struct {
	UserID      string `gorm:"primaryKey;type:varchar(64)"`
	ProviderID  string `gorm:"primaryKey;type:varchar(64)"`
	Attributes  string `gorm:"type:text;not null"`        // JSON object
	UpdatedFrom string `gorm:"type:varchar(16);not null"` // signin | refresh | reconcile
	UpdatedAt   time.Time
}

func (UserAttributes) TableName() string { return "gw_user_attributes" }

// Session is a dashboard session. Only the hash of the cookie value is stored.
type Session struct {
	ID               string  `gorm:"primaryKey;type:varchar(64)"` // SHA-256 of the session token
	UserID           string  `gorm:"type:varchar(64);not null;index:idx_gw_sessions_user"`
	ProviderID       *string `gorm:"type:varchar(64)"`
	RefreshTokenEnc  string  `gorm:"type:text"`
	IDTokenExpiresAt *time.Time
	ExpiresAt        time.Time `gorm:"not null;index:idx_gw_sessions_expires"`
	LastSeenAt       time.Time `gorm:"not null"`
	ViewAsUserID     *string   `gorm:"type:varchar(64)"`
	UserAgent        string    `gorm:"type:text"`
	IP               string    `gorm:"type:varchar(64)"`
	CreatedAt        time.Time
}

func (Session) TableName() string { return "gw_sessions" }

// APIKey is an admin API key (prefix "bfst-", kept for client compatibility).
type APIKey struct {
	ID          string `gorm:"primaryKey;type:varchar(64)"`
	Name        string `gorm:"type:varchar(255);not null"`
	KeyHash     string `gorm:"type:varchar(128);not null;uniqueIndex:idx_gw_api_keys_hash"`
	KeyPrefix   string `gorm:"type:varchar(32);not null"` // first characters, for display
	OwnerUserID string `gorm:"type:varchar(64);not null;index:idx_gw_api_keys_owner"`
	Scopes      string `gorm:"type:text"` // JSON; optional narrowing below the owner's role
	ExpiresAt   *time.Time
	LastUsedAt  *time.Time
	RevokedAt   *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func (APIKey) TableName() string { return "gw_api_keys" }

// SigninRefusal rate-limits "sign-in refused" notices to one per user (or
// subject), per reason, per hour.
type SigninRefusal struct {
	Key            string    `gorm:"primaryKey;type:varchar(600)"` // userID-or-subject + "|" + reason
	Reason         string    `gorm:"type:varchar(64);not null"`
	LastNotifiedAt time.Time `gorm:"not null"`
	Count          int       `gorm:"not null;default:0"`
}

func (SigninRefusal) TableName() string { return "gw_signin_refusals" }

// Permission is one (resource, operation) pair. Seeded from code; read-only.
type Permission struct {
	ID          int    `gorm:"primaryKey"`
	Resource    string `gorm:"type:varchar(64);not null;uniqueIndex:idx_gw_permissions_pair"`
	Operation   string `gorm:"type:varchar(32);not null;uniqueIndex:idx_gw_permissions_pair"`
	Description string `gorm:"type:text"`
}

func (Permission) TableName() string { return "gw_permissions" }

// Role is a named set of permissions with a data access scope.
type Role struct {
	// ID is an integer because upstream type-asserts the request's role id
	// (BifrostContextKeyUserRoleID) as uint.
	ID          uint    `gorm:"primaryKey;autoIncrement"`
	Name        string  `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_roles_name"`
	Description string  `gorm:"type:text"`
	IsSystem    bool    `gorm:"not null;default:false"`
	DAC         string  `gorm:"type:varchar(32);not null;default:'own-data'"`
	CreatedBy   *string `gorm:"type:varchar(64)"`
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func (Role) TableName() string { return "gw_roles" }

// RolePermission grants a permission to a role.
type RolePermission struct {
	RoleID       uint `gorm:"primaryKey;autoIncrement:false"`
	PermissionID int  `gorm:"primaryKey;autoIncrement:false"`
}

func (RolePermission) TableName() string { return "gw_role_permissions" }

// Data access scopes (upstream's exact values).
const (
	DACOwn          = "own-data"
	DACTeam         = "team-data"
	DACBusinessUnit = "business-unit-data"
	DACCustomer     = "customer-data"
	DACAll          = "all-data"
)

// ValidDAC reports whether s is a data access scope.
func ValidDAC(s string) bool {
	switch s {
	case DACOwn, DACTeam, DACBusinessUnit, DACCustomer, DACAll:
		return true
	}
	return false
}

// RoleDACOverride sets a role's data access scope for one resource.
type RoleDACOverride struct {
	RoleID   uint   `gorm:"primaryKey;autoIncrement:false"`
	Resource string `gorm:"primaryKey;type:varchar(64)"`
	DAC      string `gorm:"type:varchar(32);not null"`
}

func (RoleDACOverride) TableName() string { return "gw_role_dac_overrides" }

// Org hierarchy (06-data-model.md §2): teams and customers are upstream's
// governance_teams and governance_customers; business units, the
// many-to-many customer links and the memberships are ours.

// Membership and link sources.
const (
	SourceManual = "manual" // an admin or config.json; claims never clear it
	SourceClaims = "claims" // granted by identity-provider mapping rules
	SourceConfig = "config"
)

// BusinessUnit is a group of users that can own keys and hold a profile.
// Its name is unique and can't change.
type BusinessUnit struct {
	ID                    string    `gorm:"primaryKey;type:varchar(64)" json:"id"`
	Name                  string    `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_business_units_name" json:"name"`
	RateLimitID           *string   `gorm:"type:varchar(255)" json:"rate_limit_id,omitempty"`
	CalendarAligned       bool      `gorm:"not null;default:false" json:"calendar_aligned"`
	DisableContentLogging *bool     `json:"disable_content_logging"`
	Source                string    `gorm:"type:varchar(16);not null;default:'manual'" json:"source"`
	ConfigHash            string    `gorm:"type:varchar(128)" json:"config_hash,omitempty"`
	CreatedBy             *string   `gorm:"type:varchar(64)" json:"created_by_user_id,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

func (BusinessUnit) TableName() string { return "gw_business_units" }

// TeamCustomer links a team to a customer (many-to-many).
type TeamCustomer struct {
	TeamID     string  `gorm:"primaryKey;type:varchar(255)"`
	CustomerID string  `gorm:"primaryKey;type:varchar(255);index"`
	CreatedBy  *string `gorm:"type:varchar(64)"`
	CreatedAt  time.Time
}

func (TeamCustomer) TableName() string { return "gw_team_customers" }

// BusinessUnitCustomer links a business unit to a customer.
type BusinessUnitCustomer struct {
	BusinessUnitID string  `gorm:"primaryKey;type:varchar(64)"`
	CustomerID     string  `gorm:"primaryKey;type:varchar(255);index"`
	CreatedBy      *string `gorm:"type:varchar(64)"`
	CreatedAt      time.Time
}

func (BusinessUnitCustomer) TableName() string { return "gw_business_unit_customers" }

// TeamMember is a user's membership of a team.
type TeamMember struct {
	TeamID        string  `gorm:"primaryKey;type:varchar(255)"`
	UserID        string  `gorm:"primaryKey;type:varchar(64);index"`
	Source        string  `gorm:"type:varchar(16);not null;default:'manual'"`
	MappingRuleID *string `gorm:"type:varchar(64)"`
	CreatedBy     *string `gorm:"type:varchar(64)"`
	CreatedAt     time.Time
}

func (TeamMember) TableName() string { return "gw_team_members" }

// BusinessUnitMember is a user's membership of a business unit.
type BusinessUnitMember struct {
	BusinessUnitID string  `gorm:"primaryKey;type:varchar(64)"`
	UserID         string  `gorm:"primaryKey;type:varchar(64);index"`
	Source         string  `gorm:"type:varchar(16);not null;default:'manual'"`
	MappingRuleID  *string `gorm:"type:varchar(64)"`
	CreatedBy      *string `gorm:"type:varchar(64)"`
	CreatedAt      time.Time
}

func (BusinessUnitMember) TableName() string { return "gw_business_unit_members" }

// VirtualKeyUser makes a user the owner of a virtual key. Team, business
// unit and customer owners use upstream's own columns on the key; a key has
// at most one owner.
type VirtualKeyUser struct {
	VirtualKeyID string `gorm:"primaryKey;type:varchar(255)"`
	UserID       string `gorm:"type:varchar(64);not null;index"`
	// ClientName marks a key the user made for their own app, and is the
	// name they gave it. Such keys expire and are renewed by the app; ""
	// is an ordinary managed key.
	ClientName string `gorm:"type:varchar(255);not null;default:''"`
	// OwnLogin marks an app key that only accompanies the person's own
	// Claude or ChatGPT login, and never opens a provider key the gateway
	// holds.
	OwnLogin  bool `gorm:"not null;default:false"`
	CreatedAt time.Time
}

func (VirtualKeyUser) TableName() string { return "gw_virtual_key_users" }

// AuditEvent is one audit log row (06 §6; columns follow upstream's
// published list). seq, prev_hash and row_hash chain every row to the one
// before it, so a deleted row is detectable, not just an edited one.
type AuditEvent struct {
	ID                       string    `gorm:"primaryKey;type:varchar(64)"`
	Seq                      int64     `gorm:"not null;uniqueIndex:idx_gw_audit_seq"`
	TypeURI                  string    `gorm:"type:varchar(128);not null"`
	EventType                string    `gorm:"type:varchar(16);not null"`
	EventTime                time.Time `gorm:"not null;index:idx_gw_audit_time;index:idx_gw_audit_name_time,priority:2;index:idx_gw_audit_initiator_time,priority:2"`
	EventName                string    `gorm:"type:varchar(128);not null;index:idx_gw_audit_name_time,priority:1"`
	Action                   string    `gorm:"type:varchar(32);not null"`
	Outcome                  string    `gorm:"type:varchar(16);not null"`
	Severity                 string    `gorm:"type:varchar(8);not null"`
	InitiatorID              string    `gorm:"type:varchar(128);index:idx_gw_audit_initiator_time,priority:1"`
	InitiatorType            string    `gorm:"type:varchar(64)"`
	InitiatorName            string    `gorm:"type:varchar(255)"`
	InitiatorHost            string    `gorm:"type:varchar(64)"`
	TargetID                 string    `gorm:"type:varchar(255);index:idx_gw_audit_target,priority:2"`
	TargetType               string    `gorm:"type:varchar(64);index:idx_gw_audit_target,priority:1"`
	TargetName               string    `gorm:"type:varchar(255)"`
	ObserverID               string    `gorm:"type:varchar(64)"`
	ObserverName             string    `gorm:"type:varchar(128)"`
	ReasonCode               string    `gorm:"type:varchar(64)"`
	ReasonType               string    `gorm:"type:varchar(64)"`
	ReasonMessage            string    `gorm:"type:text"`
	Attachments              string    `gorm:"type:text"` // JSON
	Changes                  string    `gorm:"type:text"` // JSON change set
	Tags                     string    `gorm:"type:text"` // JSON array
	RequestMethod            string    `gorm:"type:varchar(16)"`
	RequestPath              string    `gorm:"type:varchar(1024)"`
	RequestIP                string    `gorm:"type:varchar(64)"`
	UserAgent                string    `gorm:"type:varchar(512)"`
	RequestID                string    `gorm:"type:varchar(128)"`
	SessionID                string    `gorm:"type:varchar(128)"`
	AuthMethod               string    `gorm:"type:varchar(32)"`
	OnBehalfOfID             string    `gorm:"type:varchar(128)"`
	Duration                 int64
	InitiatorTeamIDs         string `gorm:"type:text"` // JSON, for DAC
	InitiatorBusinessUnitIDs string `gorm:"type:text"` // JSON, for DAC
	Signature                string `gorm:"type:varchar(160);not null"`
	PrevHash                 string `gorm:"type:varchar(64);not null"`
	RowHash                  string `gorm:"type:varchar(64);not null"`
	CreatedAt                time.Time
}

func (AuditEvent) TableName() string { return "gw_audit_events" }

// AuditSigningKey records a signing key: a generated key (encrypted), or a
// configured key's fingerprint only, so rotation history is kept.
type AuditSigningKey struct {
	KeyID       string `gorm:"primaryKey;type:varchar(32)"`
	KeyEnc      string `gorm:"type:text"`                 // generated keys only
	Source      string `gorm:"type:varchar(16);not null"` // config | generated
	Fingerprint string `gorm:"type:varchar(64);not null"`
	Active      bool   `gorm:"not null;default:false"`
	RetiredAt   *time.Time
	CreatedAt   time.Time
}

func (AuditSigningKey) TableName() string { return "gw_audit_signing_keys" }

// AuditState is the audit log's single bookkeeping row.
type AuditState struct {
	ID                         int    `gorm:"primaryKey"`
	LastBootSettings           string `gorm:"type:text"`
	LoggingDisabledRecorded    bool   `gorm:"not null;default:false"`
	ChainHeadSeq               int64  `gorm:"not null;default:0"`
	ChainHeadHash              string `gorm:"type:varchar(64);not null;default:''"`
	LastRetentionCheckpointSeq int64  `gorm:"not null;default:0"`
	HeadMAC                    string `gorm:"type:varchar(160);not null;default:''"` // signs ChainHeadSeq|ChainHeadHash
}

func (AuditState) TableName() string { return "gw_audit_state" }
