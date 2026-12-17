package store

import "time"

// Access profiles (decision 2, 06 §4 as refined by research note 10 §8).
// A profile's definition (provider configs, budgets, rate limit, MCP, relay
// and agent grants) is one JSON document, the API's own shape; each holder
// gets an instance carrying its own copy, so an edit reaches holders only
// when it is propagated. Budgets and rate limits are materialised as
// upstream governance rows, which upstream counts, resets and enforces.

// Holder kinds of a profile instance.
const (
	HolderUser         = "user"
	HolderTeam         = "team"
	HolderBusinessUnit = "business_unit"
	HolderCustomer     = "customer"
)

// Profile assignment sources, highest precedence first: AssignIdP,
// AssignRole, then SourceManual ("manual").
const (
	AssignIdP  = "idp"
	AssignRole = "role"
)

// AccessProfile is the template users and groups hold copies of.
type AccessProfile struct {
	ID                    uint    `gorm:"primaryKey;autoIncrement"`
	Name                  string  `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_ap_name"`
	Description           *string `gorm:"type:text"`
	IsActive              bool    `gorm:"not null;default:true"`
	Version               int     `gorm:"not null;default:1"`
	Tags                  string  `gorm:"type:text"` // JSON array
	CalendarAligned       bool    `gorm:"not null;default:false"`
	AllowAllProviders     bool    `gorm:"not null;default:false"`
	DisableContentLogging *bool
	AutoRotationInterval  int64 `gorm:"not null;default:0"` // nanoseconds; 0 = off
	NextRotationAt        *time.Time
	LastRotationAt        *time.Time
	Spec                  string `gorm:"type:text;not null"` // JSON: the definition (profiles.Spec)
	CreatedBy             string `gorm:"type:varchar(320)"`  // an email (up to 320 characters) or a user ID
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

func (AccessProfile) TableName() string { return "gw_access_profiles" }

// AccessProfileVersion is a snapshot of a profile written on every change.
type AccessProfileVersion struct {
	ID          uint    `gorm:"primaryKey;autoIncrement"`
	ProfileID   uint    `gorm:"not null;uniqueIndex:idx_gw_apv,priority:1"`
	Version     int     `gorm:"not null;uniqueIndex:idx_gw_apv,priority:2"`
	Name        string  `gorm:"type:varchar(255);not null"`
	Description *string `gorm:"type:text"`
	Snapshot    string  `gorm:"type:text;not null"`
	ChangedBy   string  `gorm:"type:varchar(255)"`
	CreatedAt   time.Time
}

func (AccessProfileVersion) TableName() string { return "gw_access_profile_versions" }

// ProfileRoleAttachment links a profile to a role; a default attachment is
// assigned to everyone who gets the role. At most one default per role.
type ProfileRoleAttachment struct {
	ID        uint `gorm:"primaryKey;autoIncrement"`
	ProfileID uint `gorm:"not null;uniqueIndex:idx_gw_prra,priority:1"`
	RoleID    uint `gorm:"not null;uniqueIndex:idx_gw_prra,priority:2;index"`
	IsDefault bool `gorm:"not null;default:false"`
	CreatedAt time.Time
}

func (ProfileRoleAttachment) TableName() string { return "gw_profile_role_attachments" }

// ProfileAssignment is one reason a user holds a profile. A user may hold
// the same profile from several sources at once; the instance exists while
// any assignment does.
type ProfileAssignment struct {
	ID        uint   `gorm:"primaryKey;autoIncrement"`
	UserID    string `gorm:"type:varchar(64);not null;uniqueIndex:idx_gw_pa,priority:1"`
	ProfileID uint   `gorm:"not null;uniqueIndex:idx_gw_pa,priority:2;index"`
	Source    string `gorm:"type:varchar(16);not null;uniqueIndex:idx_gw_pa,priority:3"`
	SourceRef string `gorm:"type:varchar(255)"` // role ID or mapping rule
	ExpiresAt *time.Time
	CreatedAt time.Time
}

func (ProfileAssignment) TableName() string { return "gw_profile_assignments" }

// GroupAccessProfile attaches a profile to a team, business unit or
// customer: one shared instance for the whole group.
type GroupAccessProfile struct {
	GroupKind string `gorm:"primaryKey;type:varchar(16)"`
	GroupID   string `gorm:"primaryKey;type:varchar(255)"`
	ProfileID uint   `gorm:"not null;index"`
	CreatedAt time.Time
}

func (GroupAccessProfile) TableName() string { return "gw_group_access_profiles" }

// ProfileInstance is a holder's copy of a profile. Its ID is the API's
// user-copy ID and the scope_id of its materialised model configs.
type ProfileInstance struct {
	ID             uint   `gorm:"primaryKey;autoIncrement"`
	ProfileID      uint   `gorm:"not null;uniqueIndex:idx_gw_pi,priority:1"`
	HolderKind     string `gorm:"type:varchar(16);not null;uniqueIndex:idx_gw_pi,priority:2;index:idx_gw_pi_holder,priority:1"`
	HolderID       string `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_pi,priority:3;index:idx_gw_pi_holder,priority:2"`
	ProfileVersion int    `gorm:"not null;default:1"`
	IsActive       bool   `gorm:"not null;default:true"`
	ExpiresAt      *time.Time
	Spec           string `gorm:"type:text;not null"` // the holder's copy of the definition
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

func (ProfileInstance) TableName() string { return "gw_profile_instances" }

// InstanceLimit maps one budget/rate-limit line of an instance to the
// upstream rows that enforce it. Line is "total", "provider:<name>" or
// "model:<provider>/<model>"; Budgets maps the line's budget template IDs
// to upstream budget IDs (JSON), so a propagation updates the same rows
// and keeps their usage.
type InstanceLimit struct {
	ID            uint    `gorm:"primaryKey;autoIncrement"`
	InstanceID    uint    `gorm:"not null;uniqueIndex:idx_gw_il,priority:1"`
	Line          string  `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_il,priority:2"`
	ModelConfigID string  `gorm:"type:varchar(255);not null;index"`
	Budgets       string  `gorm:"type:text"`
	RateLimitID   *string `gorm:"type:varchar(255)"`
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (InstanceLimit) TableName() string { return "gw_instance_limits" }

// VirtualKeyRotation records one scheduled rotation, so a rotation runs
// once however many times the worker wakes.
type VirtualKeyRotation struct {
	ID           uint      `gorm:"primaryKey;autoIncrement"`
	VirtualKeyID string    `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_vkr,priority:1"`
	ProfileID    uint      `gorm:"not null;uniqueIndex:idx_gw_vkr,priority:2"`
	ScheduledFor time.Time `gorm:"not null;uniqueIndex:idx_gw_vkr,priority:3"`
	RotatedAt    *time.Time
	Status       string `gorm:"type:varchar(16);not null"` // pending | done | failed
	Error        string `gorm:"type:text"`
	CreatedAt    time.Time
}

func (VirtualKeyRotation) TableName() string { return "gw_virtual_key_rotations" }
