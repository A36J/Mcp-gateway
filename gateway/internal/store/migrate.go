package store

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/maximhq/bifrost/framework/encrypt"
	"github.com/maximhq/bifrost/framework/migrator"
	"gorm.io/gorm"
)

// migrationOptions keeps the gateway's migration history in its own table,
// so it can never collide with upstream's.
var migrationOptions = &migrator.Options{
	TableName:          "gw_migrations",
	IDColumnName:       "id",
	IDColumnSize:       255,
	SequenceColumnName: "sequence",
	UseTransaction:     true,
}

// migrations is append-only: never edit or reorder a migration that has
// shipped; add a new one.
func migrations() []*migrator.Migration {
	return []*migrator.Migration{
		{
			ID: "gw_0001_identity_and_rbac_tables",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(
					&IdentityProvider{}, &MappingRule{}, &User{}, &UserIdentity{}, &UserAttributes{},
					&Session{}, &APIKey{}, &SigninRefusal{}, &Permission{}, &Role{}, &RolePermission{},
				)
			},
		},
		{ID: "gw_0002_seed_permissions_and_system_roles", Migrate: seedRBAC},
		{
			ID: "gw_0003_users_password_hash",
			Migrate: func(tx *gorm.DB) error {
				return migrator.AddColumnIfNotExists(tx, nil, &User{}, "PasswordHash")
			},
		},
		{
			ID: "gw_0004_role_dac_overrides",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&RoleDACOverride{})
			},
		},
		{
			ID: "gw_0005_org_hierarchy",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&BusinessUnit{}, &TeamCustomer{}, &BusinessUnitCustomer{},
					&TeamMember{}, &BusinessUnitMember{}, &VirtualKeyUser{})
			},
		},
		{
			ID: "gw_0006_audit",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&AuditEvent{}, &AuditSigningKey{}, &AuditState{})
			},
		},
		{
			ID: "gw_0007_access_profiles",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&AccessProfile{}, &AccessProfileVersion{}, &ProfileRoleAttachment{},
					&ProfileAssignment{}, &GroupAccessProfile{}, &ProfileInstance{}, &InstanceLimit{}, &VirtualKeyRotation{})
			},
		},
		{
			ID: "gw_0008_audit_head_mac",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&AuditState{})
			},
		},
		{
			ID: "gw_0009_guardrails",
			Migrate: func(tx *gorm.DB) error {
				return tx.AutoMigrate(&GuardrailRule{}, &GuardrailProfile{}, &GuardrailRuleProfile{})
			},
		},
		{
			// created_by holds an email; varchar(64) was too narrow.
			ID: "gw_0010_profile_created_by",
			Migrate: func(tx *gorm.DB) error {
				// SQLite ignores varchar lengths, and its AlterColumn
				// rebuilds the table, dropping indexes: Postgres only.
				if tx.Dialector.Name() != "postgres" {
					return nil
				}
				return tx.Exec(`ALTER TABLE gw_access_profiles ALTER COLUMN created_by TYPE varchar(320)`).Error
			},
		},
		{
			ID: "gw_0011_client_keys",
			Migrate: func(tx *gorm.DB) error {
				return migrator.AddColumnIfNotExists(tx, nil, &VirtualKeyUser{}, "ClientName")
			},
		},
		{
			ID:      "gw_0012_client_rules",
			Migrate: func(tx *gorm.DB) error { return tx.AutoMigrate(&ClientRules{}) },
		},
		{
			ID: "gw_0013_own_login_keys",
			Migrate: func(tx *gorm.DB) error {
				return migrator.AddColumnIfNotExists(tx, nil, &VirtualKeyUser{}, "OwnLogin")
			},
		},
	}
}

// Migrate creates or upgrades the gateway's tables in db (the config store's
// database).
func Migrate(db *gorm.DB) error {
	return migrator.New(db, migrationOptions, migrations()).Migrate()
}

// SyncPermissions adds catalogue entries that are missing (new resources in a
// newer release). It never removes or renumbers existing permissions.
func SyncPermissions(db *gorm.DB) error {
	var existing []Permission
	if err := db.Find(&existing).Error; err != nil {
		return err
	}
	have := map[PermissionPair]bool{}
	maxID := 0
	for _, p := range existing {
		have[PermissionPair{p.Resource, p.Operation}] = true
		maxID = max(maxID, p.ID)
	}
	for _, pair := range Catalogue() {
		if have[pair] {
			continue
		}
		maxID++
		p := Permission{ID: maxID, Resource: pair.Resource, Operation: pair.Operation}
		if err := db.Create(&p).Error; err != nil {
			return err
		}
	}
	return nil
}

func seedRBAC(tx *gorm.DB) error {
	if err := SyncPermissions(tx); err != nil {
		return fmt.Errorf("seed permissions: %w", err)
	}
	var perms []Permission
	if err := tx.Find(&perms).Error; err != nil {
		return err
	}
	for _, sr := range SystemRoles {
		var role Role
		err := tx.Where("name = ?", sr.Name).First(&role).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			role = Role{Name: sr.Name, Description: sr.Description, IsSystem: true, DAC: sr.DAC}
			if err := tx.Create(&role).Error; err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		for _, p := range perms {
			if !sr.Grants(PermissionPair{p.Resource, p.Operation}) {
				continue
			}
			rp := RolePermission{RoleID: role.ID, PermissionID: p.ID}
			if err := tx.Where(&rp).FirstOrCreate(&rp).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

// Secret sealing. Upstream's encrypt.Encrypt passes plaintext through when
// no encryption key is configured, and Decrypt then fails. Every sealed
// value is tagged so opening never guesses.
const (
	sealedPrefix = "enc:v1:"
	plainPrefix  = "plain:"
)

// SealSecret prepares a secret for storage: encrypted when an encryption key
// is configured, otherwise stored as tagged plaintext.
func SealSecret(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if encrypt.IsEnabled() {
		c, err := encrypt.Encrypt(s)
		if err != nil {
			return "", err
		}
		return sealedPrefix + c, nil
	}
	return plainPrefix + s, nil
}

// OpenSecret reverses SealSecret.
func OpenSecret(s string) (string, error) {
	switch {
	case s == "":
		return "", nil
	case strings.HasPrefix(s, sealedPrefix):
		return encrypt.Decrypt(strings.TrimPrefix(s, sealedPrefix))
	case strings.HasPrefix(s, plainPrefix):
		return strings.TrimPrefix(s, plainPrefix), nil
	}
	return "", errors.New("stored secret has an unknown format")
}

// Now is the store's clock, replaceable in tests.
var Now = func() time.Time { return time.Now().UTC() }
