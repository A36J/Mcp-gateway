// Package accounts applies identity decisions to the gateway's tables: it
// signs people in (creating, updating or refusing them), keeps server-side
// sessions, issues admin API keys and maintains the break-glass local admin.
package accounts

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/identity"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/framework/encrypt"
	"gorm.io/gorm"
)

// RefusedError is returned when a sign-in is refused. Reason is one of the
// identity.Reason* values.
type RefusedError struct {
	Reason string
	// Notify is true when this refusal should raise a "sign-in refused"
	// notice (at most once an hour per user and reason).
	Notify bool
}

func (e *RefusedError) Error() string { return "sign-in refused: " + e.Reason }

// ErrInvalidCredentials is returned for a wrong password, unknown or revoked
// key, or expired session. It deliberately says no more than that.
var ErrInvalidCredentials = errors.New("invalid credentials")

// GrantSink applies the team, business unit and access profile grants of a
// sign-in decision. Phase P2a/P2b provide real implementations; until then
// grants are computed but not stored.
type GrantSink interface {
	ApplyGrants(ctx context.Context, tx *gorm.DB, userID string, d identity.Decision) error
}

type noGrants struct{}

func (noGrants) ApplyGrants(context.Context, *gorm.DB, string, identity.Decision) error { return nil }

// GrantCommitter is optionally implemented by a GrantSink that has work to
// do once the sign-in has committed (telling caches about the change).
type GrantCommitter interface {
	Committed(ctx context.Context, userID string)
}

// Service is the accounts service over the config store's database.
type Service struct {
	DB     *gorm.DB
	Grants GrantSink
	Now    func() time.Time
	// OnChange is told, after commit, what a sign-in changed about the
	// account (creation, role), for the audit log. Optional.
	OnChange func(ctx context.Context, c AccountChange)
}

// AccountChange is what one sign-in changed about an account.
type AccountChange struct {
	UserID, Email, ProviderID string
	Created                   bool
	RoleBefore, RoleAfter     uint // 0 = none
}

// New returns a service.
func New(db *gorm.DB) *Service {
	return &Service{DB: db, Grants: noGrants{}, Now: func() time.Time { return time.Now().UTC() }}
}

// Identity is what a verified sign-in, refresh or bearer token says.
type Identity struct {
	ProviderID string
	Subject    string
	Claims     map[string]any
}

// SignIn applies the provider's mapping rules to a verified identity. It
// returns the signed-in user, or a *RefusedError. A refused newcomer is never
// created; a refused existing user is never deleted.
func (s *Service) SignIn(ctx context.Context, in Identity) (*store.User, error) {
	var out *store.User
	var refused *RefusedError
	grantsApplied := "" // the user whose grants were applied
	var change *AccountChange
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var provider store.IdentityProvider
		if err := tx.First(&provider, "id = ?", in.ProviderID).Error; err != nil {
			return fmt.Errorf("identity provider %s: %w", in.ProviderID, err)
		}
		rules, err := loadRules(tx, provider.ID)
		if err != nil {
			return err
		}
		roles, err := loadRoles(tx)
		if err != nil {
			return err
		}

		user, err := s.findUser(tx, provider, in)
		if err != nil {
			return err
		}
		var remembered identity.Attributes
		var currentRole uint
		if user != nil {
			if user.Status != "active" {
				refused = s.refuseNotice(tx, user.ID, "user_disabled")
				return nil
			}
			remembered, err = loadMemory(tx, user.ID, provider.ID)
			if err != nil {
				return err
			}
			if user.RoleID != nil {
				currentRole = *user.RoleID
			}
		}

		paths := identity.RulePaths(rules, provider.RoleClaim)
		d := identity.Decide(identity.Input{
			Rules:         rules,
			Resolution:    identity.RoleResolution(provider.RoleResolution),
			Roles:         roles,
			RoleClaim:     provider.RoleClaim,
			Remembered:    remembered,
			Token:         identity.Extract(in.Claims, paths),
			CurrentRoleID: currentRole,
		})

		// Nothing changes: the token isn't applied, or a refused newcomer
		// (who is never created). Only the notice is recorded.
		if !d.ApplyToken || (d.Outcome == identity.Refused && user == nil) {
			refused = s.refuseNotice(tx, refusalKey(user, in), d.Reason)
			return nil
		}

		now := s.Now()
		if user == nil {
			email := strings.ToLower(claimString(in.Claims, provider.EmailClaim))
			if email == "" {
				refused = s.refuseNotice(tx, refusalKey(nil, in), "no_email")
				return nil
			}
			// The email belongs to another account that couldn't be linked
			// (unverified email, local admin, or already linked here).
			var taken int64
			tx.Model(&store.User{}).Where("email = ?", email).Count(&taken)
			if taken > 0 {
				refused = s.refuseNotice(tx, refusalKey(nil, in), "email_conflict")
				return nil
			}
			user = &store.User{ID: uuid.NewString(), Email: email, Status: "active", RoleSource: "idp"}
			if err := tx.Create(user).Error; err != nil {
				return err
			}
			change = &AccountChange{Created: true}
		}
		if err := s.linkIdentity(tx, user.ID, provider.ID, in.Subject); err != nil {
			return err
		}
		if name := claimString(in.Claims, provider.NameClaim); name != "" {
			user.Name = name
		}
		switch d.RoleChange {
		case identity.RoleSet:
			role := d.RoleID
			user.RoleID, user.RoleSource = &role, "idp"
		case identity.RoleRemoved:
			user.RoleID = nil
			// Losing the role ends every session at once, not at expiry.
			if err := tx.Where("user_id = ?", user.ID).Delete(&store.Session{}).Error; err != nil {
				return err
			}
		}
		if d.Outcome == identity.Allowed {
			user.LastLoginAt = &now
		}
		var after uint
		if user.RoleID != nil {
			after = *user.RoleID
		}
		if after != currentRole || change != nil {
			if change == nil {
				change = &AccountChange{}
			}
			change.UserID, change.Email, change.ProviderID = user.ID, user.Email, provider.ID
			change.RoleBefore, change.RoleAfter = currentRole, after
		}
		if err := tx.Save(user).Error; err != nil {
			return err
		}
		if err := saveMemory(tx, user.ID, provider.ID, d.Memory, "signin", now); err != nil {
			return err
		}
		if err := s.Grants.ApplyGrants(ctx, tx, user.ID, d); err != nil {
			return err
		}
		grantsApplied = user.ID
		if d.Outcome == identity.Refused {
			// The IdP removed this user's role. The changes above are kept
			// (committed); the sign-in itself is refused.
			refused = s.refuseNotice(tx, user.ID, d.Reason)
			return nil
		}
		out = user
		return nil
	})
	// Also after a rollback, so the sink drops what it noted for this
	// sign-in (reloading a team that was rolled back is harmless).
	if c, ok := s.Grants.(GrantCommitter); ok && grantsApplied != "" {
		c.Committed(ctx, grantsApplied)
	}
	if err != nil {
		return nil, err
	}
	if change != nil && s.OnChange != nil {
		s.OnChange(ctx, *change)
	}
	if refused != nil {
		return nil, refused
	}
	return out, nil
}

func refusalKey(user *store.User, in Identity) string {
	if user != nil {
		return user.ID
	}
	return in.ProviderID + ":" + in.Subject
}

// refuseNotice records a refusal, rate-limiting notices to one an hour. It
// runs in a savepoint: a failed write (say, two first refusals racing) must
// not abort the surrounding sign-in transaction on Postgres.
func (s *Service) refuseNotice(tx *gorm.DB, key, reason string) *RefusedError {
	now := s.Now()
	id := key + "|" + reason
	notify := false
	_ = tx.Transaction(func(sp *gorm.DB) error {
		var row store.SigninRefusal
		err := sp.First(&row, "key = ?", id).Error
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			row = store.SigninRefusal{Key: id, Reason: reason, LastNotifiedAt: now, Count: 1}
			if err := sp.Create(&row).Error; err != nil {
				return err
			}
			notify = true
		case err != nil:
			return err
		default:
			row.Count++
			n := now.Sub(row.LastNotifiedAt) >= time.Hour
			if n {
				row.LastNotifiedAt = now
			}
			if err := sp.Save(&row).Error; err != nil {
				return err
			}
			notify = n
		}
		return nil
	})
	return &RefusedError{Reason: reason, Notify: notify}
}

// findUser finds the user for a subject at a provider. An account is linked
// by email only when the provider says the email is verified, so an IdP that
// lets people choose their email can't be used to take over an account.
// email_verified only speaks for the standard "email" claim, so a provider
// configured to read the email from another claim never links by email.
func (s *Service) findUser(tx *gorm.DB, provider store.IdentityProvider, in Identity) (*store.User, error) {
	var ident store.UserIdentity
	err := tx.Where("provider_id = ? AND subject = ?", provider.ID, in.Subject).First(&ident).Error
	if err == nil {
		var u store.User
		if err := tx.First(&u, "id = ?", ident.UserID).Error; err != nil {
			return nil, err
		}
		return &u, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	email := strings.ToLower(claimString(in.Claims, provider.EmailClaim))
	verified, _ := in.Claims["email_verified"].(bool)
	if email == "" || !verified || provider.EmailClaim != "email" {
		return nil, nil
	}
	var u store.User
	err = tx.Where("email = ? AND is_local_admin = ?", email, false).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Only link when this user has no identity at this provider yet.
	var n int64
	tx.Model(&store.UserIdentity{}).Where("user_id = ? AND provider_id = ?", u.ID, provider.ID).Count(&n)
	if n > 0 {
		return nil, nil
	}
	return &u, nil
}

func (s *Service) linkIdentity(tx *gorm.DB, userID, providerID, subject string) error {
	var n int64
	tx.Model(&store.UserIdentity{}).Where("provider_id = ? AND subject = ?", providerID, subject).Count(&n)
	if n > 0 {
		return nil
	}
	return tx.Create(&store.UserIdentity{ID: uuid.NewString(), UserID: userID, ProviderID: providerID, Subject: subject, CreatedAt: s.Now()}).Error
}

func loadRules(tx *gorm.DB, providerID string) ([]identity.MappingRule, error) {
	var rows []store.MappingRule
	if err := tx.Where("provider_id = ?", providerID).Order("position").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]identity.MappingRule, 0, len(rows))
	for _, r := range rows {
		out = append(out, identity.MappingRule{
			ID: r.ID, Kind: identity.RuleKind(r.Kind), Position: r.Position,
			Attribute: r.Attribute, Operator: identity.Operator(r.Operator), Value: r.Value, Target: r.Target,
		})
	}
	return out, nil
}

func loadRoles(tx *gorm.DB) (identity.Roles, error) {
	type row struct {
		ID    uint
		Name  string
		Count int
	}
	var rows []row
	err := tx.Table("gw_roles r").
		Select("r.id AS id, r.name AS name, COUNT(rp.permission_id) AS count").
		Joins("LEFT JOIN gw_role_permissions rp ON rp.role_id = r.id").
		Group("r.id, r.name").Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	list := make([]identity.Role, 0, len(rows))
	for _, r := range rows {
		list = append(list, identity.Role{ID: r.ID, Name: r.Name, PermissionCount: r.Count})
	}
	return identity.NewRoles(list...), nil
}

func loadMemory(tx *gorm.DB, userID, providerID string) (identity.Attributes, error) {
	var row store.UserAttributes
	err := tx.Where("user_id = ? AND provider_id = ?", userID, providerID).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return identity.Attributes{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := identity.Attributes{}
	if err := json.Unmarshal([]byte(row.Attributes), &out); err != nil {
		return nil, fmt.Errorf("attribute memory for %s: %w", userID, err)
	}
	return out, nil
}

func saveMemory(tx *gorm.DB, userID, providerID string, attrs identity.Attributes, from string, now time.Time) error {
	b, err := json.Marshal(attrs)
	if err != nil {
		return err
	}
	return tx.Save(&store.UserAttributes{UserID: userID, ProviderID: providerID, Attributes: string(b), UpdatedFrom: from, UpdatedAt: now}).Error
}

func claimString(claims map[string]any, path string) string {
	if path == "" {
		return ""
	}
	v, ok := identity.Lookup(claims, path)
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// randomToken returns a URL-safe token with 256 bits of entropy.
func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashToken is how session tokens and API keys are stored and looked up.
func hashToken(raw string) string { return encrypt.HashSHA256(raw) }
