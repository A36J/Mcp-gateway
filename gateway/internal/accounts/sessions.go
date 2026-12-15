package accounts

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/framework/encrypt"
	"gorm.io/gorm"
)

// NewSession is what CreateSession needs.
type NewSession struct {
	UserID       string
	ProviderID   string // "" for the local admin
	RefreshToken string // stored sealed; "" when the provider issued none
	// IdentityExpiry is when the IdP's token expires. The session lasts the
	// longer of this and MinDuration.
	IdentityExpiry time.Time
	MinDuration    time.Duration
	UserAgent, IP  string
	ViewAsUserID   string // set for a read-only view-as session
}

// CreateSession starts a session and returns the raw token for the cookie.
// Only its hash is stored.
func (s *Service) CreateSession(ctx context.Context, in NewSession) (string, *store.Session, error) {
	raw := randomToken()
	now := s.Now()
	expires := now.Add(in.MinDuration)
	if in.IdentityExpiry.After(expires) {
		expires = in.IdentityExpiry
	}
	sealed, err := store.SealSecret(in.RefreshToken)
	if err != nil {
		return "", nil, err
	}
	sess := &store.Session{
		ID: hashToken(raw), UserID: in.UserID, RefreshTokenEnc: sealed,
		ExpiresAt: expires, LastSeenAt: now, UserAgent: in.UserAgent, IP: in.IP, CreatedAt: now,
	}
	if in.ProviderID != "" {
		p := in.ProviderID
		sess.ProviderID = &p
	}
	if !in.IdentityExpiry.IsZero() {
		e := in.IdentityExpiry
		sess.IDTokenExpiresAt = &e
	}
	if in.ViewAsUserID != "" {
		v := in.ViewAsUserID
		sess.ViewAsUserID = &v
	}
	if err := s.DB.WithContext(ctx).Create(sess).Error; err != nil {
		return "", nil, err
	}
	return raw, sess, nil
}

// SessionState says what ValidateSession found.
type SessionState int

const (
	SessionValid   SessionState = iota
	SessionExpired              // past expiry; may be refreshed if it has a refresh token
	SessionInvalid              // unknown, or its user is gone or disabled
)

// ValidateSession looks a raw session token up.
func (s *Service) ValidateSession(ctx context.Context, raw string) (*store.Session, *store.User, SessionState, error) {
	if raw == "" {
		return nil, nil, SessionInvalid, nil
	}
	db := s.DB.WithContext(ctx)
	var sess store.Session
	if err := db.First(&sess, "id = ?", hashToken(raw)).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, SessionInvalid, nil
		}
		return nil, nil, SessionInvalid, err
	}
	var user store.User
	if err := db.First(&user, "id = ?", sess.UserID).Error; err != nil || user.Status != "active" {
		return nil, nil, SessionInvalid, nil
	}
	if !s.Now().Before(sess.ExpiresAt) {
		return &sess, &user, SessionExpired, nil
	}
	// Touch at most once a minute to keep writes cheap.
	if s.Now().Sub(sess.LastSeenAt) > time.Minute {
		db.Model(&sess).Update("last_seen_at", s.Now())
	}
	return &sess, &user, SessionValid, nil
}

// RefreshToken returns the session's stored refresh token, if any.
func (s *Service) RefreshToken(sess *store.Session) (string, error) {
	return store.OpenSecret(sess.RefreshTokenEnc)
}

// ExtendSession records a successful refresh: a new expiry and, if the
// provider rotated it, a new refresh token.
func (s *Service) ExtendSession(ctx context.Context, sess *store.Session, identityExpiry time.Time, minDuration time.Duration, refreshToken string) error {
	expires := s.Now().Add(minDuration)
	if identityExpiry.After(expires) {
		expires = identityExpiry
	}
	updates := map[string]any{"expires_at": expires, "last_seen_at": s.Now(), "id_token_expires_at": identityExpiry}
	if refreshToken != "" {
		sealed, err := store.SealSecret(refreshToken)
		if err != nil {
			return err
		}
		updates["refresh_token_enc"] = sealed
	}
	return s.DB.WithContext(ctx).Model(sess).Updates(updates).Error
}

// RevokeSession ends a session by its raw token or stored id.
func (s *Service) RevokeSession(ctx context.Context, rawOrID string) error {
	return s.DB.WithContext(ctx).Where("id = ? OR id = ?", rawOrID, hashToken(rawOrID)).Delete(&store.Session{}).Error
}

// RevokeUserSessions ends every session of a user (removal, role loss).
func (s *Service) RevokeUserSessions(ctx context.Context, userID string) error {
	return s.DB.WithContext(ctx).Where("user_id = ?", userID).Delete(&store.Session{}).Error
}

// APIKeyPrefix is the admin API key prefix, kept for client compatibility.
const APIKeyPrefix = "bfst-"

// CreateAPIKey issues an admin API key owned by a user and returns the raw
// key, which is shown once.
func (s *Service) CreateAPIKey(ctx context.Context, ownerID, name string, expiresAt *time.Time) (string, *store.APIKey, error) {
	raw := APIKeyPrefix + randomToken()
	now := s.Now()
	key := &store.APIKey{
		ID: uuid.NewString(), Name: name, KeyHash: hashToken(raw), KeyPrefix: raw[:len(APIKeyPrefix)+6],
		OwnerUserID: ownerID, ExpiresAt: expiresAt, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.DB.WithContext(ctx).Create(key).Error; err != nil {
		return "", nil, err
	}
	return raw, key, nil
}

// AuthenticateAPIKey resolves a raw admin API key to its owner.
func (s *Service) AuthenticateAPIKey(ctx context.Context, raw string) (*store.APIKey, *store.User, error) {
	if !strings.HasPrefix(raw, APIKeyPrefix) {
		return nil, nil, ErrInvalidCredentials
	}
	db := s.DB.WithContext(ctx)
	var key store.APIKey
	if err := db.First(&key, "key_hash = ?", hashToken(raw)).Error; err != nil {
		return nil, nil, ErrInvalidCredentials
	}
	now := s.Now()
	if key.RevokedAt != nil || (key.ExpiresAt != nil && !now.Before(*key.ExpiresAt)) {
		return nil, nil, ErrInvalidCredentials
	}
	var user store.User
	if err := db.First(&user, "id = ?", key.OwnerUserID).Error; err != nil || user.Status != "active" {
		return nil, nil, ErrInvalidCredentials
	}
	if key.LastUsedAt == nil || now.Sub(*key.LastUsedAt) > time.Minute {
		db.Model(&key).Update("last_used_at", now)
	}
	return &key, &user, nil
}

// RevokeAPIKey revokes a key by id.
func (s *Service) RevokeAPIKey(ctx context.Context, id string) error {
	now := s.Now()
	return s.DB.WithContext(ctx).Model(&store.APIKey{}).Where("id = ? AND revoked_at IS NULL", id).Update("revoked_at", now).Error
}

// EnsureLocalAdmin creates or updates the break-glass local admin from
// configuration (e.g. GATEWAY_ADMIN_EMAIL / GATEWAY_ADMIN_PASSWORD). It holds
// the Admin role and signs in with a password only.
func (s *Service) EnsureLocalAdmin(ctx context.Context, email, password string) (*store.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(password) < 12 {
		return nil, errors.New("local admin needs an email and a password of at least 12 characters")
	}
	var admin store.Role
	db := s.DB.WithContext(ctx)
	if err := db.First(&admin, "name = ? AND is_system = ?", store.RoleAdmin, true).Error; err != nil {
		return nil, err
	}
	var user store.User
	err := db.First(&user, "email = ?", email).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	if err == nil && !user.IsLocalAdmin {
		return nil, errors.New("an SSO user already has the local admin's email")
	}
	if err == nil {
		if ok, _ := encrypt.CompareHash(user.PasswordHash, password); ok {
			return &user, nil // unchanged
		}
	}
	hash, herr := encrypt.Hash(password)
	if herr != nil {
		return nil, herr
	}
	roleID := admin.ID
	if errors.Is(err, gorm.ErrRecordNotFound) {
		user = store.User{ID: uuid.NewString(), Email: email, Name: "Local admin", RoleID: &roleID, RoleSource: "manual",
			Status: "active", IsLocalAdmin: true, PasswordHash: hash}
		return &user, db.Create(&user).Error
	}
	return &user, db.Model(&user).Updates(map[string]any{"password_hash": hash, "role_id": roleID, "status": "active"}).Error
}

// LocalAdminLogin checks the break-glass admin's password.
func (s *Service) LocalAdminLogin(ctx context.Context, email, password string) (*store.User, error) {
	var user store.User
	err := s.DB.WithContext(ctx).First(&user, "email = ? AND is_local_admin = ?", strings.ToLower(strings.TrimSpace(email)), true).Error
	if err != nil || user.Status != "active" || user.PasswordHash == "" {
		// Spend comparable time on unknown users to avoid an email oracle.
		_, _ = encrypt.CompareHash("$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5BWX4Z9Kc8nM3w7Q6hY1oVv0yZ5mW", password)
		return nil, ErrInvalidCredentials
	}
	ok, err := encrypt.CompareHash(user.PasswordHash, password)
	if err != nil || !ok {
		return nil, ErrInvalidCredentials
	}
	return &user, nil
}

// SessionByID looks a session up by its stored id (the hash), as carried by
// WebSocket tickets. Only valid (unexpired) sessions of active users count.
func (s *Service) SessionByID(ctx context.Context, id string) (*store.Session, *store.User, bool) {
	if id == "" {
		return nil, nil, false
	}
	db := s.DB.WithContext(ctx)
	var sess store.Session
	if db.First(&sess, "id = ?", id).Error != nil || !s.Now().Before(sess.ExpiresAt) {
		return nil, nil, false
	}
	var user store.User
	if db.First(&user, "id = ?", sess.UserID).Error != nil || user.Status != "active" {
		return nil, nil, false
	}
	return &sess, &user, true
}

// UserByIdentity finds the user linked to a subject at a provider.
func (s *Service) UserByIdentity(ctx context.Context, providerID, subject string) (*store.User, bool) {
	db := s.DB.WithContext(ctx)
	var ident store.UserIdentity
	if db.Where("provider_id = ? AND subject = ?", providerID, subject).First(&ident).Error != nil {
		return nil, false
	}
	var user store.User
	if db.First(&user, "id = ?", ident.UserID).Error != nil || user.Status != "active" {
		return nil, false
	}
	return &user, true
}
