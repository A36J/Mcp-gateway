package accounts

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/identity"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type fixture struct {
	svc   *Service
	db    *gorm.DB
	now   time.Time
	roles map[string]uint
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	f := &fixture{db: db, now: time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC), roles: map[string]uint{}}
	f.svc = New(db)
	f.svc.Now = func() time.Time { return f.now }
	var roles []store.Role
	db.Find(&roles)
	for _, r := range roles {
		f.roles[r.Name] = r.ID
	}
	db.Create(&store.IdentityProvider{ID: "kc", Name: "Keycloak", Type: "keycloak", Enabled: true, ClientID: "gw",
		EmailClaim: "email", NameClaim: "name", RoleResolution: string(identity.ResolveHighestPermissionCount)})
	for i, r := range []store.MappingRule{
		{Kind: "role", Attribute: "groups", Operator: "equals", Value: "gw-admins", Target: store.RoleAdmin},
		{Kind: "role", Attribute: "groups", Operator: "equals", Value: "gw-viewers", Target: store.RoleViewer},
	} {
		r.ID, r.ProviderID, r.Position = string(rune('a'+i)), "kc", i
		db.Create(&r)
	}
	return f
}

func claims(sub, email string, groups ...string) map[string]any {
	g := make([]any, len(groups))
	for i, x := range groups {
		g[i] = x
	}
	return map[string]any{"sub": sub, "email": email, "email_verified": true, "name": "N " + sub, "groups": g}
}

func refusal(err error) string {
	var r *RefusedError
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

func TestSignInLifecycle(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	u, err := f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s1", Claims: claims("s1", "Alice@Example.com", "gw-admins")})
	if err != nil {
		t.Fatal(err)
	}
	if u.Email != "alice@example.com" || u.RoleID == nil || *u.RoleID != f.roles[store.RoleAdmin] || u.LastLoginAt == nil {
		t.Fatalf("new user: %+v", u)
	}

	// IdP moves Alice to viewers: role replaced.
	u, err = f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s1", Claims: claims("s1", "alice@example.com", "gw-viewers")})
	if err != nil || *u.RoleID != f.roles[store.RoleViewer] {
		t.Fatalf("role change: %+v %v", u, err)
	}

	// Slim token without groups: remembered value keeps her role.
	if _, err := f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s1", Claims: map[string]any{"sub": "s1"}}); err != nil {
		t.Fatalf("slim token: %v", err)
	}

	// IdP sends a group matching no rule: refused, role removed, user kept,
	// and her open sessions end.
	if _, _, err := f.svc.CreateSession(ctx, NewSession{UserID: u.ID, MinDuration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s1", Claims: claims("s1", "alice@example.com", "sales")})
	if refusal(err) != identity.ReasonNoMatchingRole {
		t.Fatalf("expected refusal, got %v", err)
	}
	var stored store.User
	if f.db.First(&stored, "email = ?", "alice@example.com").Error != nil || stored.RoleID != nil {
		t.Fatalf("user should be kept without a role: %+v", stored)
	}
	var open int64
	f.db.Model(&store.Session{}).Where("user_id = ?", u.ID).Count(&open)
	if open != 0 {
		t.Fatalf("%d sessions survived the role removal", open)
	}
}

func TestRefusedNewcomerIsNotCreated(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	in := Identity{ProviderID: "kc", Subject: "s9", Claims: claims("s9", "bob@example.com", "sales")}

	_, err := f.svc.SignIn(ctx, in)
	var r *RefusedError
	if !errors.As(err, &r) || !r.Notify {
		t.Fatalf("first refusal should notify: %v", err)
	}
	var n int64
	f.db.Model(&store.User{}).Count(&n)
	if n != 0 {
		t.Fatal("refused newcomer was created")
	}
	// Same reason within the hour: no second notice.
	_, err = f.svc.SignIn(ctx, in)
	if !errors.As(err, &r) || r.Notify {
		t.Fatalf("second refusal within the hour should not notify: %v", err)
	}
	f.now = f.now.Add(61 * time.Minute)
	_, err = f.svc.SignIn(ctx, in)
	if !errors.As(err, &r) || !r.Notify {
		t.Fatalf("refusal after an hour should notify again: %v", err)
	}
}

func TestNoRoleAttributeChangesNothing(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	// No role attribute anywhere (no token groups, no memory): refused, untouched.
	_, err := f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s2", Claims: map[string]any{"sub": "s2", "email": "c@x.io"}})
	if refusal(err) != identity.ReasonNoRoleAttribute {
		t.Fatalf("got %v", err)
	}
}

func TestEmailLinking(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	viewer := f.roles[store.RoleViewer]
	f.db.Create(&store.User{ID: "u-manual", Email: "dana@example.com", Status: "active", RoleID: &viewer})

	// Unverified email never links, and can't take the address either.
	c := claims("s3", "dana@example.com", "gw-admins")
	c["email_verified"] = false
	if _, err := f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s3", Claims: c}); refusal(err) != "email_conflict" {
		t.Fatalf("unverified email: %v", err)
	}
	// Verified email links to the existing account.
	u, err := f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s3", Claims: claims("s3", "dana@example.com", "gw-admins")})
	if err != nil || u.ID != "u-manual" {
		t.Fatalf("verified link: %+v %v", u, err)
	}

	// A provider reading the email from another claim never links by email:
	// email_verified only vouches for "email".
	f.db.Model(&store.IdentityProvider{}).Where("id = ?", "kc").Update("email_claim", "preferred_username")
	f.db.Create(&store.User{ID: "u-erin", Email: "erin@example.com", Status: "active", RoleID: &viewer})
	c = claims("s4", "x@example.com", "gw-admins")
	c["preferred_username"] = "erin@example.com"
	if _, err := f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s4", Claims: c}); refusal(err) != "email_conflict" {
		t.Fatalf("link through a non-email claim: %v", err)
	}
}

func TestSessions(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, _ := f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s1", Claims: claims("s1", "a@x.io", "gw-admins")})

	raw, sess, err := f.svc.CreateSession(ctx, NewSession{UserID: u.ID, ProviderID: "kc", RefreshToken: "rt-1",
		IdentityExpiry: f.now.Add(5 * time.Minute), MinDuration: 30 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if sess.ID == raw || !sess.ExpiresAt.Equal(f.now.Add(30*time.Minute)) {
		t.Fatalf("session stored raw or wrong expiry: %+v", sess)
	}
	if _, _, st, _ := f.svc.ValidateSession(ctx, raw); st != SessionValid {
		t.Fatalf("state %v", st)
	}
	if _, _, st, _ := f.svc.ValidateSession(ctx, "nope"); st != SessionInvalid {
		t.Fatal("unknown token valid")
	}
	if rt, _ := f.svc.RefreshToken(sess); rt != "rt-1" {
		t.Fatalf("refresh token = %q", rt)
	}

	f.now = f.now.Add(31 * time.Minute)
	got, _, st, _ := f.svc.ValidateSession(ctx, raw)
	if st != SessionExpired {
		t.Fatalf("expected expired, got %v", st)
	}
	if err := f.svc.ExtendSession(ctx, got, f.now.Add(2*time.Hour), 30*time.Minute, "rt-2"); err != nil {
		t.Fatal(err)
	}
	if got2, _, st, _ := f.svc.ValidateSession(ctx, raw); st != SessionValid {
		t.Fatalf("after refresh: %v", st)
	} else if rt, _ := f.svc.RefreshToken(got2); rt != "rt-2" {
		t.Fatalf("rotated refresh token = %q", rt)
	}

	if err := f.svc.RevokeSession(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if _, _, st, _ := f.svc.ValidateSession(ctx, raw); st != SessionInvalid {
		t.Fatal("revoked session still valid")
	}
}

func TestAPIKeys(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, _ := f.svc.SignIn(ctx, Identity{ProviderID: "kc", Subject: "s1", Claims: claims("s1", "a@x.io", "gw-admins")})
	exp := f.now.Add(time.Hour)
	raw, key, err := f.svc.CreateAPIKey(ctx, u.ID, "ci", &exp)
	if err != nil || len(raw) < 40 || key.KeyHash == raw {
		t.Fatalf("create: %v", err)
	}
	if _, owner, err := f.svc.AuthenticateAPIKey(ctx, raw); err != nil || owner.ID != u.ID {
		t.Fatalf("auth: %v", err)
	}
	if _, _, err := f.svc.AuthenticateAPIKey(ctx, "bfst-wrong"); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, _, err := f.svc.AuthenticateAPIKey(ctx, "sk-bf-abc"); err == nil {
		t.Fatal("non-admin prefix accepted")
	}
	f.now = f.now.Add(2 * time.Hour)
	if _, _, err := f.svc.AuthenticateAPIKey(ctx, raw); err == nil {
		t.Fatal("expired key accepted")
	}
	raw2, key2, _ := f.svc.CreateAPIKey(ctx, u.ID, "ci2", nil)
	_ = f.svc.RevokeAPIKey(ctx, key2.ID)
	if _, _, err := f.svc.AuthenticateAPIKey(ctx, raw2); err == nil {
		t.Fatal("revoked key accepted")
	}
}

func TestLocalAdmin(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if _, err := f.svc.EnsureLocalAdmin(ctx, "root@local", "short"); err == nil {
		t.Fatal("weak password accepted")
	}
	u, err := f.svc.EnsureLocalAdmin(ctx, "Root@Local", "correct horse battery")
	if err != nil || !u.IsLocalAdmin || u.RoleID == nil || *u.RoleID != f.roles[store.RoleAdmin] {
		t.Fatalf("ensure: %+v %v", u, err)
	}
	if _, err := f.svc.EnsureLocalAdmin(ctx, "root@local", "correct horse battery"); err != nil {
		t.Fatalf("idempotent ensure: %v", err)
	}
	if _, err := f.svc.LocalAdminLogin(ctx, "root@local", "correct horse battery"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if _, err := f.svc.LocalAdminLogin(ctx, "root@local", "wrong password!!"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := f.svc.LocalAdminLogin(ctx, "nobody@local", "correct horse battery"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown user: %v", err)
	}
	// Rotating the password through config replaces the hash.
	if _, err := f.svc.EnsureLocalAdmin(ctx, "root@local", "a new long password"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.LocalAdminLogin(ctx, "root@local", "correct horse battery"); err == nil {
		t.Fatal("old password still works")
	}
}
