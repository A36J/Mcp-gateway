package profiles

import (
	"context"
	"errors"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

// ErrKeyGone is what KeyMinter.Drop returns (wrapped) for a key already
// deleted elsewhere; callers treat it as dropped.
var ErrKeyGone = errors.New("virtual key not found")

// KeyMinter creates and deletes a user's managed virtual keys in upstream's
// store (the gateway layer implements it).
type KeyMinter interface {
	// Mint creates a key owned by the user and returns its ID and value. A
	// nil expires never expires.
	Mint(ctx context.Context, userID, name string, expires *time.Time) (id, value string, err error)
	// Renew gives a key a new value and expiry and returns the value.
	Renew(ctx context.Context, id string, expires time.Time) (value string, err error)
	// Drop deletes a key.
	Drop(ctx context.Context, id string) (name string, err error)
}

// SyncKeys keeps a user's managed keys in line with their copies (note 10
// §6.1): a user holding at least one copy and no key gets one; a user
// holding none loses every key they own. It returns the names of keys it
// deleted.
func (s *Service) SyncKeys(ctx context.Context, userID string) ([]string, error) {
	if s.Keys == nil || userID == "" {
		return nil, nil
	}
	var copies int64
	s.db(ctx).Model(&store.ProfileInstance{}).Where("holder_kind = ? AND holder_id = ?", store.HolderUser, userID).Count(&copies)
	var keys []string
	s.db(ctx).Model(&store.VirtualKeyUser{}).Where("user_id = ?", userID).Pluck("virtual_key_id", &keys)
	switch {
	case copies > 0 && len(keys) == 0:
		var u store.User
		s.db(ctx).Select("email", "name").Where("id = ?", userID).Take(&u)
		_, _, err := s.MintKey(ctx, userID, keyName(u))
		return nil, err
	case copies == 0 && len(keys) > 0:
		var names []string
		for _, id := range keys {
			name, err := s.Keys.Drop(ctx, id)
			if err != nil && !errors.Is(err, ErrKeyGone) {
				return names, err
			}
			s.db(ctx).Where("virtual_key_id = ?", id).Delete(&store.VirtualKeyUser{})
			names = append(names, name)
		}
		s.Index.Bump()
		return names, nil
	}
	return nil, nil
}

// MintKey creates a managed key for a user who holds a profile.
func (s *Service) MintKey(ctx context.Context, userID, name string) (string, string, error) {
	return s.mint(ctx, store.VirtualKeyUser{UserID: userID}, name, nil)
}

// MintClientKey creates an expiring key for the user's own app. With
// ownLogin it only accompanies the user's own Claude or ChatGPT login.
func (s *Service) MintClientKey(ctx context.Context, userID, name string, ownLogin bool, expires time.Time) (string, string, error) {
	return s.mint(ctx, store.VirtualKeyUser{UserID: userID, ClientName: name, OwnLogin: ownLogin}, name, &expires)
}

func (s *Service) mint(ctx context.Context, link store.VirtualKeyUser, name string, expires *time.Time) (string, string, error) {
	if s.Keys == nil {
		return "", "", invalid("managed keys are not available")
	}
	id, value, err := s.Keys.Mint(ctx, link.UserID, name, expires)
	if err != nil {
		return "", "", err
	}
	link.VirtualKeyID, link.CreatedAt = id, s.now()
	if err := s.db(ctx).Create(&link).Error; err != nil {
		_, _ = s.Keys.Drop(ctx, id)
		return "", "", err
	}
	s.Index.Bump()
	return id, value, nil
}

func keyName(u store.User) string {
	who := u.Email
	if who == "" {
		who = u.Name
	}
	if who == "" {
		return "managed key"
	}
	return who + " key"
}
