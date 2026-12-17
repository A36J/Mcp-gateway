package profiles

import (
	"context"
	"encoding/json"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

// Governing is what governs a key or group from profiles: the copies
// whose limits stand in for its own.
type Governing struct {
	// Managed: the key is a user's managed key (in gw_virtual_key_users);
	// its governance fields are locked.
	Managed     bool
	UsageUserID string
	Lines       []GovLine
}

// GovLine is one materialised line of a copy.
type GovLine struct {
	InstanceID  uint
	ProfileID   uint
	ProfileName string
	Provider    string // "" for the profile's own line
	BudgetIDs   []string
	RateLimitID string
}

// KeyGoverning reports what governs a virtual key: its user owner's copies
// (a managed key), or its owner group's copy; nil when nothing does.
func (s *Service) KeyGoverning(ctx context.Context, vkID, teamID, buID, custID string) *Governing {
	snap := s.Index.Get(ctx)
	now := s.now()
	if owner := snap.VKUser[vkID]; owner != "" {
		var usable []*Instance
		for _, in := range snap.UserInstances(owner) {
			if snap.Usable(in, now) {
				usable = append(usable, in)
			}
		}
		// Always managed, with or without a usable copy: the lock stays.
		g := &Governing{Managed: true, UsageUserID: owner}
		for _, in := range usable {
			g.Lines = append(g.Lines, s.lines(ctx, snap, in)...)
		}
		return g
	}
	for _, o := range []struct{ kind, id string }{{store.HolderTeam, teamID}, {store.HolderBusinessUnit, buID}, {store.HolderCustomer, custID}} {
		if o.id == "" {
			continue
		}
		if in := snap.GroupInstance(o.kind, o.id); in != nil {
			if snap.Usable(in, now) {
				return &Governing{Lines: s.lines(ctx, snap, in)}
			}
			return &Governing{} // unusable copy: locked, no lines
		}
		return nil // the key's owner is this group; it holds no profile
	}
	return nil
}

// GroupGoverning reports the copy a group holds; nil when none.
func (s *Service) GroupGoverning(ctx context.Context, kind, id string) *Governing {
	snap := s.Index.Get(ctx)
	if in := snap.GroupInstance(kind, id); in != nil && snap.Usable(in, s.now()) {
		return &Governing{Lines: s.lines(ctx, snap, in)}
	}
	return nil
}

// InstanceSource names the profile behind a copy (for model-config rows).
func (s *Service) InstanceSource(ctx context.Context, instanceID uint) (profileID uint, profileName, holderKind, holderID string, ok bool) {
	snap := s.Index.Get(ctx)
	in := snap.Instances[instanceID]
	if in == nil {
		return 0, "", "", "", false
	}
	name := ""
	if p := snap.Profiles[in.ProfileID]; p != nil {
		name = p.Name
	}
	return in.ProfileID, name, in.HolderKind, in.HolderID, true
}

func (s *Service) lines(ctx context.Context, snap *Snapshot, in *Instance) []GovLine {
	var rows []store.InstanceLimit
	s.db(ctx).Where("instance_id = ?", in.ID).Order("line").Find(&rows)
	name := ""
	if p := snap.Profiles[in.ProfileID]; p != nil {
		name = p.Name
	}
	var out []GovLine
	for _, r := range rows {
		ids := map[string]string{}
		_ = json.Unmarshal([]byte(r.Budgets), &ids)
		l := GovLine{InstanceID: in.ID, ProfileID: in.ProfileID, ProfileName: name}
		if len(r.Line) > len("provider:") && r.Line[:9] == "provider:" {
			l.Provider = r.Line[9:]
		}
		for _, id := range ids {
			l.BudgetIDs = append(l.BudgetIDs, id)
		}
		if r.RateLimitID != nil {
			l.RateLimitID = *r.RateLimitID
		}
		out = append(out, l)
	}
	return out
}

// ScopedIDs lists the model-config scopes of the copies a request by this
// key or user answers to: the user's (or the key owner's) usable copies,
// for batch and job settlement, which charges each copy's matching lines
// (decision 18, D4). In memory only.
func (s *Service) ScopedIDs(ctx context.Context, vkID, userID string) []ScopedRef {
	snap := s.Index.Get(ctx)
	if userID == "" {
		userID = snap.VKUser[vkID]
	}
	if userID == "" {
		return nil
	}
	var out []ScopedRef
	now := s.now()
	for _, in := range snap.UserInstances(userID) {
		if snap.Usable(in, now) {
			out = append(out, ScopedRef{Scope: ScopeFor(in.HolderKind), ID: idString(in.ID)})
		}
	}
	return out
}

// ScopedRef is a model-config scope and scope ID.
type ScopedRef struct{ Scope, ID string }

// KeyGovernedUser reports whether a user holds a usable copy (their keys
// are then managed).
func (s *Service) KeyGovernedUser(ctx context.Context, userID string) bool {
	snap := s.Index.Get(ctx)
	now := s.now()
	for _, in := range snap.UserInstances(userID) {
		if snap.Usable(in, now) {
			return true
		}
	}
	return false
}
