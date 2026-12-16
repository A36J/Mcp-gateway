// Package org holds the gateway's side of the organisation hierarchy
// (notes/research/06-data-model.md §2): business units, the many-to-many
// customer links of teams and business units, and team and business-unit
// memberships. Teams and customers themselves are upstream's rows; this
// package only reads them, except for keeping governance_teams.customer_id
// equal to a team's first linked customer so upstream's own read paths stay
// right.
package org

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// Upstream tables this package reads (and, for teams.customer_id, writes).
const (
	teamsTable     = "governance_teams"
	customersTable = "governance_customers"
	vkTable        = "governance_virtual_keys"
	budgetsTable   = "governance_budgets"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	ErrInvalid  = errors.New("invalid")
)

// Reloader refreshes upstream's in-memory governance after we change rows
// it caches. The upstream server implements it; nil skips reloads.
type Reloader interface {
	ReloadTeam(ctx context.Context, id string) error
	ReloadCustomer(ctx context.Context, id string) error
}

// Changed is told whose memberships or links changed, so caches built from
// them (DAC principals) can be dropped. nil ignores it.
type Changed func(userIDs ...string)

// Service is the org store.
type Service struct {
	DB       *gorm.DB
	Reload   Reloader
	OnChange Changed
	Now      func() time.Time
}

// New returns a service over db.
func New(db *gorm.DB) *Service {
	return &Service{DB: db, Now: func() time.Time { return time.Now().UTC() }}
}

func (s *Service) changed(userIDs ...string) {
	if s.OnChange != nil {
		s.OnChange(userIDs...)
	}
}

// changedAll drops every cached principal (a link changed, which affects
// everyone reaching the customer through the team or business unit).
func (s *Service) changedAll() { s.changed() }

func (s *Service) reloadTeam(ctx context.Context, id string) {
	if s.Reload != nil {
		_ = s.Reload.ReloadTeam(ctx, id)
	}
}

func exists(db *gorm.DB, table, id string) bool {
	var n int64
	db.Table(table).Where("id = ?", id).Count(&n)
	return n > 0
}

func (s *Service) userExists(db *gorm.DB, id string) bool {
	var n int64
	db.Model(&store.User{}).Where("id = ?", id).Count(&n)
	return n > 0
}

// ---- Business units ----

// BUListItem is a business unit with its counts.
type BUListItem struct {
	store.BusinessUnit
	UserCount     int64 `json:"user_count"`
	CustomerCount int64 `json:"customer_count"`
}

// ListBusinessUnits pages through business units, optionally filtered by a
// name search and limited to ids (nil means all).
func (s *Service) ListBusinessUnits(ctx context.Context, search string, ids []string, limit, offset int) ([]BUListItem, int64, error) {
	q := s.DB.WithContext(ctx).Model(&store.BusinessUnit{})
	if search = strings.TrimSpace(search); search != "" {
		q = q.Where("LOWER(name) LIKE ?", "%"+strings.ToLower(search)+"%")
	}
	if ids != nil {
		q = q.Where("id IN ?", append([]string{""}, ids...))
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var rows []store.BusinessUnit
	if err := q.Order("name").Limit(limit).Offset(offset).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	out := make([]BUListItem, 0, len(rows))
	for _, r := range rows {
		it := BUListItem{BusinessUnit: r}
		s.DB.Model(&store.BusinessUnitMember{}).Where("business_unit_id = ?", r.ID).Count(&it.UserCount)
		s.DB.Model(&store.BusinessUnitCustomer{}).Where("business_unit_id = ?", r.ID).Count(&it.CustomerCount)
		out = append(out, it)
	}
	return out, total, nil
}

// BusinessUnit returns one business unit.
func (s *Service) BusinessUnit(ctx context.Context, id string) (*BUListItem, error) {
	var r store.BusinessUnit
	if err := s.DB.WithContext(ctx).First(&r, "id = ?", id).Error; err != nil {
		return nil, ErrNotFound
	}
	it := &BUListItem{BusinessUnit: r}
	s.DB.Model(&store.BusinessUnitMember{}).Where("business_unit_id = ?", id).Count(&it.UserCount)
	s.DB.Model(&store.BusinessUnitCustomer{}).Where("business_unit_id = ?", id).Count(&it.CustomerCount)
	return it, nil
}

// CreateBusinessUnit creates a business unit with a unique name.
func (s *Service) CreateBusinessUnit(ctx context.Context, name string, disableContentLogging *bool, source, createdBy string) (*store.BusinessUnit, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 255 {
		return nil, ErrInvalid
	}
	var n int64
	s.DB.WithContext(ctx).Model(&store.BusinessUnit{}).Where("LOWER(name) = LOWER(?)", name).Count(&n)
	if n > 0 {
		return nil, ErrConflict
	}
	if source == "" {
		source = store.SourceManual
	}
	bu := &store.BusinessUnit{ID: uuid.NewString(), Name: name, DisableContentLogging: disableContentLogging, Source: source}
	if createdBy != "" {
		bu.CreatedBy = &createdBy
	}
	if err := s.DB.WithContext(ctx).Create(bu).Error; err != nil {
		return nil, err
	}
	return bu, nil
}

// SetBusinessUnitContentLogging sets (or, with clear, resets to inherit) a
// business unit's content-logging decision. Names never change.
func (s *Service) SetBusinessUnitContentLogging(ctx context.Context, id string, value *bool) (*store.BusinessUnit, error) {
	var bu store.BusinessUnit
	if err := s.DB.WithContext(ctx).First(&bu, "id = ?", id).Error; err != nil {
		return nil, ErrNotFound
	}
	if err := s.DB.WithContext(ctx).Model(&bu).Update("disable_content_logging", value).Error; err != nil {
		return nil, err
	}
	bu.DisableContentLogging = value
	return &bu, nil
}

// DeleteBusinessUnit removes a business unit with its memberships, customer
// links and budgets; its keys are kept, unowned.
func (s *Service) DeleteBusinessUnit(ctx context.Context, id string) error {
	var members []string
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var bu store.BusinessUnit
		if err := tx.First(&bu, "id = ?", id).Error; err != nil {
			return ErrNotFound
		}
		tx.Model(&store.BusinessUnitMember{}).Where("business_unit_id = ?", id).Pluck("user_id", &members)
		for _, m := range []any{&store.BusinessUnitMember{}, &store.BusinessUnitCustomer{}} {
			if err := tx.Where("business_unit_id = ?", id).Delete(m).Error; err != nil {
				return err
			}
		}
		if tx.Migrator().HasTable(vkTable) {
			if err := tx.Table(vkTable).Where("business_unit_id = ?", id).Update("business_unit_id", nil).Error; err != nil {
				return err
			}
		}
		if tx.Migrator().HasTable(budgetsTable) {
			if err := tx.Table(budgetsTable).Where("business_unit_id = ?", id).Delete(nil).Error; err != nil {
				return err
			}
		}
		return tx.Delete(&bu).Error
	})
	if err == nil {
		s.changed(members...)
	}
	return err
}

// ---- Memberships ----

// Member is a user in a team or business unit.
type Member struct {
	UserID string `json:"user_id"`
	Name   string `json:"user_name"`
	Email  string `json:"user_email"`
	Source string `json:"source"`
}

func (s *Service) members(ctx context.Context, model any, col, groupID string, limit, offset int) ([]Member, int64, error) {
	q := s.DB.WithContext(ctx).Model(model).Where(col+" = ?", groupID)
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var out []Member
	stmt := &gorm.Statement{DB: s.DB}
	_ = stmt.Parse(model)
	err := s.DB.WithContext(ctx).Table(stmt.Table+" m").
		Select("m.user_id, u.name, u.email, m.source").
		Joins("JOIN gw_users u ON u.id = m.user_id").
		Where("m."+col+" = ?", groupID).Order("u.email").Limit(limit).Offset(offset).Scan(&out).Error
	if out == nil {
		out = []Member{}
	}
	return out, total, err
}

// TeamMembers lists a team's members.
func (s *Service) TeamMembers(ctx context.Context, teamID string) ([]Member, error) {
	if !exists(s.DB, teamsTable, teamID) {
		return nil, ErrNotFound
	}
	out, _, err := s.members(ctx, &store.TeamMember{}, "team_id", teamID, -1, -1)
	return out, err
}

// BusinessUnitMembers pages through a business unit's members.
func (s *Service) BusinessUnitMembers(ctx context.Context, buID string, limit, offset int) ([]Member, int64, error) {
	if !exists(s.DB, "gw_business_units", buID) {
		return nil, 0, ErrNotFound
	}
	return s.members(ctx, &store.BusinessUnitMember{}, "business_unit_id", buID, limit, offset)
}

// AddTeamMember adds a user to a team. Adding an existing member is a no-op
// (an IdP-owned membership stays IdP-owned).
func (s *Service) AddTeamMember(ctx context.Context, teamID, userID, source, createdBy string) error {
	db := s.DB.WithContext(ctx)
	if !exists(db, teamsTable, teamID) || !s.userExists(db, userID) {
		return ErrNotFound
	}
	m := store.TeamMember{TeamID: teamID, UserID: userID, Source: firstNonEmpty(source, store.SourceManual), CreatedAt: s.Now()}
	if createdBy != "" {
		m.CreatedBy = &createdBy
	}
	if err := db.Where("team_id = ? AND user_id = ?", teamID, userID).FirstOrCreate(&m).Error; err != nil {
		return err
	}
	s.changed(userID)
	return nil
}

// RemoveTeamMember removes a membership, whatever granted it.
func (s *Service) RemoveTeamMember(ctx context.Context, teamID, userID string) error {
	res := s.DB.WithContext(ctx).Where("team_id = ? AND user_id = ?", teamID, userID).Delete(&store.TeamMember{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	s.changed(userID)
	return nil
}

// AddBusinessUnitMember adds a user to a business unit.
func (s *Service) AddBusinessUnitMember(ctx context.Context, buID, userID, source, createdBy string) error {
	db := s.DB.WithContext(ctx)
	if !exists(db, "gw_business_units", buID) || !s.userExists(db, userID) {
		return ErrNotFound
	}
	m := store.BusinessUnitMember{BusinessUnitID: buID, UserID: userID, Source: firstNonEmpty(source, store.SourceManual), CreatedAt: s.Now()}
	if createdBy != "" {
		m.CreatedBy = &createdBy
	}
	if err := db.Where("business_unit_id = ? AND user_id = ?", buID, userID).FirstOrCreate(&m).Error; err != nil {
		return err
	}
	s.changed(userID)
	return nil
}

// RemoveBusinessUnitMember removes a membership.
func (s *Service) RemoveBusinessUnitMember(ctx context.Context, buID, userID string) error {
	res := s.DB.WithContext(ctx).Where("business_unit_id = ? AND user_id = ?", buID, userID).Delete(&store.BusinessUnitMember{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	s.changed(userID)
	return nil
}

// Group is a team or business unit as a user's membership.
type Group struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

// UserTeams lists the teams a user belongs to.
func (s *Service) UserTeams(ctx context.Context, userID string) ([]Group, error) {
	if !s.userExists(s.DB, userID) {
		return nil, ErrNotFound
	}
	var out []Group
	err := s.DB.WithContext(ctx).Table("gw_team_members m").Select("t.id, t.name, m.source").
		Joins("JOIN "+teamsTable+" t ON t.id = m.team_id").Where("m.user_id = ?", userID).Order("t.name").Scan(&out).Error
	if out == nil {
		out = []Group{}
	}
	return out, err
}

// SetUserTeams replaces a user's manual team memberships; IdP-owned ones
// are kept, and so are memberships of teams outside visible (nil = all).
func (s *Service) SetUserTeams(ctx context.Context, userID string, teamIDs []string, createdBy string, visible []string) error {
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if !s.userExists(tx, userID) {
			return ErrNotFound
		}
		for _, id := range teamIDs {
			if !exists(tx, teamsTable, id) {
				return ErrNotFound
			}
		}
		del := tx.Where("user_id = ? AND source = ?", userID, store.SourceManual)
		if visible != nil {
			del = del.Where("team_id IN ?", append([]string{""}, visible...))
		}
		if err := del.Delete(&store.TeamMember{}).Error; err != nil {
			return err
		}
		for _, id := range teamIDs {
			m := store.TeamMember{TeamID: id, UserID: userID, Source: store.SourceManual, CreatedAt: s.Now()}
			if createdBy != "" {
				m.CreatedBy = &createdBy
			}
			if err := tx.Where("team_id = ? AND user_id = ?", id, userID).FirstOrCreate(&m).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.changed(userID)
	}
	return err
}

// UserBusinessUnits lists the business units a user belongs to.
func (s *Service) UserBusinessUnits(ctx context.Context, userID string) ([]Group, error) {
	var out []Group
	err := s.DB.WithContext(ctx).Table("gw_business_unit_members m").Select("b.id, b.name, m.source").
		Joins("JOIN gw_business_units b ON b.id = m.business_unit_id").Where("m.user_id = ?", userID).Order("b.name").Scan(&out).Error
	if out == nil {
		out = []Group{}
	}
	return out, err
}

// ---- Customer links ----

// Ref names an entity.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// TeamCustomers lists the customers a team is linked to.
func (s *Service) TeamCustomers(ctx context.Context, teamID string) ([]Ref, error) {
	if !exists(s.DB, teamsTable, teamID) {
		return nil, ErrNotFound
	}
	var out []Ref
	err := s.DB.WithContext(ctx).Table("gw_team_customers l").Select("c.id, c.name").
		Joins("JOIN "+customersTable+" c ON c.id = l.customer_id").Where("l.team_id = ?", teamID).Order("c.name").Scan(&out).Error
	if out == nil {
		out = []Ref{}
	}
	return out, err
}

// LinkTeamCustomer links a team to a customer. The first link is mirrored
// into upstream's governance_teams.customer_id.
func (s *Service) LinkTeamCustomer(ctx context.Context, teamID, customerID, createdBy string) error {
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if !exists(tx, teamsTable, teamID) || !exists(tx, customersTable, customerID) {
			return ErrNotFound
		}
		l := store.TeamCustomer{TeamID: teamID, CustomerID: customerID, CreatedAt: s.Now()}
		if createdBy != "" {
			l.CreatedBy = &createdBy
		}
		if err := tx.Where("team_id = ? AND customer_id = ?", teamID, customerID).FirstOrCreate(&l).Error; err != nil {
			return err
		}
		return tx.Table(teamsTable).Where("id = ? AND (customer_id IS NULL OR customer_id = '')", teamID).Update("customer_id", customerID).Error
	})
	if err == nil {
		s.reloadTeam(ctx, teamID)
		s.changedAll()
	}
	return err
}

// UnlinkTeamCustomer removes a link; upstream's customer_id moves to the
// next remaining link, or is cleared.
func (s *Service) UnlinkTeamCustomer(ctx context.Context, teamID, customerID string) error {
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Where("team_id = ? AND customer_id = ?", teamID, customerID).Delete(&store.TeamCustomer{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return syncTeamPrimaryCustomer(tx, teamID, customerID)
	})
	if err == nil {
		s.reloadTeam(ctx, teamID)
		s.changedAll()
	}
	return err
}

// syncTeamPrimaryCustomer re-points governance_teams.customer_id away from
// a removed customer to the oldest remaining link (or nothing).
func syncTeamPrimaryCustomer(tx *gorm.DB, teamID, removedCustomer string) error {
	var next store.TeamCustomer
	var value any
	if tx.Where("team_id = ?", teamID).Order("created_at, customer_id").First(&next).Error == nil {
		value = next.CustomerID
	}
	return tx.Table(teamsTable).Where("id = ? AND customer_id = ?", teamID, removedCustomer).Update("customer_id", value).Error
}

// BusinessUnitCustomers lists the customers a business unit is linked to.
func (s *Service) BusinessUnitCustomers(ctx context.Context, buID string) ([]Ref, error) {
	if !exists(s.DB, "gw_business_units", buID) {
		return nil, ErrNotFound
	}
	var out []Ref
	err := s.DB.WithContext(ctx).Table("gw_business_unit_customers l").Select("c.id, c.name").
		Joins("JOIN "+customersTable+" c ON c.id = l.customer_id").Where("l.business_unit_id = ?", buID).Order("c.name").Scan(&out).Error
	if out == nil {
		out = []Ref{}
	}
	return out, err
}

// LinkBusinessUnitCustomer links a business unit to a customer.
func (s *Service) LinkBusinessUnitCustomer(ctx context.Context, buID, customerID, createdBy string) error {
	db := s.DB.WithContext(ctx)
	if !exists(db, "gw_business_units", buID) || !exists(db, customersTable, customerID) {
		return ErrNotFound
	}
	l := store.BusinessUnitCustomer{BusinessUnitID: buID, CustomerID: customerID, CreatedAt: s.Now()}
	if createdBy != "" {
		l.CreatedBy = &createdBy
	}
	if err := db.Where("business_unit_id = ? AND customer_id = ?", buID, customerID).FirstOrCreate(&l).Error; err != nil {
		return err
	}
	s.changedAll()
	return nil
}

// UnlinkBusinessUnitCustomer removes a link.
func (s *Service) UnlinkBusinessUnitCustomer(ctx context.Context, buID, customerID string) error {
	res := s.DB.WithContext(ctx).Where("business_unit_id = ? AND customer_id = ?", buID, customerID).Delete(&store.BusinessUnitCustomer{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	s.changedAll()
	return nil
}

// CustomerTeams lists the teams linked to a customer.
func (s *Service) CustomerTeams(ctx context.Context, customerID string) ([]Ref, error) {
	if !exists(s.DB, customersTable, customerID) {
		return nil, ErrNotFound
	}
	var out []Ref
	err := s.DB.WithContext(ctx).Table(teamsTable+" t").Select("t.id, t.name").
		Where("t.customer_id = ? OR t.id IN (?)", customerID,
			s.DB.Model(&store.TeamCustomer{}).Select("team_id").Where("customer_id = ?", customerID)).
		Order("t.name").Scan(&out).Error
	if out == nil {
		out = []Ref{}
	}
	return out, err
}

// CustomerBusinessUnits lists the business units linked to a customer.
func (s *Service) CustomerBusinessUnits(ctx context.Context, customerID string) ([]Ref, error) {
	if !exists(s.DB, customersTable, customerID) {
		return nil, ErrNotFound
	}
	var out []Ref
	err := s.DB.WithContext(ctx).Table("gw_business_unit_customers l").Select("b.id, b.name").
		Joins("JOIN gw_business_units b ON b.id = l.business_unit_id").Where("l.customer_id = ?", customerID).Order("b.name").Scan(&out).Error
	if out == nil {
		out = []Ref{}
	}
	return out, err
}

// ---- Keeping our rows in step with upstream's ----

// TeamSaved mirrors upstream's governance_teams.customer_id into the link
// table after a team is created or updated through upstream's API or config
// sync, so the first link always exists.
func (s *Service) TeamSaved(ctx context.Context, teamID string) {
	var row struct{ CustomerID *string }
	if s.DB.WithContext(ctx).Table(teamsTable).Select("customer_id").Where("id = ?", teamID).Scan(&row).Error != nil {
		return
	}
	if row.CustomerID == nil || *row.CustomerID == "" {
		return
	}
	l := store.TeamCustomer{TeamID: teamID, CustomerID: *row.CustomerID, CreatedAt: s.Now()}
	if s.DB.WithContext(ctx).Where("team_id = ? AND customer_id = ?", teamID, *row.CustomerID).FirstOrCreate(&l).Error == nil {
		s.changedAll()
	}
}

// TeamDeleted removes a deleted team's memberships and customer links.
func (s *Service) TeamDeleted(ctx context.Context, teamID string) {
	var members []string
	s.DB.WithContext(ctx).Model(&store.TeamMember{}).Where("team_id = ?", teamID).Pluck("user_id", &members)
	s.DB.WithContext(ctx).Where("team_id = ?", teamID).Delete(&store.TeamMember{})
	s.DB.WithContext(ctx).Where("team_id = ?", teamID).Delete(&store.TeamCustomer{})
	s.changed(members...)
	s.changedAll()
}

// CustomerDeleted unlinks a deleted customer's teams and business units
// (they are kept) and re-points upstream's team customer_id.
func (s *Service) CustomerDeleted(ctx context.Context, customerID string) {
	_ = s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var teams []string
		tx.Model(&store.TeamCustomer{}).Where("customer_id = ?", customerID).Pluck("team_id", &teams)
		tx.Where("customer_id = ?", customerID).Delete(&store.TeamCustomer{})
		tx.Where("customer_id = ?", customerID).Delete(&store.BusinessUnitCustomer{})
		for _, t := range teams {
			_ = syncTeamPrimaryCustomer(tx, t, customerID)
		}
		return nil
	})
	s.changedAll()
}

// UserDeleted removes a deleted user's memberships and key ownership.
func (s *Service) UserDeleted(ctx context.Context, userID string) {
	db := s.DB.WithContext(ctx)
	db.Where("user_id = ?", userID).Delete(&store.TeamMember{})
	db.Where("user_id = ?", userID).Delete(&store.BusinessUnitMember{})
	db.Where("user_id = ?", userID).Delete(&store.VirtualKeyUser{})
	s.changed(userID)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// TeamCustomerReplaced drops a team's link to the customer upstream moved
// it away from (its customer_id changed through upstream's own route).
func (s *Service) TeamCustomerReplaced(ctx context.Context, teamID, oldCustomer string) {
	var row struct{ CustomerID *string }
	s.DB.WithContext(ctx).Table(teamsTable).Select("customer_id").Where("id = ?", teamID).Scan(&row)
	if oldCustomer == "" || (row.CustomerID != nil && *row.CustomerID == oldCustomer) {
		return
	}
	if s.DB.WithContext(ctx).Where("team_id = ? AND customer_id = ?", teamID, oldCustomer).Delete(&store.TeamCustomer{}).RowsAffected > 0 {
		s.changedAll()
	}
}

// TeamCustomer returns upstream's customer_id of a team ("" for none).
func (s *Service) TeamCustomer(ctx context.Context, teamID string) string {
	var row struct{ CustomerID *string }
	s.DB.WithContext(ctx).Table(teamsTable).Select("customer_id").Where("id = ?", teamID).Scan(&row)
	if row.CustomerID == nil {
		return ""
	}
	return *row.CustomerID
}
