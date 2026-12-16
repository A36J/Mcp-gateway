package gwauth

import (
	"context"
	"sync/atomic"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/storehooks"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/handlers"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
	"gorm.io/gorm"
)

// Upstream copies some of its server's hook fields into handlers during
// Bootstrap, before Install can run (notes/research/09-dac-integration.md §5).
// Prepare sets those fields to closures that answer "nothing" until Install
// gives them the gateway's database.
var lateDB atomic.Pointer[gorm.DB]

// Prepare must be called before Bootstrap.
func Prepare(s *upstream.BifrostHTTPServer) {
	storehooks.RegisterPoolOpened(dac.RegisterCallbacks)
	s.VirtualKeyAssigneeResolver = func(ctx context.Context, vkIDs []string) (map[string]*tables.AssignedUser, error) {
		db := lateDB.Load()
		out := map[string]*tables.AssignedUser{}
		if db == nil || len(vkIDs) == 0 {
			return out, nil
		}
		var rows []struct{ VirtualKeyID, ID, Name, Email string }
		err := db.WithContext(ctx).Table("gw_virtual_key_users k").Select("k.virtual_key_id, u.id, u.name, u.email").
			Joins("JOIN gw_users u ON u.id = k.user_id").Where("k.virtual_key_id IN ?", vkIDs).Scan(&rows).Error
		for _, r := range rows {
			out[r.VirtualKeyID] = &tables.AssignedUser{ID: r.ID, Name: r.Name, Email: r.Email}
		}
		return out, err
	}
	s.VirtualKeyBusinessUnitResolver = func(ctx context.Context, ids []string) (map[string]*tables.VirtualKeyBusinessUnit, error) {
		db := lateDB.Load()
		out := map[string]*tables.VirtualKeyBusinessUnit{}
		if db == nil || len(ids) == 0 {
			return out, nil
		}
		var rows []store.BusinessUnit
		err := db.WithContext(ctx).Where("id IN ?", ids).Find(&rows).Error
		for _, r := range rows {
			out[r.ID] = &tables.VirtualKeyBusinessUnit{ID: r.ID, Name: r.Name}
		}
		return out, err
	}
}

var _ handlers.VirtualKeyAssigneeResolver = (func(context.Context, []string) (map[string]*tables.AssignedUser, error))(nil)
