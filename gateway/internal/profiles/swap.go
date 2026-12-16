package profiles

import (
	"context"
	"errors"
	"fmt"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/plugins/governance"
	"github.com/maximhq/bifrost/plugins/routing"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	upstream "github.com/maximhq/bifrost/transports/v2/bifrost-http/server"
)

// SwapGovernance replaces the governance plugin Bootstrap built with one
// running the store mk returns (note 10 §5). Call it after Bootstrap and
// before Start. It fails (and the process must not start) when the swap
// can't be completed: the plain store would grant users nothing and charge
// no profile.
//
// The routing plugin captured the old plugin when it was built, so it is
// rebuilt through upstream's own plugin reload, which needs a saved plugin
// record; one is written for it. Builtins ignore saved records at boot, so
// the row is inert on the next start.
func SwapGovernance(ctx context.Context, s *upstream.BifrostHTTPServer, logger schemas.Logger,
	mk func(local *governance.LocalGovernanceStore) governance.GovernanceStore) (*governance.GovernancePlugin, error) {
	old, err := lib.FindPluginAs[*governance.GovernancePlugin](s.Config, governance.PluginName)
	if err != nil {
		return nil, fmt.Errorf("governance plugin is not loaded: %w", err)
	}
	// First: the old store's live tables have fixed names, so two stores
	// can't hold them at once. Cleanup dumps usage first.
	if err := old.Cleanup(); err != nil {
		logger.Warn("gateway: closing the built-in governance plugin: %v", err)
	}
	local, err := governance.NewLocalGovernanceStore(ctx, logger, s.Config.ConfigStore, s.Config.LiveStore, s.Config.ModelCatalog)
	if err != nil {
		return nil, fmt.Errorf("governance store: %w", err)
	}
	cfg := &governance.Config{LogTimestampPrecision: upstream.GovernanceLogTimestampPrecision(s.Config)}
	p, err := governance.InitFromStore(s.PluginInitContext(), cfg, logger, mk(local), s.Config.ConfigStore,
		s.Config.ModelCatalog, s.Config.MCPCatalog, s.Config.LiveStore)
	if err != nil {
		return nil, fmt.Errorf("governance plugin: %w", err)
	}
	p.StartResetWorkers(s.PluginInitContext())
	if err := s.SyncLoadedPlugin(ctx, governance.PluginName, p, schemas.Ptr(schemas.PluginPlacementBuiltin), schemas.Ptr(4)); err != nil {
		return nil, fmt.Errorf("registering the governance plugin: %w", err)
	}
	if s.Config.IsPluginLoaded(routing.PluginName) {
		if err := rebuildRouting(ctx, s); err != nil {
			return nil, fmt.Errorf("rebuilding the routing plugin: %w", err)
		}
		r, err := lib.FindPluginAs[*routing.RoutingPlugin](s.Config, routing.PluginName)
		if err != nil || r == nil {
			return nil, errors.New("the routing plugin did not come back")
		}
	}
	return p, nil
}

func rebuildRouting(ctx context.Context, s *upstream.BifrostHTTPServer) error {
	// Like governance, routing holds fixed-name live tables: the old
	// instance lets go of them before the new one is built (its Cleanup
	// runs once; the reload's own call is then a no-op).
	if old, err := lib.FindPluginAs[*routing.RoutingPlugin](s.Config, routing.PluginName); err == nil && old != nil {
		_ = old.Cleanup()
	}
	cs := s.Config.ConfigStore
	if rec, err := cs.GetPlugin(ctx, routing.PluginName); err != nil || rec == nil {
		row := &tables.TablePlugin{Name: routing.PluginName, Enabled: true, ConfigJSON: "{}",
			Placement: schemas.Ptr(schemas.PluginPlacementBuiltin), Order: schemas.Ptr(5)}
		if err := cs.UpsertPlugin(ctx, row); err != nil {
			return err
		}
	}
	return s.ReloadPlugin(ctx, routing.PluginName)
}
