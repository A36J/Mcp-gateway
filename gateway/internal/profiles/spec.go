// Package profiles implements access profiles (decision 2; research note
// 10): templates of provider, MCP, relay and agent access plus budgets and
// rate limits, held by users (one copy each) and by teams, business units
// and customers (one shared copy). Enforcement is upstream's: each copy's
// limits are materialised as governance rows, and a wrapper governance
// store tells upstream which copies a request carries and which pay.
package profiles

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/maximhq/bifrost/framework/configstore/tables"
)

// Budget is one budget line of a profile (the API's Budget).
type Budget struct {
	ID            string                    `json:"id,omitempty"`
	MaxLimit      float64                   `json:"max_limit"`
	ResetDuration string                    `json:"reset_duration"`
	ResetConfig   *tables.BudgetResetConfig `json:"reset_config,omitempty"`
	Scope         string                    `json:"scope,omitempty"`
}

// RateLimit is a profile's (or a provider config's) rate limit.
type RateLimit struct {
	ID                      string  `json:"id,omitempty"`
	TokenMaxLimit           *int64  `json:"token_max_limit,omitempty"`
	TokenResetDuration      *string `json:"token_reset_duration,omitempty"`
	RequestMaxLimit         *int64  `json:"request_max_limit,omitempty"`
	RequestResetDuration    *string `json:"request_reset_duration,omitempty"`
	ExcludeCachedReadTokens bool    `json:"exclude_cached_read_tokens,omitempty"`
}

// ProviderConfig grants one provider's models, with optional limits.
type ProviderConfig struct {
	ID               uint       `json:"id,omitempty"`
	ProviderName     string     `json:"provider_name"`
	AllModelsAllowed bool       `json:"all_models_allowed"`
	AllowedModels    []string   `json:"allowed_models"`
	Budgets          []Budget   `json:"budgets,omitempty"`
	RateLimit        *RateLimit `json:"rate_limit,omitempty"`
}

// VirtualMCPLink grants a Virtual MCP, by ID (resolved from the name on save).
type VirtualMCPLink struct {
	VirtualMCPName string `json:"virtual_mcp_name,omitempty"`
	VirtualMCPID   uint   `json:"virtual_mcp_id,omitempty"`
}

// MCPConfig grants tools of one MCP client.
type MCPConfig struct {
	MCPClientID    string   `json:"mcp_client_id"`
	ToolsToExecute []string `json:"tools_to_execute"`
}

// RelayConfig grants routes of one relay.
type RelayConfig struct {
	RelayName string   `json:"relay_name"`
	Routes    []string `json:"routes,omitempty"`
}

// Spec is what a profile grants and what it may spend: the part of a
// profile each holder keeps its own copy of.
type Spec struct {
	ProviderConfigs []ProviderConfig `json:"provider_configs"`
	Budgets         []Budget         `json:"budgets"`
	RateLimit       *RateLimit       `json:"rate_limit,omitempty"`
	VirtualMCPs     []VirtualMCPLink `json:"virtual_mcps"`
	MCPConfigs      []MCPConfig      `json:"mcp_configs"`
	RelayConfigs    []RelayConfig    `json:"relay_configs"`
	AgentGrants     []string         `json:"agent_grants"`
	// AllowAllProviders is the profile's flag as copied into a holder's
	// copy (set on the copy only; the profile row holds the master). It
	// moves with provider_configs on propagate. nil (copies made before
	// it existed) falls back to the profile's flag.
	AllowAllProviders *bool `json:"allow_all_providers,omitempty"`
}

// ParseSpec reads a stored spec.
func ParseSpec(raw string) (Spec, error) {
	var s Spec
	if raw == "" {
		return s, nil
	}
	err := json.Unmarshal([]byte(raw), &s)
	return s, err
}

// JSON renders the spec for storage.
func (s Spec) JSON() string {
	b, _ := json.Marshal(s)
	return string(b)
}

var budgetDurations = []string{"1h", "1d", "1w", "1M", "1Q", "1Y"}
var rateDurations = []string{"1h", "1d", "1w", "1M", "1Y"}

var routeID = regexp.MustCompile(`^(\*|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)

// Catalog resolves names a spec refers to. A nil Catalog skips the checks
// (tests, and specs read back from storage).
type Catalog interface {
	// MCPClientID resolves an MCP client ID or name to its ID ("" when none).
	MCPClientID(ref string) string
	// VirtualMCPID resolves a Virtual MCP name to its ID (0 when none).
	VirtualMCPID(name string) uint
	// VirtualMCPExists reports whether a Virtual MCP ID exists.
	VirtualMCPExists(id uint) bool
	// RelayRoutes reports a relay's route IDs, and whether it exists.
	RelayRoutes(name string) ([]string, bool)
}

// Normalize validates a spec, fills server-side fields (budget IDs and
// scopes, provider config IDs) and resolves names through cat. prev, when
// given, keeps the IDs of unchanged lines so an edit doesn't renumber them.
func (s *Spec) Normalize(cat Catalog, prev *Spec) error {
	if len(s.ProviderConfigs) > 100 || len(s.Budgets) > 100 {
		return errors.New("at most 100 provider configs and 100 budgets")
	}
	var prevTotal []Budget
	var prevRate *RateLimit
	if prev != nil {
		prevTotal, prevRate = prev.Budgets, prev.RateLimit
	}
	if err := normBudgets(s.Budgets, "total", prevTotal); err != nil {
		return err
	}
	if err := normRate(s.RateLimit, prevRate); err != nil {
		return err
	}
	seen := map[string]bool{}
	var nextID uint = 1
	if prev != nil {
		for _, pc := range prev.ProviderConfigs {
			nextID = max(nextID, pc.ID+1)
		}
	}
	for i := range s.ProviderConfigs {
		pc := &s.ProviderConfigs[i]
		pc.ProviderName = strings.TrimSpace(pc.ProviderName)
		if pc.ProviderName == "" {
			return errors.New("provider_configs: provider_name is required")
		}
		if seen[pc.ProviderName] {
			return fmt.Errorf("provider_configs: %s is listed twice", pc.ProviderName)
		}
		seen[pc.ProviderName] = true
		if pc.AllowedModels == nil {
			pc.AllowedModels = []string{}
		}
		if slices.Contains(pc.AllowedModels, "*") {
			pc.AllModelsAllowed, pc.AllowedModels = true, []string{}
		}
		var prevPC *ProviderConfig
		if prev != nil {
			for j := range prev.ProviderConfigs {
				if prev.ProviderConfigs[j].ProviderName == pc.ProviderName {
					prevPC = &prev.ProviderConfigs[j]
				}
			}
		}
		var pb []Budget
		var pr *RateLimit
		pc.ID = 0
		if prevPC != nil {
			pb, pr, pc.ID = prevPC.Budgets, prevPC.RateLimit, prevPC.ID
		}
		if err := normBudgets(pc.Budgets, "provider:"+pc.ProviderName, pb); err != nil {
			return fmt.Errorf("provider_configs[%s]: %w", pc.ProviderName, err)
		}
		if err := normRate(pc.RateLimit, pr); err != nil {
			return fmt.Errorf("provider_configs[%s]: %w", pc.ProviderName, err)
		}
		if pc.ID == 0 {
			pc.ID = nextID
			nextID++
		}
	}
	vm := map[uint]bool{}
	out := s.VirtualMCPs[:0]
	for _, l := range s.VirtualMCPs {
		if l.VirtualMCPID == 0 && cat != nil {
			l.VirtualMCPID = cat.VirtualMCPID(l.VirtualMCPName)
		}
		if l.VirtualMCPID == 0 {
			if cat == nil && l.VirtualMCPName != "" {
				out = append(out, l)
				continue
			}
			return fmt.Errorf("virtual_mcps: no Virtual MCP named %q", l.VirtualMCPName)
		}
		if cat != nil && !cat.VirtualMCPExists(l.VirtualMCPID) {
			return fmt.Errorf("virtual_mcps: no Virtual MCP with ID %d", l.VirtualMCPID)
		}
		if vm[l.VirtualMCPID] {
			continue // a set: repeats collapse
		}
		vm[l.VirtualMCPID] = true
		l.VirtualMCPName = ""
		out = append(out, l)
	}
	s.VirtualMCPs = out
	for i := range s.MCPConfigs {
		c := &s.MCPConfigs[i]
		c.MCPClientID = strings.TrimSpace(c.MCPClientID)
		if c.MCPClientID == "" {
			return errors.New("mcp_configs: mcp_client_id is required")
		}
		if cat != nil {
			if id := cat.MCPClientID(c.MCPClientID); id != "" {
				c.MCPClientID = id // a ref matching no client is kept as given
			}
		}
		if c.ToolsToExecute == nil {
			c.ToolsToExecute = []string{}
		}
	}
	relays := map[string]bool{}
	for i := range s.RelayConfigs {
		r := &s.RelayConfigs[i]
		if r.RelayName == "" || relays[r.RelayName] {
			return fmt.Errorf("relay_configs: relay %q is empty or listed twice", r.RelayName)
		}
		relays[r.RelayName] = true
		for _, rt := range r.Routes {
			if !routeID.MatchString(rt) {
				return fmt.Errorf("relay_configs[%s]: invalid route %q", r.RelayName, rt)
			}
		}
		if cat != nil {
			routes, ok := cat.RelayRoutes(r.RelayName)
			if !ok {
				return fmt.Errorf("relay_configs: no relay named %q", r.RelayName)
			}
			for _, rt := range r.Routes {
				if rt != "*" && !slices.Contains(routes, rt) {
					return fmt.Errorf("relay_configs[%s]: no route %s", r.RelayName, rt)
				}
			}
		}
	}
	if s.Budgets == nil {
		s.Budgets = []Budget{}
	}
	if s.ProviderConfigs == nil {
		s.ProviderConfigs = []ProviderConfig{}
	}
	if s.VirtualMCPs == nil {
		s.VirtualMCPs = []VirtualMCPLink{}
	}
	if s.MCPConfigs == nil {
		s.MCPConfigs = []MCPConfig{}
	}
	if s.RelayConfigs == nil {
		s.RelayConfigs = []RelayConfig{}
	}
	if s.AgentGrants == nil {
		s.AgentGrants = []string{}
	}
	return nil
}

// normBudgets validates a line's budgets. A budget sent without an ID keeps
// the ID of the previous version's budget with the same window, so an edit
// updates the same rows (and keeps their usage) once propagated.
func normBudgets(bs []Budget, scope string, prev []Budget) error {
	windows := map[string]bool{}
	ids := map[string]bool{}
	for i := range bs {
		b := &bs[i]
		if b.MaxLimit <= 0 {
			return errors.New("budget max_limit must be positive")
		}
		if !slices.Contains(budgetDurations, b.ResetDuration) {
			return fmt.Errorf("budget reset_duration must be one of %s", strings.Join(budgetDurations, ", "))
		}
		if b.ResetConfig != nil && b.ResetDuration != "1Q" {
			return errors.New("budget reset_config is only valid with reset_duration 1Q")
		}
		if b.ResetConfig != nil && (b.ResetConfig.QuarterStartMonth < 0 || b.ResetConfig.QuarterStartMonth > 12) {
			return errors.New("quarter_start_month must be 1-12")
		}
		if windows[b.ResetDuration] {
			return fmt.Errorf("two budgets with reset_duration %s on %s", b.ResetDuration, scope)
		}
		windows[b.ResetDuration] = true
		if b.ID == "" {
			for _, p := range prev {
				if p.ResetDuration == b.ResetDuration {
					b.ID = p.ID
				}
			}
		}
		if b.ID == "" || ids[b.ID] {
			// A repeated ID would leave one budget row orphaned but still
			// attached; give the repeat a fresh one.
			b.ID = uuid.NewString()
		}
		ids[b.ID] = true
		b.Scope = scope
	}
	return nil
}

func normRate(r *RateLimit, prev *RateLimit) error {
	if r == nil {
		return nil
	}
	if r.TokenMaxLimit == nil && r.RequestMaxLimit == nil {
		return errors.New("rate_limit needs token_max_limit or request_max_limit")
	}
	check := func(limit *int64, dur **string, what string) error {
		if limit == nil {
			*dur = nil
			return nil
		}
		if *limit <= 0 {
			return fmt.Errorf("rate_limit %s_max_limit must be positive", what)
		}
		if *dur == nil || !slices.Contains(rateDurations, **dur) {
			return fmt.Errorf("rate_limit %s_reset_duration must be one of %s", what, strings.Join(rateDurations, ", "))
		}
		return nil
	}
	if err := check(r.TokenMaxLimit, &r.TokenResetDuration, "token"); err != nil {
		return err
	}
	if err := check(r.RequestMaxLimit, &r.RequestResetDuration, "request"); err != nil {
		return err
	}
	if r.ID == "" && prev != nil {
		r.ID = prev.ID
	}
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	return nil
}

const (
	minRotation = time.Hour
	maxRotation = 365 * 24 * time.Hour
)

// ParseRotation reads an auto_rotation_interval: "30d", a Go duration, or
// integer nanoseconds. "" or 0 is off.
func ParseRotation(raw json.RawMessage) (time.Duration, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == `""` || s == "0" {
		return 0, nil
	}
	var d time.Duration
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return 0, err
		}
		if n, ok := strings.CutSuffix(str, "d"); ok {
			days, err := strconv.Atoi(n)
			if err != nil {
				return 0, fmt.Errorf("invalid auto_rotation_interval %q", str)
			}
			d = time.Duration(days) * 24 * time.Hour
		} else {
			var err error
			if d, err = time.ParseDuration(str); err != nil {
				return 0, fmt.Errorf("invalid auto_rotation_interval %q", str)
			}
		}
	} else {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid auto_rotation_interval %s", s)
		}
		d = time.Duration(n)
	}
	if d == 0 {
		return 0, nil
	}
	if d < minRotation || d > maxRotation {
		return 0, errors.New("auto_rotation_interval must be between 1h and 365d")
	}
	return d, nil
}

// Lines are the budget/rate-limit lines a spec materialises: the profile's
// own ("total") and each provider config's ("provider:<name>").
type Line struct {
	Key       string
	Provider  string // "" for total
	Budgets   []Budget
	RateLimit *RateLimit
}

// Lines lists the spec's lines that carry a budget or a rate limit.
func (s Spec) Lines() []Line {
	var out []Line
	if len(s.Budgets) > 0 || s.RateLimit != nil {
		out = append(out, Line{Key: "total", Budgets: s.Budgets, RateLimit: s.RateLimit})
	}
	for _, pc := range s.ProviderConfigs {
		if len(pc.Budgets) > 0 || pc.RateLimit != nil {
			out = append(out, Line{Key: "provider:" + pc.ProviderName, Provider: pc.ProviderName, Budgets: pc.Budgets, RateLimit: pc.RateLimit})
		}
	}
	return out
}

// Fields are the propagate field groups.
var Fields = []string{"provider_configs", "budgets", "rate_limit", "virtual_mcps", "mcp_configs", "agent_grants", "relay_configs"}

// fieldAliases maps retired propagate field names to current ones.
var fieldAliases = map[string]string{"relay_grants": "relay_configs", "mcp_servers": "mcp_configs", "mcp_tool_overrides": "mcp_configs"}

// NormalizeFields validates propagate fields, folding aliases.
func NormalizeFields(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("fields must name at least one field")
	}
	var out []string
	for _, f := range in {
		if a, ok := fieldAliases[f]; ok {
			f = a
		}
		if !slices.Contains(Fields, f) {
			return nil, fmt.Errorf("unknown field %q", f)
		}
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out, nil
}

// CopyFields copies the selected field groups from src into dst.
func CopyFields(dst *Spec, src Spec, fields []string) {
	for _, f := range fields {
		switch f {
		case "provider_configs":
			// Provider configs carry their own limits; they move together.
			dst.ProviderConfigs = src.ProviderConfigs
			if src.AllowAllProviders != nil {
				dst.AllowAllProviders = src.AllowAllProviders
			}
		case "budgets":
			dst.Budgets = src.Budgets
		case "rate_limit":
			dst.RateLimit = src.RateLimit
		case "virtual_mcps":
			dst.VirtualMCPs = src.VirtualMCPs
		case "mcp_configs":
			dst.MCPConfigs = src.MCPConfigs
		case "agent_grants":
			dst.AgentGrants = src.AgentGrants
		case "relay_configs":
			dst.RelayConfigs = src.RelayConfigs
		}
	}
}
