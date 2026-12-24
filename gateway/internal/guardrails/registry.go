package guardrails

import (
	"context"
	"encoding/json"
	"sync/atomic"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/cel-go/cel"
	"gorm.io/gorm"
)

// Profile providers.
const (
	ProviderRegex   = "regex"
	ProviderWebhook = "webhook"
)

// CompiledProfile is a profile ready to run: a regex profile (Engine) or a
// custom one (Webhook). One that no longer compiles carries only Err, so a
// rule that fails closed still blocks.
type CompiledProfile struct {
	ID       uint
	Name     string
	Enabled  bool
	Timeout  int
	Sampling int
	Engine   *regex.Engine
	Webhook  *webhook.Config
	Err      error
}

// Provider is the profile's provider name.
func (p *CompiledProfile) Provider() string {
	if p.Webhook != nil {
		return ProviderWebhook
	}
	return ProviderRegex
}

// can reports whether the profile may block, and whether it may rewrite
// text a stream could release piecemeal. A custom profile that transforms
// needs the whole answer first, like one that blocks.
func (p *CompiledProfile) can() (block, redact bool) {
	switch {
	case p.Webhook != nil:
		return p.Webhook.Can(webhook.CapBlock) || p.Webhook.Can(webhook.CapTransform), p.Webhook.Can(webhook.CapRedact)
	case p.Engine != nil:
		return p.Engine.Can()
	}
	return false, false
}

func (p *CompiledProfile) scan(text string) []regex.Span {
	if p.Engine == nil {
		return nil
	}
	return p.Engine.Scan(text)
}

// CompileProfile compiles a stored profile.
func CompileProfile(p store.GuardrailProfile) (*CompiledProfile, error) {
	cp := &CompiledProfile{ID: p.ID, Name: p.PolicyName, Enabled: p.Enabled, Sampling: 100}
	if p.ProviderName == ProviderWebhook {
		var cfg webhook.Config
		if err := json.Unmarshal([]byte(p.Config), &cfg); err != nil {
			return nil, err
		}
		if err := cfg.Normalize(); err != nil {
			return nil, err
		}
		cp.Webhook, cp.Timeout = &cfg, cfg.Timeout
		return cp, nil
	}
	var cfg regex.Config
	if err := json.Unmarshal([]byte(p.Config), &cfg); err != nil {
		return nil, err
	}
	eng, err := regex.Compile(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.SamplingRate != nil {
		cp.Sampling = *cfg.SamplingRate
	}
	cp.Engine, cp.Timeout = eng, cfg.Timeout
	return cp, nil
}

// CompiledRule is an enabled rule with its program and profiles in order.
// One whose condition no longer compiles carries Err.
type CompiledRule struct {
	Row      store.GuardrailRule
	Program  cel.Program
	Profiles []*CompiledProfile
	Err      error
}

// matches evaluates the rule's condition. An error selects the rule only
// when it fails closed (the callers decide).
func (r *CompiledRule) matches(target string, vars map[string]any) (bool, error) {
	if r.Err != nil {
		return false, r.Err
	}
	return Matches(r.Program, Vars(target, vars))
}

// Set is every enabled rule, compiled.
type Set struct{ Rules []*CompiledRule }

// Registry holds the current Set; writes call Reload.
type Registry struct {
	DB  *gorm.DB
	cur atomic.Pointer[Set]
	// OnError reports a stored rule or profile that no longer compiles.
	OnError func(what string, err error)
}

// Get returns the current set (never nil).
func (r *Registry) Get() *Set {
	if s := r.cur.Load(); s != nil {
		return s
	}
	return &Set{}
}

// Reload compiles every enabled rule and the profiles it names. A rule
// that no longer compiles is reported, and left out unless it fails closed.
func (r *Registry) Reload(ctx context.Context) error {
	db := r.DB.WithContext(ctx).Session(&gorm.Session{NewDB: true})
	var rows []store.GuardrailRule
	if err := db.Where("enabled = ?", true).Order("id").Find(&rows).Error; err != nil {
		return err
	}
	var profs []store.GuardrailProfile
	if err := db.Find(&profs).Error; err != nil {
		return err
	}
	byID := map[uint]*CompiledProfile{}
	for _, p := range profs {
		cp, err := CompileProfile(p)
		if err != nil {
			r.report("guardrail profile "+p.PolicyName, err)
			cp = &CompiledProfile{ID: p.ID, Name: p.PolicyName, Enabled: p.Enabled, Sampling: 100, Err: err}
		}
		byID[p.ID] = cp
	}
	var links []store.GuardrailRuleProfile
	if err := db.Order("rule_id, position").Find(&links).Error; err != nil {
		return err
	}
	set := &Set{}
	for _, row := range rows {
		prg, err := CompileCEL(row.Target, row.CELExpression)
		if err != nil {
			r.report("guardrail rule "+row.Name, err)
			if !row.FailClosed {
				continue
			}
		}
		cr := &CompiledRule{Row: row, Program: prg, Err: err}
		for _, l := range links {
			if l.RuleID == row.ID {
				if p := byID[l.ProfileID]; p != nil {
					cr.Profiles = append(cr.Profiles, p)
				}
			}
		}
		set.Rules = append(set.Rules, cr)
	}
	r.cur.Store(set)
	return nil
}

func (r *Registry) report(what string, err error) {
	if r.OnError != nil {
		r.OnError(what, err)
	}
}
