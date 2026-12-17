package guardrails

import (
	"context"
	"encoding/json"
	"sync/atomic"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/cel-go/cel"
	"gorm.io/gorm"
)

// CompiledProfile is a regex profile ready to scan.
type CompiledProfile struct {
	ID       uint
	Name     string
	Enabled  bool
	Timeout  int
	Sampling int
	Engine   *regex.Engine
}

// CompiledRule is an enabled rule with its program and profiles in order.
type CompiledRule struct {
	Row      store.GuardrailRule
	Program  cel.Program
	Profiles []*CompiledProfile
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
// that no longer compiles is left out and reported.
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
		var cfg regex.Config
		if err := json.Unmarshal([]byte(p.Config), &cfg); err != nil {
			r.report("guardrail profile "+p.PolicyName, err)
			continue
		}
		eng, err := regex.Compile(cfg)
		if err != nil {
			r.report("guardrail profile "+p.PolicyName, err)
			continue
		}
		sampling := 100
		if cfg.SamplingRate != nil {
			sampling = *cfg.SamplingRate
		}
		byID[p.ID] = &CompiledProfile{ID: p.ID, Name: p.PolicyName, Enabled: p.Enabled, Timeout: cfg.Timeout, Sampling: sampling, Engine: eng}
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
			continue
		}
		cr := &CompiledRule{Row: row, Program: prg}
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
