// Package guardrails holds guardrail rules (research note 05 §2): which
// requests a rule applies to (a CEL expression over request metadata),
// which phase, and the ordered profiles it runs.
package guardrails

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/cel-go/cel"
)

// Targets and phases.
const (
	TargetLLM = "llm"
	TargetMCP = "mcp"

	ApplyInput  = "input"
	ApplyOutput = "output"
	ApplyBoth   = "both"
)

// Rule is a rule as the API shows it (camelCase, note 05 §2.1).
type Rule struct {
	ID                          uint            `json:"id"`
	Name                        string          `json:"name"`
	Description                 string          `json:"description"`
	Enabled                     *bool           `json:"enabled"`
	Target                      string          `json:"target"`
	CELExpression               string          `json:"celExpression"`
	Query                       json.RawMessage `json:"query"`
	ApplyTo                     string          `json:"applyTo"`
	SamplingRate                *int            `json:"samplingRate"`
	Timeout                     *int            `json:"timeout"`
	SendAllConversationTurns    *bool           `json:"sendAllConversationTurns"`
	MaxTurnsToSend              *int            `json:"maxTurnsToSend,omitempty"`
	ExcludeSystemPrompt         bool            `json:"excludeSystemPrompt"`
	EvaluationMode              string          `json:"evaluationMode"`
	StreamReplayEventIntervalMs int             `json:"streamReplayEventIntervalMs"`
	OutputMode                  string          `json:"outputMode"`
	InputTiming                 string          `json:"inputTiming"`
	FailClosed                  bool            `json:"failClosed"`
	ProfileExecutionMode        string          `json:"profileExecutionMode"`
	SelectedGuardrailProfiles   []string        `json:"selectedGuardrailProfiles"`
	CreatedAt                   string          `json:"createdAt,omitempty"`
	UpdatedAt                   string          `json:"updatedAt,omitempty"`
	CreatedBy                   *string         `json:"createdBy,omitempty"`
}

// FieldError is a validation error naming the field (note 05 §2.2).
type FieldError struct{ Field, Message string }

func (e *FieldError) Error() string { return e.Field + ": " + e.Message }

func fieldErr(field, format string, args ...any) error {
	return &FieldError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// celEnvs are the CEL environments per target (note 05 §2.3).
var (
	envOnce sync.Once
	envs    map[string]*cel.Env
	envErr  error
)

func celEnv(target string) (*cel.Env, error) {
	envOnce.Do(func() {
		common := []cel.EnvOption{
			cel.Variable("headers", cel.MapType(cel.StringType, cel.StringType)),
			cel.Variable("virtual_key", cel.StringType),
			cel.Variable("user", cel.StringType),
			cel.Variable("team", cel.StringType),
			cel.Variable("teams", cel.ListType(cel.StringType)),
			cel.Variable("business_units", cel.ListType(cel.StringType)),
			cel.Variable("customer", cel.StringType),
			cel.Variable("role", cel.StringType),
		}
		llm, err := cel.NewEnv(append(slices.Clone(common),
			cel.Variable("model", cel.StringType),
			cel.Variable("provider", cel.StringType),
			cel.Variable("params", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("service_tier", cel.StringType),
		)...)
		if err != nil {
			envErr = err
			return
		}
		mcp, err := cel.NewEnv(append(slices.Clone(common),
			cel.Variable("mcp_client", cel.StringType),
			cel.Variable("mcp_tool", cel.StringType),
			cel.Variable("mcp_arguments", cel.MapType(cel.StringType, cel.DynType)),
		)...)
		if err != nil {
			envErr = err
			return
		}
		envs = map[string]*cel.Env{TargetLLM: llm, TargetMCP: mcp}
	})
	if envErr != nil {
		return nil, envErr
	}
	return envs[target], nil
}

// CompileCEL compiles a rule's expression for its target; it must be
// boolean.
func CompileCEL(target, expr string) (cel.Program, error) {
	env, err := celEnv(target)
	if err != nil {
		return nil, err
	}
	ast, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, iss.Err()
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("the expression must be boolean, not %s", ast.OutputType())
	}
	return env.Program(ast)
}

// ProfileLookup resolves a "<provider>:<id>" profile reference.
type ProfileLookup func(provider string, id uint) bool

// Validate checks a rule and fills defaults. It returns the parsed
// profile IDs in order.
func (r *Rule) Validate(lookup ProfileLookup) ([]uint, error) {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 255 {
		return nil, fieldErr("name", "is required (at most 255 characters)")
	}
	if r.Enabled == nil {
		return nil, fieldErr("enabled", "is required")
	}
	if r.Target == "" {
		r.Target = TargetLLM
	}
	if r.Target != TargetLLM && r.Target != TargetMCP {
		return nil, fieldErr("target", "must be llm or mcp")
	}
	if !slices.Contains([]string{ApplyInput, ApplyOutput, ApplyBoth}, r.ApplyTo) {
		return nil, fieldErr("applyTo", "must be input, output or both")
	}
	if strings.TrimSpace(r.CELExpression) == "" {
		return nil, fieldErr("celExpression", "is required")
	}
	if _, err := CompileCEL(r.Target, r.CELExpression); err != nil {
		return nil, fieldErr("celExpression", "%v", err)
	}
	if r.SamplingRate == nil {
		r.SamplingRate = new(int)
		*r.SamplingRate = 100
	}
	if *r.SamplingRate < 0 || *r.SamplingRate > 100 {
		return nil, fieldErr("samplingRate", "must be 0-100")
	}
	if r.Timeout == nil {
		r.Timeout = new(int)
		*r.Timeout = 60
	}
	if *r.Timeout < 0 {
		return nil, fieldErr("timeout", "must not be negative")
	}
	if *r.Timeout > 600 {
		// The docs' examples send milliseconds; read them as such (note 05 §2.1).
		*r.Timeout = max(1, *r.Timeout/1000)
	}
	if r.MaxTurnsToSend != nil && (r.SendAllConversationTurns == nil || *r.SendAllConversationTurns) {
		return nil, fieldErr("maxTurnsToSend", "is only valid when sendAllConversationTurns is false")
	}
	if r.MaxTurnsToSend != nil && *r.MaxTurnsToSend < 0 {
		return nil, fieldErr("maxTurnsToSend", "must not be negative")
	}
	def := func(v *string, d string, allowed []string, field string) error {
		if *v == "" {
			*v = d
		}
		if !slices.Contains(allowed, *v) {
			return fieldErr(field, "must be one of %s", strings.Join(allowed, ", "))
		}
		return nil
	}
	if err := def(&r.EvaluationMode, "bundled", []string{"bundled", "per_turn"}, "evaluationMode"); err != nil {
		return nil, err
	}
	if err := def(&r.OutputMode, "enforce", []string{"enforce", "monitor"}, "outputMode"); err != nil {
		return nil, err
	}
	if err := def(&r.InputTiming, "pre_call", []string{"pre_call", "parallel"}, "inputTiming"); err != nil {
		return nil, err
	}
	if err := def(&r.ProfileExecutionMode, "independent", []string{"independent", "chained"}, "profileExecutionMode"); err != nil {
		return nil, err
	}
	if r.OutputMode == "monitor" && (r.Target != TargetLLM || r.ApplyTo == ApplyInput) {
		return nil, fieldErr("outputMode", "monitor needs target llm and applyTo output or both")
	}
	if r.InputTiming == "parallel" && (r.Target != TargetLLM || r.ApplyTo == ApplyOutput) {
		return nil, fieldErr("inputTiming", "parallel needs target llm and applyTo input or both")
	}
	if r.ExcludeSystemPrompt && r.Target != TargetLLM {
		return nil, fieldErr("excludeSystemPrompt", "is for llm rules only")
	}
	if r.StreamReplayEventIntervalMs < 0 || r.StreamReplayEventIntervalMs > 1000 {
		return nil, fieldErr("streamReplayEventIntervalMs", "must be 0-1000")
	}
	var ids []uint
	for _, ref := range r.SelectedGuardrailProfiles {
		prov, idStr, ok := strings.Cut(ref, ":")
		id, err := strconv.ParseUint(idStr, 10, 32)
		if !ok || err != nil {
			return nil, fieldErr("selectedGuardrailProfiles", "%q is not <provider>:<id>", ref)
		}
		if prov != "regex" || lookup == nil || !lookup(prov, uint(id)) {
			return nil, fieldErr("selectedGuardrailProfiles", "%q names no regex profile", ref)
		}
		if slices.Contains(ids, uint(id)) {
			return nil, fieldErr("selectedGuardrailProfiles", "%q is listed twice", ref)
		}
		ids = append(ids, uint(id))
	}
	if r.SelectedGuardrailProfiles == nil {
		r.SelectedGuardrailProfiles = []string{}
	}
	return ids, nil
}

// ToRow stores a validated rule.
func (r *Rule) ToRow(row *store.GuardrailRule) {
	row.Name, row.Description, row.Enabled, row.Target = r.Name, r.Description, *r.Enabled, r.Target
	row.CELExpression, row.ApplyTo, row.SamplingRate, row.Timeout = r.CELExpression, r.ApplyTo, *r.SamplingRate, *r.Timeout
	row.Query = ""
	if len(r.Query) > 0 && string(r.Query) != "null" {
		row.Query = string(r.Query)
	}
	row.SendAllConversationTurns, row.MaxTurnsToSend, row.ExcludeSystemPrompt = r.SendAllConversationTurns, r.MaxTurnsToSend, r.ExcludeSystemPrompt
	row.EvaluationMode, row.StreamReplayEventIntervalMs, row.OutputMode = r.EvaluationMode, r.StreamReplayEventIntervalMs, r.OutputMode
	row.InputTiming, row.FailClosed, row.ProfileExecutionMode = r.InputTiming, r.FailClosed, r.ProfileExecutionMode
}

// FromRow renders a stored rule.
func FromRow(row store.GuardrailRule, profiles []uint) Rule {
	enabled, rate, timeout := row.Enabled, row.SamplingRate, row.Timeout
	r := Rule{ID: row.ID, Name: row.Name, Description: row.Description, Enabled: &enabled, Target: row.Target,
		CELExpression: row.CELExpression, ApplyTo: row.ApplyTo, SamplingRate: &rate, Timeout: &timeout,
		SendAllConversationTurns: row.SendAllConversationTurns, MaxTurnsToSend: row.MaxTurnsToSend,
		ExcludeSystemPrompt: row.ExcludeSystemPrompt, EvaluationMode: row.EvaluationMode,
		StreamReplayEventIntervalMs: row.StreamReplayEventIntervalMs, OutputMode: row.OutputMode,
		InputTiming: row.InputTiming, FailClosed: row.FailClosed, ProfileExecutionMode: row.ProfileExecutionMode,
		CreatedAt: row.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), UpdatedAt: row.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		CreatedBy: row.CreatedBy, SelectedGuardrailProfiles: []string{}}
	if row.Query != "" {
		r.Query = json.RawMessage(row.Query)
	}
	for _, id := range profiles {
		r.SelectedGuardrailProfiles = append(r.SelectedGuardrailProfiles, "regex:"+strconv.Itoa(int(id)))
	}
	return r
}

// Vars is the CEL activation for one request; missing variables get empty
// values so an expression never fails for lack of one.
func Vars(target string, in map[string]any) map[string]any {
	out := map[string]any{
		"headers": map[string]string{}, "virtual_key": "", "user": "", "team": "", "teams": []string{},
		"business_units": []string{}, "customer": "", "role": "",
	}
	if target == TargetMCP {
		out["mcp_client"], out["mcp_tool"], out["mcp_arguments"] = "", "", map[string]any{}
	} else {
		out["model"], out["provider"], out["params"], out["service_tier"] = "", "", map[string]any{}, ""
	}
	for k, v := range in {
		if _, ok := out[k]; ok && v != nil {
			out[k] = v
		}
	}
	return out
}

// Matches evaluates a rule's program; an evaluation error is no match.
func Matches(prg cel.Program, vars map[string]any) (bool, error) {
	v, _, err := prg.Eval(vars)
	if err != nil {
		return false, err
	}
	b, ok := v.Value().(bool)
	return ok && b, nil
}
