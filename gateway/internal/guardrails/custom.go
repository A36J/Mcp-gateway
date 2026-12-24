package guardrails

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/regex"
	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/webhook"
	"github.com/maximhq/bifrost/core/schemas"
)

// Custom (code) guardrails: profiles whose verdict comes from the
// operator's own service (note 07).

// Caller asks a custom guardrail for its verdict; *webhook.Client is one.
type Caller interface {
	Call(ctx context.Context, cfg *webhook.Config, p *gv1.Payload, slots map[string]gv1.Slot) (*gv1.Verdict, time.Duration, error)
}

// Call is one payload for a custom guardrail (a response has one per
// choice).
type Call struct {
	Payload *gv1.Payload
	Slots   map[string]gv1.Slot
	// Done runs when the call has ended (it revokes the callback token).
	Done func()
}

// finding is a custom profile's result, mapped onto the evaluation's
// texts.
type finding struct {
	profile *CompiledProfile
	err     error
	action  string // gv1 action, the strongest of the verdict and its spans
	reason  string
	types   []string
	spans   [][]regex.Span    // redact spans per text, over the originals
	set     map[string]string // transformed parts
	usage   *gv1.VerdictUsage
}

// customProfiles calls every matched custom profile, the rules in
// parallel, and merges the findings in rule and profile order. It returns
// the parts to transform.
func (e *evaluation) customProfiles(matches []match) map[string]string {
	results := make([][]finding, len(matches))
	var wg sync.WaitGroup
	for i := range matches {
		m := &matches[i]
		if !slices.ContainsFunc(m.profiles, func(p *CompiledProfile) bool { return p.Webhook != nil }) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = e.runRule(m)
		}()
	}
	wg.Wait()

	transforms, owner := map[string]string{}, map[string]*match{}
	for i := range results {
		m := &matches[i]
		for _, f := range results[i] {
			if f.err != nil {
				if errors.Is(f.err, webhook.ErrTooLarge) && !m.monitor {
					// The sender controls the size, so this can't be a way
					// around the check, whatever the rule's fail_closed.
					e.block(m.rule, f.profile, fmt.Sprintf("Blocked by guardrail %q: the content is too large to be checked", f.profile.Name), []string{"GUARDRAIL_UNAVAILABLE"}, codeUnavailable)
					break
				}
				if e.unavailable(m, f.profile, f.err.Error()) {
					break
				}
				continue
			}
			e.judgeCall(m, f)
			if f.action == gv1.ActionAllow {
				continue
			}
			reason := f.reason
			if f.action == gv1.ActionBlock {
				if reason == "" {
					reason = "content not allowed"
				}
				reason = fmt.Sprintf("Blocked by guardrail %q: %s", f.profile.Name, reason)
				if m.monitor {
					e.detect(m.rule, f.profile, reason, f.types, schemas.GuardrailDetectionActionBlock, false)
					continue
				}
				e.block(m.rule, f.profile, reason, f.types, "")
				break // a block stops the rule
			}
			if reason == "" {
				reason = "matched " + strings.Join(f.types, ", ")
				if len(f.types) == 0 {
					reason = map[bool]string{true: "text rewritten", false: "flagged"}[f.action == gv1.ActionTransform]
				}
			}
			e.detect(m.rule, f.profile, reason, f.types, f.action, !m.monitor)
			if m.monitor {
				continue
			}
			for t := range f.spans {
				e.redact[t] = append(e.redact[t], f.spans[t]...)
			}
			for path, to := range f.set {
				if was, ok := transforms[path]; ok && was != to && owner[path] != m {
					// Two rules rewrote the same part differently, each
					// without seeing the other's: neither result is safe.
					e.block(m.rule, f.profile, fmt.Sprintf("Blocked by guardrail %q: it conflicts with another guardrail's rewrite", f.profile.Name), nil, codeUnavailable)
					return nil
				} else if ok && was != to && m.rule.Row.ProfileExecutionMode != "chained" {
					e.block(m.rule, f.profile, fmt.Sprintf("Blocked by guardrail %q: it conflicts with another profile's rewrite", f.profile.Name), nil, codeUnavailable)
					return nil
				}
				transforms[path], owner[path] = to, m
			}
		}
	}
	return transforms
}

// judgeCall records what the service says it spent, as usage units: they
// are display only, because a call it made through the gateway is already
// charged to its own key.
func (e *evaluation) judgeCall(m *match, f finding) {
	u := f.usage
	if u == nil {
		return
	}
	units := map[string]int{}
	for k, v := range u.UsageUnits {
		units[k] = int(v)
	}
	if u.PromptTokens > 0 {
		units["prompt_tokens"] = u.PromptTokens
	}
	if u.CompletionTokens > 0 {
		units["completion_tokens"] = u.CompletionTokens
	}
	ruleID, profID := m.rule.Row.ID, f.profile.ID
	e.out.JudgeCalls = append(e.out.JudgeCalls, schemas.BifrostGuardrailJudgeCall{Phase: e.req.Phase, RuleID: &ruleID, RuleName: m.rule.Row.Name,
		ProfileID: &profID, GuardrailName: f.profile.Name, GuardrailProvider: ProviderWebhook, Action: f.action, Reason: f.reason,
		UsageUnits: units, EstimatedCost: max(0, u.EstimatedCost)})
}

// runRule runs a rule's custom profiles: all at once, or in order for a
// chained rule, each seeing the text as the earlier ones rewrote it. It
// only reads the evaluation.
func (e *evaluation) runRule(m *match) []finding {
	chained := m.rule.Row.ProfileExecutionMode == "chained"
	out := make([]finding, 0, len(m.profiles))
	if !chained {
		res := make([]*finding, len(m.profiles))
		var wg sync.WaitGroup
		for i, p := range m.profiles {
			if p.Webhook == nil || !e.runs(m, p) {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				f := e.runProfile(m, p, nil)
				res[i] = &f
			}()
		}
		wg.Wait()
		for _, f := range res {
			if f != nil {
				out = append(out, *f)
			}
		}
		return out
	}
	v := &view{spans: make([][]regex.Span, len(e.orig)), set: map[string]string{}}
	for i, p := range m.profiles {
		if p.Webhook == nil {
			for t := range m.spans[i] {
				v.spans[t] = append(v.spans[t], redactOnly(m.spans[i][t])...)
			}
			continue
		}
		if !e.runs(m, p) {
			continue
		}
		f := e.runProfile(m, p, v)
		out = append(out, f)
		if f.err != nil {
			continue
		}
		if f.action == gv1.ActionBlock {
			break
		}
		for t := range f.spans {
			v.spans[t] = append(v.spans[t], f.spans[t]...)
		}
		for path, to := range f.set {
			v.set[path] = to
		}
	}
	return out
}

func (e *evaluation) runs(m *match, p *CompiledProfile) bool {
	return !e.req.FindOnly || streamRedactor(m.rule, p, e.req.Phase)
}

// view is a chained rule's text so far: redactions over the originals and
// replaced parts.
type view struct {
	spans [][]regex.Span
	set   map[string]string
}

// piece maps a rendered text back to the original it came from.
type piece struct {
	text string
	// cuts are the replaced ranges: [from,to) in text stands for
	// [start,end) in the original.
	cuts []struct{ from, to, start, end int }
}

func render(orig string, spans []regex.Span) piece {
	var p piece
	var b strings.Builder
	at := 0
	for _, s := range regex.Merge(slices.Clone(spans)) {
		b.WriteString(orig[at:s.Start])
		from := b.Len()
		b.WriteString(tokenOf(s, orig[s.Start:s.End]))
		p.cuts = append(p.cuts, struct{ from, to, start, end int }{from, b.Len(), s.Start, s.End})
		at = s.End
	}
	b.WriteString(orig[at:])
	p.text = b.String()
	return p
}

// back maps [from,to) of the rendered text to the original; a range that
// touches a replaced one covers all of its original.
func (p piece) back(from, to int) (int, int) {
	pos := func(n int, end bool) int {
		shift := 0
		for _, c := range p.cuts {
			if n <= c.from {
				break
			}
			if n < c.to {
				if end {
					return c.end
				}
				return c.start
			}
			shift = c.end - c.to
		}
		return n + shift
	}
	return pos(from, false), pos(to, true)
}

// runProfile calls one custom profile for every payload and maps the
// verdicts back.
func (e *evaluation) runProfile(m *match, p *CompiledProfile, v *view) (f finding) {
	defer func() {
		// It runs on its own goroutine, where a panic would end the
		// process; it counts as a failed evaluation instead.
		if r := recover(); r != nil {
			f.err = fmt.Errorf("internal error: %v", r)
		}
	}()
	f = finding{profile: p, action: gv1.ActionAllow, spans: make([][]regex.Span, len(e.orig)), set: map[string]string{}}
	cfg := *p.Webhook
	if t := m.rule.Row.Timeout; t > 0 && t < cfg.Timeout {
		cfg.Timeout = t
	}
	ctx := e.req.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	// The calls (one per answer) run at once, within one timeout; their
	// verdicts are merged in order.
	type result struct {
		slots   map[string]gv1.Slot
		seen    map[string]piece // what the service sees of each text part
		verdict *gv1.Verdict
		err     error
	}
	calls := e.req.Calls(m.rule, p)
	results := make([]result, len(calls))
	var wg sync.WaitGroup
	for i, c := range calls {
		res := &results[i]
		res.slots, res.seen = c.Slots, map[string]piece{}
		if v != nil {
			res.slots = e.applyView(c, v, res.seen)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.Done != nil {
				defer c.Done()
			}
			defer func() {
				if r := recover(); r != nil {
					res.err = fmt.Errorf("internal error: %v", r)
				}
			}()
			res.verdict, _, res.err = e.req.Caller.Call(ctx, &cfg, c.Payload, res.slots)
		}()
	}
	wg.Wait()
	for _, res := range results {
		err := res.err
		if err == nil {
			err = e.collect(&f, &cfg, res.verdict, res.slots, res.seen, v)
		}
		if err != nil {
			f.err = err
			return f
		}
	}
	return f
}

// applyView rewrites a payload to a chained rule's current text. The slots
// it returns read that text, so verdicts are checked against it.
func (e *evaluation) applyView(c Call, v *view, seen map[string]piece) map[string]gv1.Slot {
	slots := map[string]gv1.Slot{}
	byPath := map[string][]int{}
	for i, t := range e.req.Texts {
		byPath[t.Path] = append(byPath[t.Path], i)
	}
	for path, sl := range c.Slots {
		slots[path] = sl
		was := sl.Get()
		now := was
		if to, ok := v.set[path]; ok {
			now = to
		} else if sl.JSON {
			red := map[string]string{}
			for _, i := range byPath[path] {
				if len(v.spans[i]) > 0 {
					red[e.orig[i]] = render(e.orig[i], v.spans[i]).text
				}
			}
			if len(red) > 0 {
				for _, l := range jsonTexts(func() string { return now }, func(s string) { now = s }) {
					if to, ok := red[l.Get()]; ok {
						l.Set(to)
					}
				}
			}
		} else if ix := byPath[path]; len(ix) == 1 && len(v.spans[ix[0]]) > 0 {
			pc := render(e.orig[ix[0]], v.spans[ix[0]])
			seen[path] = pc
			now = e.req.Texts[ix[0]].Prefix + pc.text
		}
		if now != was {
			c.Payload.Replace(path, now)
			slots[path] = gv1.Slot{Get: func() string { return now }, Set: sl.Set, JSON: sl.JSON}
		}
	}
	return slots
}

var actionRank = map[string]int{gv1.ActionAllow: 0, gv1.ActionDetect: 1, gv1.ActionRedact: 2, gv1.ActionTransform: 3, gv1.ActionBlock: 4}

// entity makes a service's entity type safe to show in place of content.
func entity(s string) string {
	s = strings.Trim(strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		case (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
			return r
		}
		return '_'
	}, s), "_")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		return "CUSTOM"
	}
	return s
}

// collect adds a verdict to the profile's finding.
func (e *evaluation) collect(f *finding, cfg *webhook.Config, v *gv1.Verdict, slots map[string]gv1.Slot, seen map[string]piece, vw *view) error {
	addType := func(t string) {
		if t = entity(t); !slices.Contains(f.types, t) {
			f.types = append(f.types, t)
		}
	}
	for _, t := range v.EntityTypes {
		addType(t)
	}
	action := v.Action
	for _, s := range v.Spans {
		if actionRank[s.Action] > actionRank[action] {
			action = s.Action
		}
		addType(s.EntityType)
		if s.Action != gv1.ActionRedact {
			continue
		}
		full := slots[s.Path].Get()
		from, to := gv1.ByteOffset(full, s.Start), gv1.ByteOffset(full, s.End)
		sp := regex.Span{EntityType: entity(s.EntityType), Action: regex.ActionRedact, Strategy: cfg.RedactionStrategy, Mode: cfg.RedactionMode}
		if vw != nil {
			if cur, ok := vw.set[s.Path]; ok {
				// Already rewritten in this chain: redact the rewrite.
				f.set[s.Path] = replaceIn(f.set, s.Path, cur, full[from:to], tokenOf(sp, full[from:to]))
				continue
			}
		}
		i := slices.IndexFunc(e.req.Texts, func(t Text) bool { return t.Path == s.Path && !t.Leaf })
		if i < 0 {
			return fmt.Errorf("span on %q, which can't be redacted", s.Path)
		}
		skip := len(e.req.Texts[i].Prefix)
		from, to = max(from-skip, 0), to-skip
		if to <= from {
			continue // it has already left
		}
		if pc, ok := seen[s.Path]; ok {
			from, to = pc.back(from, to)
		}
		sp.Start, sp.End = from, min(to, len(e.orig[i]))
		f.spans[i] = append(f.spans[i], sp)
	}
	for _, r := range v.Replacements {
		if slices.ContainsFunc(e.req.Texts, func(t Text) bool { return t.Path == r.Path && t.Prefix != "" }) {
			return fmt.Errorf("a transform of a stream that has started: declare the %q capability", webhook.CapTransform)
		}
		f.set[r.Path] = r.Text
	}
	if actionRank[action] > actionRank[f.action] {
		f.action = action
	}
	if v.Reason != "" && (f.reason == "" || action == gv1.ActionBlock) {
		f.reason = v.Reason
	}
	if u := v.Usage; u != nil {
		if f.usage == nil {
			f.usage = &gv1.VerdictUsage{UsageUnits: map[string]float64{}}
		}
		f.usage.PromptTokens += max(0, u.PromptTokens)
		f.usage.CompletionTokens += max(0, u.CompletionTokens)
		f.usage.EstimatedCost += u.EstimatedCost
		for k, n := range u.UsageUnits {
			f.usage.UsageUnits[k] += n
		}
	}
	return nil
}

func replaceIn(set map[string]string, path, cur, old, token string) string {
	if v, ok := set[path]; ok {
		cur = v
	}
	if old == "" {
		return cur
	}
	return strings.ReplaceAll(cur, old, token)
}
