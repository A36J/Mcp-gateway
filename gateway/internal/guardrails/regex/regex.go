// Package regex is the gateway's regex guardrail engine (decision 6;
// research note 05 §3): custom and prebuilt RE2 patterns and keyword
// lists, each with an action (detect, block, redact), allowed values, and
// redaction strategies. It finds spans; what happens to a request is the
// guardrail plugin's to decide.
package regex

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Actions, strongest last.
const (
	ActionDetect = "detect_only"
	ActionRedact = "redact"
	ActionBlock  = "block"
)

// Redaction strategies and modes.
const (
	StrategyReplace = "replace"
	StrategyMask    = "mask"
	StrategyHash    = "hash"

	ModeRuntime    = "runtime"
	ModeLogsOnly   = "logs_only"
	ModeReversible = "runtime_reversible"
)

const defaultHoldback = 64

// Pattern is one pattern of a profile.
type Pattern struct {
	Pattern                string   `json:"pattern,omitempty"`
	Prebuilt               string   `json:"prebuilt,omitempty"`
	Description            string   `json:"description,omitempty"`
	EntityType             string   `json:"entity_type,omitempty"`
	Flags                  string   `json:"flags,omitempty"`
	Action                 string   `json:"action,omitempty"`
	RedactionStrategy      string   `json:"redaction_strategy,omitempty"`
	RedactionMode          string   `json:"redaction_mode,omitempty"`
	AllowedValues          []string `json:"allowed_values,omitempty"`
	StreamingHoldbackChars *int     `json:"streaming_holdback_chars,omitempty"`
}

// Keyword is a blocked word or phrase.
type Keyword struct {
	Keyword           string `json:"keyword"`
	Match             string `json:"match,omitempty"` // word | substring
	CaseSensitive     bool   `json:"case_sensitive,omitempty"`
	Action            string `json:"action,omitempty"`
	RedactionStrategy string `json:"redaction_strategy,omitempty"`
	RedactionMode     string `json:"redaction_mode,omitempty"`
	EntityType        string `json:"entity_type,omitempty"`
	Description       string `json:"description,omitempty"`
}

// Config is a regex profile's configuration.
type Config struct {
	Patterns     []Pattern `json:"patterns"`
	Keywords     []Keyword `json:"keywords,omitempty"`
	Timeout      int       `json:"timeout,omitempty"` // seconds
	SamplingRate *int      `json:"sampling_rate,omitempty"`
}

var (
	entityRE  = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)
	flagsOK   = []string{"", "i", "m", "s", "im", "is", "ms", "ims"}
	actions   = []string{ActionDetect, ActionBlock, ActionRedact}
	strats    = []string{StrategyReplace, StrategyMask, StrategyHash}
	modes     = []string{ModeRuntime, ModeLogsOnly, ModeReversible}
	nonAlnumU = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

func entityFrom(desc string) string {
	e := strings.Trim(strings.ToUpper(nonAlnumU.ReplaceAllString(desc, "_")), "_")
	if len(e) > 64 {
		e = e[:64]
	}
	if e == "" {
		return "REGEX_MATCH"
	}
	return e
}

// Normalize validates the configuration and fills defaults, so the stored
// form is complete. Patterns must compile under RE2.
func (c *Config) Normalize() error {
	if len(c.Patterns)+len(c.Keywords) == 0 {
		return errors.New("a regex profile needs at least one pattern or keyword")
	}
	if len(c.Patterns) > 500 || len(c.Keywords) > 500 {
		return errors.New("at most 500 patterns and 500 keywords")
	}
	if c.Timeout < 0 {
		return errors.New("timeout must not be negative")
	}
	if c.Timeout == 0 {
		c.Timeout = 5
	}
	if c.SamplingRate != nil && (*c.SamplingRate < 0 || *c.SamplingRate > 100) {
		return errors.New("sampling_rate must be 0-100")
	}
	norm := func(action, strat, mode *string, i int, what string) error {
		if *action == "" {
			*action = ActionBlock
		}
		if !slices.Contains(actions, *action) {
			return fmt.Errorf("%s %d: action must be detect_only, block or redact", what, i)
		}
		if *strat == "" {
			*strat = StrategyReplace
		}
		if !slices.Contains(strats, *strat) {
			return fmt.Errorf("%s %d: redaction_strategy must be replace, mask or hash", what, i)
		}
		if *mode == "" {
			*mode = ModeRuntime
		}
		if !slices.Contains(modes, *mode) {
			return fmt.Errorf("%s %d: redaction_mode must be runtime, logs_only or runtime_reversible", what, i)
		}
		return nil
	}
	for i := range c.Patterns {
		p := &c.Patterns[i]
		if (p.Pattern == "") == (p.Prebuilt == "") {
			return fmt.Errorf("pattern %d: set exactly one of pattern and prebuilt", i)
		}
		if p.Prebuilt != "" {
			e, ok := CatalogueEntry(p.Prebuilt)
			if !ok {
				return fmt.Errorf("pattern %d: no prebuilt pattern named %q", i, p.Prebuilt)
			}
			if p.Description == "" {
				p.Description = e.DisplayName
			}
		}
		if !slices.Contains(flagsOK, p.Flags) {
			return fmt.Errorf("pattern %d: flags must be a combination of i, m and s", i)
		}
		if p.Pattern != "" {
			if _, err := regexp.Compile(withFlags(p.Pattern, p.Flags)); err != nil {
				hint := ""
				if strings.Contains(p.Pattern, "(?=") || strings.Contains(p.Pattern, "(?!") || strings.Contains(p.Pattern, "(?<") {
					hint = " (look-around isn't supported: patterns use Go's RE2 syntax)"
				}
				return fmt.Errorf("pattern %d doesn't compile: %v%s", i, err, hint)
			}
		}
		if p.EntityType == "" {
			if p.Prebuilt != "" {
				p.EntityType = strings.ToUpper(p.Prebuilt)
			} else {
				p.EntityType = entityFrom(p.Description)
			}
		}
		if !entityRE.MatchString(p.EntityType) {
			return fmt.Errorf("pattern %d: entity_type must match [A-Z0-9_]{1,64}", i)
		}
		if err := norm(&p.Action, &p.RedactionStrategy, &p.RedactionMode, i, "pattern"); err != nil {
			return err
		}
		if p.StreamingHoldbackChars != nil && (*p.StreamingHoldbackChars < 0 || *p.StreamingHoldbackChars > 1024) {
			return fmt.Errorf("pattern %d: streaming_holdback_chars must be 0-1024", i)
		}
		var allowed []string
		for _, v := range p.AllowedValues {
			v = strings.ToLower(strings.TrimSpace(v))
			if v != "" && !slices.Contains(allowed, v) {
				allowed = append(allowed, v)
			}
		}
		p.AllowedValues = allowed
	}
	for i := range c.Keywords {
		k := &c.Keywords[i]
		if strings.TrimSpace(k.Keyword) == "" {
			return fmt.Errorf("keyword %d is empty", i)
		}
		if k.Match == "" {
			k.Match = "word"
		}
		if k.Match != "word" && k.Match != "substring" {
			return fmt.Errorf("keyword %d: match must be word or substring", i)
		}
		if k.EntityType == "" {
			k.EntityType = "KEYWORD"
		}
		if !entityRE.MatchString(k.EntityType) {
			return fmt.Errorf("keyword %d: entity_type must match [A-Z0-9_]{1,64}", i)
		}
		if err := norm(&k.Action, &k.RedactionStrategy, &k.RedactionMode, i, "keyword"); err != nil {
			return err
		}
	}
	return nil
}

func withFlags(p, flags string) string {
	if flags == "" {
		return p
	}
	return "(?" + flags + ")" + p
}

// rule is a compiled pattern or keyword.
type rule struct {
	re          *regexp.Regexp
	entity      string
	description string
	action      string
	strategy    string
	mode        string
	allowed     []string
	preNot      string
	postNot     *regexp.Regexp
	validate    string
	holdback    int
}

// Engine scans text with a compiled configuration.
type Engine struct {
	rules    []rule
	holdback int
}

// Compile builds an engine from a normalized configuration.
func Compile(c Config) (*Engine, error) {
	e := &Engine{}
	for i, p := range c.Patterns {
		r := rule{entity: p.EntityType, description: p.Description, action: p.Action, strategy: p.RedactionStrategy,
			mode: p.RedactionMode, allowed: p.AllowedValues, holdback: defaultHoldback}
		src := p.Pattern
		if p.Prebuilt != "" {
			ce, ok := CatalogueEntry(p.Prebuilt)
			if !ok {
				return nil, fmt.Errorf("pattern %d: no prebuilt pattern named %q", i, p.Prebuilt)
			}
			src, r.preNot, r.validate = ce.Pattern, ce.PreNot, ce.Validate
			if ce.PostNot != "" {
				r.postNot = regexp.MustCompile("^" + ce.PostNot)
			}
			if ce.StreamingHoldbackChars > 0 {
				r.holdback = ce.StreamingHoldbackChars
			}
		}
		if p.StreamingHoldbackChars != nil {
			r.holdback = *p.StreamingHoldbackChars
		}
		re, err := regexp.Compile(withFlags(src, p.Flags))
		if err != nil {
			return nil, fmt.Errorf("pattern %d: %w", i, err)
		}
		if ce, ok := CatalogueEntry(p.Prebuilt); ok && p.Prebuilt != "" && ce.Longest {
			re.Longest()
		}
		r.re = re
		e.rules = append(e.rules, r)
		e.holdback = max(e.holdback, r.holdback)
	}
	for _, k := range c.Keywords {
		q := regexp.QuoteMeta(k.Keyword)
		if k.Match == "word" {
			q = `\b` + q + `\b`
		}
		if !k.CaseSensitive {
			q = "(?i)" + q
		}
		desc := k.Description
		if desc == "" {
			desc = "blocked keyword"
		}
		e.rules = append(e.rules, rule{re: regexp.MustCompile(q), entity: k.EntityType, description: desc, action: k.Action,
			strategy: k.RedactionStrategy, mode: k.RedactionMode, holdback: len(k.Keyword)})
		e.holdback = max(e.holdback, len(k.Keyword))
	}
	return e, nil
}

// Can reports whether any pattern or keyword can block, and whether any
// can rewrite text at runtime.
func (e *Engine) Can() (block, redact bool) {
	for _, r := range e.rules {
		block = block || r.action == ActionBlock
		redact = redact || (r.action == ActionRedact && r.mode != ModeLogsOnly)
	}
	return
}

// Holdback is how many trailing characters a stream must hold back so a
// match split across chunks is still found.
func (e *Engine) Holdback() int { return e.holdback }

// Span is one finding.
type Span struct {
	Start, End  int
	EntityType  string
	Description string
	Action      string
	Strategy    string
	Mode        string
}

var rank = map[string]int{ActionDetect: 0, ActionRedact: 1, ActionBlock: 2}

// Scan finds every match in text, drops allowed values and failed boundary
// checks, and merges overlapping spans (the strongest action wins).
func (e *Engine) Scan(text string) []Span {
	var spans []Span
	for _, r := range e.rules {
		for _, m := range r.re.FindAllStringIndex(text, -1) {
			if m[0] == m[1] {
				continue
			}
			match := text[m[0]:m[1]]
			if len(r.allowed) > 0 && slices.Contains(r.allowed, strings.ToLower(match)) {
				continue
			}
			if !r.boundaryOK(text, m[0], m[1]) || !validate(r.validate, match) {
				continue
			}
			spans = append(spans, Span{Start: m[0], End: m[1], EntityType: r.entity, Description: r.description,
				Action: r.action, Strategy: r.strategy, Mode: r.mode})
		}
	}
	return Merge(spans)
}

func (r rule) boundaryOK(text string, start, end int) bool {
	if r.postNot != nil && end < len(text) && r.postNot.MatchString(text[end:]) {
		return false
	}
	if r.preNot == "" || start == 0 {
		return true
	}
	prev, _ := utf8.DecodeLastRuneInString(text[:start])
	switch r.preNot {
	case "alnum_unescaped":
		if !(unicode.IsLetter(prev) || unicode.IsDigit(prev)) || prev > unicode.MaxASCII {
			return true
		}
		// A preceding escape (\n, \t, \r, \uXXXX, %XX, %25XX) isn't part of
		// a word: the key may start right after it.
		before := text[:start]
		return escapedTail.MatchString(before)
	default:
		re := preNotCache(r.preNot)
		return !re.MatchString(string(prev))
	}
}

var escapedTail = regexp.MustCompile(`(?:\\[nrt]|\\u[0-9A-Fa-f]{4}|%[0-9A-Fa-f]{2}|%25[0-9A-Fa-f]{2})$`)

var (
	preNotMu sync.Mutex
	preNotRE = map[string]*regexp.Regexp{}
)

func preNotCache(class string) *regexp.Regexp {
	preNotMu.Lock()
	defer preNotMu.Unlock()
	if re, ok := preNotRE[class]; ok {
		return re
	}
	re := regexp.MustCompile("^" + class + "$")
	preNotRE[class] = re
	return re
}

func validate(name, s string) bool {
	switch name {
	case "us_ssn":
		if len(s) != 9 {
			return false
		}
		area, group, serial := s[:3], s[3:5], s[5:]
		return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
	}
	return true
}

// Merge sorts spans and merges overlapping ones: the merged span covers
// both, and takes the strongest action (block > redact > detect) with its
// entity type and redaction settings.
func Merge(spans []Span) []Span {
	if len(spans) < 2 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].Start != spans[j].Start {
			return spans[i].Start < spans[j].Start
		}
		return spans[i].End > spans[j].End
	})
	out := []Span{spans[0]}
	for _, s := range spans[1:] {
		last := &out[len(out)-1]
		if s.Start < last.End {
			if s.End > last.End {
				last.End = s.End
			}
			if stronger(s, *last) {
				last.EntityType, last.Description, last.Action, last.Strategy, last.Mode = s.EntityType, s.Description, s.Action, s.Strategy, s.Mode
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// modeRank orders redaction modes when redact spans overlap: a span that
// rewrites the payload wins over one that only redacts the logs.
var modeRank = map[string]int{ModeLogsOnly: 0, ModeReversible: 1, ModeRuntime: 1, "": 1}

func stronger(a, b Span) bool {
	if rank[a.Action] != rank[b.Action] {
		return rank[a.Action] > rank[b.Action]
	}
	return a.Action == ActionRedact && modeRank[a.Mode] > modeRank[b.Mode]
}

// HashKey keys the hash strategy's tokens (an HMAC, so a token can't be
// reversed by hashing candidate values). SetHashKey sets it at startup;
// until then a random per-process key is used.
var HashKey = func() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}()

// SetHashKey sets the key hash tokens are computed with.
func SetHashKey(k []byte) {
	if len(k) > 0 {
		HashKey = append([]byte(nil), k...)
	}
}

// Verdict is the strongest action among spans ("" when none).
func Verdict(spans []Span) string {
	v, best := "", -1
	for _, s := range spans {
		if rank[s.Action] > best {
			v, best = s.Action, rank[s.Action]
		}
	}
	return v
}

// Redaction is the result of applying redact spans to a text.
type Redaction struct {
	Text string
	// Literal maps the replacement tokens of non-reversible spans to
	// nothing (the original is not kept); Reversible maps placeholders to
	// originals, for runtime_reversible spans.
	Reversible map[string]string
	Literal    []string
}

// Redact replaces the redact spans whose mode is in modes. counter numbers
// reversible placeholders per entity type ([ENTITY-n]), shared across the
// texts of one phase.
func Redact(text string, spans []Span, modes []string, counter map[string]int) Redaction {
	res := Redaction{Reversible: map[string]string{}}
	var b strings.Builder
	at := 0
	for _, s := range spans {
		if s.Action != ActionRedact || !slices.Contains(modes, s.Mode) {
			continue
		}
		b.WriteString(text[at:s.Start])
		orig := text[s.Start:s.End]
		var tok string
		switch {
		case s.Mode == ModeReversible:
			counter[s.EntityType]++
			tok = fmt.Sprintf("[%s-%d]", s.EntityType, counter[s.EntityType])
			res.Reversible[tok] = orig
		case s.Strategy == StrategyMask:
			tok = "[" + s.EntityType + ":****]"
		case s.Strategy == StrategyHash:
			mac := hmac.New(sha256.New, HashKey)
			mac.Write([]byte(orig))
			tok = "[" + s.EntityType + ":" + hex.EncodeToString(mac.Sum(nil)[:8]) + "]"
		default:
			tok = "[" + s.EntityType + "]"
		}
		res.Literal = append(res.Literal, tok)
		b.WriteString(tok)
		at = s.End
	}
	b.WriteString(text[at:])
	res.Text = b.String()
	return res
}

// Catalogue is a prebuilt pattern.
type Catalogue struct {
	Name                   string `json:"name"`
	DisplayName            string `json:"display_name"`
	Category               string `json:"category"`
	Description            string `json:"description"`
	Pattern                string `json:"pattern"`
	PreNot                 string `json:"pre_not,omitempty"`
	PostNot                string `json:"post_not,omitempty"`
	Validate               string `json:"validate,omitempty"`
	Longest                bool   `json:"longest,omitempty"` // leftmost-longest matching (alternations RE2 can't backtrack into)
	StreamingHoldbackChars int    `json:"streaming_holdback_chars,omitempty"`
}

//go:embed catalogue.json
var catalogueJSON []byte

var (
	catalogueOnce sync.Once
	catalogue     []Catalogue
	catalogueByID map[string]Catalogue
)

func loadCatalogue() {
	var f struct {
		Patterns []Catalogue `json:"patterns"`
	}
	if err := json.Unmarshal(catalogueJSON, &f); err != nil {
		panic("guardrails/regex: catalogue: " + err.Error())
	}
	catalogue = f.Patterns
	catalogueByID = map[string]Catalogue{}
	for _, c := range catalogue {
		catalogueByID[c.Name] = c
	}
}

// AllCatalogue lists the prebuilt patterns.
func AllCatalogue() []Catalogue {
	catalogueOnce.Do(loadCatalogue)
	return catalogue
}

// CatalogueEntry finds a prebuilt pattern by name.
func CatalogueEntry(name string) (Catalogue, bool) {
	catalogueOnce.Do(loadCatalogue)
	c, ok := catalogueByID[name]
	return c, ok
}

// PIITemplate is the "PII Detection" template: email, US phone, SSN,
// card numbers and IPv4.
var PIITemplate = []string{"email", "us_phone", "us_ssn", "credit_card", "ipv4"}
