// Package gv1 is the gateway's provider-independent conversation schema
// for custom guardrails, "guardrail.v1" (note 07 §3–4): the payload a
// webhook guardrail receives and the verdict it returns. It is our own
// schema, not upstream's request types, so services written against it
// don't change when upstream does, and the same conversation arrives in
// the same shape whatever provider or API the client used.
package gv1

import (
	"encoding/json"
	"time"
)

// Version is the schema version sent and expected.
const Version = "v1"

// Payload is what a custom guardrail receives for one phase.
type Payload struct {
	Version   string            `json:"version"`
	Phase     string            `json:"phase"` // input | output | mcp-input | mcp-output
	RequestID string            `json:"request_id"`
	Rule      Ref               `json:"rule"`
	Profile   ProfileRef        `json:"profile"`
	Mode      string            `json:"mode"` // enforce | monitor
	Identity  Identity          `json:"identity"`
	Headers   map[string]string `json:"headers"`
	LLM       *LLM              `json:"llm,omitempty"`
	Response  *Response         `json:"response,omitempty"`
	Stream    *Stream           `json:"stream,omitempty"`
	MCP       *MCP              `json:"mcp,omitempty"`
	Callback  *Callback         `json:"callback,omitempty"`
}

// Ref names a rule.
type Ref struct {
	ID   uint   `json:"id"`
	Name string `json:"name"`
}

// ProfileRef names the profile and carries its params (config params plus
// resolved secret params).
type ProfileRef struct {
	ID     uint           `json:"id"`
	Name   string         `json:"name"`
	Params map[string]any `json:"params"`
}

// Identity is who the request is from.
type Identity struct {
	UserID            string   `json:"user_id,omitempty"`
	UserName          string   `json:"user_name,omitempty"`
	VirtualKeyID      string   `json:"virtual_key_id,omitempty"`
	VirtualKeyName    string   `json:"virtual_key_name,omitempty"`
	TeamIDs           []string `json:"team_ids"`
	BusinessUnitIDs   []string `json:"business_unit_ids"`
	CustomerID        string   `json:"customer_id,omitempty"`
	CustomerName      string   `json:"customer_name,omitempty"`
	RoleID            string   `json:"role_id,omitempty"`
	TeamNames         []string `json:"team_names,omitempty"`
	BusinessUnitNames []string `json:"business_unit_names,omitempty"`
}

// LLM is the conversation of an LLM request.
type LLM struct {
	Provider    string         `json:"provider"`
	Model       string         `json:"model"`
	RequestType string         `json:"request_type"`
	Params      map[string]any `json:"params"`
	System      []Part         `json:"system"`
	Tools       []Tool         `json:"tools"`
	Messages    []Message      `json:"messages"`
}

// Tool is a tool the model may call.
type Tool struct {
	Name             string          `json:"name"`
	Description      string          `json:"description,omitempty"`
	ParametersSchema json.RawMessage `json:"parameters_schema,omitempty"`
}

// Message is one conversation turn. Index is its position in the original
// conversation (stable when turns are trimmed).
type Message struct {
	Index int    `json:"index"`
	Role  string `json:"role"` // system | user | assistant | tool
	Name  string `json:"name,omitempty"`
	Parts []Part `json:"parts"`
}

// Part is one piece of a message. Path ("m3.p0", "s0.p1", "r.p0",
// "a.p0") anchors spans and replacements.
type Part struct {
	Path string `json:"path"`
	Type string `json:"type"` // text | refusal | reasoning | image | file | audio | tool_call | tool_result

	Text *string `json:"text,omitempty"`

	// image | file | audio
	MediaType string `json:"media_type,omitempty"`
	URL       string `json:"url,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Size      int    `json:"size,omitempty"`
	Data      string `json:"data,omitempty"` // base64, only with include_media
	Filename  string `json:"filename,omitempty"`

	// tool_call
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Arguments json.RawMessage `json:"arguments,omitempty"`

	// tool_result
	ToolCallID string `json:"tool_call_id,omitempty"`
	Parts      []Part `json:"parts,omitempty"`
	IsError    bool   `json:"is_error,omitempty"`
}

// Response is the model's answer (output phase).
type Response struct {
	Message      Message `json:"message"`
	FinishReason string  `json:"finish_reason,omitempty"`
	Usage        *Usage  `json:"usage,omitempty"`
}

// Usage is the model call's token usage.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// Stream describes a streamed output call.
type Stream struct {
	State         string `json:"state"` // partial | final
	Seq           int    `json:"seq"`
	ReleasedChars int    `json:"released_chars"`
}

// MCP is a tool call through the MCP gateway.
type MCP struct {
	Client    string          `json:"client"`
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
	Result    *MCPResult      `json:"result,omitempty"`
}

// MCPResult is a tool call's result (mcp-output).
type MCPResult struct {
	Parts   []Part `json:"parts"`
	IsError bool   `json:"is_error,omitempty"`
}

// Callback lets an LLM-based guardrail call the gateway without being
// guarded itself (note 07 §6).
type Callback struct {
	BaseURL   string    `json:"base_url"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Verdict actions.
const (
	ActionAllow     = "allow"
	ActionDetect    = "detect"
	ActionRedact    = "redact"
	ActionTransform = "transform"
	ActionBlock     = "block"
)

// Verdict is what a custom guardrail returns.
type Verdict struct {
	Version      string          `json:"version"`
	Action       string          `json:"action"`
	Reason       string          `json:"reason,omitempty"`
	EntityTypes  []string        `json:"entity_types,omitempty"`
	Spans        []Span          `json:"spans,omitempty"`
	Replacements []Replacement   `json:"replacements,omitempty"`
	Usage        *VerdictUsage   `json:"usage,omitempty"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
}

// Span marks text in a part, in Unicode code points.
type Span struct {
	Path       string `json:"path"`
	Start      int    `json:"start"`
	End        int    `json:"end"`
	EntityType string `json:"entity_type"`
	Action     string `json:"action"` // detect | redact | block
}

// Replacement replaces a whole part's text (transform).
type Replacement struct {
	Path string `json:"path"`
	Text string `json:"text"`
}

// VerdictUsage is what the guardrail itself spent (display only when it
// called a provider directly).
type VerdictUsage struct {
	Provider         string             `json:"provider,omitempty"`
	Model            string             `json:"model,omitempty"`
	PromptTokens     int                `json:"prompt_tokens,omitempty"`
	CompletionTokens int                `json:"completion_tokens,omitempty"`
	UsageUnits       map[string]float64 `json:"usage_units,omitempty"`
	EstimatedCost    float64            `json:"estimated_cost,omitempty"`
}
