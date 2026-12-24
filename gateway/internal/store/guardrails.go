package store

import "time"

// Guardrails (decision 6; research note 05): rules select requests with a
// CEL expression and run an ordered list of profiles: regex, or custom code
// behind a webhook (decision 15).

// GuardrailRule is one rule (note 05 §2.1).
type GuardrailRule struct {
	ID                          uint   `gorm:"primaryKey;autoIncrement"`
	Name                        string `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_gr_name"`
	Description                 string `gorm:"type:text"`
	Enabled                     bool   `gorm:"not null;default:true"`
	Target                      string `gorm:"type:varchar(8);not null;default:'llm'"`
	CELExpression               string `gorm:"column:cel_expression;type:text;not null"`
	Query                       string `gorm:"type:text"` // JSON, builder state
	ApplyTo                     string `gorm:"type:varchar(8);not null"`
	SamplingRate                int    `gorm:"not null;default:100"`
	Timeout                     int    `gorm:"not null;default:60"` // seconds
	SendAllConversationTurns    *bool
	MaxTurnsToSend              *int
	ExcludeSystemPrompt         bool    `gorm:"not null;default:false"`
	EvaluationMode              string  `gorm:"type:varchar(16);not null;default:'bundled'"`
	StreamReplayEventIntervalMs int     `gorm:"not null;default:0"`
	OutputMode                  string  `gorm:"type:varchar(16);not null;default:'enforce'"`
	InputTiming                 string  `gorm:"type:varchar(16);not null;default:'pre_call'"`
	FailClosed                  bool    `gorm:"not null;default:false"`
	ProfileExecutionMode        string  `gorm:"type:varchar(16);not null;default:'independent'"`
	CreatedBy                   *string `gorm:"type:varchar(64)"`
	CreatedAt                   time.Time
	UpdatedAt                   time.Time
}

func (GuardrailRule) TableName() string { return "gw_guardrail_rules" }

// GuardrailProfile is a configured guardrail: provider "regex" or
// "webhook" (custom code).
type GuardrailProfile struct {
	ID           uint    `gorm:"primaryKey;autoIncrement"`
	ProviderName string  `gorm:"type:varchar(32);not null;uniqueIndex:idx_gw_gp_name,priority:1"`
	PolicyName   string  `gorm:"type:varchar(255);not null;uniqueIndex:idx_gw_gp_name,priority:2"`
	Enabled      bool    `gorm:"not null;default:true"`
	Config       string  `gorm:"type:text;not null"` // JSON (regex.Config or webhook.Config, whose literal secrets are encrypted)
	CreatedBy    *string `gorm:"type:varchar(64)"`
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func (GuardrailProfile) TableName() string { return "gw_guardrail_profiles" }

// GuardrailRuleProfile orders a rule's profiles.
type GuardrailRuleProfile struct {
	RuleID    uint `gorm:"primaryKey"`
	ProfileID uint `gorm:"primaryKey;index"`
	Position  int  `gorm:"not null"`
}

func (GuardrailRuleProfile) TableName() string { return "gw_guardrail_rule_profiles" }
