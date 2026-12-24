package store

import "time"

// ClientRules is the one set of shell and file rules client apps apply
// (id 1). Version grows with every save, so a client can tell what it has.
type ClientRules struct {
	ID        int     `gorm:"primaryKey;autoIncrement:false"`
	Version   int64   `gorm:"not null"`
	Config    string  `gorm:"type:text;not null"` // JSON
	UpdatedBy *string `gorm:"type:varchar(64)"`
	UpdatedAt time.Time
}

func (ClientRules) TableName() string { return "gw_client_rules" }
