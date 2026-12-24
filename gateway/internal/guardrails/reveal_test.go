package guardrails

import (
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/logstore"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestLogHookStampsRows(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("CREATE TABLE logs (id TEXT PRIMARY KEY, redaction_mapping TEXT, content_summary TEXT, created_at DATETIME)")
	RegisterLogHook(db, nil)
	data := &schemas.RedactionData{}
	data.ReversibleMappings.MergePhase(schemas.RedactionPhaseInput, map[string]string{"[US_SSN-1]": "123-45-6789"})
	data.LiteralReplacements.MergePhase(schemas.RedactionPhaseInput, map[string]string{"bob@corp.com": "[EMAIL]"})
	entries := []*logstore.Log{{ID: "req-1", ContentSummary: "mail bob@corp.com", RedactionData: data}, {ID: "req-2"}}
	if err := db.Select("id", "redaction_mapping", "content_summary").CreateInBatches(&entries, 10).Error; err != nil {
		t.Fatal(err)
	}
	type row struct{ ID, RedactionMapping, ContentSummary string }
	var got []row
	db.Table("logs").Order("id").Find(&got)
	if len(got) != 2 || got[1].RedactionMapping != "" {
		t.Fatalf("rows: %+v", got)
	}
	if strings.Contains(got[0].ContentSummary, "bob@corp.com") || got[0].ContentSummary != "mail [EMAIL]" {
		t.Errorf("logs_only literal not applied: %q", got[0].ContentSummary)
	}
	mp, err := DecodeMapping(got[0].RedactionMapping)
	if err != nil || mp.Input["[US_SSN-1]"] != "123-45-6789" {
		t.Fatalf("decoded: %+v %v (%q)", mp, err, got[0].RedactionMapping)
	}
}
