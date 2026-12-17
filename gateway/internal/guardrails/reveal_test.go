package guardrails

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/logstore"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestMappingStoredOnLogRow(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	db.Exec("CREATE TABLE logs (id TEXT PRIMARY KEY, redaction_mapping TEXT, created_at DATETIME)")
	m := NewMappings()
	RegisterLogHook(db, m, nil)
	m.Add("req-1", schemas.RedactionPhaseInput, map[string]string{"[US_SSN-1]": "123-45-6789"})
	m.Add("req-1", schemas.RedactionPhaseOutput, map[string]string{"[EMAIL-1]": "a@b.io"})

	type row struct{ ID, RedactionMapping string }
	entries := []*logstore.Log{{ID: "req-1"}, {ID: "req-2"}}
	if err := db.Select("id", "redaction_mapping").CreateInBatches(&entries, 10).Error; err != nil {
		t.Fatal(err)
	}
	var got []row
	db.Table("logs").Order("id").Find(&got)
	if len(got) != 2 || got[1].RedactionMapping != "" {
		t.Fatalf("rows: %+v", got)
	}
	mp, err := DecodeMapping(got[0].RedactionMapping)
	if err != nil || mp.Input["[US_SSN-1]"] != "123-45-6789" || mp.Output["[EMAIL-1]"] != "a@b.io" {
		t.Fatalf("decoded: %+v %v (%q)", mp, err, got[0].RedactionMapping)
	}
	if _, ok := m.Take("req-1"); ok {
		t.Error("mapping kept after its row was written")
	}
}
