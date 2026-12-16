package audit

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newRecorder(t *testing.T, cfg Config) (*Recorder, *gorm.DB) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if dsn := os.Getenv("GW_TEST_POSTGRES_DSN"); dsn != "" {
		if db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}); err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public").Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	r, err := New(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r, db
}

func record(t *testing.T, r *Recorder, name string, when time.Time) {
	t.Helper()
	if err := r.Record(context.Background(), &store.AuditEvent{EventName: name, Action: "update", EventTime: when, InitiatorID: "u1"}); err != nil {
		t.Fatal(err)
	}
}

func TestSignChainAndTamper(t *testing.T) {
	r, db := newRecorder(t, Config{})
	now := time.Now()
	for i := 0; i < 5; i++ {
		record(t, r, "virtual_key.updated", now)
	}
	if rep := r.VerifyChain(context.Background()); !rep.Valid || rep.Checked != 5 {
		t.Fatalf("clean chain: %+v", rep)
	}
	var e store.AuditEvent
	db.First(&e, "seq = ?", 3)
	if v := r.Keys.Verify(&e); !v.Valid || v.KeyID != "generated" || !strings.HasPrefix(e.Signature, "v2:generated:") {
		t.Fatalf("row verify: %+v %s", v, e.Signature)
	}

	// Editing a signed field breaks the row.
	db.Model(&store.AuditEvent{}).Where("seq = ?", 3).Update("event_name", "virtual_key.viewed")
	if rep := r.VerifyChain(context.Background()); rep.Valid || rep.BadSeq != 3 {
		t.Fatalf("edited row not caught: %+v", rep)
	}
	db.Model(&store.AuditEvent{}).Where("seq = ?", 3).Update("event_name", "virtual_key.updated")

	// Deleting a middle row, or the last row, is caught.
	db.Where("seq = ?", 2).Delete(&store.AuditEvent{})
	if rep := r.VerifyChain(context.Background()); rep.Valid || !strings.Contains(rep.Reason, "missing") {
		t.Fatalf("deleted middle row not caught: %+v", rep)
	}
}

func TestDeletedTailIsCaught(t *testing.T) {
	r, db := newRecorder(t, Config{})
	for i := 0; i < 3; i++ {
		record(t, r, "team.created", time.Now())
	}
	db.Where("seq = ?", 3).Delete(&store.AuditEvent{})
	if rep := r.VerifyChain(context.Background()); rep.Valid {
		t.Fatalf("deleted tail not caught: %+v", rep)
	}
}

func TestRetentionCheckpointKeepsChainValid(t *testing.T) {
	r, _ := newRecorder(t, Config{RetentionDays: 30})
	old := time.Now().AddDate(0, 0, -40)
	for i := 0; i < 3; i++ {
		record(t, r, "team.created", old)
	}
	for i := 0; i < 2; i++ {
		record(t, r, "team.updated", time.Now())
	}
	n, err := r.Purge(context.Background())
	if err != nil || n != 3 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if rep := r.VerifyChain(context.Background()); !rep.Valid {
		t.Fatalf("chain after a purge: %+v", rep)
	}
	// A second purge (nothing old) is a no-op and stays valid.
	if n, _ := r.Purge(context.Background()); n != 0 {
		t.Fatalf("second purge deleted %d", n)
	}
}

func TestKeyRotationVerifiesOldRows(t *testing.T) {
	k1 := strings.Repeat("a", 32)
	k2 := strings.Repeat("b", 32)
	r, db := newRecorder(t, Config{HMACKeys: []KeyConf{{ID: "k1", Key: k1}}})
	record(t, r, "team.created", time.Now())
	// Rotate: k2 signs, k1 still verifies.
	r2, err := New(db, Config{HMACKeys: []KeyConf{{ID: "k1", Key: k1}, {ID: "k2", Key: k2}}, ActiveKeyID: "k2"})
	if err != nil {
		t.Fatal(err)
	}
	record(t, r2, "team.updated", time.Now())
	if rep := r2.VerifyChain(context.Background()); !rep.Valid {
		t.Fatalf("rotated chain: %+v", rep)
	}
	var last store.AuditEvent
	db.Order("seq desc").First(&last)
	if !strings.HasPrefix(last.Signature, "v2:k2:") {
		t.Fatalf("new row not signed by the active key: %s", last.Signature)
	}
	// Misconfiguration is refused.
	if _, err := New(db, Config{HMACKeys: []KeyConf{{ID: "k1", Key: "short"}}}); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := New(db, Config{HMACKeys: []KeyConf{{ID: "k1", Key: k1}, {ID: "k2", Key: k2}}}); err == nil {
		t.Fatal("two keys without active_key_id accepted")
	}
}

func TestBootRecordsSettingsChangesAndDisabled(t *testing.T) {
	r, db := newRecorder(t, Config{})
	ctx := context.Background()
	if err := r.Boot(ctx, nil); err != nil {
		t.Fatal(err)
	}
	r2, _ := New(db, Config{RetentionDays: 7, Disabled: true})
	if err := r2.Boot(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var names []string
	db.Model(&store.AuditEvent{}).Order("seq").Pluck("event_name", &names)
	if strings.Join(names, ",") != "audit.settings_changed,audit.logging_disabled" {
		t.Fatalf("boot events: %v", names)
	}
	// Disabled: nothing else is recorded, and the notice isn't repeated.
	record(t, r2, "team.created", time.Now())
	_ = r2.Boot(ctx, nil)
	var n int64
	db.Model(&store.AuditEvent{}).Count(&n)
	if n != 2 {
		t.Fatalf("events while disabled: %d", n)
	}
}

func TestDiffRedactsAndCaps(t *testing.T) {
	before := json.RawMessage(`{"name":"a","value":"sk-old","nested":{"api_key":"x","url":"https://u:p@h/x?token=1"},"updated_at":"t1","budget":{"limit":10}}`)
	after := json.RawMessage(`{"name":"b","value":"sk-new","nested":{"api_key":"y","url":"https://u:p@h/x?token=2"},"updated_at":"t2","budget":{"limit":20}}`)
	cs := Diff(before, after)
	got := map[string]FieldChange{}
	for _, f := range cs.Fields {
		got[f.Path] = f
	}
	if got["name"].New != "b" || got["budget.limit"].New != float64(20) {
		t.Errorf("plain fields: %+v", cs.Fields)
	}
	if !got["value"].Redacted || got["value"].New != nil || !got["nested.api_key"].Redacted {
		t.Errorf("secrets not redacted: %+v", cs.Fields)
	}
	if _, ok := got["updated_at"]; ok {
		t.Error("bookkeeping field kept")
	}
	if s, _ := got["nested.url"].New.(string); strings.Contains(s, "u:p") || strings.Contains(s, "token=2") {
		t.Errorf("URL credentials kept: %v", s)
	}
	big := map[string]int{}
	for i := 0; i < 500; i++ {
		big[strings.Repeat("f", 3)+string(rune('a'+i%26))+strings.Repeat("x", i%7)+string(rune('A'+i/26))] = i
	}
	b, _ := json.Marshal(big)
	if cs := Diff(nil, b); !cs.Truncated || len(cs.Fields) > maxFields {
		t.Errorf("cap: %d fields truncated=%v", len(cs.Fields), cs.Truncated)
	}
}

func TestLongChainVerifies(t *testing.T) {
	r, _ := newRecorder(t, Config{})
	for i := 0; i < 1203; i++ {
		record(t, r, "x.updated", time.Time{})
	}
	if rep := r.VerifyChain(context.Background()); !rep.Valid || rep.Checked != 1203 {
		t.Fatalf("chain of 1203: %+v", rep)
	}
}

func TestPurgeOfEveryRowStaysValid(t *testing.T) {
	r, _ := newRecorder(t, Config{RetentionDays: 1})
	old := time.Now().Add(-72 * time.Hour)
	for i := 0; i < 3; i++ {
		record(t, r, "x.updated", old)
	}
	if n, err := r.Purge(context.Background()); err != nil || n != 3 {
		t.Fatalf("purge: %d %v", n, err)
	}
	if rep := r.VerifyChain(context.Background()); !rep.Valid {
		t.Fatalf("after purging everything: %+v", rep)
	}
	record(t, r, "x.updated", time.Time{})
	if rep := r.VerifyChain(context.Background()); !rep.Valid || rep.Checked != 2 {
		t.Fatalf("after a new row: %+v", rep)
	}
	// A second purge removes the old checkpoint too and still verifies.
	r.Now = func() time.Time { return time.Now().UTC().Add(72 * time.Hour) }
	if _, err := r.Purge(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rep := r.VerifyChain(context.Background()); !rep.Valid {
		t.Fatalf("after a second purge: %+v", rep)
	}
}

func TestOversizedFieldsAreStillRecorded(t *testing.T) {
	r, db := newRecorder(t, Config{})
	e := &store.AuditEvent{EventName: "x.updated", Action: "update", InitiatorID: "u1",
		UserAgent: strings.Repeat("A", 600), TargetName: strings.Repeat("é", 300) + "\x00", RequestPath: "/a\xff"}
	if err := r.Record(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	var got store.AuditEvent
	db.First(&got, "id = ?", e.ID)
	if len(got.UserAgent) != 512 || len([]rune(got.TargetName)) != 255 || strings.Contains(got.TargetName, "\x00") {
		t.Errorf("not cut: ua %d name %d", len(got.UserAgent), len([]rune(got.TargetName)))
	}
	if rep := r.VerifyChain(context.Background()); !rep.Valid {
		t.Fatalf("chain: %+v", rep)
	}
}

func TestRolledBackHeadIsCaught(t *testing.T) {
	r, db := newRecorder(t, Config{})
	for i := 0; i < 3; i++ {
		record(t, r, "x.updated", time.Time{})
	}
	var second store.AuditEvent
	db.First(&second, "seq = ?", 2)
	db.Where("seq = ?", 3).Delete(&store.AuditEvent{})
	db.Model(&store.AuditState{}).Where("id = ?", 1).Updates(map[string]any{"chain_head_seq": 2, "chain_head_hash": second.RowHash})
	if rep := r.VerifyChain(context.Background()); rep.Valid {
		t.Fatal("a tail deleted with the head moved back verified")
	}
}

func TestKeyIDsAreBoundToTheirSecret(t *testing.T) {
	if _, _, err := (Config{HMACKeys: []KeyConf{{ID: "generated", Key: strings.Repeat("k", 32)}}, ActiveKeyID: "generated"}).Keys(); err == nil {
		t.Error("the reserved id was accepted")
	}
	r, db := newRecorder(t, Config{HMACKeys: []KeyConf{{ID: "k1", Key: strings.Repeat("a", 32)}}})
	record(t, r, "x.updated", time.Time{})
	if _, err := New(db, Config{HMACKeys: []KeyConf{{ID: "k1", Key: strings.Repeat("b", 32)}}}); err == nil {
		t.Error("a new secret under an old id was accepted")
	}
}

func TestSecretNamesInAnyCase(t *testing.T) {
	for _, n := range []string{"apiKey", "X-Api-Key", "clientSecret", "accessToken", "client_secret", "password"} {
		if !isSecret(n) {
			t.Errorf("%s not treated as a secret", n)
		}
	}
	for _, n := range []string{"name", "message_history_count", "keyName"} {
		if isSecret(n) || isBookkeeping(n) {
			t.Errorf("%s dropped or redacted", n)
		}
	}
}
