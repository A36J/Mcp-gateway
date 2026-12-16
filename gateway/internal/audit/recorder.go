package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Recorder writes audit events: signed, and chained to the previous row.
// One server (decision 4), so a process lock orders the chain; the state
// row is also locked on Postgres.
type Recorder struct {
	DB   *gorm.DB
	Keys *Keyring
	Cfg  Config
	Now  func() time.Time

	mu      sync.Mutex
	purging sync.RWMutex // a verification never overlaps a purge
}

// New loads the keyring and returns a recorder.
func New(db *gorm.DB, cfg Config) (*Recorder, error) {
	keys, err := LoadKeyring(db, cfg)
	if err != nil {
		return nil, err
	}
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&store.AuditState{ID: 1}).Error; err != nil {
		return nil, err
	}
	r := &Recorder{DB: db, Keys: keys, Cfg: cfg, Now: func() time.Time { return time.Now().UTC() }}
	// A log written before heads were signed: sign the head it has now.
	var st store.AuditState
	if err := db.First(&st, "id = ?", 1).Error; err != nil {
		return nil, err
	}
	if st.HeadMAC == "" && st.ChainHeadSeq > 0 {
		if err := r.setHead(db, st.ChainHeadSeq, st.ChainHeadHash); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Enabled reports whether events are recorded.
func (r *Recorder) Enabled() bool { return r != nil && !r.Cfg.Disabled }

// Record completes and stores an event. Defaults: activity / info / success.
func (r *Recorder) Record(ctx context.Context, e *store.AuditEvent) error {
	if !r.Enabled() {
		return nil
	}
	return r.write(ctx, e)
}

func (r *Recorder) write(ctx context.Context, e *store.AuditEvent) error {
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	if e.EventType == "" {
		e.EventType = "activity"
	}
	if e.TypeURI == "" {
		e.TypeURI = "http://schemas.dmtf.org/cloud/audit/1.0/event"
	}
	if e.Severity == "" {
		e.Severity = "info"
	}
	if e.Outcome == "" {
		e.Outcome = "success"
	}
	if e.ObserverID == "" {
		e.ObserverID, e.ObserverName = "gateway", "gateway"
	}
	if r.Cfg.OmitIP {
		e.RequestIP, e.InitiatorHost = "", ""
	}
	// Caller-controlled values (a User-Agent, a long name) must never make
	// the insert fail, or the change would go unrecorded.
	sanitize(e)

	r.mu.Lock()
	defer r.mu.Unlock()
	// Stamped under the lock, so seq order and time order agree.
	if e.EventTime.IsZero() {
		e.EventTime = r.Now()
	}
	e.EventTime = e.EventTime.UTC().Truncate(time.Microsecond)
	e.CreatedAt = r.Now()
	return r.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		st, err := lockState(tx)
		if err != nil {
			return err
		}
		e.Seq = st.ChainHeadSeq + 1
		e.PrevHash = st.ChainHeadHash
		e.Signature = r.Keys.Sign(e)
		e.RowHash = rowHash(e.PrevHash, e.Signature)
		if err := tx.Create(e).Error; err != nil {
			return err
		}
		return r.setHead(tx, e.Seq, e.RowHash)
	})
}

// lockState reads the state row, locked on Postgres.
func lockState(tx *gorm.DB) (store.AuditState, error) {
	var st store.AuditState
	q := tx
	if tx.Dialector.Name() == "postgres" {
		q = tx.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := q.First(&st, "id = ?", 1).Error
	return st, err
}

// setHead moves the chain head, signed so the head can't be rolled back
// to hide deleted rows without the key.
func (r *Recorder) setHead(tx *gorm.DB, seq int64, hash string) error {
	return tx.Model(&store.AuditState{}).Where("id = ?", 1).
		Updates(map[string]any{"chain_head_seq": seq, "chain_head_hash": hash, "head_mac": r.Keys.SignHead(seq, hash)}).Error
}

// columnWidths are the varchar widths of the audit columns (characters).
var columnWidths = []struct {
	f func(e *store.AuditEvent) *string
	n int
}{
	{func(e *store.AuditEvent) *string { return &e.TypeURI }, 128},
	{func(e *store.AuditEvent) *string { return &e.EventType }, 16},
	{func(e *store.AuditEvent) *string { return &e.EventName }, 128},
	{func(e *store.AuditEvent) *string { return &e.Action }, 32},
	{func(e *store.AuditEvent) *string { return &e.Outcome }, 16},
	{func(e *store.AuditEvent) *string { return &e.Severity }, 8},
	{func(e *store.AuditEvent) *string { return &e.InitiatorID }, 128},
	{func(e *store.AuditEvent) *string { return &e.InitiatorType }, 64},
	{func(e *store.AuditEvent) *string { return &e.InitiatorName }, 255},
	{func(e *store.AuditEvent) *string { return &e.InitiatorHost }, 64},
	{func(e *store.AuditEvent) *string { return &e.TargetID }, 255},
	{func(e *store.AuditEvent) *string { return &e.TargetType }, 64},
	{func(e *store.AuditEvent) *string { return &e.TargetName }, 255},
	{func(e *store.AuditEvent) *string { return &e.ObserverID }, 64},
	{func(e *store.AuditEvent) *string { return &e.ObserverName }, 128},
	{func(e *store.AuditEvent) *string { return &e.ReasonCode }, 64},
	{func(e *store.AuditEvent) *string { return &e.ReasonType }, 64},
	{func(e *store.AuditEvent) *string { return &e.RequestMethod }, 16},
	{func(e *store.AuditEvent) *string { return &e.RequestPath }, 1024},
	{func(e *store.AuditEvent) *string { return &e.RequestIP }, 64},
	{func(e *store.AuditEvent) *string { return &e.UserAgent }, 512},
	{func(e *store.AuditEvent) *string { return &e.RequestID }, 128},
	{func(e *store.AuditEvent) *string { return &e.SessionID }, 128},
	{func(e *store.AuditEvent) *string { return &e.AuthMethod }, 32},
	{func(e *store.AuditEvent) *string { return &e.OnBehalfOfID }, 128},
}

// sanitize makes every string valid UTF-8 without NULs and cuts it to its
// column's width.
func sanitize(e *store.AuditEvent) {
	clean := func(v string) string {
		v = strings.ToValidUTF8(v, "\uFFFD")
		return strings.ReplaceAll(v, "\x00", "")
	}
	for _, c := range columnWidths {
		p := c.f(e)
		v := clean(*p)
		if utf8.RuneCountInString(v) > c.n {
			v = string([]rune(v)[:c.n])
		}
		*p = v
	}
	for _, p := range []*string{&e.ReasonMessage, &e.Attachments, &e.Changes, &e.Tags, &e.InitiatorTeamIDs, &e.InitiatorBusinessUnitIDs} {
		*p = clean(*p)
	}
}

// System returns an event initiated by a background job.
func System(job, name, action string) *store.AuditEvent {
	return &store.AuditEvent{EventName: name, Action: action, InitiatorID: "system:" + job,
		InitiatorType: "system", InitiatorName: job, TargetType: "system", TargetID: "audit"}
}

// Boot records configuration tamper evidence (01 §8.1): settings that
// changed since the previous boot, and the first boot with logging off.
// Config-file sections applied at startup are recorded too.
func (r *Recorder) Boot(ctx context.Context, applied []AppliedChange) error {
	keys, active, _ := r.Cfg.Keys()
	if active == "" {
		active = r.Keys.active
	}
	settings := r.Cfg.Settings(keys, active)
	var st store.AuditState
	if err := r.DB.First(&st, "id = ?", 1).Error; err != nil {
		return err
	}
	var prev map[string]any
	_ = json.Unmarshal([]byte(st.LastBootSettings), &prev)
	cur, _ := json.Marshal(settings)
	var curMap map[string]any
	_ = json.Unmarshal(cur, &curMap)
	if prev != nil && !reflect.DeepEqual(prev, curMap) {
		e := System("boot", "audit.settings_changed", "update")
		e.Severity = "high"
		before, _ := json.Marshal(prev)
		changes, _ := json.Marshal(Diff(before, cur))
		e.Changes = string(changes)
		if err := r.write(ctx, e); err != nil { // even when logging is now off
			return err
		}
	}
	if r.Cfg.Disabled && !st.LoggingDisabledRecorded {
		e := System("boot", "audit.logging_disabled", "disable")
		e.Severity = "high"
		if err := r.write(ctx, e); err != nil {
			return err
		}
		r.DB.Model(&store.AuditState{}).Where("id = ?", 1).Update("logging_disabled_recorded", true)
	} else if !r.Cfg.Disabled && st.LoggingDisabledRecorded {
		r.DB.Model(&store.AuditState{}).Where("id = ?", 1).Update("logging_disabled_recorded", false)
	}
	r.DB.Model(&store.AuditState{}).Where("id = ?", 1).Update("last_boot_settings", string(cur))
	for _, a := range applied {
		e := System("boot", a.EventName, "update")
		e.TargetType, e.TargetID, e.TargetName = a.TargetType, a.TargetID, a.TargetID
		if err := r.Record(ctx, e); err != nil {
			return err
		}
	}
	return nil
}

// AppliedChange is a config.json section applied at startup.
type AppliedChange struct{ EventName, TargetType, TargetID string }

// Purge deletes events older than the retention period and writes a
// signed checkpoint naming the first kept row, so chain verification
// restarts there. Rows go by seq, from the start of the chain up to the
// first row inside the retention period, so a row is never removed from
// the middle. Delete and checkpoint are one transaction, under the same
// lock as writes. It returns how many rows were deleted.
func (r *Recorder) Purge(ctx context.Context) (int64, error) {
	if r == nil || r.Cfg.RetentionDays <= 0 {
		return 0, nil
	}
	r.purging.Lock()
	defer r.purging.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	var deleted int64
	err := r.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		st, err := lockState(tx)
		if err != nil {
			return err
		}
		cutoff := r.Now().AddDate(0, 0, -r.Cfg.RetentionDays)
		var keep store.AuditEvent
		bound := st.ChainHeadSeq + 1 // no row is recent enough: delete them all
		if tx.Where("event_time >= ?", cutoff).Order("seq").Take(&keep).Error == nil {
			bound = keep.Seq
		}
		res := tx.Where("seq < ?", bound).Delete(&store.AuditEvent{})
		if res.Error != nil || res.RowsAffected == 0 {
			return res.Error
		}
		deleted = res.RowsAffected
		// The first kept row; when none is left, the checkpoint itself is
		// the first row, and names itself.
		firstSeq, firstPrev := st.ChainHeadSeq+1, st.ChainHeadHash
		if bound <= st.ChainHeadSeq {
			firstSeq, firstPrev = keep.Seq, keep.PrevHash
		}
		e := System("retention", "audit.retention_purged", "delete")
		e.ID = uuid.NewString()
		e.EventType, e.TypeURI, e.Severity, e.Outcome = "activity", "http://schemas.dmtf.org/cloud/audit/1.0/event", "info", "success"
		e.ObserverID, e.ObserverName = "gateway", "gateway"
		e.EventTime = r.Now().UTC().Truncate(time.Microsecond)
		e.CreatedAt = r.Now()
		e.ReasonMessage = fmt.Sprintf("deleted %d events older than %d days", deleted, r.Cfg.RetentionDays)
		e.ReasonCode = fmt.Sprintf("first_kept_seq=%d", firstSeq)
		cp, _ := json.Marshal(map[string]any{"first_kept_seq": firstSeq, "first_kept_prev_hash": firstPrev, "deleted": deleted})
		e.Changes = string(cp) // signed (attachments are not)
		e.Seq, e.PrevHash = st.ChainHeadSeq+1, st.ChainHeadHash
		e.Signature = r.Keys.Sign(e)
		e.RowHash = rowHash(e.PrevHash, e.Signature)
		if err := tx.Create(e).Error; err != nil {
			return err
		}
		if err := r.setHead(tx, e.Seq, e.RowHash); err != nil {
			return err
		}
		return tx.Model(&store.AuditState{}).Where("id = ?", 1).Update("last_retention_checkpoint_seq", e.Seq).Error
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

// RunRetention purges once a day until ctx ends.
func (r *Recorder) RunRetention(ctx context.Context) {
	if r == nil || r.Cfg.RetentionDays <= 0 {
		return
	}
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		_, _ = r.Purge(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ChainReport is the result of verifying the whole log.
type ChainReport struct {
	Valid    bool   `json:"valid"`
	Checked  int64  `json:"checked"`
	FirstSeq int64  `json:"first_seq,omitempty"`
	LastSeq  int64  `json:"last_seq,omitempty"`
	BadSeq   int64  `json:"bad_seq,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// VerifyChain walks the log in order and checks every signature, every
// link and that no row is missing (a retention checkpoint restarts the
// walk at the first kept row). The head must match the signed state row,
// so a deleted tail is caught too. The walk stops at the head read when it
// started, so rows written meanwhile don't read as missing.
func (r *Recorder) VerifyChain(ctx context.Context) ChainReport {
	rep := ChainReport{Valid: true}
	r.purging.RLock()
	defer r.purging.RUnlock()
	r.mu.Lock()
	var st store.AuditState
	err := r.DB.WithContext(ctx).First(&st, "id = ?", 1).Error
	r.mu.Unlock()
	fail := func(seq int64, why string) {
		if rep.Valid {
			rep.Valid, rep.BadSeq, rep.Reason = false, seq, why
		}
	}
	if err != nil {
		fail(0, err.Error())
		return rep
	}
	if st.ChainHeadSeq > 0 || st.HeadMAC != "" {
		if !r.Keys.VerifyHead(st.ChainHeadSeq, st.ChainHeadHash, st.HeadMAC) {
			fail(st.ChainHeadSeq, "the chain head is not signed by a configured key")
		}
	}
	var prev *store.AuditEvent
	after := int64(-1 << 62)
	for {
		var batch []store.AuditEvent
		if err := r.DB.WithContext(ctx).Where("seq > ? AND seq <= ?", after, st.ChainHeadSeq).
			Order("seq").Limit(500).Find(&batch).Error; err != nil {
			fail(0, err.Error())
			break
		}
		for i := range batch {
			e := batch[i]
			rep.Checked++
			if rep.FirstSeq == 0 {
				rep.FirstSeq = e.Seq
			}
			rep.LastSeq = e.Seq
			if v := r.Keys.Verify(&e); !v.Valid {
				fail(e.Seq, "signature: "+v.Reason)
			}
			if rowHash(e.PrevHash, e.Signature) != e.RowHash {
				fail(e.Seq, "row hash does not match")
			}
			if prev != nil {
				if e.Seq != prev.Seq+1 {
					fail(e.Seq, fmt.Sprintf("rows %d to %d are missing", prev.Seq+1, e.Seq-1))
				} else if e.PrevHash != prev.RowHash {
					fail(e.Seq, "link to the previous row is broken")
				}
			} else if e.Seq != 1 && !r.checkpointCovers(ctx, e) {
				fail(e.Seq, fmt.Sprintf("rows before %d are missing", e.Seq))
			}
			p := e
			prev = &p
		}
		if len(batch) < 500 {
			break
		}
		after = batch[len(batch)-1].Seq
	}
	switch {
	case prev == nil && st.ChainHeadSeq != 0:
		fail(st.ChainHeadSeq, "every row is missing")
	case prev != nil && (prev.Seq != st.ChainHeadSeq || prev.RowHash != st.ChainHeadHash):
		fail(prev.Seq, "rows after the last one are missing")
	}
	return rep
}

// checkpointCovers reports whether a retention checkpoint names first as
// the first kept row (so the rows before it were purged, not deleted).
func (r *Recorder) checkpointCovers(ctx context.Context, first store.AuditEvent) bool {
	var cps []store.AuditEvent
	r.DB.WithContext(ctx).Where("event_name = ?", "audit.retention_purged").Find(&cps)
	for _, cp := range cps {
		var a struct {
			Seq  int64  `json:"first_kept_seq"`
			Prev string `json:"first_kept_prev_hash"`
		}
		if json.Unmarshal([]byte(cp.Changes), &a) == nil && a.Seq == first.Seq && a.Prev == first.PrevHash && cp.Seq >= first.Seq && r.Keys.Verify(&cp).Valid {
			return true
		}
	}
	return false
}
