package guardrails

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/encrypt"
	"github.com/maximhq/bifrost/framework/logstore"
	"gorm.io/gorm"
)

// Reversible redaction mappings (note 05 §4.3). The plugin keeps a
// request's mapping in memory until the logging plugin writes the request's
// log row; a create hook on the logs pool then stores it in the row's
// redaction_mapping column, encrypted when an encryption key is set. Reveal
// reads it back for callers with Logs:Reveal.

// mappingTTL bounds how long a mapping waits for its log row (a request
// whose row is never written, e.g. with logging off, is dropped).
const mappingTTL = 10 * time.Minute

// Mappings holds reversible mappings by request ID until their log row is
// written.
type Mappings struct {
	mu sync.Mutex
	m  map[string]*pending
}

type pending struct {
	maps schemas.RedactionMapsByPhase
	at   time.Time
}

// NewMappings returns an empty store.
func NewMappings() *Mappings { return &Mappings{m: map[string]*pending{}} }

// Add merges a phase's reversible mapping into a request's.
func (s *Mappings) Add(requestID string, phase schemas.RedactionPhase, rev map[string]string) {
	if s == nil || requestID == "" || len(rev) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, p := range s.m {
		if now.Sub(p.at) > mappingTTL {
			delete(s.m, id)
		}
	}
	p := s.m[requestID]
	if p == nil {
		p = &pending{}
		s.m[requestID] = p
	}
	p.at = now
	p.maps.MergePhase(phase, rev)
}

// Take removes and returns a request's mapping.
func (s *Mappings) Take(requestID string) (schemas.RedactionMapsByPhase, bool) {
	if s == nil {
		return schemas.RedactionMapsByPhase{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[requestID]
	if !ok {
		return schemas.RedactionMapsByPhase{}, false
	}
	delete(s.m, requestID)
	return p.maps, true
}

// Stored values carry a prefix saying whether they are encrypted.
const (
	prefixEncrypted = "enc:"
	prefixPlain     = "json:"
)

// EncodeMapping serialises a mapping for the redaction_mapping column.
func EncodeMapping(m schemas.RedactionMapsByPhase) (string, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	if !encrypt.IsEnabled() {
		return prefixPlain + string(raw), nil
	}
	ct, err := encrypt.EncryptStrict(string(raw))
	if err != nil {
		return "", err
	}
	return prefixEncrypted + ct[0], nil
}

// DecodeMapping reads a stored mapping.
func DecodeMapping(s string) (*schemas.RedactionMapsByPhase, error) {
	var raw string
	switch {
	case strings.HasPrefix(s, prefixPlain):
		raw = strings.TrimPrefix(s, prefixPlain)
	case strings.HasPrefix(s, prefixEncrypted):
		pt, err := encrypt.Decrypt(strings.TrimPrefix(s, prefixEncrypted))
		if err != nil {
			return nil, err
		}
		raw = pt
	default:
		return nil, errors.New("unrecognised redaction mapping format")
	}
	var m schemas.RedactionMapsByPhase
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// RegisterLogHook stamps pending mappings onto log rows as they are
// created. Call it on the logs pool when it opens (storehooks).
func RegisterLogHook(db *gorm.DB, m *Mappings, onErr func(error)) {
	stamp := func(l *logstore.Log) {
		if l == nil || l.ID == "" {
			return
		}
		maps, ok := m.Take(l.ID)
		if !ok || !maps.HasReplacements() {
			return
		}
		enc, err := EncodeMapping(maps)
		if err != nil {
			if onErr != nil {
				onErr(err)
			}
			return // never store a mapping in the clear when encryption fails
		}
		l.RedactionMapping = enc
	}
	_ = db.Callback().Create().Before("gorm:create").Register("gateway:redaction_mapping", func(tx *gorm.DB) {
		if tx.Statement == nil || tx.Statement.Table != "logs" {
			return
		}
		switch d := tx.Statement.Dest.(type) {
		case *logstore.Log:
			stamp(d)
		case []*logstore.Log:
			for _, l := range d {
				stamp(l)
			}
		case *[]*logstore.Log:
			for _, l := range *d {
				stamp(l)
			}
		case []logstore.Log:
			for i := range d {
				stamp(&d[i])
			}
		}
	})
}
