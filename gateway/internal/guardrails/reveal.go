package guardrails

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/encrypt"
	"github.com/maximhq/bifrost/framework/logstore"
	"gorm.io/gorm"
)

// Reversible redaction mappings (note 05 §4.3). The plugin puts its
// redaction data on the request context; the logging plugin copies it to
// a log row only when that row's content is logged, and onto the row of
// the attempt it belongs to. A create hook on the logs pool then stores
// the row's reversible mapping in its redaction_mapping column (encrypted
// when an encryption key is set; Reveal reads it back) and applies the
// literal replacements to the row's content, so logs_only redactions
// reach the stored log.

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

// RegisterLogHook stamps redaction data onto LLM and MCP log rows as
// they are created. Call it on the logs pool when it opens (storehooks).
func RegisterLogHook(db *gorm.DB, onErr func(error)) {
	stamp := func(row any, data *schemas.RedactionData, mapping *string) {
		if data == nil {
			return
		}
		if lit := data.LiteralReplacements.MergedForMixedFields(); len(lit) > 0 {
			applyLiterals(reflect.ValueOf(row).Elem(), lit)
		}
		rev := data.ReversibleMappings
		if !rev.HasReplacements() {
			return
		}
		enc, err := EncodeMapping(rev)
		if err != nil {
			if onErr != nil {
				onErr(err)
			}
			return // never store a mapping in the clear when encryption fails
		}
		*mapping = enc
	}
	each := func(dest any) {
		switch d := dest.(type) {
		case *logstore.Log:
			stamp(d, d.RedactionData, &d.RedactionMapping)
		case []*logstore.Log:
			for _, l := range d {
				stamp(l, l.RedactionData, &l.RedactionMapping)
			}
		case *[]*logstore.Log:
			for _, l := range *d {
				stamp(l, l.RedactionData, &l.RedactionMapping)
			}
		case []logstore.Log:
			for i := range d {
				stamp(&d[i], d[i].RedactionData, &d[i].RedactionMapping)
			}
		case *logstore.MCPToolLog:
			stamp(d, d.RedactionData, &d.RedactionMapping)
		case []*logstore.MCPToolLog:
			for _, l := range d {
				stamp(l, l.RedactionData, &l.RedactionMapping)
			}
		case *[]*logstore.MCPToolLog:
			for _, l := range *d {
				stamp(l, l.RedactionData, &l.RedactionMapping)
			}
		}
	}
	// After the rows' own BeforeCreate (which serialises their content
	// into columns), before the insert.
	_ = db.Callback().Create().After("gorm:before_create").Before("gorm:create").Register("gateway:redaction_mapping", func(tx *gorm.DB) {
		if tx.Statement == nil || (tx.Statement.Table != "logs" && tx.Statement.Table != "mcp_tool_logs") {
			return
		}
		each(tx.Statement.Dest)
	})
}

// applyLiterals replaces redacted originals in every string column of a
// log row except identifiers and the mapping itself.
func applyLiterals(v reflect.Value, lit map[string]string) {
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		f, sf := v.Field(i), t.Field(i)
		if !sf.IsExported() || sf.Name == "ID" || strings.HasSuffix(sf.Name, "ID") || sf.Name == "RedactionMapping" {
			continue
		}
		if tag := sf.Tag.Get("gorm"); tag == "-" {
			continue
		}
		switch {
		case f.Kind() == reflect.String && f.CanSet():
			if s := f.String(); s != "" {
				f.SetString(schemas.ApplyLiteralReplacements(s, lit))
			}
		case f.Kind() == reflect.Pointer && !f.IsNil() && f.Elem().Kind() == reflect.String && f.Elem().CanSet():
			if s := f.Elem().String(); s != "" {
				f.Elem().SetString(schemas.ApplyLiteralReplacements(s, lit))
			}
		}
	}
}
