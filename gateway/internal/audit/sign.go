package audit

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"gorm.io/gorm"
)

// Keyring signs and verifies audit events: HMAC-SHA256, "v2:<key id>:<hex>".
type Keyring struct {
	active string
	keys   map[string][]byte
}

func fingerprint(k []byte) string {
	sum := sha256.Sum256(append([]byte("gateway-audit-key:"), k...))
	return hex.EncodeToString(sum[:8])
}

// LoadKeyring builds the keyring from the configuration. Without configured
// keys it uses the stored generated key, creating (and encrypting) one on
// first start. Configured keys are recorded by fingerprint only.
func LoadKeyring(db *gorm.DB, cfg Config) (*Keyring, error) {
	keys, active, err := cfg.Keys()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if len(keys) > 0 {
		for id, k := range keys {
			// A key id is bound to its secret for good: rows signed under the
			// id must keep verifying, so a new secret needs a new id.
			var stored store.AuditSigningKey
			if db.Where("key_id = ?", id).Take(&stored).Error == nil {
				if stored.Fingerprint != fingerprint(k) {
					return nil, fmt.Errorf("audit key %q has a different secret than the one it signed with; configure the new secret under a new id and make it active", id)
				}
				continue
			}
			row := store.AuditSigningKey{KeyID: id, Source: "config", Fingerprint: fingerprint(k), Active: id == active, CreatedAt: now}
			if err := db.Create(&row).Error; err != nil {
				return nil, err
			}
		}
	} else {
		keys = map[string][]byte{}
	}
	// Generated keys always stay available for verifying older rows.
	var generated []store.AuditSigningKey
	if err := db.Where("source = ?", "generated").Find(&generated).Error; err != nil {
		return nil, err
	}
	for _, g := range generated {
		k, err := store.OpenSecret(g.KeyEnc)
		if err != nil {
			return nil, fmt.Errorf("audit key %s: %w", g.KeyID, err)
		}
		if _, configured := keys[g.KeyID]; !configured {
			keys[g.KeyID] = []byte(k)
		}
	}
	if active == "" {
		if len(generated) == 0 {
			raw := make([]byte, 32)
			if _, err := rand.Read(raw); err != nil {
				return nil, err
			}
			secret := hex.EncodeToString(raw)
			enc, err := store.SealSecret(secret)
			if err != nil {
				return nil, err
			}
			row := store.AuditSigningKey{KeyID: generatedKeyID, KeyEnc: enc, Source: "generated", Fingerprint: fingerprint([]byte(secret)), Active: true, CreatedAt: now}
			if err := db.Create(&row).Error; err != nil {
				return nil, err
			}
			keys[generatedKeyID] = []byte(secret)
		}
		active = generatedKeyID
	}
	// Exactly one key is marked active.
	db.Model(&store.AuditSigningKey{}).Where("key_id <> ?", active).Update("active", false)
	db.Model(&store.AuditSigningKey{}).Where("key_id = ?", active).Update("active", true)
	return &Keyring{active: active, keys: keys}, nil
}

// canonical is what the signature covers: every field except tags,
// attachments, the reason, IP fields and created_at (01 §8.3), plus the
// chain position.
func canonical(e *store.AuditEvent) []byte {
	fields := []string{
		e.ID, fmt.Sprint(e.Seq), e.TypeURI, e.EventType, e.EventTime.UTC().Format(time.RFC3339Nano), e.EventName,
		e.Action, e.Outcome, e.Severity, e.InitiatorID, e.InitiatorType, e.InitiatorName,
		e.TargetID, e.TargetType, e.TargetName, e.ObserverID, e.ObserverName, e.Changes,
		e.RequestMethod, e.RequestPath, e.UserAgent, e.RequestID, e.SessionID, e.AuthMethod,
		e.OnBehalfOfID, fmt.Sprint(e.Duration), e.InitiatorTeamIDs, e.InitiatorBusinessUnitIDs, e.PrevHash,
	}
	b, _ := json.Marshal(fields)
	return b
}

func mac(key, data []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

// Sign returns the event's signature with the active key.
func (k *Keyring) Sign(e *store.AuditEvent) string {
	return "v2:" + k.active + ":" + mac(k.keys[k.active], canonical(e))
}

// Verification is the result of checking one row (never the expected MAC).
type Verification struct {
	Valid     bool   `json:"valid"`
	Algorithm string `json:"algorithm,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Verify checks a row's signature.
func (k *Keyring) Verify(e *store.AuditEvent) Verification {
	parts := strings.SplitN(e.Signature, ":", 3)
	if len(parts) != 3 || parts[0] != "v2" {
		return Verification{Valid: false, Reason: "unrecognized signature format"}
	}
	v := Verification{Algorithm: "hmac-sha256-v2", KeyID: parts[1]}
	key, ok := k.keys[parts[1]]
	if !ok {
		v.Reason = "signing key is not configured"
		return v
	}
	if !hmac.Equal([]byte(mac(key, canonical(e))), []byte(parts[2])) {
		v.Reason = "signature does not match the row"
		return v
	}
	v.Valid = true
	return v
}

// SignHead signs the chain head with the active key.
func (k *Keyring) SignHead(seq int64, hash string) string {
	return "v2:" + k.active + ":" + mac(k.keys[k.active], []byte(fmt.Sprintf("audit-head|%d|%s", seq, hash)))
}

// VerifyHead checks a chain head's signature.
func (k *Keyring) VerifyHead(seq int64, hash, sig string) bool {
	parts := strings.SplitN(sig, ":", 3)
	if len(parts) != 3 || parts[0] != "v2" {
		return false
	}
	key, ok := k.keys[parts[1]]
	return ok && hmac.Equal([]byte(mac(key, []byte(fmt.Sprintf("audit-head|%d|%s", seq, hash)))), []byte(parts[2]))
}

// rowHash links a row into the chain.
func rowHash(prev, signature string) string {
	sum := sha256.Sum256([]byte(prev + "|" + signature))
	return hex.EncodeToString(sum[:])
}

var errChain = errors.New("chain broken")
