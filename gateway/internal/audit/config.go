// Package audit is the gateway's audit log (notes/research/01 §8, 06 §6):
// signed, hash-chained events for every management change, readable through
// upstream's audit-log API.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// KeyConf is a configured signing key.
type KeyConf struct {
	ID  string `json:"id"`
	Key string `json:"key"`
}

// Config is config.json's audit_logs section (transports/config.schema.json).
// Archival and connectors are not implemented yet and are ignored.
type Config struct {
	Disabled      bool      `json:"disabled"`
	HMACKey       string    `json:"hmac_key"`
	HMACKeys      []KeyConf `json:"hmac_keys"`
	ActiveKeyID   string    `json:"active_key_id"`
	RetentionDays int       `json:"retention_days"`
	OmitIP        bool      `json:"omit_ip_addresses"`
	IncludeReads  bool      `json:"include_reads"`
}

// generatedKeyID names the key the gateway generates when none is
// configured; a configured key may not reuse it.
const generatedKeyID = "generated"

var keyIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// LoadConfig reads the audit_logs section of appDir/config.json. A missing
// file or section is the default configuration.
func LoadConfig(appDir string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(filepath.Join(appDir, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	var file struct {
		AuditLogs *Config `json:"audit_logs"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return cfg, fmt.Errorf("config.json: %w", err)
	}
	if file.AuditLogs != nil {
		cfg = *file.AuditLogs
	}
	return cfg, nil
}

// resolveEnv expands the "env.NAME" form used across the config file.
func resolveEnv(v string) (string, error) {
	if name, ok := strings.CutPrefix(v, "env."); ok {
		val, set := os.LookupEnv(name)
		if !set || val == "" {
			return "", fmt.Errorf("environment variable %s is not set", name)
		}
		return val, nil
	}
	return v, nil
}

// Keys returns the configured signing keys (id -> secret) and the active
// id. Startup is refused on a misconfiguration (01 §8.3).
func (c Config) Keys() (map[string][]byte, string, error) {
	keys := map[string][]byte{}
	add := func(id, raw string) error {
		if !keyIDRE.MatchString(id) {
			return fmt.Errorf("audit key id %q is invalid", id)
		}
		if id == generatedKeyID {
			return fmt.Errorf("audit key id %q is reserved for the generated key", id)
		}
		if _, dup := keys[id]; dup {
			return fmt.Errorf("audit key id %q is configured twice", id)
		}
		v, err := resolveEnv(raw)
		if err != nil {
			return fmt.Errorf("audit key %q: %w", id, err)
		}
		if len(v) < 32 {
			return fmt.Errorf("audit key %q must be at least 32 bytes", id)
		}
		keys[id] = []byte(v)
		return nil
	}
	if c.HMACKey != "" {
		if err := add("default", c.HMACKey); err != nil {
			return nil, "", err
		}
	}
	for _, k := range c.HMACKeys {
		if err := add(k.ID, k.Key); err != nil {
			return nil, "", err
		}
	}
	active := c.ActiveKeyID
	switch {
	case len(keys) == 0:
		return nil, "", nil
	case active == "" && len(keys) == 1:
		for id := range keys {
			active = id
		}
	case active == "":
		return nil, "", errors.New("audit_logs.active_key_id is required when more than one key is configured")
	}
	if _, ok := keys[active]; !ok {
		return nil, "", fmt.Errorf("audit_logs.active_key_id %q names no configured key", active)
	}
	return keys, active, nil
}

// Settings is the configuration as compared across boots: secrets appear
// only as fingerprints.
func (c Config) Settings(keys map[string][]byte, active string) map[string]any {
	fps := map[string]string{}
	for id, k := range keys {
		fps[id] = fingerprint(k)
	}
	return map[string]any{
		"disabled": c.Disabled, "retention_days": c.RetentionDays, "omit_ip_addresses": c.OmitIP,
		"include_reads": c.IncludeReads, "active_key_id": active, "key_fingerprints": fps,
	}
}
