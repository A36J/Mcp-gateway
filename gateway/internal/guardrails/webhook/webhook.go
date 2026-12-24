// Package webhook calls custom (code) guardrails: an operator-run HTTP
// service that receives the guardrail.v1 payload and returns a verdict
// (note 07 §2, §5). The service runs in any language and loads its own
// environment.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/guardrails/gv1"
	"github.com/maximhq/bifrost/framework/encrypt"
)

// EnvAllowedHosts lists the hosts webhook guardrails may call
// (comma-separated "host" or "host:port"). Empty allows none.
const EnvAllowedHosts = "GATEWAY_GUARDRAIL_WEBHOOK_HOSTS"

// EnvAllowedVars lists more environment variables profiles may refer to as
// env.NAME (comma-separated; "PREFIX*" allows a prefix). Names starting
// with EnvPrefix always may. Anything else is refused: a profile's author
// chooses where its secrets are sent, so provider keys and the gateway's
// own settings must stay out of reach.
const (
	EnvAllowedVars = "GATEWAY_GUARDRAIL_ENV"
	EnvPrefix      = "GUARDRAIL_"
)

const (
	MaxRequestBytes  = 16 << 20
	MaxResponseBytes = 1 << 20
	DefaultTimeout   = 5 // seconds
	DefaultEvalChars = 512
	// Redacted is what API responses show for a literal secret; sending it
	// back unchanged keeps the stored value.
	Redacted = "<redacted>"
)

// Capabilities a profile declares (they decide the streaming strategy).
const (
	CapBlock     = "block"
	CapRedact    = "redact"
	CapTransform = "transform"
)

// Auth is a header sent with each call.
type Auth struct {
	Header string `json:"header"`
	Value  string `json:"value"` // secret
}

// Config is a webhook profile's configuration. Secret fields (URL,
// SecretParams values, Auth.Value, SigningSecret) hold "env.NAME"
// references or literals; literals are encrypted at rest when an
// encryption key is set.
type Config struct {
	URL               string            `json:"url"`
	Params            map[string]any    `json:"params,omitempty"`
	SecretParams      map[string]string `json:"secret_params,omitempty"`
	Auth              *Auth             `json:"auth,omitempty"`
	SigningSecret     string            `json:"signing_secret,omitempty"`
	Capabilities      []string          `json:"capabilities"`
	IncludeMedia      bool              `json:"include_media,omitempty"`
	IncludeReasoning  bool              `json:"include_reasoning,omitempty"`
	StreamEvalChars   int               `json:"stream_eval_chars,omitempty"`
	RedactionStrategy string            `json:"redaction_strategy,omitempty"`
	RedactionMode     string            `json:"redaction_mode,omitempty"`
	Timeout           int               `json:"timeout,omitempty"` // seconds
}

// Normalize validates the configuration and fills defaults.
func (c *Config) Normalize() error {
	if strings.TrimSpace(c.URL) == "" {
		return errors.New("url is required")
	}
	for _, s := range c.secrets() {
		if strings.HasPrefix(*s, "vault.") {
			return errors.New("vault references are not supported; use env.NAME or a literal")
		}
		if name, ok := strings.CutPrefix(*s, "env."); ok && !envAllowed(name) {
			return envError(name)
		}
	}
	if !strings.HasPrefix(c.URL, "env.") && !strings.HasPrefix(c.URL, prefixSealed) && c.URL != Redacted {
		if err := checkURL(c.URL); err != nil {
			return err
		}
	}
	for _, cap := range c.Capabilities {
		if !slices.Contains([]string{CapBlock, CapRedact, CapTransform}, cap) {
			return fmt.Errorf("unknown capability %q", cap)
		}
	}
	if c.Capabilities == nil {
		// Not declared: assume it may do anything, so streams wait for it.
		c.Capabilities = []string{CapBlock, CapRedact, CapTransform}
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.Timeout > 60 {
		return errors.New("timeout is at most 60 seconds")
	}
	if c.StreamEvalChars <= 0 {
		c.StreamEvalChars = DefaultEvalChars
	}
	if c.RedactionStrategy == "" {
		c.RedactionStrategy = "replace"
	}
	if !slices.Contains([]string{"replace", "mask", "hash"}, c.RedactionStrategy) {
		return fmt.Errorf("redaction_strategy %q", c.RedactionStrategy)
	}
	if c.RedactionMode == "" {
		c.RedactionMode = "runtime"
	}
	if !slices.Contains([]string{"runtime", "runtime_reversible", "logs_only"}, c.RedactionMode) {
		return fmt.Errorf("redaction_mode %q", c.RedactionMode)
	}
	if c.Auth != nil && strings.TrimSpace(c.Auth.Header) == "" {
		return errors.New("auth.header is required")
	}
	if c.Auth != nil {
		switch strings.ToLower(c.Auth.Header) {
		case "content-type", "content-length", "host", "x-gateway-signature":
			return fmt.Errorf("auth.header can't be %s", c.Auth.Header)
		}
	}
	return nil
}

func envAllowed(name string) bool {
	if strings.HasPrefix(name, EnvPrefix) {
		return true
	}
	for _, a := range strings.Split(os.Getenv(EnvAllowedVars), ",") {
		a = strings.TrimSpace(a)
		if prefix, ok := strings.CutSuffix(a, "*"); ok && prefix != "" && strings.HasPrefix(name, prefix) {
			return true
		}
		if a != "" && a == name {
			return true
		}
	}
	return false
}

func envError(name string) error {
	return fmt.Errorf("env.%s can't be used: name the variable %s…, or add it to %s", name, EnvPrefix, EnvAllowedVars)
}

// Can reports whether the profile may block, redact or transform.
func (c *Config) Can(cap string) bool { return slices.Contains(c.Capabilities, cap) }

func (c *Config) secrets() []*string {
	out := []*string{&c.URL, &c.SigningSecret}
	if c.Auth != nil {
		out = append(out, &c.Auth.Value)
	}
	for k := range c.SecretParams {
		v := c.SecretParams[k]
		out = append(out, &v)
	}
	return out
}

// prefixSealed marks an encrypted literal.
const prefixSealed = "sealed:"

func seal(v string) (string, error) {
	if v == "" || strings.HasPrefix(v, "env.") || strings.HasPrefix(v, prefixSealed) || !encrypt.IsEnabled() {
		return v, nil
	}
	ct, err := encrypt.EncryptStrict(v)
	if err != nil {
		return "", err
	}
	return prefixSealed + ct[0], nil
}

// resolve returns a secret's value: an env reference's variable, a
// sealed literal decrypted, or the literal.
func resolve(v string) (string, error) {
	switch {
	case strings.HasPrefix(v, "env."):
		name := strings.TrimPrefix(v, "env.")
		if !envAllowed(name) {
			return "", envError(name)
		}
		val, ok := os.LookupEnv(name)
		if !ok || val == "" {
			// Never sign or authenticate with an empty secret.
			return "", fmt.Errorf("environment variable %s is not set", name)
		}
		return val, nil
	case strings.HasPrefix(v, prefixSealed):
		return encrypt.Decrypt(strings.TrimPrefix(v, prefixSealed))
	}
	return v, nil
}

func keep(in, prev string) string {
	if in == Redacted {
		return prev
	}
	return in
}

// Seal prepares a configuration for storage: secrets sent back as
// Redacted keep their stored value (prev, nil on create) and literals
// are encrypted.
func (c *Config) Seal(prev *Config) error {
	var p Config
	if prev != nil {
		p = *prev
	}
	// Kept secrets stay with the URL they were entered for: otherwise an
	// editor could have them sent to another service without knowing them.
	if prev != nil && c.URL != Redacted && !sameSecret(c.URL, p.URL) && c.keepsSecrets() {
		return errors.New("the url changed: enter the signing secret, auth value and secret params again")
	}
	c.URL = keep(c.URL, p.URL)
	c.SigningSecret = keep(c.SigningSecret, p.SigningSecret)
	if c.Auth != nil {
		pv := ""
		if p.Auth != nil {
			pv = p.Auth.Value
		}
		c.Auth.Value = keep(c.Auth.Value, pv)
	}
	for k, v := range c.SecretParams {
		c.SecretParams[k] = keep(v, p.SecretParams[k])
	}
	if c.URL == Redacted || c.URL == "" {
		return errors.New("url is required")
	}
	var err error
	if c.URL, err = seal(c.URL); err != nil {
		return err
	}
	if c.SigningSecret, err = seal(c.SigningSecret); err != nil {
		return err
	}
	if c.Auth != nil {
		if c.Auth.Value, err = seal(c.Auth.Value); err != nil {
			return err
		}
	}
	for k, v := range c.SecretParams {
		if c.SecretParams[k], err = seal(v); err != nil {
			return err
		}
	}
	return nil
}

// sameSecret reports whether a new value equals the stored one.
func sameSecret(in, stored string) bool {
	if in == stored {
		return true
	}
	if !strings.HasPrefix(stored, prefixSealed) {
		return false
	}
	v, err := resolve(stored)
	return err == nil && v == in
}

func (c *Config) keepsSecrets() bool {
	if c.SigningSecret == Redacted || (c.Auth != nil && c.Auth.Value == Redacted) {
		return true
	}
	for _, v := range c.SecretParams {
		if v == Redacted {
			return true
		}
	}
	return false
}

func redact(v string) string {
	if v == "" || strings.HasPrefix(v, "env.") {
		return v
	}
	return Redacted
}

// Redacted is the configuration as API responses and audit records show
// it: env references as they are, literal secrets as Redacted.
func (c Config) Redacted() Config {
	out := c
	out.URL, out.SigningSecret = redact(c.URL), redact(c.SigningSecret)
	if c.Auth != nil {
		a := *c.Auth
		a.Value = redact(a.Value)
		out.Auth = &a
	}
	if c.SecretParams != nil {
		out.SecretParams = map[string]string{}
		for k, v := range c.SecretParams {
			out.SecretParams[k] = redact(v)
		}
	}
	return out
}

// ResolvedParams is params plus the resolved secret params, as sent in
// profile.params.
func (c *Config) ResolvedParams() (map[string]any, error) {
	out := map[string]any{}
	for k, v := range c.Params {
		out[k] = v
	}
	for k, v := range c.SecretParams {
		r, err := resolve(v)
		if err != nil {
			return nil, fmt.Errorf("secret param %s: %w", k, err)
		}
		out[k] = r
	}
	return out, nil
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("url must be an http(s) URL")
	}
	if u.User != nil {
		return errors.New("url must not carry credentials; use auth")
	}
	return nil
}

// AllowedHosts reads the allowlist from the environment.
func AllowedHosts() []string {
	var out []string
	for _, h := range strings.Split(os.Getenv(EnvAllowedHosts), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

func hostAllowed(u *url.URL, allowed []string) bool {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	for _, a := range allowed {
		if h, p, err := net.SplitHostPort(a); err == nil {
			if strings.Trim(h, "[]") == host && p == port {
				return true
			}
		} else if strings.Trim(a, "[]") == host {
			return true
		}
	}
	return false
}

// Sign is the X-Gateway-Signature value for a body at time t:
// "t=<unix>,v1=<hex hmac-sha256(secret, "<unix>.<body>")>".
func Sign(secret string, t time.Time, body []byte) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// Client calls webhook guardrails.
type Client struct {
	HTTP *http.Client
	// Allowed returns the host allowlist; nil reads EnvAllowedHosts.
	Allowed func() []string
	Now     func() time.Time
}

// NewClient returns a client that never follows redirects (a redirect
// could leave the allowlist).
func NewClient() *Client {
	// No proxy from the environment: the conversation and the profile's
	// secrets go to the allowed host only.
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return &Client{HTTP: &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not followed")
	}}}
}

// Error is a failed call; the rule's fail_closed decides what it means.
type Error struct{ Reason string }

func (e *Error) Error() string { return "custom guardrail: " + e.Reason }

// ErrTooLarge is a payload over MaxRequestBytes.
var ErrTooLarge = &Error{Reason: fmt.Sprintf("the content is larger than %d bytes", MaxRequestBytes)}

func callErr(format string, a ...any) error { return &Error{Reason: fmt.Sprintf(format, a...)} }

// Call sends the payload, with the profile's params, and returns the service's verdict, validated
// against the payload's slots, and how long the call took.
func (c *Client) Call(ctx context.Context, cfg *Config, p *gv1.Payload, slots map[string]gv1.Slot) (*gv1.Verdict, time.Duration, error) {
	start := time.Now()
	raw, err := resolve(cfg.URL)
	if err != nil || raw == "" {
		return nil, 0, callErr("the url can't be resolved (is its environment variable set?)")
	}
	u, err := url.Parse(raw)
	if err != nil || checkURL(raw) != nil {
		return nil, 0, callErr("the url is invalid")
	}
	allowed := AllowedHosts()
	if c.Allowed != nil {
		allowed = c.Allowed()
	}
	if !hostAllowed(u, allowed) {
		host := u.Host
		if strings.HasPrefix(cfg.URL, "env.") {
			host = "of " + cfg.URL // not the variable's value
		}
		return nil, 0, callErr("host %s is not in %s", host, EnvAllowedHosts)
	}
	params, err := cfg.ResolvedParams()
	if err != nil {
		return nil, 0, callErr("%v", err)
	}
	pl := *p
	pl.Profile.Params = params
	body, err := json.Marshal(pl)
	if err != nil {
		return nil, 0, callErr("payload: %v", err)
	}
	if len(body) > MaxRequestBytes {
		return nil, 0, ErrTooLarge
	}
	timeout := time.Duration(cfg.Timeout) * time.Second
	if timeout <= 0 {
		timeout = DefaultTimeout * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, bytes.NewReader(body))
	if err != nil {
		return nil, 0, callErr("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "gateway-guardrail/"+gv1.Version)
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	if cfg.SigningSecret != "" {
		secret, err := resolve(cfg.SigningSecret)
		if err != nil {
			return nil, 0, callErr("the signing secret can't be resolved: %v", err)
		}
		req.Header.Set("X-Gateway-Signature", Sign(secret, now(), body))
	}
	if cfg.Auth != nil {
		v, err := resolve(cfg.Auth.Value)
		if err != nil {
			return nil, 0, callErr("the auth value can't be resolved: %v", err)
		}
		req.Header.Set(cfg.Auth.Header, v)
	}
	hc := c.HTTP
	if hc == nil {
		hc = NewClient().HTTP
	}
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, time.Since(start), callErr("timed out after %s", timeout)
		}
		return nil, time.Since(start), callErr("call failed")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	took := time.Since(start)
	if err != nil {
		return nil, took, callErr("reading the response failed")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, took, callErr("the service answered %d", resp.StatusCode)
	}
	if len(data) > MaxResponseBytes {
		return nil, took, callErr("response is larger than %d bytes", MaxResponseBytes)
	}
	var v gv1.Verdict
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, took, callErr("the verdict is not valid JSON")
	}
	if err := v.Check(p, slots); err != nil {
		return nil, took, callErr("invalid verdict: %v", err)
	}
	return &v, took, nil
}
