package guardrails

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CallbackHeader carries a callback token: a custom guardrail that calls
// the gateway (an LLM judge) sends it so its own call isn't guarded again,
// which would recurse (note 07 §6). Governance, budgets and logging still
// apply to the call.
const CallbackHeader = "x-gw-guardrail-token"

// Callbacks issues and checks callback tokens. Tokens are HMACs over the
// parent request, the profile and the expiry, under a per-process key, and
// are only valid while the parent's guardrail call can still be running;
// they live in this process only (one server in v1).
type Callbacks struct {
	key []byte
	mu  sync.Mutex
	// live maps a token to its parent request until it expires.
	live map[string]callbackGrant
	now  func() time.Time
}

type callbackGrant struct {
	parent    string
	profileID uint
	expires   time.Time
}

// NewCallbacks returns a token issuer with a fresh random key.
func NewCallbacks() *Callbacks {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return &Callbacks{key: k, live: map[string]callbackGrant{}, now: time.Now}
}

// Issue returns a token for a guardrail call of profileID made for the
// request parent, valid for ttl.
func (c *Callbacks) Issue(parent string, profileID uint, ttl time.Duration) (string, time.Time) {
	exp := c.now().Add(ttl)
	msg := parent + "|" + strconv.FormatUint(uint64(profileID), 10) + "|" + strconv.FormatInt(exp.UnixNano(), 10)
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte(msg))
	tok := "gwcb_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for t, g := range c.live {
		if now.After(g.expires) {
			delete(c.live, t)
		}
	}
	c.live[tok] = callbackGrant{parent: parent, profileID: profileID, expires: exp}
	return tok, exp
}

// Check returns the parent request of a live token.
func (c *Callbacks) Check(tok string) (parent string, ok bool) {
	if c == nil || !strings.HasPrefix(tok, "gwcb_") {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	g, found := c.live[tok]
	if !found {
		return "", false
	}
	if c.now().After(g.expires) {
		delete(c.live, tok)
		return "", false
	}
	return g.parent, true
}

// Revoke ends a token: its guardrail call is over.
func (c *Callbacks) Revoke(tok string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.live, tok)
}
