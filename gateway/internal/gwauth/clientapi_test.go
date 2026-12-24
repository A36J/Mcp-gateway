package gwauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/logstore"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// fakeKeys keeps managed keys in a bare virtual key table.
type fakeKeys struct {
	db *gorm.DB
	n  int
}

func (f *fakeKeys) value() string { f.n++; return fmt.Sprintf("sk-bf-%d", f.n) }

func (f *fakeKeys) Mint(_ context.Context, _, name string, expires *time.Time) (string, string, error) {
	id := uuid.NewString()
	return id, f.value(), f.db.Exec("INSERT INTO governance_virtual_keys (id, name, is_active, expires_at) VALUES (?, ?, true, ?)", id, name, expires).Error
}

func (f *fakeKeys) Renew(_ context.Context, id string, expires time.Time) (string, error) {
	return f.value(), f.db.Exec("UPDATE governance_virtual_keys SET expires_at = ? WHERE id = ?", expires, id).Error
}

func (f *fakeKeys) Drop(_ context.Context, id string) (string, error) {
	return id, f.db.Exec("DELETE FROM governance_virtual_keys WHERE id = ?", id).Error
}

type clientKeyBody struct {
	ClientKey clientKeyView `json:"client_key"`
	Error     struct{ Code, Message string }
}

func clientCall(t *testing.T, e *env, method, path string, h map[string]string, body string) (int, clientKeyBody) {
	t.Helper()
	code, raw := status(t, e, method, "/api/governance/users/me/client-keys"+path, h, body)
	var out clientKeyBody
	_ = json.Unmarshal([]byte(raw), &out)
	return code, out
}

func TestClientKeys(t *testing.T) {
	e := newEnv(t)
	e.withProfiles(t)
	db := e.acc.DB
	db.Exec("CREATE TABLE IF NOT EXISTS governance_virtual_keys (id TEXT PRIMARY KEY, name TEXT, is_active NUMERIC, expires_at DATETIME)")
	e.h.Profiles.Keys = &fakeKeys{db: db}
	_, admin := e.userWithKey(t, e.adminID)
	plain := e.customRole(t, "no_perms", store.DACOwn)
	meID, me := e.userWithKey(t, plain)
	_, other := e.userWithKey(t, plain)

	if c, b := clientCall(t, e, "POST", "", me, `{"name":"Laptop"}`); c != 403 || b.Error.Code != "no_access_profile" {
		t.Fatalf("without a profile: %d %+v", c, b)
	}
	_, body := status(t, e, "POST", "/api/governance/access-profiles", admin, `{"name":"Dev"}`)
	var ap struct {
		AccessProfile profiles.Profile `json:"access_profile"`
	}
	_ = json.Unmarshal([]byte(body), &ap)
	if c, b := status(t, e, "POST", "/api/governance/users/"+meID+"/access-profiles", admin, `{"profile_id":`+itoa(int(ap.AccessProfile.ID))+`}`); c != 200 {
		t.Fatalf("assign: %d %s", c, b)
	}

	c, k := clientCall(t, e, "POST", "", me, `{"name":"Laptop"}`)
	if c != 201 || k.ClientKey.Value == "" || k.ClientKey.ExpiresAt == nil || k.ClientKey.ExpiresAt.Sub(e.now) > clientKeyLifetime {
		t.Fatalf("create: %d %+v", c, k)
	}
	if c, _ := clientCall(t, e, "POST", "", me, `{}`); c != 400 {
		t.Errorf("a nameless key: %d", c)
	}
	// Only app keys are listed, never the value, and not the managed key the
	// profile brought.
	_, list := status(t, e, "GET", "/api/governance/users/me/client-keys", me, "")
	if strings.Count(list, `"id"`) != 1 || strings.Contains(list, "sk-bf") || !strings.Contains(list, "Laptop") {
		t.Errorf("list: %s", list)
	}
	// Someone else can't touch it.
	if c, b := clientCall(t, e, "POST", "/"+k.ClientKey.ID+"/renew", other, ""); c != 404 || b.Error.Code != "key_not_found" {
		t.Errorf("other's renew: %d %+v", c, b)
	}
	if c, _ := clientCall(t, e, "DELETE", "/"+k.ClientKey.ID, other, ""); c != 404 {
		t.Errorf("other's revoke: %d", c)
	}
	// Renewal works after expiry and gives a new value.
	e.now = e.now.Add(8 * 24 * time.Hour)
	c, r := clientCall(t, e, "POST", "/"+k.ClientKey.ID+"/renew", me, "")
	if c != 200 || r.ClientKey.Value == "" || r.ClientKey.Value == k.ClientKey.Value || !r.ClientKey.ExpiresAt.After(e.now) || r.ClientKey.Name != "Laptop" {
		t.Errorf("renew: %d %+v", c, r)
	}
	// Scheduled rotation leaves it alone.
	if n := rotated(t, e, ap.AccessProfile.ID); n != 1 {
		t.Errorf("rotation touched %d keys, want only the managed one", n)
	}
	if c, sub := clientCall(t, e, "POST", "", me, `{"name":"My Claude","kind":"subscription"}`); c != 201 || sub.ClientKey.Kind != "subscription" {
		t.Errorf("subscription key: %d %+v", c, sub)
	} else if snap := e.h.Profiles.Index.Get(context.Background()); !snap.OwnLogin[sub.ClientKey.ID] || snap.OwnLogin[k.ClientKey.ID] {
		t.Errorf("own-login keys: %v", snap.OwnLogin)
	} else if c, sub = clientCall(t, e, "POST", "/"+sub.ClientKey.ID+"/renew", me, ""); c != 200 || sub.ClientKey.Kind != "subscription" {
		t.Errorf("renewed subscription key: %d %+v", c, sub)
	} else {
		clientCall(t, e, "DELETE", "/"+sub.ClientKey.ID, me, "")
	}
	if c, _ := clientCall(t, e, "POST", "", me, `{"name":"x","kind":"other"}`); c != 400 {
		t.Errorf("unknown kind: %d", c)
	}
	db.Exec("UPDATE governance_virtual_keys SET is_active = false WHERE id = ?", k.ClientKey.ID)
	if c, b := clientCall(t, e, "POST", "/"+k.ClientKey.ID+"/renew", me, ""); c != 409 || b.Error.Code != "key_disabled" {
		t.Errorf("renewing a disabled key: %d %+v", c, b)
	}
	if c, _ := clientCall(t, e, "DELETE", "/"+k.ClientKey.ID, me, ""); c != 200 {
		t.Errorf("revoke: %d", c)
	}
	if c, _ := clientCall(t, e, "POST", "/"+k.ClientKey.ID+"/renew", me, ""); c != 404 {
		t.Errorf("renew after revoke: %d", c)
	}
	for i := range maxClientKeys {
		if c, _ := clientCall(t, e, "POST", "", me, `{"name":"k`+itoa(i)+`"}`); c != 201 {
			t.Fatalf("key %d: %d", i, c)
		}
	}
	if c, b := clientCall(t, e, "POST", "", me, `{"name":"one more"}`); c != 409 || b.Error.Code != "too_many_keys" {
		t.Errorf("over the limit: %d %+v", c, b)
	}
}

type countRotator struct{ n int }

func (c *countRotator) RotateVirtualKey(context.Context, string) (*tables.TableVirtualKey, error) {
	c.n++
	return nil, nil
}

func rotated(t *testing.T, e *env, profile uint) int {
	t.Helper()
	e.acc.DB.Model(&store.AccessProfile{}).Where("id = ?", profile).
		Updates(map[string]any{"auto_rotation_interval": int64(time.Hour), "next_rotation_at": time.Now().Add(-time.Minute)})
	var c countRotator
	if _, err := e.h.Profiles.RotateDue(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
	return c.n
}

func TestSignInErrorCodes(t *testing.T) {
	e := newEnv(t)
	e.acc.DB.Model(&store.IdentityProvider{}).Where("id = 'kc'").Update("token_source", "access_token")
	code := func(tok string) string {
		_, raw := status(t, e, "GET", "/api/governance/users/me/client-keys", map[string]string{"Authorization": "Bearer " + tok}, "")
		var b clientKeyBody
		_ = json.Unmarshal([]byte(raw), &b)
		return b.Error.Code
	}
	if got := code("eyJhbGciOiJub25lIn0.eyJpc3MiOiJ4In0.x"); got != "invalid_token" {
		t.Errorf("foreign token: %q", got)
	}
	e.issuer.Claims = map[string]any{"email": "x@x.io", "realm_access": map[string]any{"roles": []string{"nothing"}}}
	if got := code(accessToken(t, e)); got != "signin_refused" {
		t.Errorf("no matching role: %q", got)
	}
}

func challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// accessToken signs in at the mock provider the way a desktop app does.
func accessToken(t *testing.T, e *env) string {
	t.Helper()
	verifier := strings.Repeat("v", 43)
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(e.issuer.URL() + "/authorize?" + url.Values{"client_id": {"gw"}, "code_challenge_method": {"S256"},
		"code_challenge": {challenge(verifier)}, "redirect_uri": {"http://127.0.0.1/cb"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp, err = hc.PostForm(e.issuer.URL()+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "code_verifier": {verifier}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(raw, &tok) != nil || tok.AccessToken == "" {
		t.Fatalf("token: %s", raw)
	}
	return tok.AccessToken
}

func (e *env) withLogs(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "logs.db")
	st, err := logstore.NewLogStore(context.Background(), &logstore.Config{Enabled: true, Type: logstore.LogStoreTypeSQLite, Config: &logstore.SQLiteConfig{Path: path}}, bifrost.NewDefaultLogger(schemas.LogLevelError))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close(context.Background()) })
	db, err := gorm.Open(sqlite.Open(path), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	e.h.Logs, e.h.LogsDB = st, db
}

func TestSessionTranscripts(t *testing.T) {
	e := newEnv(t)
	e.withLogs(t)
	_, admin := e.userWithKey(t, e.adminID)
	both := e.customRole(t, "both", store.DACOwn, [2]string{"Logs", "View"}, [2]string{"MCPLogs", "View"})
	meID, me := e.userWithKey(t, both)
	otherID, _ := e.userWithKey(t, both)
	_, logsOnly := e.userWithKey(t, e.customRole(t, "logs_only", store.DACAll, [2]string{"Logs", "View"}))

	t0 := e.now.Add(-time.Hour).Truncate(time.Second)
	add := func(session, uid string, at int, tool bool) {
		id, ts := fmt.Sprintf("%s-%s-%02d", session, uid[:4], at), t0.Add(time.Duration(at)*time.Second)
		var err error
		if tool {
			err = e.h.LogsDB.Create(&logstore.MCPToolLog{ID: id, SessionID: &session, UserID: &uid, Timestamp: ts, ToolName: "search", Status: "success"}).Error
		} else {
			err = e.h.LogsDB.Create(&logstore.Log{ID: id, SessionID: &session, UserID: &uid, Timestamp: ts, Object: "chat.completion", Provider: "openai", Model: "m", Status: "success", TotalTokens: 5}).Error
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range 6 {
		add("s1", meID, i, i%2 == 1)
	}
	add("s2", otherID, 10, false)
	add("s1", otherID, 11, true) // the same id, claimed by someone else

	type listing struct {
		Sessions []struct {
			SessionID   string `json:"session_id"`
			User        transcriptUser
			LLM         int       `json:"llm_requests"`
			Tools       int       `json:"tool_calls"`
			TotalTokens int       `json:"total_tokens"`
			StartedAt   time.Time `json:"started_at"`
		}
		Next string `json:"next_cursor"`
	}
	list := func(h map[string]string, q string) (out listing) {
		t.Helper()
		c, raw := status(t, e, "GET", "/api/session-transcripts?"+q, h, "")
		if c != 200 || json.Unmarshal([]byte(raw), &out) != nil {
			t.Fatalf("list %s: %d %s", q, c, raw)
		}
		return out
	}
	all := list(admin, "")
	if len(all.Sessions) != 3 || all.Next != "" || all.Sessions[0].User.ID != otherID || all.Sessions[2].LLM != 3 || all.Sessions[2].Tools != 3 ||
		all.Sessions[2].TotalTokens != 15 || !all.Sessions[2].StartedAt.Equal(t0) {
		t.Fatalf("admin list: %+v", all)
	}
	var paged []string
	for cur, n := "", 0; n == 0 || cur != ""; n++ {
		p := list(admin, "limit=1&cursor="+cur)
		for _, s := range p.Sessions {
			paged = append(paged, s.SessionID+s.User.ID)
		}
		if cur = p.Next; n > 5 {
			t.Fatal("paging doesn't end")
		}
	}
	if len(paged) != 3 || paged[1] != "s2"+otherID {
		t.Errorf("paged list: %v", paged)
	}
	if own := list(me, ""); len(own.Sessions) != 1 || own.Sessions[0].User.ID != meID || own.Sessions[0].Tools != 3 {
		t.Errorf("own data list: %+v", own)
	}

	read := func(h map[string]string, id, q string) (types []string, ids []string, next string) {
		t.Helper()
		c, raw := status(t, e, "GET", "/api/session-transcripts/"+id+"?"+q, h, "")
		var out struct {
			Entries []struct {
				Type, ID string
				Log      map[string]any
			}
			Next string `json:"next_cursor"`
		}
		if c != 200 || json.Unmarshal([]byte(raw), &out) != nil {
			t.Fatalf("read: %d %s", c, raw)
		}
		for _, x := range out.Entries {
			if x.Log["id"] != x.ID {
				t.Errorf("entry %s carries log %v", x.ID, x.Log["id"])
			}
			types, ids = append(types, x.Type), append(ids, x.ID)
		}
		return types, ids, out.Next
	}
	types, ids, _ := read(me, "s1", "")
	if strings.Join(types, " ") != "llm_request tool_call llm_request tool_call llm_request tool_call" {
		t.Errorf("own transcript: %v %v", types, ids)
	}
	if _, ids, _ := read(admin, "s1", ""); len(ids) != 7 {
		t.Errorf("admin transcript: %v", ids)
	}
	if _, ids, _ := read(admin, "s1", "user_id="+otherID); len(ids) != 1 {
		t.Errorf("one user's part: %v", ids)
	}
	var walked []string
	for cur, n := "", 0; n == 0 || cur != ""; n++ {
		_, ids, next := read(admin, "s1", "limit=2&cursor="+cur)
		walked = append(walked, ids...)
		if cur = next; n > 6 {
			t.Fatal("paging doesn't end")
		}
	}
	if len(walked) != 7 || walked[0] >= walked[1] {
		t.Errorf("paged transcript: %v", walked)
	}
	if c, _ := status(t, e, "GET", "/api/session-transcripts/s2", me, ""); c != 404 {
		t.Errorf("someone else's session: %d", c)
	}
	if c, b := status(t, e, "GET", "/api/session-transcripts/s1", logsOnly, ""); c != 403 || !strings.Contains(b, "MCPLogs:View") {
		t.Errorf("without MCPLogs: %d %s", c, b)
	}
	if c, _ := status(t, e, "GET", "/api/session-transcripts?cursor=zz", admin, ""); c != 400 {
		t.Errorf("bad cursor: %d", c)
	}
}
