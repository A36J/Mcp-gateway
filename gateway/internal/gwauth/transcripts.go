package gwauth

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/rbac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/logstore"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
)

// Session transcripts: the model requests and tool calls of one client
// session, read together. A session is what the client says it is
// (x-bf-session-id, or a harness's own header), so it is never proof of who
// was calling: sessions are listed per authenticated user, and every entry
// names its user. Each of the two logs keeps its own permission and data
// scope.
const (
	transcriptsPath     = "/api/session-transcripts"
	transcriptLimit     = 50
	transcriptMaxLimit  = 200
	transcriptListRange = 7 * 24 * time.Hour
)

type transcriptUser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

func (h *Handler) transcriptRoutes(r func(method, path string, fn adminRoute) gwRoute) []gwRoute {
	return []gwRoute{
		r("GET", transcriptsPath, h.listTranscripts),
		r("GET", transcriptsPath+"/{}", h.readTranscript),
	}
}

// transcriptLogs returns the scoped log pool. The route table checked
// Logs:View; tool calls need MCPLogs:View as well.
func (h *Handler) transcriptLogs(ctx *fasthttp.RequestCtx, p *Principal) (*gorm.DB, bool) {
	view := rbac.Permission{Resource: "MCPLogs", Operation: store.OpView}
	// Under view-as both the viewer and the viewed user need it.
	if !h.can(p, view.Resource, view.Operation) || (p.ViewAs != nil && !h.RBAC.Allowed(viewedRole(p), view)) {
		sendError(ctx, fasthttp.StatusForbidden, "missing permission MCPLogs:View")
		return nil, false
	}
	if h.LogsDB == nil || h.Logs == nil {
		sendError(ctx, fasthttp.StatusNotFound, "request logging is off")
		return nil, false
	}
	db := h.LogsDB.WithContext(context.Background()).Session(&gorm.Session{NewDB: true})
	return db, true
}

// scopedLog is one log table, limited to the rows the request may see.
func scopedLog(ctx *fasthttp.RequestCtx, db *gorm.DB, table string) *gorm.DB {
	q := db.Table(table)
	if req := dacFrom(ctx); req != nil {
		q = req.QueryScope()(q)
	}
	return q
}

func queryLimit(ctx *fasthttp.RequestCtx) (int, error) {
	raw := string(ctx.QueryArgs().Peek("limit"))
	if raw == "" {
		return transcriptLimit, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > transcriptMaxLimit {
		return 0, fmt.Errorf("limit must be between 1 and %d", transcriptMaxLimit)
	}
	return n, nil
}

func queryTime(ctx *fasthttp.RequestCtx, name string) (time.Time, error) {
	raw := string(ctx.QueryArgs().Peek(name))
	if raw == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return t, errors.New(name + " must be an RFC 3339 time")
	}
	return t.UTC(), nil
}

// cursor is a position in a list ordered by time, then id.
type cursor struct {
	Time time.Time `json:"t"`
	ID   string    `json:"i"`
	Sub  string    `json:"s,omitempty"`
}

func (c cursor) String() string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func queryCursor(ctx *fasthttp.RequestCtx) (*cursor, error) {
	raw := string(ctx.QueryArgs().Peek("cursor"))
	if raw == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	var c cursor
	if err != nil || json.Unmarshal(b, &c) != nil || c.Time.IsZero() {
		return nil, errors.New("invalid cursor")
	}
	return &c, nil
}

// dbTime scans an aggregated timestamp, which SQLite returns as text.
type dbTime struct{ time.Time }

func (t *dbTime) Scan(v any) error {
	switch v := v.(type) {
	case time.Time:
		t.Time = v.UTC()
		return nil
	case []byte:
		return t.Scan(string(v))
	case string:
		for _, layout := range []string{"2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999", time.RFC3339Nano} {
			if p, err := time.Parse(layout, v); err == nil {
				t.Time = p.UTC()
				return nil
			}
		}
	}
	return fmt.Errorf("can't read %v as a time", v)
}

func (t dbTime) Value() (driver.Value, error) { return t.Time, nil }

func (h *Handler) listTranscripts(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	db, ok := h.transcriptLogs(ctx, p)
	if !ok {
		return
	}
	limit, err := queryLimit(ctx)
	start, err2 := queryTime(ctx, "start_time")
	end, err3 := queryTime(ctx, "end_time")
	cur, err4 := queryCursor(ctx)
	if err := errors.Join(err, err2, err3, err4); err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, err.Error())
		return
	}
	if end.IsZero() {
		end = h.Accounts.Now().UTC().Add(time.Minute)
	}
	if start.IsZero() {
		start = end.Add(-transcriptListRange)
	}
	part := func(table, columns string) *gorm.DB {
		q := scopedLog(ctx, db, table).Select("session_id, COALESCE(user_id, '') AS uid, user_name, user_email, app, timestamp, "+columns).
			Where("session_id IS NOT NULL AND session_id <> '' AND timestamp >= ? AND timestamp < ?", start, end)
		if u := string(ctx.QueryArgs().Peek("user_id")); u != "" {
			q = q.Where("user_id = ?", u)
		}
		return q
	}
	having, args := "", []any{
		part("logs", "1 AS llm, 0 AS tool, total_tokens AS tokens, COALESCE(cost, 0) AS cost"),
		part("mcp_tool_logs", "0 AS llm, 1 AS tool, 0 AS tokens, COALESCE(cost, 0) AS cost"),
	}
	if cur != nil {
		having = " HAVING MAX(timestamp) < ? OR (MAX(timestamp) = ? AND (session_id > ? OR (session_id = ? AND uid > ?)))"
		args = append(args, cur.Time, cur.Time, cur.ID, cur.ID, cur.Sub)
	}
	var rows []struct {
		SessionID, UID, Name, Email, App string
		Started, Last                    dbTime
		LLM, Tool, Tokens                int64
		Cost                             float64
	}
	err = db.Raw("SELECT session_id, uid, COALESCE(MAX(user_name), '') AS name, COALESCE(MAX(user_email), '') AS email, COALESCE(MAX(app), '') AS app, "+
		"MIN(timestamp) AS started, MAX(timestamp) AS last, SUM(llm) AS llm, SUM(tool) AS tool, SUM(tokens) AS tokens, SUM(cost) AS cost "+
		"FROM (? UNION ALL ?) e GROUP BY session_id, uid"+having+" ORDER BY MAX(timestamp) DESC, session_id, uid LIMIT "+strconv.Itoa(limit+1), args...).Scan(&rows).Error
	if err != nil {
		h.transcriptError(ctx, err)
		return
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		l := rows[limit-1]
		next = cursor{l.Last.Time, l.SessionID, l.UID}.String()
	}
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		out = append(out, map[string]any{
			"session_id": r.SessionID, "user": userOrNil(r.UID, r.Name, r.Email), "app": r.App,
			"started_at": r.Started.Time, "last_at": r.Last.Time,
			"llm_requests": r.LLM, "tool_calls": r.Tool, "total_tokens": r.Tokens, "cost": r.Cost,
		})
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"sessions": out, "next_cursor": next})
}

func userOrNil(id, name, email string) *transcriptUser {
	if id == "" {
		return nil // a key that belongs to nobody
	}
	return &transcriptUser{ID: id, Name: name, Email: email}
}

func (h *Handler) transcriptError(ctx *fasthttp.RequestCtx, err error) {
	if h.Logger != nil {
		h.Logger.Error("gateway: reading a transcript: %v", err)
	}
	sendError(ctx, fasthttp.StatusInternalServerError, "could not read the transcript")
}

// readTranscript returns a session's entries, oldest first. user_id narrows
// it to one user, for the rare session id two people share.
func (h *Handler) readTranscript(ctx *fasthttp.RequestCtx, p *Principal, params []string) {
	db, ok := h.transcriptLogs(ctx, p)
	if !ok {
		return
	}
	limit, err := queryLimit(ctx)
	cur, err2 := queryCursor(ctx)
	if err := errors.Join(err, err2); err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, err.Error())
		return
	}
	type entry struct {
		ID        string
		Timestamp time.Time
		tool      bool
	}
	var entries []entry
	for _, table := range []string{"logs", "mcp_tool_logs"} {
		var rows []entry
		q := scopedLog(ctx, db, table).Select("id, timestamp").Where("session_id = ?", params[0])
		if u := string(ctx.QueryArgs().Peek("user_id")); u != "" {
			q = q.Where("user_id = ?", u)
		}
		if cur != nil {
			q = q.Where("timestamp > ? OR (timestamp = ? AND id > ?)", cur.Time, cur.Time, cur.ID)
		}
		if err := q.Order("timestamp, id").Limit(limit + 1).Scan(&rows).Error; err != nil {
			h.transcriptError(ctx, err)
			return
		}
		for _, r := range rows {
			r.tool = table == "mcp_tool_logs"
			entries = append(entries, r)
		}
	}
	if len(entries) == 0 && cur == nil {
		sendError(ctx, fasthttp.StatusNotFound, "session not found")
		return
	}
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if !a.Timestamp.Equal(b.Timestamp) {
			return a.Timestamp.Before(b.Timestamp)
		}
		return a.ID < b.ID
	})
	next := ""
	if len(entries) > limit {
		entries = entries[:limit]
		next = cursor{Time: entries[limit-1].Timestamp, ID: entries[limit-1].ID}.String()
	}
	// The rows were chosen under the caller's scope; the store's own reader
	// fills in bodies kept outside the database, and applies the scope again.
	read := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if req := dacFrom(ctx); req != nil {
		read.SetValue(schemas.BifrostContextKeyQueryScope, req.QueryScope())
	}
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		item := map[string]any{"id": e.ID, "timestamp": e.Timestamp.UTC()}
		var err error
		if e.tool {
			var l *logstore.MCPToolLog
			if l, err = h.Logs.FindMCPToolLog(read, e.ID); err == nil {
				item["type"], item["status"], item["log"] = "tool_call", l.Status, l
				item["user"] = userOrNil(str(l.UserID), str(l.UserName), str(l.UserEmail))
			}
		} else {
			var l *logstore.Log
			if l, err = h.Logs.FindByID(read, e.ID); err == nil {
				item["type"], item["status"], item["log"] = "llm_request", l.Status, l
				item["user"] = userOrNil(str(l.UserID), str(l.UserName), str(l.UserEmail))
			}
		}
		if errors.Is(err, logstore.ErrNotFound) {
			continue // deleted since
		}
		if err != nil {
			h.transcriptError(ctx, err)
			return
		}
		out = append(out, item)
	}
	writeJSON(ctx, fasthttp.StatusOK, map[string]any{"session_id": params[0], "entries": out, "next_cursor": next})
}

func str(s *string) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(*s)
}
