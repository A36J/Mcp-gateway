package gwauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/A36J/Mcp-gateway/gateway/internal/dac"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
)

// The audit log API (01 §8.4; the published audit-logs paths). Every read
// is limited to events initiated by users the caller can see (AuditLogs
// scope); system events need all-data. With omit_ip_addresses, IPs are
// neither shown nor searchable.

const (
	auditMaxLimit  = 1000
	auditExportCap = 100000
)

func (h *Handler) auditRoutes(r func(method, path string, fn adminRoute) gwRoute) []gwRoute {
	var out []gwRoute
	for _, base := range []string{"/api/governance/audit-logs", "/api/audit-logs"} {
		out = append(out,
			r("GET", base, h.listAudit),
			r("GET", base+"/filterdata", h.auditFilterData),
			r("GET", base+"/export", h.exportAudit),
			// Before {id}/verify, which the same path would also match.
			r("GET", base+"/chain/verify", h.verifyAuditChain),
			r("GET", base+"/{}", h.getAudit),
			r("GET", base+"/{}/verify", h.verifyAudit),
		)
	}
	return out
}

// auditEventView is an event in the published camelCase shape.
type auditEventView struct {
	ID           string          `json:"id"`
	TypeURI      string          `json:"typeURI"`
	EventType    string          `json:"eventType"`
	EventTime    time.Time       `json:"eventTime"`
	EventName    string          `json:"eventName,omitempty"`
	Action       string          `json:"action"`
	Outcome      string          `json:"outcome"`
	Severity     string          `json:"severity,omitempty"`
	Initiator    auditResource   `json:"initiator"`
	Target       auditResource   `json:"target"`
	Observer     auditResource   `json:"observer"`
	Reason       *auditReason    `json:"reason,omitempty"`
	Attachments  json.RawMessage `json:"attachments,omitempty"`
	Changes      json.RawMessage `json:"changes,omitempty"`
	Tags         []string        `json:"tags,omitempty"`
	RequestMeth  string          `json:"requestMethod,omitempty"`
	RequestPath  string          `json:"requestPath,omitempty"`
	RequestIP    string          `json:"requestIP,omitempty"`
	UserAgent    string          `json:"userAgent,omitempty"`
	RequestID    string          `json:"requestID,omitempty"`
	SessionID    string          `json:"sessionID,omitempty"`
	AuthMethod   string          `json:"authMethod,omitempty"`
	OnBehalfOfID string          `json:"onBehalfOfId,omitempty"`
	Duration     int64           `json:"duration"`
	Signature    string          `json:"signature"`
	CreatedAt    time.Time       `json:"createdAt"`
	Seq          int64           `json:"seq"`
}

type auditResource struct {
	ID      string `json:"id"`
	TypeURI string `json:"typeURI"`
	Name    string `json:"name,omitempty"`
	Host    string `json:"host,omitempty"`
}

type auditReason struct {
	Code    string `json:"reasonCode,omitempty"`
	Type    string `json:"reasonType,omitempty"`
	Message string `json:"message,omitempty"`
}

func resourceURI(t string) string {
	if t == "" {
		t = "unknown"
	}
	return "gateway/" + t
}

func (h *Handler) omitIP() bool { return h.Audit != nil && h.Audit.Cfg.OmitIP }

func (h *Handler) auditView(e *store.AuditEvent, withChanges bool) auditEventView {
	v := auditEventView{
		ID: e.ID, TypeURI: e.TypeURI, EventType: e.EventType, EventTime: e.EventTime.UTC(), EventName: e.EventName,
		Action: e.Action, Outcome: e.Outcome, Severity: e.Severity,
		Initiator:   auditResource{ID: e.InitiatorID, TypeURI: resourceURI(e.InitiatorType), Name: e.InitiatorName, Host: e.InitiatorHost},
		Target:      auditResource{ID: e.TargetID, TypeURI: resourceURI(e.TargetType), Name: e.TargetName},
		Observer:    auditResource{ID: e.ObserverID, TypeURI: resourceURI("service"), Name: e.ObserverName},
		RequestMeth: e.RequestMethod, RequestPath: e.RequestPath, RequestIP: e.RequestIP, UserAgent: e.UserAgent,
		RequestID: e.RequestID, SessionID: e.SessionID, AuthMethod: e.AuthMethod, OnBehalfOfID: e.OnBehalfOfID,
		Duration: e.Duration, Signature: e.Signature, CreatedAt: e.CreatedAt.UTC(), Seq: e.Seq,
	}
	if e.ReasonCode != "" || e.ReasonType != "" || e.ReasonMessage != "" {
		v.Reason = &auditReason{Code: e.ReasonCode, Type: e.ReasonType, Message: e.ReasonMessage}
	}
	if e.Attachments != "" && json.Valid([]byte(e.Attachments)) {
		v.Attachments = json.RawMessage(e.Attachments)
	}
	if withChanges && e.Changes != "" && json.Valid([]byte(e.Changes)) {
		v.Changes = json.RawMessage(e.Changes)
	}
	if e.Tags != "" {
		_ = json.Unmarshal([]byte(e.Tags), &v.Tags)
	}
	if h.omitIP() {
		v.RequestIP, v.Initiator.Host = "", ""
	}
	return v
}

// auditDB returns the audit store, or answers 503 when there is none.
func (h *Handler) auditDB(ctx *fasthttp.RequestCtx) *gorm.DB {
	if h.Audit == nil || h.Audit.DB == nil {
		sendError(ctx, fasthttp.StatusServiceUnavailable, "audit logging is not configured")
		return nil
	}
	return h.Audit.DB.WithContext(context.Background()).Model(&store.AuditEvent{})
}

// auditVisible limits a query to the events the caller may read: those
// initiated by users within their AuditLogs scope. nil means everything.
func auditVisible(ctx *fasthttp.RequestCtx) []string {
	return visibleIDs(dacFrom(ctx), "AuditLogs", func(v *dac.Vis) []string { return v.Users })
}

func scopeAudit(ctx *fasthttp.RequestCtx, q *gorm.DB) *gorm.DB {
	if ids := auditVisible(ctx); ids != nil {
		if len(ids) == 0 {
			return q.Where("1 = 0")
		}
		return q.Where("initiator_id IN ?", ids)
	}
	return q
}

// multi reads a filter that may be given as a single value (singular) or a
// JSON array (plural); the plural wins when both are present.
func multi(args *fasthttp.Args, singular, plural string) ([]string, error) {
	if raw := strings.TrimSpace(string(args.Peek(plural))); raw != "" {
		var vals []string
		if err := json.Unmarshal([]byte(raw), &vals); err != nil {
			// A bare value is accepted too, comma separated.
			vals = strings.Split(raw, ",")
		}
		out := vals[:0]
		for _, v := range vals {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		return out, nil
	}
	if singular != "" {
		if v := strings.TrimSpace(string(args.Peek(singular))); v != "" {
			return []string{v}, nil
		}
	}
	return nil, nil
}

// parseAuditTime accepts RFC 3339 or YYYY-MM-DD; a date as an end bound
// means the end of that day.
func parseAuditTime(s string, end bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid date %q: use RFC 3339 or YYYY-MM-DD", s)
	}
	if end {
		t = t.Add(24*time.Hour - time.Nanosecond)
	}
	return t, nil
}

// parsePeriod reads a relative window: 30m, 24h, 7d, 4w.
func parsePeriod(s string) (time.Duration, error) {
	if len(s) < 2 {
		return 0, fmt.Errorf("invalid period %q", s)
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid period %q", s)
	}
	switch s[len(s)-1] {
	case 'm':
		return time.Duration(n) * time.Minute, nil
	case 'h':
		return time.Duration(n) * time.Hour, nil
	case 'd':
		return time.Duration(n) * 24 * time.Hour, nil
	case 'w':
		return time.Duration(n) * 7 * 24 * time.Hour, nil
	}
	return 0, fmt.Errorf("invalid period %q", s)
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// auditFilters applies the list and export filters.
func (h *Handler) auditFilters(args *fasthttp.Args, q *gorm.DB) (*gorm.DB, error) {
	exact := []struct{ singular, plural, col string }{
		{"action", "actions", "action"},
		{"outcome", "outcomes", "outcome"},
		{"event_type", "event_types", "event_type"},
		{"severity", "severities", "severity"},
		{"event_name", "event_names", "event_name"},
		{"initiator_id", "initiator_ids", "initiator_id"},
		{"initiator_type", "initiator_types", "initiator_type"},
		{"target_id", "target_ids", "target_id"},
		{"target_type", "target_types", "target_type"},
		{"request_method", "request_methods", "request_method"},
		{"request_ip", "request_ips", "request_ip"},
	}
	for _, f := range exact {
		vals, err := multi(args, f.singular, f.plural)
		if err != nil {
			return nil, err
		}
		if len(vals) == 0 {
			continue
		}
		if f.col == "request_ip" && h.omitIP() {
			return nil, errors.New("IP addresses are not recorded (omit_ip_addresses)")
		}
		if f.col == "request_method" {
			for i := range vals {
				vals[i] = strings.ToUpper(vals[i])
			}
		}
		q = q.Where(f.col+" IN ?", vals)
	}
	if paths, _ := multi(args, "request_path", "request_paths"); len(paths) > 0 {
		var conds []string
		var vals []any
		for _, p := range paths {
			conds = append(conds, `request_path LIKE ? ESCAPE '\'`)
			vals = append(vals, likeEscape(p)+"%")
		}
		q = q.Where("("+strings.Join(conds, " OR ")+")", vals...)
	}
	if tags, _ := multi(args, "", "tags"); len(tags) > 0 {
		var conds []string
		var vals []any
		for _, t := range tags {
			b, _ := json.Marshal(t)
			conds = append(conds, `tags LIKE ? ESCAPE '\'`)
			vals = append(vals, "%"+likeEscape(string(b))+"%")
		}
		q = q.Where("("+strings.Join(conds, " OR ")+")", vals...)
	}
	if s := strings.TrimSpace(string(args.Peek("search"))); s != "" {
		cols := []string{"event_name", "initiator_id", "initiator_name", "target_id", "target_name", "target_type", "request_path", "reason_message", "request_id"}
		if !h.omitIP() {
			cols = append(cols, "request_ip")
		}
		pat := "%" + likeEscape(strings.ToLower(s)) + "%"
		var conds []string
		var vals []any
		for _, c := range cols {
			conds = append(conds, "LOWER("+c+`) LIKE ? ESCAPE '\'`)
			vals = append(vals, pat)
		}
		q = q.Where("("+strings.Join(conds, " OR ")+")", vals...)
	}
	if p := strings.TrimSpace(string(args.Peek("period"))); p != "" {
		d, err := parsePeriod(p)
		if err != nil {
			return nil, err
		}
		q = q.Where("event_time >= ?", h.now().Add(-d))
	} else {
		if s := strings.TrimSpace(string(args.Peek("start_date"))); s != "" {
			t, err := parseAuditTime(s, false)
			if err != nil {
				return nil, err
			}
			q = q.Where("event_time >= ?", t)
		}
		if s := strings.TrimSpace(string(args.Peek("end_date"))); s != "" {
			t, err := parseAuditTime(s, true)
			if err != nil {
				return nil, err
			}
			q = q.Where("event_time <= ?", t)
		}
	}
	return q, nil
}

func (h *Handler) now() time.Time {
	if h.Audit != nil && h.Audit.Now != nil {
		return h.Audit.Now()
	}
	return time.Now().UTC()
}

var auditSortable = map[string]string{
	"event_time": "event_time", "eventTime": "event_time", "created_at": "created_at", "createdAt": "created_at",
	"event_name": "event_name", "eventName": "event_name", "action": "action", "outcome": "outcome",
	"severity": "severity", "duration": "duration", "seq": "seq",
}

func auditOrder(args *fasthttp.Args) (string, error) {
	col := "event_time"
	if s := string(args.Peek("sort_by")); s != "" {
		c, ok := auditSortable[s]
		if !ok {
			return "", fmt.Errorf("cannot sort by %q", s)
		}
		col = c
	}
	dir := "DESC"
	switch strings.ToLower(string(args.Peek("sort_order"))) {
	case "", "desc":
	case "asc":
		dir = "ASC"
	default:
		return "", errors.New("sort_order must be asc or desc")
	}
	// seq breaks ties, so pages are stable.
	return col + " " + dir + ", seq " + dir, nil
}

func (h *Handler) listAudit(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	db := h.auditDB(ctx)
	if db == nil {
		return
	}
	args := ctx.QueryArgs()
	q, err := h.auditFilters(args, scopeAudit(ctx, db))
	if err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, err.Error())
		return
	}
	order, err := auditOrder(args)
	if err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, err.Error())
		return
	}
	limit := 100
	if s := string(args.Peek("limit")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			sendError(ctx, fasthttp.StatusBadRequest, "limit must be a positive number")
			return
		}
		limit = min(n, auditMaxLimit)
	}
	page := 1
	if s := string(args.Peek("page")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 1_000_000 {
			sendError(ctx, fasthttp.StatusBadRequest, "page must be between 1 and 1000000")
			return
		}
		page = n
	}
	offset := (page - 1) * limit
	// The cursor is an opaque offset; it continues the same filters.
	if c := string(args.Peek("cursor")); c != "" {
		raw, err := base64.RawURLEncoding.DecodeString(c)
		n, err2 := strconv.Atoi(strings.TrimPrefix(string(raw), "o:"))
		if err != nil || err2 != nil || n < 0 || !strings.HasPrefix(string(raw), "o:") {
			sendError(ctx, fasthttp.StatusBadRequest, "invalid cursor")
			return
		}
		offset = n
		page = n/limit + 1
	}
	var total int64
	if err := q.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not read the audit log")
		return
	}
	var rows []store.AuditEvent
	if err := q.Session(&gorm.Session{}).Order(order).Offset(offset).Limit(limit).Find(&rows).Error; err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not read the audit log")
		return
	}
	out := make([]auditEventView, 0, len(rows))
	for i := range rows {
		out = append(out, h.auditView(&rows[i], false))
	}
	hasMore := int64(offset+len(rows)) < total
	res := map[string]any{
		"audit_logs":  out,
		"total":       total,
		"page":        page,
		"limit":       limit,
		"total_pages": (total + int64(limit) - 1) / int64(limit),
		"has_more":    hasMore,
	}
	if hasMore {
		res["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(offset+len(rows))))
	}
	writeJSON(ctx, fasthttp.StatusOK, res)
}

// findAudit reads one visible event, answering 404 otherwise.
func (h *Handler) findAudit(ctx *fasthttp.RequestCtx, id string) *store.AuditEvent {
	db := h.auditDB(ctx)
	if db == nil {
		return nil
	}
	var e store.AuditEvent
	if err := scopeAudit(ctx, db).Where("id = ?", id).Take(&e).Error; err != nil {
		sendError(ctx, fasthttp.StatusNotFound, "audit event not found")
		return nil
	}
	return &e
}

func (h *Handler) getAudit(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if e := h.findAudit(ctx, params[0]); e != nil {
		writeJSON(ctx, fasthttp.StatusOK, map[string]any{"audit_log": h.auditView(e, true)})
	}
}

func (h *Handler) verifyAudit(ctx *fasthttp.RequestCtx, _ *Principal, params []string) {
	if e := h.findAudit(ctx, params[0]); e != nil {
		writeJSON(ctx, fasthttp.StatusOK, h.Audit.Keys.Verify(e))
	}
}

// verifyAuditChain checks the whole log. It describes every row, so it
// needs all-data on AuditLogs.
func (h *Handler) verifyAuditChain(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	if auditVisible(ctx) != nil {
		sendError(ctx, fasthttp.StatusForbidden, "verifying the whole audit log needs all-data access to audit logs")
		return
	}
	if h.auditDB(ctx) == nil {
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, h.Audit.VerifyChain(context.Background()))
}

// auditDimensions maps filterdata dimensions to columns.
var auditDimensions = map[string]string{
	"actions": "action", "outcomes": "outcome", "event_types": "event_type", "initiator_types": "initiator_type",
	"target_types": "target_type", "request_methods": "request_method", "request_paths": "request_path",
	"request_ips": "request_ip", "severities": "severity", "event_names": "event_name",
}

const auditDimensionCap = 200

func (h *Handler) auditFilterData(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	db := h.auditDB(ctx)
	if db == nil {
		return
	}
	want := map[string]bool{}
	if s := strings.TrimSpace(string(ctx.QueryArgs().Peek("dimensions"))); s != "" {
		for _, d := range strings.Split(s, ",") {
			want[strings.TrimSpace(d)] = true
		}
	}
	all := len(want) == 0
	needle := strings.ToLower(strings.TrimSpace(string(ctx.QueryArgs().Peek("q"))))
	base := func() *gorm.DB {
		return scopeAudit(ctx, db.Session(&gorm.Session{NewDB: true}).Model(&store.AuditEvent{}))
	}
	like := func(q *gorm.DB, cols ...string) *gorm.DB {
		if needle == "" {
			return q
		}
		var conds []string
		var vals []any
		for _, c := range cols {
			conds = append(conds, "LOWER("+c+`) LIKE ? ESCAPE '\'`)
			vals = append(vals, "%"+likeEscape(needle)+"%")
		}
		return q.Where("("+strings.Join(conds, " OR ")+")", vals...)
	}
	out := map[string]any{}
	for dim, col := range auditDimensions {
		if !all && !want[dim] {
			continue
		}
		if dim == "request_ips" && h.omitIP() {
			out[dim] = []string{}
			continue
		}
		var vals []string
		like(base(), col).Where(col+" <> ''").Distinct(col).Order(col).Limit(auditDimensionCap).Pluck(col, &vals)
		if vals == nil {
			vals = []string{}
		}
		out[dim] = vals
	}
	type pair struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	pairs := func(idCol, nameCol string) []pair {
		var rows []struct{ ID, Name string }
		like(base(), idCol, nameCol).Where(idCol + " <> ''").
			Select(idCol + " AS id, MAX(" + nameCol + ") AS name").Group(idCol).Order(idCol).
			Limit(auditDimensionCap).Scan(&rows)
		res := make([]pair, 0, len(rows))
		for _, r := range rows {
			res = append(res, pair{ID: r.ID, Name: firstNonEmpty(r.Name, r.ID)})
		}
		return res
	}
	if all || want["initiators"] {
		out["initiators"] = pairs("initiator_id", "initiator_name")
	}
	if all || want["targets"] {
		out["targets"] = pairs("target_id", "target_name")
	}
	if all || want["tags"] {
		var raws []string
		base().Where("tags <> ''").Distinct("tags").Limit(5000).Pluck("tags", &raws)
		seen := map[string]bool{}
		for _, r := range raws {
			var ts []string
			_ = json.Unmarshal([]byte(r), &ts)
			for _, t := range ts {
				if needle == "" || strings.Contains(strings.ToLower(t), needle) {
					seen[t] = true
				}
			}
		}
		tags := make([]string, 0, len(seen))
		for t := range seen {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		if len(tags) > auditDimensionCap {
			tags = tags[:auditDimensionCap]
		}
		out["tags"] = tags
	}
	writeJSON(ctx, fasthttp.StatusOK, out)
}

// exportAudit streams the matching events with their changes, as a JSON
// array, JSON Lines or RFC 5424 syslog. It needs AuditLogs:Download (the
// route table classes it as a download).
func (h *Handler) exportAudit(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	db := h.auditDB(ctx)
	if db == nil {
		return
	}
	args := ctx.QueryArgs()
	q, err := h.auditFilters(args, scopeAudit(ctx, db))
	if err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, err.Error())
		return
	}
	format := string(args.Peek("format"))
	if !slices.Contains([]string{"json", "jsonl", "syslog"}, format) {
		format = "json"
	}
	var rows []store.AuditEvent
	if err := q.Order("event_time ASC, seq ASC").Limit(auditExportCap + 1).Find(&rows).Error; err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not read the audit log")
		return
	}
	if len(rows) > auditExportCap {
		rows = rows[:auditExportCap]
		ctx.Response.Header.Set("X-Export-Truncated", "true")
	}
	var buf bytes.Buffer
	ext, ctype := "json", "application/json"
	switch format {
	case "json":
		buf.WriteString("[")
		for i := range rows {
			if i > 0 {
				buf.WriteString(",")
			}
			b, _ := json.Marshal(h.auditView(&rows[i], true))
			buf.Write(b)
		}
		buf.WriteString("]\n")
	case "jsonl":
		ext, ctype = "jsonl", "application/x-ndjson"
		for i := range rows {
			b, _ := json.Marshal(h.auditView(&rows[i], true))
			buf.Write(b)
			buf.WriteByte('\n')
		}
	case "syslog":
		ext, ctype = "log", "text/plain; charset=utf-8"
		host := firstNonEmpty(string(ctx.Host()), "gateway")
		for i := range rows {
			buf.WriteString(syslogLine(host, h.auditView(&rows[i], true)))
			buf.WriteByte('\n')
		}
	}
	ctx.SetStatusCode(fasthttp.StatusOK)
	ctx.SetContentType(ctype)
	ctx.Response.Header.Set("Cache-Control", "no-store")
	ctx.Response.Header.Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="audit-logs-%s.%s"`, h.now().Format("20060102-150405"), ext))
	ctx.SetBody(buf.Bytes())
}

// syslogLine renders one event as RFC 5424: facility log audit (13),
// severity notice (5) for info and warning (4) for high; the message is
// the event's JSON.
func syslogLine(host string, v auditEventView) string {
	sev := 5
	if v.Severity == "high" {
		sev = 4
	}
	pri := 13*8 + sev
	msgID := sdName(firstNonEmpty(v.EventName, v.Action))
	sd := fmt.Sprintf(`[audit@32473 id="%s" action="%s" outcome="%s" initiator="%s" target="%s"]`,
		sdEscape(v.ID), sdEscape(v.Action), sdEscape(v.Outcome), sdEscape(v.Initiator.ID), sdEscape(v.Target.ID))
	msg, _ := json.Marshal(v)
	return fmt.Sprintf("<%d>1 %s %s gateway - %s %s %s", pri, v.EventTime.UTC().Format(time.RFC3339Nano),
		sdName(host), msgID, sd, msg)
}

// sdEscape escapes a structured-data parameter value (RFC 5424 §6.3.3).
func sdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(s)
}

// sdName keeps a header field to printable ASCII without spaces, at most
// 32 characters (MSGID's limit); empty becomes "-".
func sdName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r > 32 && r < 127 {
			b.WriteRune(r)
		}
		if b.Len() == 32 {
			break
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}
