package gwauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/google/uuid"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
	"github.com/valyala/fasthttp"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Client rules: what agents on people's computers may do there. The gateway
// never sees shell commands or file edits, so it only stores the rules; the
// client app's server fetches and applies them, and reports back what was
// blocked or approved, which goes to the audit log.
//
// Permissions: EdgeConfig:View reads the rules and EdgeConfig:Update changes
// them; Inventory:Create reports decisions. A client server needs a role
// with only EdgeConfig:View and Inventory:Create.
const (
	clientRulesPath  = "/api/client-rules"
	clientEventsPath = clientRulesPath + "/events"

	maxExceptions   = 200
	maxClientEvents = 100
)

var (
	clientActions = []string{"allow", "ask", "block"}
	clientKinds   = []string{"shell", "file_write", "outside_project"}
	// clientDecisions maps a reported decision to its outcome in the log.
	clientDecisions = map[string]string{"blocked": "failure", "denied": "failure", "approved": "success"}
)

type clientException struct {
	Kind   string `json:"kind"`
	Match  string `json:"match"` // * stands for any text; the whole command or path must match
	Action string `json:"action"`
	Note   string `json:"note,omitempty"`
}

type clientRuleSet struct {
	Defaults   map[string]string `json:"defaults"` // kind: action
	Exceptions []clientException `json:"exceptions"`
}

type clientRulesView struct {
	Version   int64      `json:"version"`
	UpdatedAt *time.Time `json:"updated_at"`
	clientRuleSet
}

// firstRules hold until an administrator saves some.
func firstRules() clientRuleSet {
	return clientRuleSet{Defaults: map[string]string{"shell": "ask", "file_write": "ask", "outside_project": "block"}, Exceptions: []clientException{}}
}

func (h *Handler) clientRuleRoutes(r func(method, path string, fn adminRoute) gwRoute) []gwRoute {
	return []gwRoute{
		r("GET", clientRulesPath, h.getClientRules),
		r("PUT", clientRulesPath, h.putClientRules),
		r("POST", clientEventsPath, h.postClientEvents),
	}
}

func loadClientRules(db *gorm.DB) (clientRulesView, error) {
	var row store.ClientRules
	err := db.First(&row, "id = ?", 1).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return clientRulesView{clientRuleSet: firstRules()}, nil
	}
	v := clientRulesView{Version: row.Version, UpdatedAt: &row.UpdatedAt}
	if err == nil {
		err = json.Unmarshal([]byte(row.Config), &v.clientRuleSet)
	}
	return v, err
}

func (h *Handler) getClientRules(ctx *fasthttp.RequestCtx, _ *Principal, _ []string) {
	v, err := loadClientRules(h.db())
	if err != nil {
		sendError(ctx, fasthttp.StatusInternalServerError, "could not read the rules")
		return
	}
	etag := `"` + strconv.FormatInt(v.Version, 10) + `"`
	ctx.Response.Header.Set("ETag", etag)
	if string(ctx.Request.Header.Peek("If-None-Match")) == etag {
		ctx.SetStatusCode(fasthttp.StatusNotModified)
		return
	}
	writeJSON(ctx, fasthttp.StatusOK, v)
}

func (s *clientRuleSet) validate() error {
	for _, k := range clientKinds {
		if !slices.Contains(clientActions, s.Defaults[k]) {
			return fmt.Errorf("defaults.%s must be allow, ask or block", k)
		}
	}
	if len(s.Defaults) != len(clientKinds) {
		return errors.New("defaults may only name shell, file_write and outside_project")
	}
	if len(s.Exceptions) > maxExceptions {
		return fmt.Errorf("at most %d exceptions", maxExceptions)
	}
	if s.Exceptions == nil {
		s.Exceptions = []clientException{}
	}
	for i := range s.Exceptions {
		x := &s.Exceptions[i]
		x.Match, x.Note = strings.TrimSpace(x.Match), strings.TrimSpace(x.Note)
		switch {
		case !slices.Contains(clientKinds, x.Kind):
			return fmt.Errorf("exception %d: kind must be shell, file_write or outside_project", i+1)
		case !slices.Contains(clientActions, x.Action):
			return fmt.Errorf("exception %d: action must be allow, ask or block", i+1)
		case x.Match == "" || utf8.RuneCountInString(x.Match) > 500 || strings.ContainsAny(x.Match, "\x00\r\n"):
			return fmt.Errorf("exception %d: match is required, one line of at most 500 characters", i+1)
		case utf8.RuneCountInString(x.Note) > 500:
			return fmt.Errorf("exception %d: the note is too long", i+1)
		}
	}
	return nil
}

func (h *Handler) putClientRules(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var in struct {
		Version *int64 `json:"version"`
		clientRuleSet
	}
	if !readJSON(ctx, &in) {
		return
	}
	if err := in.validate(); err != nil {
		sendError(ctx, fasthttp.StatusBadRequest, err.Error())
		return
	}
	if in.Version == nil {
		sendError(ctx, fasthttp.StatusBadRequest, "version is required: the version these rules were edited from")
		return
	}
	cfg, _ := json.Marshal(in.clientRuleSet)
	errStale := errors.New("stale")
	var before, after clientRulesView
	err := h.db().Transaction(func(tx *gorm.DB) error {
		var err error
		if before, err = loadClientRules(tx); err != nil {
			return err
		}
		if before.Version != *in.Version {
			return errStale
		}
		now := h.Accounts.Now().UTC()
		row := store.ClientRules{ID: 1, Version: before.Version + 1, Config: string(cfg), UpdatedBy: &p.User.ID, UpdatedAt: now}
		// Two saves at once: only one finds the version it read.
		var res *gorm.DB
		if before.Version == 0 {
			res = tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
		} else {
			res = tx.Model(&store.ClientRules{}).Where("id = 1 AND version = ?", before.Version).
				Updates(map[string]any{"version": row.Version, "config": row.Config, "updated_by": row.UpdatedBy, "updated_at": now})
		}
		if res.Error == nil && res.RowsAffected == 0 {
			return errStale
		}
		after = clientRulesView{Version: row.Version, UpdatedAt: &now, clientRuleSet: in.clientRuleSet}
		return res.Error
	})
	switch {
	case errors.Is(err, errStale):
		sendError(ctx, fasthttp.StatusConflict, "someone else changed the rules; reload and try again")
		return
	case err != nil:
		sendError(ctx, fasthttp.StatusInternalServerError, "could not save the rules")
		return
	}
	lib.RecordAuditChange(ctx, "client_rules.updated", "client_rules", "1", "Client rules", before.clientRuleSet, after.clientRuleSet)
	writeJSON(ctx, fasthttp.StatusOK, after)
}

type clientEvent struct {
	ID          string    `json:"id"`   // the reporter's own id; a repeat is ignored
	Time        time.Time `json:"time"` // when it happened
	User        string    `json:"user"` // email or user id
	SessionID   string    `json:"session_id"`
	Kind        string    `json:"kind"`
	Decision    string    `json:"decision"` // blocked | denied | approved
	Subject     string    `json:"subject"`  // the command or path
	Reason      string    `json:"reason"`
	RuleVersion int64     `json:"rule_version"`
}

func (e clientEvent) validate() error {
	switch {
	case e.ID == "" || len(e.ID) > 128:
		return errors.New("id is required, at most 128 characters")
	case e.Time.IsZero():
		return errors.New("time is required")
	case e.User == "":
		return errors.New("user is required")
	case !slices.Contains(clientKinds, e.Kind):
		return errors.New("kind must be shell, file_write or outside_project")
	case clientDecisions[e.Decision] == "":
		return errors.New("decision must be blocked, denied or approved")
	case e.Subject == "" || len(e.Subject) > 16<<10:
		return errors.New("subject is required, at most 16 KB")
	}
	return nil
}

// reportedKey marks a request whose events were written by its handler.
const reportedKey = "gw-audit-reported"

// postClientEvents records decisions in the audit log as the person's, with
// the reporting account as observer: the gateway takes its word for them.
func (h *Handler) postClientEvents(ctx *fasthttp.RequestCtx, p *Principal, _ []string) {
	var in struct {
		Events []clientEvent `json:"events"`
	}
	if !readJSON(ctx, &in) {
		return
	}
	if len(in.Events) == 0 || len(in.Events) > maxClientEvents {
		sendError(ctx, fasthttp.StatusBadRequest, fmt.Sprintf("send 1 to %d events", maxClientEvents))
		return
	}
	for i, e := range in.Events {
		if err := e.validate(); err != nil {
			sendError(ctx, fasthttp.StatusBadRequest, fmt.Sprintf("event %d: %v", i+1, err))
			return
		}
	}
	if !h.Audit.Enabled() {
		sendErrorCode(ctx, fasthttp.StatusServiceUnavailable, "audit_log_off", "the audit log is off, so nothing was recorded")
		return
	}
	recorded, repeated := 0, 0
	for _, in := range in.Events {
		// The same id from the same reporter is the same event.
		id := uuid.NewSHA1(uuid.NameSpaceOID, []byte("client-event\x00"+p.User.ID+"\x00"+in.ID)).String()
		var n int64
		if err := h.db().Model(&store.AuditEvent{}).Where("id = ?", id).Count(&n).Error; err != nil {
			sendError(ctx, fasthttp.StatusInternalServerError, "could not record the events; send them again")
			return
		}
		if n > 0 {
			repeated++
			continue
		}
		e := h.clientAuditEvent(ctx, p, in)
		e.ID = id
		if err := h.Audit.Record(context.Background(), &e); err != nil {
			if h.Logger != nil {
				h.Logger.Error("gateway: client event was not recorded: %v", err)
			}
			sendError(ctx, fasthttp.StatusInternalServerError, "could not record the events; send them again")
			return
		}
		recorded++
	}
	ctx.SetUserValue(reportedKey, true)
	writeJSON(ctx, fasthttp.StatusOK, map[string]int{"recorded": recorded, "repeated": repeated})
}

func (h *Handler) clientAuditEvent(ctx *fasthttp.RequestCtx, p *Principal, in clientEvent) store.AuditEvent {
	who := &Principal{User: store.User{ID: "unknown:" + in.User, Name: in.User}}
	var u store.User
	if h.db().Where("id = ? OR LOWER(email) = ?", in.User, strings.ToLower(in.User)).Take(&u).Error == nil {
		who.User = u
	}
	e := h.baseEvent(ctx, who, string(ctx.Method()), clientEventsPath, time.Now())
	// The request was the reporter's, not the person's.
	e.InitiatorHost, e.AuthMethod, e.OnBehalfOfID = "", "reported", ""
	e.ObserverID, e.ObserverName = p.User.ID, firstNonEmpty(p.User.Name, p.User.Email)
	e.EventName, e.Action, e.Outcome = "client_action."+in.Decision, "execute", clientDecisions[in.Decision]
	e.TargetType, e.TargetID, e.TargetName = in.Kind, "", in.Subject
	e.SessionID, e.ReasonMessage = in.SessionID, in.Reason
	e.Tags = `["client"]`
	att, _ := json.Marshal([]map[string]any{{"name": "report", "content": map[string]any{
		"event_id": in.ID, "time": in.Time.UTC(), "subject": in.Subject, "rule_version": in.RuleVersion}}})
	e.Attachments = string(att)
	return e
}
