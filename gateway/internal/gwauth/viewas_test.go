package gwauth

import (
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/core/schemas"
)

func TestViewAs(t *testing.T) {
	e := newEnv(t)
	admin := map[string]string{SessionCookie: e.signIn(t, "gateway-admin")}
	origin := map[string]string{"Origin": "http://" + host, "Content-Type": "application/json"}
	viewerID, _ := e.userWithKey(t, e.viewerID)
	e.acc.DB.Create(&store.TeamMember{TeamID: "t1", UserID: viewerID, Source: "manual"})
	e.h.DAC.Bump()

	ctx := e.do("POST", viewAsPath, origin, admin, `{"user_id":"`+viewerID+`"}`)
	if ctx.Response.StatusCode() != 200 {
		t.Fatalf("start: %d %s", ctx.Response.StatusCode(), ctx.Response.Body())
	}
	me := e.do("GET", "/api/gw/me", nil, admin, "")
	if !strings.Contains(string(me.Response.Body()), `"view_as"`) {
		t.Fatalf("me doesn't show view-as: %s", me.Response.Body())
	}
	// Reads run as the viewed user: their data scope, their permissions.
	e.do("GET", "/api/logs", nil, admin, "")
	if e.reached == nil || e.reached.UserValue(schemas.BifrostContextKeyTargetUserID) != viewerID ||
		e.reached.UserValue(schemas.BifrostContextKeyQueryScope) == nil {
		t.Fatal("view-as read not scoped to the viewed user")
	}
	if c, _ := status(t, e, "GET", "/api/governance/rbac/roles", map[string]string{}, ""); c != 401 {
		t.Fatalf("sanity: %d", c)
	}
	if ctx := e.do("GET", "/api/governance/rbac/roles", nil, admin, ""); ctx.Response.StatusCode() != 403 {
		t.Errorf("view-as grants the viewer's own permissions: %d", ctx.Response.StatusCode())
	}
	// Read-only.
	if ctx := e.do("POST", "/api/governance/teams", origin, admin, `{"name":"x"}`); ctx.Response.StatusCode() != 403 || e.reached != nil {
		t.Errorf("write under view-as: %d", ctx.Response.StatusCode())
	}
	perms := e.do("GET", "/api/governance/users/me/permissions", nil, admin, "")
	if strings.Contains(string(perms.Response.Body()), `"Create":true`) || !strings.Contains(string(perms.Response.Body()), `"View":true`) {
		t.Errorf("view-as permissions not read-only intersection: %s", perms.Response.Body())
	}
	// Stop works even though the viewed user can't start view-as.
	if ctx := e.do("DELETE", viewAsPath, origin, admin, ""); ctx.Response.StatusCode() != 200 {
		t.Fatalf("stop: %d", ctx.Response.StatusCode())
	}
	if ctx := e.do("GET", "/api/governance/rbac/roles", nil, admin, ""); ctx.Response.StatusCode() != 200 {
		t.Errorf("admin not restored after stop: %d", ctx.Response.StatusCode())
	}
	// A Viewer can't start view-as.
	viewer := map[string]string{SessionCookie: e.signIn(t, "gateway-viewer")}
	if ctx := e.do("POST", viewAsPath, origin, viewer, `{"user_id":"`+viewerID+`"}`); ctx.Response.StatusCode() != 403 {
		t.Errorf("Viewer starts view-as: %d", ctx.Response.StatusCode())
	}
}
