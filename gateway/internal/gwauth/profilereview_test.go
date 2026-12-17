package gwauth

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/profiles"
	"github.com/A36J/Mcp-gateway/gateway/internal/store"
)

// A scoped caller may not give themselves access or money (review
// finding 1), nor make profile-wide changes (finding 2).
func TestProfileSelfGrantRefused(t *testing.T) {
	e := newEnv(t)
	e.withProfiles(t)
	role := e.customRole(t, "ap_self", store.DACOwn,
		[2]string{"AccessProfiles", "View"}, [2]string{"AccessProfiles", "Create"}, [2]string{"AccessProfiles", "Update"},
		[2]string{"VirtualKeys", "Create"})
	uid, key := e.userWithKey(t, role)
	otherID, _ := e.userWithKey(t, 0)

	code, body := status(t, e, "POST", "/api/governance/access-profiles", key, `{"name":"Mine","allow_all_providers":true}`)
	if code != 200 {
		t.Fatalf("create: %d %s", code, body)
	}
	var created struct {
		AccessProfile profiles.Profile `json:"access_profile"`
	}
	json.Unmarshal([]byte(body), &created)
	id := itoa(int(created.AccessProfile.ID))

	for _, who := range []string{"me", uid} {
		c, b := status(t, e, "POST", "/api/governance/users/"+who+"/access-profiles", key, `{"profile_id":`+id+`}`)
		if c != 403 || !strings.Contains(b, "privilege_escalation") {
			t.Errorf("self-assign via %s: %d %s", who, c, b)
		}
	}
	if c, b := status(t, e, "PUT", "/api/governance/access-profiles/"+id+"/deactivate", key, ""); c != 403 {
		t.Errorf("scoped activate: %d %s", c, b)
	}
	if c, b := status(t, e, "POST", "/api/governance/users/"+otherID+"/virtual-keys", key, `{}`); c != 403 && c != 404 {
		t.Errorf("minted a key for another user: %d %s", c, b)
	}
	// The admin may assign themselves.
	_, admin := e.userWithKey(t, e.adminID)
	if c, b := status(t, e, "POST", "/api/governance/users/me/access-profiles", admin, `{"profile_id":`+id+`}`); c != 200 {
		t.Errorf("admin self-assign: %d %s", c, b)
	}
}
