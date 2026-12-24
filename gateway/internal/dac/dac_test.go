package dac

import (
	"context"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/A36J/Mcp-gateway/gateway/internal/store"
	"github.com/maximhq/bifrost/framework/queryscope"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// The fixture org of 09 §9.2:
//
//	customers C1, C2; teams T1→C1, T2→C1+C2 (link table), T3→none;
//	business units B1→C1, B2→none;
//	users me(T1,B1) mate(T1) bu(B1) cust(T2) multi(T2,T3) stranger(B2) loner()
//
// Keys: one per user (user-owned), one per team/BU/customer, an unowned key
// created by me, and an unowned key created by an admin. One log row per key,
// one user-credential row per user, and one row with no owner at all.
func fixture(t *testing.T) (*gorm.DB, *Resolver) {
	t.Helper()
	cfg := func() *gorm.Config { return &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)} }
	lite, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), cfg())
	if err != nil {
		t.Fatal(err)
	}
	db := lite
	if dsn := os.Getenv("GW_TEST_POSTGRES_DSN"); dsn != "" {
		pg, err := gorm.Open(postgres.Open(dsn), cfg())
		if err != nil {
			t.Fatal(err)
		}
		if err := pg.Exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public").Error; err != nil {
			t.Fatal(err)
		}
		db = pg
	}
	if err := store.Migrate(db); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if err := db.Exec(q, args...).Error; err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec("CREATE TABLE governance_customers (id TEXT PRIMARY KEY, name TEXT)")
	exec("CREATE TABLE governance_teams (id TEXT PRIMARY KEY, name TEXT, customer_id TEXT)")
	exec("CREATE TABLE governance_virtual_keys (id TEXT PRIMARY KEY, team_id TEXT, customer_id TEXT, business_unit_id TEXT, created_by_user_id TEXT)")
	exec("CREATE TABLE logs (id TEXT PRIMARY KEY, user_id TEXT, team_id TEXT, business_unit_id TEXT, customer_id TEXT, virtual_key_id TEXT)")
	exec("INSERT INTO governance_customers VALUES ('C1','c1'),('C2','c2')")
	exec("INSERT INTO governance_teams VALUES ('T1','t1','C1'),('T2','t2','C1'),('T3','t3',NULL)")
	for _, l := range []store.TeamCustomer{{TeamID: "T1", CustomerID: "C1"}, {TeamID: "T2", CustomerID: "C1"}, {TeamID: "T2", CustomerID: "C2"}} {
		db.Create(&l)
	}
	db.Create(&store.BusinessUnit{ID: "B1", Name: "b1", Source: "manual"})
	db.Create(&store.BusinessUnit{ID: "B2", Name: "b2", Source: "manual"})
	db.Create(&store.BusinessUnitCustomer{BusinessUnitID: "B1", CustomerID: "C1"})
	users := map[string][2][]string{
		"me": {{"T1"}, {"B1"}}, "mate": {{"T1"}, nil}, "bu": {nil, {"B1"}}, "cust": {{"T2"}, nil},
		"multi": {{"T2", "T3"}, nil}, "stranger": {nil, {"B2"}}, "loner": {nil, nil},
	}
	for u, g := range users {
		db.Create(&store.User{ID: u, Email: u + "@x.io", Status: "active"})
		for _, tm := range g[0] {
			db.Create(&store.TeamMember{TeamID: tm, UserID: u, Source: "manual"})
		}
		for _, b := range g[1] {
			db.Create(&store.BusinessUnitMember{BusinessUnitID: b, UserID: u, Source: "manual"})
		}
		// A user-owned key, and a user-credential log row (stamped like
		// upstream does: the user, their first team).
		exec("INSERT INTO governance_virtual_keys (id) VALUES (?)", "k-"+u)
		db.Create(&store.VirtualKeyUser{VirtualKeyID: "k-" + u, UserID: u})
		team := ""
		if len(g[0]) > 0 {
			team = g[0][len(g[0])-1] // multi's rows carry T3 (scalar = one team)
		}
		exec("INSERT INTO logs VALUES (?,?,?,'','',?)", "row-user-"+u, u, team, "")
		exec("INSERT INTO logs VALUES (?,'','','','',?)", "row-key-"+u, "k-"+u) // no BU/user stamp (09 §6)
	}
	exec("INSERT INTO governance_virtual_keys (id, team_id) VALUES ('k-T1','T1')")
	exec("INSERT INTO governance_virtual_keys (id, business_unit_id) VALUES ('k-B1','B1')")
	exec("INSERT INTO governance_virtual_keys (id, customer_id) VALUES ('k-C1','C1'),('k-C2','C2')")
	exec("INSERT INTO governance_virtual_keys (id, created_by_user_id) VALUES ('k-by-me','me'),('k-by-admin','admin')")
	exec("INSERT INTO logs VALUES ('row-k-T1','','T1','','C1','k-T1')")
	exec("INSERT INTO logs VALUES ('row-k-B1','','','','','k-B1')")
	exec("INSERT INTO logs VALUES ('row-k-C1','','','','C1','k-C1')")
	exec("INSERT INTO logs VALUES ('row-k-C2','','','','C2','k-C2')")
	exec("INSERT INTO logs VALUES ('row-k-by-me','','','','','k-by-me')")
	exec("INSERT INTO logs VALUES ('row-k-by-admin','','','','','k-by-admin')")
	exec("INSERT INTO logs VALUES ('row-unowned','','','','','')")
	return db, NewResolver(db)
}

func visible(t *testing.T, db *gorm.DB, r *Resolver, scope, table string) []string {
	t.Helper()
	req := &Request{Ctx: context.Background(), Resolver: r, Subject: "me",
		Scope: func(string) string { return scope }, RouteResource: "Logs"}
	ctx := queryscope.WithQueryScope(context.Background(), req.QueryScope())
	var ids []string
	// As upstream's ScopedDB does: the scope first, the table after.
	scoped := queryscope.FromContext(ctx)(db.WithContext(ctx).Session(&gorm.Session{NewDB: true}))
	if err := scoped.Table(table).Order("id").Pluck("id", &ids).Error; err != nil {
		t.Fatalf("%s/%s: %v", scope, table, err)
	}
	sort.Strings(ids) // byte order, whatever the database collation
	return ids
}

func TestLogVisibilityMatrix(t *testing.T) {
	db, r := fixture(t)
	all := []string{store.DACOwn, store.DACTeam, store.DACBusinessUnit, store.DACCustomer}
	// rows -> scopes that see them (all-data sees everything and isn't scoped).
	expect := map[string][]string{
		"row-user-me":       all,
		"row-key-me":        all,
		"row-k-by-me":       all,
		"row-user-mate":     {store.DACTeam, store.DACCustomer},
		"row-key-mate":      {store.DACTeam, store.DACCustomer},
		"row-k-T1":          {store.DACTeam, store.DACCustomer},
		"row-user-bu":       {store.DACBusinessUnit, store.DACCustomer},
		"row-key-bu":        {store.DACBusinessUnit, store.DACCustomer},
		"row-k-B1":          {store.DACBusinessUnit, store.DACCustomer},
		"row-user-cust":     {store.DACCustomer},
		"row-key-cust":      {store.DACCustomer},
		"row-user-multi":    {store.DACCustomer}, // carries T3, visible as a member of T2
		"row-key-multi":     {store.DACCustomer},
		"row-k-C1":          {store.DACCustomer},
		"row-k-C2":          {},
		"row-user-stranger": {},
		"row-key-stranger":  {},
		"row-user-loner":    {},
		"row-key-loner":     {},
		"row-k-by-admin":    {},
		"row-unowned":       {},
	}
	for _, scope := range all {
		got := visible(t, db, r, scope, "logs")
		var exp []string
		for row, scopes := range expect {
			if slices.Contains(scopes, scope) {
				exp = append(exp, row)
			}
		}
		sort.Strings(exp)
		if !slices.Equal(got, exp) {
			t.Errorf("%s logs:\n got  %v\n want %v", scope, got, exp)
		}
	}
}

func TestEntityVisibility(t *testing.T) {
	db, r := fixture(t)
	cases := []struct {
		scope, table string
		want         []string
	}{
		// D1: everyone sees their own teams; D2: customers need customer-data.
		{store.DACOwn, "governance_teams", []string{"T1"}},
		{store.DACBusinessUnit, "governance_teams", []string{"T1"}},
		{store.DACTeam, "governance_teams", []string{"T1"}},
		{store.DACCustomer, "governance_teams", []string{"T1", "T2"}},
		{store.DACOwn, "governance_customers", nil},
		{store.DACTeam, "governance_customers", nil},
		{store.DACCustomer, "governance_customers", []string{"C1"}},
		{store.DACOwn, "gw_business_units", []string{"B1"}},
		{store.DACCustomer, "gw_business_units", []string{"B1"}},
		{store.DACOwn, "governance_virtual_keys", []string{"k-by-me", "k-me"}},
		{store.DACTeam, "governance_virtual_keys", []string{"k-T1", "k-by-me", "k-mate", "k-me"}},
		{store.DACBusinessUnit, "governance_virtual_keys", []string{"k-B1", "k-bu", "k-by-me", "k-me"}},
		{store.DACCustomer, "governance_virtual_keys", []string{"k-B1", "k-C1", "k-T1", "k-bu", "k-by-me", "k-cust", "k-mate", "k-me", "k-multi"}},
		{store.DACOwn, "gw_users", []string{"me"}},
		{store.DACTeam, "gw_users", []string{"mate", "me"}},
		{store.DACCustomer, "gw_users", []string{"bu", "cust", "mate", "me", "multi"}},
	}
	for _, c := range cases {
		got := visible(t, db, r, c.scope, c.table)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s %s: got %v want %v", c.scope, c.table, got, c.want)
		}
	}
	// An unknown table is hidden, not exposed.
	if got := visible(t, db, r, store.DACTeam, "gw_roles"); len(got) != 0 {
		t.Errorf("unknown table leaked: %v", got)
	}
}

func TestCacheFollowsMembershipChanges(t *testing.T) {
	db, r := fixture(t)
	if got := visible(t, db, r, store.DACTeam, "gw_users"); slices.Contains(got, "cust") {
		t.Fatal("cust visible before joining T2")
	}
	db.Create(&store.TeamMember{TeamID: "T2", UserID: "me", Source: "manual"})
	if got := visible(t, db, r, store.DACTeam, "gw_users"); slices.Contains(got, "cust") {
		t.Fatal("cache ignored: expected the stale answer until a bump")
	}
	r.Bump()
	if got := visible(t, db, r, store.DACTeam, "gw_users"); !slices.Contains(got, "cust") {
		t.Fatal("membership change not seen after Bump")
	}
}

func TestDimension(t *testing.T) {
	_, r := fixture(t)
	req := &Request{Ctx: context.Background(), Resolver: r, Subject: "me",
		Scope: func(string) string { return store.DACTeam }, RouteResource: "Logs"}
	dim := req.Dimension()
	teams, bounded := dim("team_id")
	if !bounded || strings.Join(teams, ",") != "T1" {
		t.Errorf("team_id: %v %v", teams, bounded)
	}
	if _, bounded := dim("model"); bounded {
		t.Error("request-describing column bounded")
	}
	all := &Request{Ctx: context.Background(), Resolver: r, Subject: "me",
		Scope: func(string) string { return store.DACAll }, RouteResource: "Logs"}
	if all.Dimension() != nil {
		t.Error("all-data must not set a dimension scope")
	}
}

// A read between a write's bump and its commit must not leave the old answer
// cached.
func TestSettleDropsAnswersReadBeforeCommit(t *testing.T) {
	db, r := fixture(t)
	r.Settle(func() {
		r.Bump() // the store callback, inside the transaction
		if got := visible(t, db, r, store.DACTeam, "gw_users"); slices.Contains(got, "cust") {
			t.Fatal("cust visible before joining T2")
		}
		db.Create(&store.TeamMember{TeamID: "T2", UserID: "me", Source: "manual"}) // stands for the commit
	})
	if got := visible(t, db, r, store.DACTeam, "gw_users"); !slices.Contains(got, "cust") {
		t.Fatal("the answer read before the commit stayed cached")
	}
}
