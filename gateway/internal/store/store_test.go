package store

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// testDBs returns an in-memory SQLite database, plus a Postgres one when
// GW_TEST_POSTGRES_DSN is set (e.g. "host=127.0.0.1 user=postgres
// password=postgres dbname=gw_test sslmode=disable"). The Postgres schema is
// reset first.
func testDBs(t *testing.T) map[string]*gorm.DB {
	t.Helper()
	// A fresh gorm.Config per connection: gorm.Open stores the dialector in
	// the Config, so sharing one would make both connections use the last.
	cfg := func() *gorm.Config { return &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)} }
	out := map[string]*gorm.DB{}
	lite, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), cfg())
	if err != nil {
		t.Fatal(err)
	}
	out["sqlite"] = lite
	if dsn := os.Getenv("GW_TEST_POSTGRES_DSN"); dsn != "" {
		pg, err := gorm.Open(postgres.Open(dsn), cfg())
		if err != nil {
			t.Fatal(err)
		}
		if err := pg.Exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public").Error; err != nil {
			t.Fatal(err)
		}
		out["postgres"] = pg
	}
	return out
}

func TestMigrateIsRepeatableAndSeeds(t *testing.T) {
	for name, db := range testDBs(t) {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 2; i++ { // second run must be a no-op
				if err := Migrate(db); err != nil {
					t.Fatalf("migrate run %d: %v", i+1, err)
				}
			}
			var permCount int64
			db.Model(&Permission{}).Count(&permCount)
			if int(permCount) != len(Catalogue()) {
				t.Fatalf("permissions = %d, want %d", permCount, len(Catalogue()))
			}
			counts := map[string]int64{}
			for _, sr := range SystemRoles {
				var role Role
				if err := db.Where("name = ?", sr.Name).First(&role).Error; err != nil {
					t.Fatalf("system role %s: %v", sr.Name, err)
				}
				if !role.IsSystem || role.ID == 0 {
					t.Fatalf("role %s: %+v", sr.Name, role)
				}
				var n int64
				db.Model(&RolePermission{}).Where("role_id = ?", role.ID).Count(&n)
				counts[sr.Name] = n
			}
			if counts[RoleAdmin] != permCount {
				t.Fatalf("Admin should hold every permission: %d of %d", counts[RoleAdmin], permCount)
			}
			if !(counts[RoleViewer] < counts[RoleDeveloper] && counts[RoleDeveloper] < counts[RoleAdmin]) {
				t.Fatalf("expected Viewer < Developer < Admin, got %v", counts)
			}
		})
	}
}

func TestSyncPermissionsKeepsIDs(t *testing.T) {
	db := testDBs(t)["sqlite"]
	if err := Migrate(db); err != nil {
		t.Fatal(err)
	}
	var before Permission
	db.Where("resource = ? AND operation = ?", "Logs", OpView).First(&before)
	// Simulate an older release that lacked one permission.
	db.Where("resource = ? AND operation = ?", "FinOps", OpDelete).Delete(&Permission{})
	if err := SyncPermissions(db); err != nil {
		t.Fatal(err)
	}
	var after Permission
	db.Where("resource = ? AND operation = ?", "Logs", OpView).First(&after)
	if after.ID != before.ID {
		t.Fatalf("existing permission renumbered: %d -> %d", before.ID, after.ID)
	}
	var n int64
	db.Model(&Permission{}).Where("resource = ? AND operation = ?", "FinOps", OpDelete).Count(&n)
	if n != 1 {
		t.Fatal("missing permission not re-added")
	}
}

// The catalogue must list exactly the dashboard's RbacResource enum.
func TestResourcesMatchDashboardEnum(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(here), "../../../ui/app/_fallbacks/enterprise/lib/contexts/rbacContext.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)export enum RbacResource \{(.*?)\n\}`).FindSubmatch(src)
	if block == nil {
		t.Fatal("RbacResource enum not found")
	}
	var ui []string
	for _, m := range regexp.MustCompile(`(?m)^\s*([A-Za-z]+)\s*=`).FindAllSubmatch(block[1], -1) {
		ui = append(ui, string(m[1]))
	}
	got := slices.Clone(Resources)
	slices.Sort(got)
	slices.Sort(ui)
	if !slices.Equal(got, ui) {
		t.Fatalf("catalogue resources differ from the dashboard enum:\n gateway: %s\n ui:      %s",
			strings.Join(got, ","), strings.Join(ui, ","))
	}
}

func TestSealSecretWithoutKey(t *testing.T) {
	sealed, err := SealSecret("s3cret")
	if err != nil || !strings.HasPrefix(sealed, plainPrefix) {
		t.Fatalf("seal = %q, %v", sealed, err)
	}
	if got, err := OpenSecret(sealed); err != nil || got != "s3cret" {
		t.Fatalf("open = %q, %v", got, err)
	}
	if _, err := OpenSecret("garbage"); err == nil {
		t.Fatal("unknown format accepted")
	}
	if s, _ := SealSecret(""); s != "" {
		t.Fatal("empty secret should stay empty")
	}
}
