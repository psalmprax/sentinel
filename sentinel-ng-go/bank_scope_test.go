package main

import (
	"strings"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func resetBanksCache(t *testing.T) {
	t.Helper()
	clear := func() {
		banksCache.Lock()
		banksCache.at, banksCache.known, banksCache.value = time.Time{}, false, false
		banksCache.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

// coreTables is a database shaped like the core's, with the same account number at two banks and at none.
func coreTables(t *testing.T, name string, withBankKeys bool) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+name+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`CREATE TABLE api_key (id INTEGER PRIMARY KEY, tenant_id TEXT)`,
		`CREATE TABLE accountprofile (account_id TEXT, tenant_id TEXT, status TEXT,
			last_known_imei TEXT, last_known_ip TEXT, last_known_device_id TEXT)`,
		`CREATE TABLE listentry (list_type TEXT, entity_type TEXT, value TEXT, is_active BOOLEAN,
			expires_at TEXT, tenant_id TEXT)`,
		`INSERT INTO accountprofile VALUES ('ACC-1', 'bank-a', 'ACTIVE', 'IMEI-A', '', '')`,
		`INSERT INTO accountprofile VALUES ('ACC-1', 'bank-b', 'FROZEN', 'IMEI-B', '', '')`,
		`INSERT INTO accountprofile VALUES ('ACC-2', NULL, 'FROZEN', '', '', '')`,
		`INSERT INTO listentry VALUES ('block', 'account', 'ACC-3', 1, NULL, 'bank-b')`,
		`INSERT INTO listentry VALUES ('watch', 'account', 'ACC-4', 1, NULL, NULL)`,
	} {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	if withBankKeys {
		db.Exec(`INSERT INTO api_key VALUES (1, 'bank-a'), (2, 'bank-b')`)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			sqlDB.Close()
		}
	})
	return db
}

func TestAnEdgeReadsOnlyItsOwnBanksAccount(t *testing.T) {
	resetBanksCache(t)
	db := coreTables(t, "banks1", true)

	t.Setenv("EDGE_TENANT_ID", "bank-a")
	if coreAccountFrozen(db, "ACC-1") {
		t.Fatal("bank-b's freeze of ACC-1 was applied to bank-a's customer")
	}
	if known := coreLastKnown(db, "ACC-1"); known.IMEI != "IMEI-A" {
		t.Fatalf("bank-a's edge read another bank's baseline: %+v", known)
	}
	t.Setenv("EDGE_TENANT_ID", "bank-b")
	if !coreAccountFrozen(db, "ACC-1") {
		t.Fatal("bank-b's own freeze was not applied")
	}
}

func TestAnEdgeWithoutABankReadsNoBanksDataWhereBanksExist(t *testing.T) {
	resetBanksCache(t)
	db := coreTables(t, "banks2", true)
	t.Setenv("EDGE_TENANT_ID", "")

	if coreAccountFrozen(db, "ACC-1") {
		t.Fatal("an edge with no bank applied one bank's freeze to an account number two banks share")
	}
	if !coreAccountFrozen(db, "ACC-2") {
		t.Fatal("a freeze that belongs to no bank must still apply")
	}
	if err := checkEdgeBank(db); err == nil || !strings.Contains(err.Error(), "EDGE_TENANT_ID") {
		t.Fatalf("an edge without a bank in a multi-bank deployment must be refused, got %v", err)
	}
	cond, args := tenantCond(db, "tenant_id")
	if cond != " AND tenant_id IS NULL" || args != nil {
		t.Fatalf("got %q %v", cond, args)
	}
}

func TestASingleBankEdgeIsNotFiltered(t *testing.T) {
	resetBanksCache(t)
	db := coreTables(t, "banks3", false)
	t.Setenv("EDGE_TENANT_ID", "")

	if err := checkEdgeBank(db); err != nil {
		t.Fatalf("a single-bank deployment needs no EDGE_TENANT_ID: %v", err)
	}
	if cond, args := tenantCond(db, "tenant_id"); cond != "" || args != nil {
		t.Fatalf("a single-bank edge must not filter, got %q %v", cond, args)
	}
	if !coreAccountFrozen(db, "ACC-2") {
		t.Fatal("the freeze was not applied")
	}
}

func TestListsApplyOnlyToTheirBankAndDeploymentWideEntriesToAll(t *testing.T) {
	resetBanksCache(t)
	db := coreTables(t, "banks4", true)

	t.Setenv("EDGE_TENANT_ID", "bank-a")
	if match, _ := coreListMatch(db, []string{"ACC-3"}, nil, nil); match != "" {
		t.Fatalf("bank-b's block entry applied at bank-a's edge: %q", match)
	}
	if match, _ := coreListMatch(db, []string{"ACC-4"}, nil, nil); match != "watch" {
		t.Fatalf("a deployment-wide entry must apply to every bank, got %q", match)
	}
	t.Setenv("EDGE_TENANT_ID", "bank-b")
	if match, _ := coreListMatch(db, []string{"ACC-3"}, nil, nil); match != "block" {
		t.Fatalf("bank-b's own block entry was not applied, got %q", match)
	}
	t.Setenv("EDGE_TENANT_ID", "")
	if match, _ := coreListMatch(db, []string{"ACC-3"}, nil, nil); match != "" {
		t.Fatalf("an edge with no bank applied a bank's list entry: %q", match)
	}
}

func TestBanksAddedAfterStartUpAreNoticed(t *testing.T) {
	resetBanksCache(t)
	db := coreTables(t, "banks5", false)
	t.Setenv("EDGE_TENANT_ID", "")
	if deploymentServesBanks(db) {
		t.Fatal("no bank keys yet")
	}
	db.Exec(`INSERT INTO api_key VALUES (1, 'bank-a')`)
	banksCache.Lock()
	banksCache.at = time.Now().Add(-2 * time.Minute) // the minute has passed
	banksCache.Unlock()
	if !deploymentServesBanks(db) {
		t.Fatal("the first bank's key was not noticed")
	}
}

func TestAFailedBankCheckKeepsBankScoping(t *testing.T) {
	resetBanksCache(t)
	db := coreTables(t, "banks6", true)
	t.Setenv("EDGE_TENANT_ID", "")
	if !deploymentServesBanks(db) {
		t.Fatal("bank keys not detected")
	}
	db.Exec(`DROP TABLE api_key`) // the check now fails
	banksCache.Lock()
	banksCache.at = time.Now().Add(-2 * time.Minute)
	banksCache.Unlock()
	if !deploymentServesBanks(db) {
		t.Fatal("a failed check switched bank scoping off")
	}
	if cond, _ := tenantCond(db, "tenant_id"); cond != " AND tenant_id IS NULL" {
		t.Fatalf("got %q", cond)
	}
}

func TestAStandaloneEdgeIsNotScoped(t *testing.T) {
	resetBanksCache(t)
	db, err := gorm.Open(sqlite.Open("file:standalone?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDGE_TENANT_ID", "")
	if deploymentServesBanks(db) || checkEdgeBank(db) != nil {
		t.Fatal("an edge without the core's tables must start unscoped")
	}
}

func TestProductionNeedsNATSCredentials(t *testing.T) {
	t.Setenv("ENV", "production")
	t.Setenv("EDGE_API_KEYS", "edge-key-000000000000000000000000000")
	t.Setenv("EDGE_RULES_ONLY", "true")
	t.Setenv("CORE_SCORE_URL", "")
	t.Setenv("EDGE_FALLBACK_REVIEW_AMOUNT", "500000")
	t.Setenv("DATABASE_URL", "postgres://u:p@db:5432/s?sslmode=verify-full")
	t.Setenv("NATS_URL", "tls://nats:4222")
	t.Setenv("REDIS_URL", "rediss://:p@redis:6379/0")
	t.Setenv("NATS_USER", "")
	t.Setenv("NATS_PASSWORD", "")
	if err := validateRuntimeConfig(); err == nil || !strings.Contains(err.Error(), "NATS_USER") {
		t.Fatalf("expected a NATS credentials error, got %v", err)
	}
	t.Setenv("NATS_USER", "edge")
	t.Setenv("NATS_PASSWORD", "n-000000000000000000000000000000")
	if err := validateRuntimeConfig(); err != nil {
		t.Fatalf("named client refused: %v", err)
	}
	t.Setenv("NATS_USER", "")
	t.Setenv("NATS_PASSWORD", "")
	t.Setenv("NATS_URL", "tls://edge:secret@nats:4222")
	if err := validateRuntimeConfig(); err != nil {
		t.Fatalf("credentials in the URL refused: %v", err)
	}
	if got := redactURL("tls://edge:secret@nats:4222"); strings.Contains(got, "secret") {
		t.Fatalf("password logged: %s", got)
	}
}
