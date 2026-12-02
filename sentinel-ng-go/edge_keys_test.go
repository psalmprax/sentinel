package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestEdgeKeysPreferTheirOwnSetting(t *testing.T) {
	t.Setenv("SENTINEL_API_KEY", "core-master-key-000000000000000000")
	t.Setenv("EDGE_API_KEYS", " edge-key-one-0000000000000000000000 , edge-key-two-0000000000000000000000 ,")
	keys := edgeAPIKeys()
	if len(keys) != 2 || keys[0] != "edge-key-one-0000000000000000000000" {
		t.Fatalf("unexpected keys %v", keys)
	}
	for _, k := range keys {
		if k == "core-master-key-000000000000000000" {
			t.Fatal("the core master key must not be accepted when EDGE_API_KEYS is set")
		}
	}
}

func TestEdgeKeysFallBackToTheMasterKey(t *testing.T) {
	t.Setenv("EDGE_API_KEYS", "")
	t.Setenv("SENTINEL_API_KEY", "core-master-key-000000000000000000")
	if keys := edgeAPIKeys(); len(keys) != 1 || keys[0] != "core-master-key-000000000000000000" {
		t.Fatalf("unexpected keys %v", keys)
	}
}

func TestProductionRefusesShortEdgeKeys(t *testing.T) {
	t.Setenv("ENV", "production")
	t.Setenv("EDGE_API_KEYS", "short")
	t.Setenv("DATABASE_URL", "postgres://u:p@db:5432/s?sslmode=verify-full")
	t.Setenv("NATS_URL", "tls://nats:4222")
	t.Setenv("REDIS_URL", "rediss://:p@redis:6379/0")
	if err := validateRuntimeConfig(); err == nil || !strings.Contains(err.Error(), "32 characters") {
		t.Fatalf("expected a key length error, got %v", err)
	}
	t.Setenv("EDGE_API_KEYS", "")
	t.Setenv("SENTINEL_API_KEY", "")
	if err := validateRuntimeConfig(); err == nil || !strings.Contains(err.Error(), "EDGE_API_KEYS") {
		t.Fatalf("expected a missing key error, got %v", err)
	}
}

func TestEveryConfiguredKeyIsAccepted(t *testing.T) {
	_ = testApp() // sets up the in-memory database and a Redis that is down
	app := newApp("old-edge-key-000000000000000000000", "new-edge-key-000000000000000000000")
	for key, want := range map[string]bool{
		"old-edge-key-000000000000000000000": true,
		"new-edge-key-000000000000000000000": true,
		"wrong-key-000000000000000000000000": false,
		"":                                   false,
	} {
		req := httptest.NewRequest("POST", "/v1/score", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Sentinel-Key", key)
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.StatusCode != 403; got != want {
			t.Fatalf("key %q: status %d", key, resp.StatusCode)
		}
	}
}

func TestAnyKeyMatches(t *testing.T) {
	if anyKeyMatches("", []string{"a"}) || anyKeyMatches("a", nil) || !anyKeyMatches("b", []string{"a", "b"}) {
		t.Fatal("anyKeyMatches is wrong")
	}
}

func TestTenantConditionFollowsEdgeTenant(t *testing.T) {
	resetBanksCache(t)
	db := coreTables(t, "tenantcond", false)
	t.Setenv("EDGE_TENANT_ID", "")
	if cond, args := tenantCond(db, "tenant_id"); cond != "" || args != nil {
		t.Fatalf("a single-bank edge must not filter, got %q %v", cond, args)
	}
	t.Setenv("EDGE_TENANT_ID", "bank-a")
	cond, args := tenantCond(db, "t.tenant_id")
	if cond != " AND t.tenant_id = ?" || len(args) != 1 || args[0] != "bank-a" {
		t.Fatalf("expected the bank filter, got %q %v", cond, args)
	}
}

func TestDatabaseURLGetsAConnectTimeout(t *testing.T) {
	got := withConnectTimeout("postgresql://u:p@pgbouncer:6432/db?sslmode=verify-full&sslrootcert=/etc/ca.crt", 10)
	parsed, err := url.Parse(got)
	if err != nil || parsed.Query().Get("connect_timeout") != "10" || parsed.Query().Get("sslrootcert") != "/etc/ca.crt" {
		t.Fatalf("got %q", got)
	}
	if kept := withConnectTimeout("postgresql://u:p@h/db?connect_timeout=3", 10); !strings.Contains(kept, "connect_timeout=3") {
		t.Fatalf("an explicit timeout was replaced: %q", kept)
	}
	if host := dsnHost(got); host != "pgbouncer:6432" {
		t.Fatalf("host %q", host)
	}
}

func TestAlertsCarryTheEdgesBank(t *testing.T) {
	t.Setenv("EDGE_TENANT_ID", "BANK-A")
	if got := alertPayload(Transaction{TransactionID: "T1"}, RiskAssessment{TransactionID: "T1"})["tenant_id"]; got != "BANK-A" {
		t.Fatalf("tenant_id %v", got)
	}
	t.Setenv("EDGE_TENANT_ID", "")
	if _, ok := alertPayload(Transaction{}, RiskAssessment{})["tenant_id"]; ok {
		t.Fatal("an unscoped edge must not name a bank")
	}
}
