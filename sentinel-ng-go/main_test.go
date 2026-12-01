package main

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/redis/go-redis/v9"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func testApp() *fiber.App {
	DB, _ = gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{})
	DB.AutoMigrate(&EdgeOutbox{})
	opts := &redis.Options{Addr: "127.0.0.1:1"} // nothing listens: Redis is down
	applyRedisTimeouts(opts, 50*time.Millisecond, 50*time.Millisecond)
	RDB = redis.NewClient(opts)
	nc = nil
	botShield = NewBotShield(RDB)
	return newApp("test-only-api-key")
}

func TestHealthIsPublic(t *testing.T) {
	app := testApp()
	response, err := app.Test(httptest.NewRequest("GET", "/health", nil))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != fiber.StatusOK {
		t.Fatalf("expected 200, got %d", response.StatusCode)
	}
}

func TestReadyIsDegradedWithoutRedisAndNATS(t *testing.T) {
	app := testApp()
	response, err := app.Test(httptest.NewRequest("GET", "/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	// The database is up; Redis and NATS are not. BotShield fails open and alerts
	// wait in the outbox, so the edge keeps serving but reports itself degraded.
	if response.StatusCode != fiber.StatusOK {
		t.Fatalf("expected 200, got %d", response.StatusCode)
	}
	var body map[string]interface{}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "degraded" {
		t.Fatalf("expected degraded body, got %#v", body)
	}
}

func TestReadyFailsClosedWithoutDatabase(t *testing.T) {
	app := testApp()
	sqlDB, _ := DB.DB()
	_ = sqlDB.Close()
	response, err := app.Test(httptest.NewRequest("GET", "/ready", nil))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != fiber.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", response.StatusCode)
	}
	var body map[string]interface{}
	_ = json.NewDecoder(response.Body).Decode(&body)
	if body["status"] != "not_ready" {
		t.Fatalf("expected not_ready body, got %#v", body)
	}
}

func TestProtectedRouteRejectsMissingAPIKey(t *testing.T) {
	app := testApp()
	response, err := app.Test(httptest.NewRequest("POST", "/v1/score", nil))
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != fiber.StatusForbidden {
		t.Fatalf("expected 403, got %d", response.StatusCode)
	}
}

func TestMetricsExposeEdgeBacklogs(t *testing.T) {
	app := testApp()
	DB.AutoMigrate(&EdgeRescore{})
	response, err := app.Test(httptest.NewRequest("GET", "/metrics", nil))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	for _, name := range []string{"sentinel_edge_outbox_backlog", "sentinel_edge_rescore_backlog", "sentinel_edge_core_circuit_open"} {
		if !strings.Contains(string(body), name) {
			t.Fatalf("%s missing from /metrics", name)
		}
	}
}
