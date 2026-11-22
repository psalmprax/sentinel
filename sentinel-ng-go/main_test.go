package main

import (
	"encoding/json"
	"net/http/httptest"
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
	RDB = redis.NewClient(&redis.Options{
		Addr:         "127.0.0.1:1",
		DialTimeout:  50 * time.Millisecond,
		ReadTimeout:  50 * time.Millisecond,
		WriteTimeout: 50 * time.Millisecond,
	})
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
