package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/redis/go-redis/v9"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func newTestApp(t *testing.T) *fiber.App {
	t.Helper()
	DB, _ = gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	DB.AutoMigrate(&Transaction{}, &RiskAssessment{}, &AccountProfile{}, &MerchantProfile{}, &EdgeOutbox{}, &EdgeRescore{})
	DB.Exec("DELETE FROM edge_outbox")
	DB.Exec("DELETE FROM edge_rescore")
	core = nil                                  // rules only unless a test points the edge at a core
	opts := &redis.Options{Addr: "127.0.0.1:1"} // nothing listens: Redis is down
	applyRedisTimeouts(opts, 50*time.Millisecond, 50*time.Millisecond)
	RDB = redis.NewClient(opts)
	nc = nil
	botShield = NewBotShield(RDB)
	return newApp("test-only-api-key")
}

func authedReq(app *fiber.App, method, path, body string) (*http.Response, error) {
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("X-Sentinel-Key", "test-only-api-key")
	req.Header.Set("Content-Type", "application/json")
	return app.Test(req)
}

func scoreBody(id string, amount float64) string {
	return fmt.Sprintf(`{
		"transaction_id": %q,
		"sender_id": "SENDER_A",
		"receiver_id": "RECV_B",
		"amount": %f,
		"currency": "NGN",
		"channel": "WEB",
		"timestamp": "2024-03-20T10:00:00Z"
	}`, id, amount)
}

func TestScoreHappyPathPersistsAssessment(t *testing.T) {
	app := newTestApp(t)
	resp, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("GO_TXN_1", 1500))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var assessment RiskAssessment
	if err := json.NewDecoder(resp.Body).Decode(&assessment); err != nil {
		t.Fatal(err)
	}
	if assessment.TransactionID != "GO_TXN_1" {
		t.Fatalf("unexpected transaction id %q", assessment.TransactionID)
	}
	if assessment.RiskLevel == "" || assessment.RecommendedAction == "" {
		t.Fatal("assessment missing risk level/action")
	}
}

func TestScoreReplayIsIdempotent(t *testing.T) {
	app := newTestApp(t)

	first, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("GO_TXN_REPLAY", 1000))
	if err != nil {
		t.Fatalf("first call: %v", err) // a nil response must fail the test, not panic it
	}
	if first.StatusCode != fiber.StatusOK {
		t.Fatalf("first call: status=%d", first.StatusCode)
	}
	var a1 RiskAssessment
	_ = json.NewDecoder(first.Body).Decode(&a1)

	second, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("GO_TXN_REPLAY", 1000))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if second.StatusCode != fiber.StatusOK {
		t.Fatalf("replay: status=%d", second.StatusCode)
	}
	var a2 RiskAssessment
	_ = json.NewDecoder(second.Body).Decode(&a2)

	if a1.RiskScore != a2.RiskScore || a1.Flags != a2.Flags {
		t.Fatalf("replay diverged: %+v vs %+v", a1, a2)
	}
}

func TestScoreInvalidJSONRejected(t *testing.T) {
	app := newTestApp(t)
	resp, _ := authedReq(app, fiber.MethodPost, "/v1/score", "{not json")
	if resp.StatusCode != fiber.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

func TestFrozenAccountBlockedAtEdge(t *testing.T) {
	app := newTestApp(t)
	DB.Create(&AccountProfile{AccountID: "FROZEN_GUY", Status: "FROZEN"})

	body := `{"transaction_id":"GO_TXN_FROZEN","sender_id":"FROZEN_GUY","receiver_id":"R","amount":10,"channel":"WEB"}`
	resp, _ := authedReq(app, fiber.MethodPost, "/v1/score", body)

	// The freeze decision is returned even without NATS; its alert waits in the outbox.
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("expected 200 with a freeze decision, got %d", resp.StatusCode)
	}
	if OutboxBacklog(DB) != 1 {
		t.Fatalf("expected the CRITICAL alert to be queued in the outbox, backlog=%d", OutboxBacklog(DB))
	}

	var assessment RiskAssessment
	if err := DB.First(&assessment, "transaction_id = ?", "GO_TXN_FROZEN").Error; err != nil {
		t.Fatalf("assessment not persisted: %v", err)
	}
	if assessment.RiskScore != 100 || assessment.RiskLevel != "CRITICAL" || assessment.RecommendedAction != ActionFreeze { // same vocabulary as the core (models.Action)
		t.Fatalf("frozen account not blocked: %+v", assessment)
	}
}

func TestHighRiskAlertIsQueuedWithoutNATS(t *testing.T) {
	app := newTestApp(t)
	body := `{
		"transaction_id":"GO_TXN_HIGH",
		"sender_id":"HIGH_RISK_SENDER",
		"receiver_id":"ACC999",
		"amount":5000000,
		"channel":"WEB",
		"location":"LAGOS_OFFSHORE_IP",
		"description":"urgent funds transfer immediately"
	}`
	resp, _ := authedReq(app, fiber.MethodPost, "/v1/score", body)
	// nc is nil in tests: the decision is returned and the alert is kept for later delivery.
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if OutboxBacklog(DB) != 1 {
		t.Fatalf("expected 1 queued alert, backlog=%d", OutboxBacklog(DB))
	}
	if FlushOutbox(context.Background(), DB, 10) != 0 {
		t.Fatal("nothing can be published while NATS is down")
	}
}

func TestReplayWithDifferentDetailsConflicts(t *testing.T) {
	app := newTestApp(t)
	if r, _ := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("GO_TXN_REUSE", 1000)); r.StatusCode != fiber.StatusOK {
		t.Fatalf("first call: %d", r.StatusCode)
	}
	r, _ := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("GO_TXN_REUSE", 9999))
	if r.StatusCode != fiber.StatusConflict {
		t.Fatalf("expected 409 for a reused ID with a different amount, got %d", r.StatusCode)
	}
}

func TestMissingAPIKeyForbidden(t *testing.T) {
	app := newTestApp(t)
	resp, err := app.Test(httptest.NewRequest(fiber.MethodPost, "/v1/score", nil))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != fiber.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
}

// With Redis down, scoring must stay fast: BotShield fails open after one short dial, it does not wait
// through the client's dial retries.
func TestScoreStaysFastWhenRedisIsDown(t *testing.T) {
	app := newTestApp(t)
	started := time.Now()
	resp, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("GO_TXN_NO_REDIS", 700))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if took := time.Since(started); took > 600*time.Millisecond {
		t.Fatalf("scoring took %v with Redis down", took)
	}
}
