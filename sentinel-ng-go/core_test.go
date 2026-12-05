package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
)

// fakeCore answers /v1/score with the given status and body after delay, counting calls.
func fakeCore(t *testing.T, status int, body string, delay time.Duration, calls *int32, seen chan<- *http.Request) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		if seen != nil {
			select {
			case seen <- r.Clone(context.Background()):
			default:
			}
		}
		_, _ = io.ReadAll(r.Body)
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func decode(t *testing.T, resp *http.Response) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCoreDecisionIsReturned(t *testing.T) {
	app := newTestApp(t)
	var calls int32
	seen := make(chan *http.Request, 1)
	srv := fakeCore(t, 200, `{"transaction_id":"CORE_1","risk_score":42,"recommended_action":"REVIEW"}`, 0, &calls, seen)
	core = newCoreClient(srv.URL, "core-key-for-the-edge", 500*time.Millisecond, 5, 30*time.Second)
	defer func() { core = nil }()

	resp, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("CORE_1", 2500))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	body := decode(t, resp)
	if body["scored_by"] != "sentinel-ng-core" || body["risk_score"] != 42.0 || body["recommended_action"] != "REVIEW" {
		t.Fatalf("expected the core's decision, got %v", body)
	}
	if r := <-seen; r.Header.Get("X-Sentinel-Key") != "core-key-for-the-edge" {
		t.Fatalf("the edge must call the core with CORE_API_KEY, got %q", r.Header.Get("X-Sentinel-Key"))
	}
	var local, queued int64
	DB.Model(&Transaction{}).Where("transaction_id = ?", "CORE_1").Count(&local)
	DB.Model(&EdgeRescore{}).Count(&queued)
	if local != 0 || queued != 0 {
		t.Fatalf("a core decision is stored by the core only (local=%d queued=%d)", local, queued)
	}
}

func TestCoreRejectionStands(t *testing.T) {
	app := newTestApp(t)
	var calls int32
	srv := fakeCore(t, 422, `{"detail":"currency must be an ISO 4217 code"}`, 0, &calls, nil)
	core = newCoreClient(srv.URL, "k", 500*time.Millisecond, 5, 30*time.Second)
	defer func() { core = nil }()

	resp, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("CORE_422", 100))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 422 {
		t.Fatalf("the core's validation answer must reach the caller, got %d", resp.StatusCode)
	}
}

func TestSlowCoreFallsBackAndQueuesRescore(t *testing.T) {
	app := newTestApp(t)
	var calls int32
	srv := fakeCore(t, 200, `{"risk_score":0}`, 300*time.Millisecond, &calls, nil)
	core = newCoreClient(srv.URL, "k", 50*time.Millisecond, 5, 30*time.Second)
	defer func() { core = nil }()

	resp, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("CORE_SLOW", 1500))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("a slow core must not fail the payment, got %d", resp.StatusCode)
	}
	body := decode(t, resp)
	if body["core_rescore"] != "queued" || body["scored_by"] == "sentinel-ng-core" {
		t.Fatalf("expected an edge-rules decision with a queued re-score, got %v", body)
	}
	var queued int64
	DB.Model(&EdgeRescore{}).Where("transaction_id = ? AND delivered_at IS NULL", "CORE_SLOW").Count(&queued)
	if queued != 1 {
		t.Fatalf("expected one queued re-score, got %d", queued)
	}
}

func TestBreakerStopsCallingAFailingCore(t *testing.T) {
	app := newTestApp(t)
	var calls int32
	srv := fakeCore(t, 503, `{"detail":"down"}`, 0, &calls, nil)
	core = newCoreClient(srv.URL, "k", 200*time.Millisecond, 2, time.Minute)
	defer func() { core = nil }()

	for i, id := range []string{"BRK_1", "BRK_2", "BRK_3", "BRK_4"} {
		resp, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody(id, 100))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("payment %d: expected an edge decision, got %d", i, resp.StatusCode)
		}
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("after 2 failures the breaker must stop calling the core, got %d calls", got)
	}
}

func TestFlushDeliversQueuedRescores(t *testing.T) {
	newTestApp(t)
	var calls int32
	seen := make(chan *http.Request, 1)
	srv := fakeCore(t, 200, `{"risk_score":71}`, 0, &calls, seen)
	c := newCoreClient(srv.URL, "k", 50*time.Millisecond, 5, 30*time.Second)
	if err := enqueueRescore(DB, "QUEUED_1", []byte(scoreBody("QUEUED_1", 900))); err != nil {
		t.Fatal(err)
	}
	if n := FlushRescores(context.Background(), DB, c, 10); n != 1 {
		t.Fatalf("expected 1 delivered, got %d", n)
	}
	if r := <-seen; r.Header.Get("X-Sentinel-Edge-Rescore") != "true" {
		t.Fatal("a re-score must be marked for the core")
	}
	if RescoreBacklog(DB) != 0 {
		t.Fatal("a delivered re-score must leave the backlog")
	}
}

func TestFlushKeepsRescoresWhileCoreIsDown(t *testing.T) {
	newTestApp(t)
	var calls int32
	srv := fakeCore(t, 500, `{}`, 0, &calls, nil)
	c := newCoreClient(srv.URL, "k", 50*time.Millisecond, 5, 30*time.Second)
	_ = enqueueRescore(DB, "QUEUED_2", []byte(scoreBody("QUEUED_2", 900)))
	if n := FlushRescores(context.Background(), DB, c, 10); n != 0 {
		t.Fatalf("nothing is delivered while the core fails, got %d", n)
	}
	var row EdgeRescore
	DB.First(&row, "transaction_id = ?", "QUEUED_2")
	if row.DeliveredAt != nil || row.Attempts != 1 || !row.NextAttemptAt.After(time.Now()) {
		t.Fatalf("expected a retry later, got %+v", row)
	}
}

func TestFallbackHoldsLargerPaymentsWhenTheCoreDoesNotAnswer(t *testing.T) {
	app := newTestApp(t)
	var calls int32
	srv := fakeCore(t, 503, `{"detail":"down"}`, 0, &calls, nil)
	core = newCoreClient(srv.URL, "k", 50*time.Millisecond, 50, 30*time.Second)
	defer func() { core = nil }()

	decide := func(id string, amount float64) map[string]interface{} {
		t.Helper()
		resp, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody(id, amount))
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", id, resp, err)
		}
		return decode(t, resp)
	}
	t.Setenv("EDGE_FALLBACK_REVIEW_AMOUNT", "1000")
	large, small := decide("FB_LARGE", 1500), decide("FB_SMALL", 500)
	if large["recommended_action"] != ActionReview || !strings.Contains(fmt.Sprint(large["flags"]), "CORE_UNAVAILABLE") {
		t.Fatalf("a larger payment decided without the core must be held and marked: %v", large)
	}
	if small["recommended_action"] != ActionApprove || !strings.Contains(fmt.Sprint(small["flags"]), "CORE_UNAVAILABLE") {
		t.Fatalf("a small one is approved, but still marked as decided without the core: %v", small)
	}
	t.Setenv("EDGE_FALLBACK_REVIEW_AMOUNT", "off")
	if off := decide("FB_OFF", 1500); off["recommended_action"] != ActionApprove {
		t.Fatalf("off: no hold, got %v", off)
	}
}

func TestProductionNeedsAFallbackDecisionWithACore(t *testing.T) {
	t.Setenv("ENV", "production")
	t.Setenv("EDGE_API_KEYS", "edge-key-000000000000000000000000000")
	t.Setenv("EDGE_RULES_ONLY", "")
	t.Setenv("CORE_SCORE_URL", "https://core:8000/v1/score")
	t.Setenv("CORE_API_KEY", "core-key-000000000000000000000000000")
	t.Setenv("EDGE_FALLBACK_REVIEW_AMOUNT", "")
	if err := validateRuntimeConfig(); err == nil || !strings.Contains(err.Error(), "EDGE_FALLBACK_REVIEW_AMOUNT") {
		t.Fatalf("expected the fallback decision to be required, got %v", err)
	}
	t.Setenv("EDGE_FALLBACK_REVIEW_AMOUNT", "lots")
	if err := validateRuntimeConfig(); err == nil || !strings.Contains(err.Error(), "EDGE_FALLBACK_REVIEW_AMOUNT") {
		t.Fatalf("an invalid amount must be refused, got %v", err)
	}
}

func TestFallbackHoldConvertsOtherCurrenciesAndHoldsWhenItCant(t *testing.T) {
	t.Setenv("EDGE_FALLBACK_REVIEW_AMOUNT", "500000")
	t.Setenv("EDGE_FALLBACK_CURRENCY", "")
	decide := func(amount float64, currency, action string) RiskResult {
		r := RiskResult{Action: action}
		ApplyFallbackPolicy(&r, amount, currency, "CORE_UNAVAILABLE")
		return r
	}
	t.Setenv("EDGE_FALLBACK_RATES", "")
	if r := decide(400_000, "USD", ActionApprove); r.Action != ActionReview {
		t.Fatalf("USD 400,000 with no rate to compare must be held, got %s", r.Action)
	}
	t.Setenv("EDGE_FALLBACK_RATES", "USD=1500, EUR=1650")
	if r := decide(400_000, "USD", ActionApprove); r.Action != ActionReview {
		t.Fatalf("USD 400,000 (NGN 600m) must be held, got %s", r.Action)
	}
	if r := decide(100, "usd", ActionApprove); r.Action != ActionApprove {
		t.Fatalf("USD 100 (NGN 150,000) is below the limit, got %s", r.Action)
	}
	if r := decide(600_000, "NGN", ActionMFA); r.Action != ActionReview {
		t.Fatalf("step-up authentication is not a hold: a coached victim passes it; got %s", r.Action)
	}
	if r := decide(600_000, "NGN", ActionFreeze); r.Action != ActionFreeze {
		t.Fatalf("a stronger decision stays, got %s", r.Action)
	}
}

func TestRulesOnlyEdgesHoldLargerPaymentsToo(t *testing.T) {
	app := newTestApp(t)
	core = nil
	t.Setenv("EDGE_RULES_ONLY", "true")
	t.Setenv("EDGE_FALLBACK_REVIEW_AMOUNT", "1000")
	resp, err := authedReq(app, fiber.MethodPost, "/v1/score", scoreBody("RO_LARGE", 1500))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if got := decode(t, resp); got["recommended_action"] != ActionReview || !strings.Contains(fmt.Sprint(got["flags"]), "RULES_ONLY") {
		t.Fatalf("a rules-only edge decides every payment without the core: hold and mark it, got %v", got)
	}

	t.Setenv("ENV", "production")
	t.Setenv("EDGE_API_KEYS", "edge-key-000000000000000000000000000")
	t.Setenv("CORE_SCORE_URL", "")
	t.Setenv("EDGE_FALLBACK_REVIEW_AMOUNT", "")
	if err := validateRuntimeConfig(); err == nil || !strings.Contains(err.Error(), "EDGE_FALLBACK_REVIEW_AMOUNT") {
		t.Fatalf("rules-only production needs the fallback decision too, got %v", err)
	}
}
