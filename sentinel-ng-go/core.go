package main

// The edge asks the core for the full decision.
//
// The core's /v1/score runs every check (mule and consortium intelligence, scam wording and session
// signals, customer warnings, holds). The edge forwards each validated payment to it within a time
// budget (EDGE_CORE_TIMEOUT_MS, 150 ms). When the core is slow, down or overloaded, the edge decides with
// its own rules so the payment is never stuck, and queues the payment for the core (edge_rescore): the
// flusher delivers it once the core answers, so investigations, alerts and recovery still happen.
//
// A circuit breaker stops trying the core for EDGE_CORE_BREAKER_SECONDS (30) after
// EDGE_CORE_BREAKER_FAILURES (5) failures in a row, so an outage doesn't add the budget to every payment.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// EdgeRescore is a payment the edge decided alone, waiting to be scored by the core.
type EdgeRescore struct {
	ID            uint   `gorm:"primaryKey;index:idx_edge_rescore_pending,priority:4"`
	TenantID      string `gorm:"size:64;not null;index:idx_edge_rescore_pending,priority:1"` // sent to the core only by this bank's edge
	TransactionID string `gorm:"size:128;index"`
	Body          string `gorm:"type:text"`
	Attempts      int
	LastError     string    `gorm:"size:512"`
	NextAttemptAt time.Time `gorm:"index:idx_edge_rescore_pending,priority:3"`
	CreatedAt     time.Time
	DeliveredAt   *time.Time `gorm:"index:idx_edge_rescore_pending,priority:2"`
}

func (EdgeRescore) TableName() string { return "edge_rescore" }

type coreClient struct {
	url      string
	key      string
	budget   time.Duration
	http     *http.Client
	maxFails int
	openFor  time.Duration

	mu        sync.Mutex
	failures  int
	openUntil time.Time
}

// core is nil when CORE_SCORE_URL is not set: the edge then decides with its rules only.
var core *coreClient

func newCoreClient(url, key string, budget time.Duration, maxFails int, openFor time.Duration) *coreClient {
	return &coreClient{
		url: url, key: key, budget: budget, maxFails: maxFails, openFor: openFor,
		// The per-request budget is a context deadline; this ceiling only covers the re-score flusher.
		http: &http.Client{Timeout: 10 * time.Second},
	}
}

func coreFromEnv() *coreClient {
	url := strings.TrimSpace(os.Getenv("CORE_SCORE_URL"))
	if url == "" {
		return nil
	}
	return newCoreClient(url, strings.TrimSpace(os.Getenv("CORE_API_KEY")),
		time.Duration(envInt("EDGE_CORE_TIMEOUT_MS", 150))*time.Millisecond,
		envInt("EDGE_CORE_BREAKER_FAILURES", 5),
		time.Duration(envInt("EDGE_CORE_BREAKER_SECONDS", 30))*time.Second)
}

var errBreakerOpen = errors.New("core circuit open")

// coreAnswer is the core's reply: Final means the edge must return it as-is (a decision, or a request
// error such as 422); otherwise the edge falls back to its rules.
type coreAnswer struct {
	Status int
	Body   []byte
	Final  bool
}

func (c *coreClient) available() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().After(c.openUntil)
}

func (c *coreClient) record(ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ok {
		c.failures = 0
		return
	}
	c.failures++
	if c.failures >= c.maxFails {
		c.openUntil = time.Now().Add(c.openFor)
		c.failures = 0
		log.Printf("core unreachable: deciding with edge rules for %s", c.openFor)
	}
}

func (c *coreClient) post(ctx context.Context, body []byte, requestID string, rescore bool) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sentinel-Key", c.key)
	if requestID != "" {
		req.Header.Set("X-Request-ID", requestID)
	}
	if rescore {
		req.Header.Set("X-Sentinel-Edge-Rescore", "true")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, data, err
}

// Score asks the core within the budget.
func (c *coreClient) Score(ctx context.Context, body []byte, requestID string) (coreAnswer, error) {
	if !c.available() {
		return coreAnswer{}, errBreakerOpen
	}
	ctx, cancel := context.WithTimeout(ctx, c.budget)
	defer cancel()
	status, data, err := c.post(ctx, body, requestID, false)
	switch {
	case err != nil:
		c.record(false)
		return coreAnswer{}, err
	case status == http.StatusOK:
		c.record(true)
		return coreAnswer{Status: status, Body: data, Final: true}, nil
	case status == http.StatusUnprocessableEntity || status == http.StatusBadRequest || status == http.StatusConflict:
		// The core rejected the payment itself: that answer stands.
		c.record(true)
		return coreAnswer{Status: status, Body: data, Final: true}, nil
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		// A misconfigured CORE_API_KEY must be loud, but payments still get a decision.
		log.Printf("core refused the edge's key (HTTP %d): check CORE_API_KEY", status)
		c.record(false)
		return coreAnswer{}, fmt.Errorf("core HTTP %d", status)
	default: // 429, 5xx
		c.record(false)
		return coreAnswer{}, fmt.Errorf("core HTTP %d", status)
	}
}

// withEdgeFields adds the edge's routing facts to the core's JSON answer.
func withEdgeFields(body []byte, started time.Time) []byte {
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		return body
	}
	m["scored_by"] = "sentinel-ng-core"
	m["edge_latency_ms"] = float64(time.Since(started).Microseconds()) / 1000.0
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

func enqueueRescore(tx *gorm.DB, transactionID string, body []byte) error {
	return tx.Create(&EdgeRescore{TenantID: edgeBank(), TransactionID: transactionID, Body: string(body),
		NextAttemptAt: time.Now()}).Error
}

// FlushRescores delivers queued payments to the core; it returns how many the core accepted.
func FlushRescores(ctx context.Context, db *gorm.DB, c *coreClient, limit int) int {
	return flushRescoresFor(ctx, db, c, limit, edgeBank())
}

// flushRescoresFor delivers the queued payments of one bank (several replicas may flush at once: rows are
// claimed with SKIP LOCKED on PostgreSQL).
func flushRescoresFor(ctx context.Context, db *gorm.DB, c *coreClient, limit int, bank string) int {
	if db == nil || c == nil || !c.available() {
		return 0
	}
	var rows []EdgeRescore
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Only this bank's payments: they go to the core with this edge's key, which files them under its bank
		q := tx.Where("delivered_at IS NULL AND next_attempt_at <= ? AND tenant_id = ?", time.Now(), bank).
			Order("id").Limit(limit)
		if tx.Dialector.Name() == "postgres" {
			q = q.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"})
		}
		if err := q.Find(&rows).Error; err != nil {
			return err
		}
		// Claim them for a minute so another replica doesn't send the same rows meanwhile.
		for i := range rows {
			if err := tx.Model(&rows[i]).Update("next_attempt_at", time.Now().Add(time.Minute)).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("re-score claim failed: %v", err)
		return 0
	}
	delivered := 0
	for _, row := range rows {
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		status, data, err := c.post(reqCtx, []byte(row.Body), "", true)
		cancel()
		now := time.Now()
		switch {
		case err == nil && status < 500 && status != http.StatusTooManyRequests &&
			status != http.StatusUnauthorized && status != http.StatusForbidden:
			// 200 (scored, or already scored) and request errors are final.
			if status != http.StatusOK {
				log.Printf("core rejected re-score of %s: HTTP %d %s", row.TransactionID, status, truncate(string(data), 200))
			}
			db.Model(&row).Updates(map[string]interface{}{"delivered_at": now, "last_error": ""})
			delivered++
			c.record(true)
		default:
			msg := fmt.Sprintf("HTTP %d", status)
			if err != nil {
				msg = err.Error()
			}
			backoff := time.Duration(1<<min(row.Attempts, 8)) * 5 * time.Second // 5 s doubling, max ~21 min
			db.Model(&row).Updates(map[string]interface{}{"attempts": row.Attempts + 1,
				"last_error": truncate(msg, 500), "next_attempt_at": now.Add(backoff)})
			c.record(false)
			return delivered // the core is struggling: stop this round
		}
	}
	return delivered
}

// RescoreBacklog counts payments still waiting for the core.
func RescoreBacklog(db *gorm.DB) int64 {
	if db == nil {
		return 0
	}
	var n int64
	db.Model(&EdgeRescore{}).Where("delivered_at IS NULL AND tenant_id = ?", edgeBank()).Count(&n)
	return n
}

func RunRescoreFlusher(ctx context.Context, db *gorm.DB, c *coreClient, interval time.Duration) {
	if c == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			FlushRescores(ctx, db, c, 50)
		}
	}
}
