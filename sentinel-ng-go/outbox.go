package main

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// EdgeOutbox holds alert events written in the same database transaction as the
// assessment they describe (transactional outbox). A scored payment therefore
// never loses its alert when NATS is down, and the caller still gets its
// decision: the flusher publishes pending rows once the broker is reachable.
type EdgeOutbox struct {
	ID          uint   `gorm:"primaryKey;index:idx_edge_outbox_pending,priority:3"`
	TenantID    string `gorm:"size:64;not null;index:idx_edge_outbox_pending,priority:1"` // the edge's bank: each edge publishes its own
	Subject     string `gorm:"size:128;index"`
	Payload     string `gorm:"type:text"`
	Attempts    int
	LastError   string `gorm:"size:512"`
	CreatedAt   time.Time
	PublishedAt *time.Time `gorm:"index:idx_edge_outbox_pending,priority:2"`
}

func (EdgeOutbox) TableName() string { return "edge_outbox" }

// enqueueEvent records an event inside tx; it is published by FlushOutbox.
func enqueueEvent(tx *gorm.DB, subject string, payload interface{}) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return tx.Create(&EdgeOutbox{TenantID: edgeBank(), Subject: subject, Payload: string(data)}).Error
}

var flushMu sync.Mutex

// FlushOutbox publishes up to limit pending events in insertion order and
// returns how many were published. It stops at the first failure so ordering is kept.
//
// Rows are claimed with SELECT ... FOR UPDATE SKIP LOCKED on PostgreSQL, so several edge
// replicas (and the request path and the background flusher in one process) never publish
// the same event twice.
func FlushOutbox(ctx context.Context, db *gorm.DB, limit int) int {
	if db == nil || !BrokerConnected() {
		return 0
	}
	if !flushMu.TryLock() {
		return 0 // another flush in this process is already draining the outbox
	}
	defer flushMu.Unlock()

	sent := 0
	_ = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		q := tx.Where("published_at IS NULL AND tenant_id = ?", edgeBank()).Order("id").Limit(limit)
		if tx.Dialector.Name() == "postgres" {
			q = q.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"})
		}
		var pending []EdgeOutbox
		if err := q.Find(&pending).Error; err != nil {
			return err
		}
		for _, row := range pending {
			var payload interface{}
			if err := json.Unmarshal([]byte(row.Payload), &payload); err != nil {
				payload = row.Payload
			}
			if err := PublishEvent(row.Subject, payload); err != nil {
				tx.Model(&EdgeOutbox{}).Where("id = ?", row.ID).
					Updates(map[string]interface{}{"attempts": row.Attempts + 1, "last_error": truncate(err.Error(), 500)})
				break
			}
			now := time.Now().UTC()
			tx.Model(&EdgeOutbox{}).Where("id = ?", row.ID).
				Updates(map[string]interface{}{"published_at": &now, "attempts": row.Attempts + 1, "last_error": ""})
			sent++
		}
		return nil
	})
	return sent
}

// OutboxBacklog is the number of events still waiting for the broker (exposed on /ready).
func OutboxBacklog(db *gorm.DB) int64 {
	var n int64
	if db != nil {
		db.Model(&EdgeOutbox{}).Where("published_at IS NULL AND tenant_id = ?", edgeBank()).Count(&n)
	}
	return n
}

// RunOutboxFlusher drains the outbox every interval until ctx is cancelled.
func RunOutboxFlusher(ctx context.Context, db *gorm.DB, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n := FlushOutbox(ctx, db, 200); n > 0 {
				log.Printf("outbox: published %d pending event(s)", n)
			}
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
