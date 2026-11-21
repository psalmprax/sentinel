package main

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"gorm.io/gorm"
)

// EdgeOutbox holds alert events written in the same database transaction as the
// assessment they describe (transactional outbox). A scored payment therefore
// never loses its alert when NATS is down, and the caller still gets its
// decision: the flusher publishes pending rows once the broker is reachable.
type EdgeOutbox struct {
	ID          uint   `gorm:"primaryKey"`
	Subject     string `gorm:"size:128;index"`
	Payload     string `gorm:"type:text"`
	Attempts    int
	LastError   string `gorm:"size:512"`
	CreatedAt   time.Time
	PublishedAt *time.Time `gorm:"index"`
}

func (EdgeOutbox) TableName() string { return "edge_outbox" }

// enqueueEvent records an event inside tx; it is published by FlushOutbox.
func enqueueEvent(tx *gorm.DB, subject string, payload interface{}) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return tx.Create(&EdgeOutbox{Subject: subject, Payload: string(data)}).Error
}

// FlushOutbox publishes up to limit pending events in insertion order and
// returns how many were published. It stops at the first failure so ordering is kept.
func FlushOutbox(ctx context.Context, db *gorm.DB, limit int) int {
	if db == nil || !BrokerConnected() {
		return 0
	}
	var pending []EdgeOutbox
	if err := db.WithContext(ctx).Where("published_at IS NULL").Order("id").Limit(limit).Find(&pending).Error; err != nil {
		return 0
	}
	sent := 0
	for _, row := range pending {
		var payload interface{}
		if err := json.Unmarshal([]byte(row.Payload), &payload); err != nil {
			payload = row.Payload
		}
		if err := PublishEvent(row.Subject, payload); err != nil {
			db.Model(&row).Updates(map[string]interface{}{"attempts": row.Attempts + 1, "last_error": truncate(err.Error(), 500)})
			break
		}
		now := time.Now().UTC()
		db.Model(&row).Updates(map[string]interface{}{"published_at": &now, "attempts": row.Attempts + 1, "last_error": ""})
		sent++
	}
	return sent
}

// OutboxBacklog is the number of events still waiting for the broker (exposed on /ready).
func OutboxBacklog(db *gorm.DB) int64 {
	var n int64
	if db != nil {
		db.Model(&EdgeOutbox{}).Where("published_at IS NULL").Count(&n)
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
