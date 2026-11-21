package main

import (
	"encoding/json"
	"log"
	"os"
	"time"

	"github.com/nats-io/nats.go"
)

var nc *nats.Conn

// InitBroker connects to NATS and keeps reconnecting in the background.
// Scoring never depends on the broker: events are dropped while it is down.
func InitBroker() {
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" {
		natsURL = nats.DefaultURL
	}

	conn, err := nats.Connect(natsURL,
		nats.Name("sentinel-ng-go"),
		nats.Timeout(2*time.Second),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(2*time.Second),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				log.Printf("NATS disconnected: %v", err)
			}
		}),
		nats.ReconnectHandler(func(c *nats.Conn) {
			log.Printf("NATS reconnected to %s", c.ConnectedUrl())
		}),
	)
	if err != nil {
		log.Printf("Warning: NATS client could not be created for %s: %v", natsURL, err)
		return
	}
	nc = conn
	log.Printf("NATS client started for %s (connected=%v)", natsURL, nc.IsConnected())
}

// BrokerConnected reports whether events can currently be published.
func BrokerConnected() bool {
	return nc != nil && nc.IsConnected()
}

// PublishEvent wraps payload in the same envelope the Python core uses.
func PublishEvent(subject string, payload interface{}) {
	if !BrokerConnected() {
		log.Printf("NATS not connected; dropped event on %s", subject)
		return
	}

	data, err := json.Marshal(map[string]interface{}{
		"payload": payload,
		"metadata": map[string]interface{}{
			"timestamp":   time.Now().Unix(),
			"source":      "sentinel-ng-go",
			"environment": os.Getenv("ENV"),
			"subject":     subject,
		},
	})
	if err != nil {
		log.Printf("Failed to marshal event for %s: %v", subject, err)
		return
	}
	if err := nc.Publish(subject, data); err != nil {
		log.Printf("Failed to publish event to %s: %v", subject, err)
	}
}

// CloseBroker flushes pending messages and closes the connection.
func CloseBroker() {
	if nc != nil {
		_ = nc.Drain()
	}
}
