package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

var nc *nats.Conn

// InitBroker connects to NATS and keeps reconnecting in the background.
// Scoring never depends on the broker: outside production, events are dropped while it is down.
// In production NATS_URL is required (validateRuntimeConfig also insists on tls://).
func InitBroker() {
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" {
		if isProduction() {
			log.Fatal("NATS_URL must be set in production")
		}
		natsURL = nats.DefaultURL
	}

	options := []nats.Option{
		nats.Name("sentinel-ng-go"),
		nats.Timeout(2 * time.Second),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(2 * time.Second),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				log.Printf("NATS disconnected: %v", err)
			}
		}),
		nats.ReconnectHandler(func(c *nats.Conn) {
			log.Printf("NATS reconnected to %s", c.ConnectedUrl())
		}),
	}
	// The server refuses anonymous clients: the edge signs in as its own user, allowed only to publish risk alerts.
	if user := strings.TrimSpace(os.Getenv("NATS_USER")); user != "" {
		options = append(options, nats.UserInfo(user, os.Getenv("NATS_PASSWORD")))
	}
	if strings.HasPrefix(natsURL, "tls://") {
		natsURL = "nats://" + strings.TrimPrefix(natsURL, "tls://")
		cfg, err := withCA(nil, "NATS_CA_FILE") // the cluster's private CA, when the certificate comes from one
		if err != nil {
			log.Fatalf("NATS TLS: %v", err)
		}
		if cfg != nil {
			options = append(options, nats.Secure(cfg))
		} else {
			options = append(options, nats.Secure())
		}
	}

	conn, err := nats.Connect(natsURL, options...)
	if err != nil {
		if isProduction() {
			log.Fatalf("NATS client could not be created in production for %s: %v", redactURL(natsURL), err)
		}
		log.Printf("Warning: NATS client could not be created for %s: %v", redactURL(natsURL), err)
		return
	}
	nc = conn
	log.Printf("NATS client started for %s (connected=%v)", redactURL(natsURL), nc.IsConnected())
}

// redactURL hides a password in a URL for logs.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid URL>"
	}
	return u.Redacted()
}

// BrokerConnected reports whether events can currently be published.
func BrokerConnected() bool {
	return nc != nil && nc.IsConnected()
}

// PublishEvent wraps payload in the same envelope the Python core uses and
// returns an error when the event could not be handed to NATS.
func PublishEvent(subject string, payload interface{}) error {
	if !BrokerConnected() {
		return fmt.Errorf("NATS is not connected")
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
		return fmt.Errorf("failed to marshal event data: %w", err)
	}
	if err := nc.Publish(subject, data); err != nil {
		return fmt.Errorf("failed to publish event to %s: %w", subject, err)
	}
	return nil
}

// CloseBroker flushes pending messages and closes the connection.
func CloseBroker() {
	if nc != nil {
		_ = nc.Drain()
	}
}
