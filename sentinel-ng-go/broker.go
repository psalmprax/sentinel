package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

var nc *nats.Conn

func InitBroker() {
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" {
		if isProduction() {
			log.Fatal("NATS_URL must be set in production")
		}
		natsURL = nats.DefaultURL
	}

	var err error
	options := []nats.Option{}
	if strings.HasPrefix(natsURL, "tls://") {
		natsURL = "nats://" + strings.TrimPrefix(natsURL, "tls://")
		options = append(options, nats.Secure())
	}
	nc, err = nats.Connect(natsURL, options...)
	if err != nil {
		if isProduction() {
			log.Fatalf("Failed to connect to NATS in production at %s: %v", natsURL, err)
		}
		log.Printf("Warning: Failed to connect to NATS at %s: %v", natsURL, err)
		return
	}
	log.Printf("Connected to NATS at %s", natsURL)
}

func PublishEvent(subject string, payload interface{}) error {
	if nc == nil || !nc.IsConnected() {
		return fmt.Errorf("NATS is not connected")
	}

	// Enrich data with production metadata matching Python
	enrichedData := map[string]interface{}{
		"payload": payload,
		"metadata": map[string]interface{}{
			"timestamp":   time.Now().Unix(),
			"source":      "sentinel-ng-go",
			"environment": os.Getenv("ENV"),
		},
	}

	data, err := json.Marshal(enrichedData)
	if err != nil {
		return fmt.Errorf("failed to marshal event data: %w", err)
	}

	err = nc.Publish(subject, data)
	if err != nil {
		return fmt.Errorf("failed to publish event to %s: %w", subject, err)
	}
	log.Printf("Published event to %s", subject)
	return nil
}

func CloseBroker() {
	if nc != nil {
		nc.Close()
	}
}
