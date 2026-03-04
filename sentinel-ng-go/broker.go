package main

import (
	"encoding/json"
	"log"
	"os"
	"time"

	"github.com/nats-io/nats.go"
)

var nc *nats.Conn

func InitBroker() {
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" {
		natsURL = nats.DefaultURL
	}

	var err error
	nc, err = nats.Connect(natsURL)
	if err != nil {
		log.Printf("Warning: Failed to connect to NATS at %s: %v", natsURL, err)
		return
	}
	log.Printf("Connected to NATS at %s", natsURL)
}

func PublishEvent(subject string, payload interface{}) {
	if nc == nil || !nc.IsConnected() {
		log.Println("Cannot publish event: NATS is not connected")
		return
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
		log.Printf("Failed to marshal event data: %v", err)
		return
	}

	err = nc.Publish(subject, data)
	if err != nil {
		log.Printf("Failed to publish event to %s: %v", subject, err)
	} else {
		log.Printf("Published event to %s", subject)
	}
}

func CloseBroker() {
	if nc != nil {
		nc.Close()
	}
}
