package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/psalmprax/sentinel-ng-go/sentinel"
)

func main() {
	// Initialize the Sentinel Client
	apiKey := os.Getenv("SENTINEL_API_KEY")
	if apiKey == "" {
		log.Fatal("SENTINEL_API_KEY must be set")
	}
	baseURL := os.Getenv("SENTINEL_BASE_URL")
	if baseURL == "" {
		baseURL = "http://localhost:7400"
	}
	client := sentinel.NewClient(apiKey, baseURL)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Prepare a Transaction
	txn := sentinel.Transaction{
		TransactionID:     "TXN_SDK_GO_999",
		SenderID:          "SENDER_001",
		ReceiverID:        "RECEIVER_888",
		Amount:            75000.0,
		Timestamp:         time.Now().Format(time.RFC3339),
		Channel:           "WEB",
		IPAddress:         "10.0.0.1",
		DeviceFingerprint: "FINGERPRINT_SDK_GO",
	}

	fmt.Printf("--- Scoring Transaction %s via Go SDK ---\n", txn.TransactionID)

	// 2. Score the transaction
	assessment, err := client.ScoreTransaction(ctx, txn)
	if err != nil {
		log.Fatalf("Error scoring transaction: %v", err)
	}

	fmt.Printf("Risk Score: %.2f\n", assessment.RiskScore)
	fmt.Printf("Risk Level: %s\n", assessment.RiskLevel)
	fmt.Printf("Action: %s\n", assessment.RecommendedAction)
	fmt.Printf("Analysis: %s\n", assessment.Analysis)

	// 3. Identity Onboarding Example
	fmt.Println("\n--- Onboarding New Identity ---")
	regData := map[string]interface{}{
		"bvn":        "11111111111",
		"email":      "go-sdk-dev@bank.ng",
		"phone":      "09011112222",
		"device_id":  "GO_SDK_DEVICE",
		"ip_address": "10.0.0.1",
	}

	onboardRes, err := client.OnboardIdentity(ctx, regData)
	if err != nil {
		log.Fatalf("Error onboarding identity: %v", err)
	}

	fmt.Printf("Identity Recommendation: %v\n", onboardRes["recommendation"])
	fmt.Printf("Identity Score: %v\n", onboardRes["score"])
}
