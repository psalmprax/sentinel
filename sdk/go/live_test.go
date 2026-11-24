//go:build integration

package sentinel

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

// End to end against a running API: go test -tags integration ./... (needs SENTINEL_URL, SENTINEL_API_KEY)
func TestLiveScamShapedPayment(t *testing.T) {
	client := NewClient(os.Getenv("SENTINEL_API_KEY"), os.Getenv("SENTINEL_URL"))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r, err := client.ScoreTransaction(ctx, Transaction{
		TransactionID: fmt.Sprintf("SDK-GO-%d", time.Now().UnixNano()), SenderID: "SDK-GO-SENDER",
		ReceiverID: "SDK-PAYEE", Amount: 500000, Channel: "MOBILE", Timestamp: time.Now().UTC().Format(time.RFC3339),
		Description: "guaranteed return crypto investment", ReceiverName: "Global Profit Ltd",
		PayeeNameVerdict: "NO_MATCH", ReceiverBankCode: "GTBINGLA", Initiation: "push",
	})
	if err != nil {
		t.Fatal(err)
	}
	if r.RiskScore <= 0 || r.RecommendedAction == "" {
		t.Fatalf("unexpected decision %+v", r)
	}
	found := false
	for _, code := range r.ReasonCodes {
		if code["code"] == "PAYEE_NAME_MISMATCH" {
			found = true
		}
	}
	if !found || len(r.Typologies) == 0 || r.Typologies[0].Code == "" {
		t.Fatalf("missing reason or typologies: %+v", r)
	}
}
