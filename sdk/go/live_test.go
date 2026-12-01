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

func TestLiveAccessAndInsider(t *testing.T) {
	client := NewClient(os.Getenv("SENTINEL_API_KEY"), os.Getenv("SENTINEL_URL"))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tag := time.Now().UnixNano()
	account := fmt.Sprintf("SDK-GO-ACC-%d", tag)
	if _, err := client.SessionCheck(ctx, AccessRequest{AccountID: account, Event: "login_success", DeviceID: "PHONE-1", IPAddress: "102.89.10.20"}); err != nil {
		t.Fatal(err)
	}
	d, err := client.Authorize(ctx, AccessRequest{AccountID: account, Action: "change_phone", DeviceID: "NEW-PHONE"})
	if err != nil || d.Decision != "STEP_UP" {
		t.Fatalf("authorize: %+v %v", d, err)
	}
	staff := fmt.Sprintf("SDK-GO-STAFF-%d", tag)
	n, err := client.ReportStaffActivity(ctx, []StaffEvent{{StaffID: staff, EventType: "export", RecordCount: 9000, OccurredAt: time.Now().UTC().Format(time.RFC3339)}})
	if err != nil || n != 1 {
		t.Fatalf("staff activity: %d %v", n, err)
	}
	s, err := client.InsiderScore(ctx, staff, 30)
	if err != nil || s.Status == "CLEAN" {
		t.Fatalf("insider score: %+v %v", s, err)
	}
	leads, err := client.InsiderLeads(ctx, 30)
	if err != nil || len(leads.Leads) == 0 {
		t.Fatalf("leads: %+v %v", leads, err)
	}
	first, err := client.OpenInsiderCase(ctx, staff, 30)
	again, err2 := client.OpenInsiderCase(ctx, staff, 30)
	if err != nil || err2 != nil || first.CaseID == "" || again.CaseID != first.CaseID || again.Created {
		t.Fatalf("case: %+v %+v %v %v", first, again, err, err2)
	}
	wire, err := client.ScoreCrossBorder(ctx, map[string]interface{}{"receiver_country": "KP", "amount": 10000, "currency": "USD"})
	if err != nil || fmt.Sprint(wire["flags"]) == "[]" {
		t.Fatalf("cross-border: %v %v", wire, err)
	}
}
