package main

import (
	"reflect"
	"testing"
)

func hasFlag(r RiskResult, flag string) bool {
	for _, f := range r.Flags {
		if f == flag {
			return true
		}
	}
	return false
}

func baseTxn() TxnFacts {
	return TxnFacts{
		Amount:     25_000,
		Currency:   "NGN",
		SenderID:   "ACC_A",
		ReceiverID: "ACC_B",
		Channel:    "MOBILE",
		Location:   "Lagos",
	}
}

func TestCleanTransactionIsApproved(t *testing.T) {
	r := ScoreTransaction(baseTxn(), ProfileFacts{Status: StatusActive}, MerchantFacts{}, DefaultRiskConfig())
	if r.Score != 0 || r.Level != LevelLow || r.Action != ActionApprove {
		t.Fatalf("expected clean approve, got %+v", r)
	}
	if len(r.Flags) != 0 {
		t.Fatalf("expected no flags, got %v", r.Flags)
	}
}

func TestFrozenAccountIsBlocked(t *testing.T) {
	r := ScoreTransaction(baseTxn(), ProfileFacts{Status: StatusFrozen}, MerchantFacts{}, DefaultRiskConfig())
	if r.Score != 100 || r.Action != ActionFreeze || !reflect.DeepEqual(r.Flags, []string{"ACCOUNT_LOCKED"}) {
		t.Fatalf("frozen account not blocked: %+v", r)
	}
}

func TestAmountBands(t *testing.T) {
	cfg := DefaultRiskConfig()
	cases := []struct {
		amount float64
		flag   string
	}{
		{1_000_000, "CRITICAL_AMOUNT"},
		{600_000, "HIGH_AMOUNT"},
		{150_000, "ELEVATED_AMOUNT"},
	}
	for _, c := range cases {
		txn := baseTxn()
		txn.Amount = c.amount
		txn.Location = "Kano" // avoid regional boost noise
		r := ScoreTransaction(txn, ProfileFacts{}, MerchantFacts{}, cfg)
		if !hasFlag(r, c.flag) {
			t.Errorf("amount %.0f: expected %s, got %v", c.amount, c.flag, r.Flags)
		}
	}
}

func TestSmallEverydayPaymentsAreNotFlagged(t *testing.T) {
	// Regression: the edge previously flagged anything above NGN 5,000 and ATM
	// withdrawals above NGN 2,000, which put most real traffic into review.
	txn := baseTxn()
	txn.Amount = 20_000
	txn.Channel = "ATM"
	r := ScoreTransaction(txn, ProfileFacts{}, MerchantFacts{}, DefaultRiskConfig())
	if r.Score != 0 {
		t.Fatalf("expected 0 for a NGN 20k ATM withdrawal, got %v (%v)", r.Score, r.Flags)
	}
}

func TestDeviceDriftAndLevels(t *testing.T) {
	txn := baseTxn()
	txn.HardwareIMEI = "IMEI-2"
	txn.DeviceFingerprint = "FP-2"
	txn.IPAddress = "10.0.0.2"
	txn.Location = "Abuja"
	profile := ProfileFacts{LastKnownIMEI: "IMEI-1", LastKnownDeviceID: "FP-1", LastKnownIP: "10.0.0.1"}
	r := ScoreTransaction(txn, profile, MerchantFacts{}, DefaultRiskConfig())
	for _, f := range []string{"HARDWARE_IMEI_MISMATCH", "NEW_DEVICE_FINGERPRINT", "NEW_IP_ADDRESS", "GEO_IP_LOCATION_DRIFT"} {
		if !hasFlag(r, f) {
			t.Errorf("missing %s in %v", f, r.Flags)
		}
	}
	// 35 + 25 + 15 + 10 = 85 -> CRITICAL
	if r.Score != 85 || r.Level != LevelCritical || r.Action != ActionFreeze {
		t.Fatalf("unexpected result %+v", r)
	}
}

func TestScoreIsCappedAt100(t *testing.T) {
	txn := baseTxn()
	txn.Amount = 5_000_000
	txn.TerminalID = "TERM_BLACK_9"
	txn.ReceiverID = "NEW_X"
	txn.Location = "Tehran, Iran"
	r := ScoreTransaction(txn, ProfileFacts{Status: StatusUnderInvestigation}, MerchantFacts{Status: StatusSuspended}, DefaultRiskConfig())
	if r.Score != 100 {
		t.Fatalf("expected cap at 100, got %v", r.Score)
	}
}

func TestMerchantVolumeSpikeIncludesCurrentTransaction(t *testing.T) {
	txn := baseTxn()
	txn.Amount = 300_000
	r := ScoreTransaction(txn, ProfileFacts{}, MerchantFacts{DailyVolume: 800_000, VolumeThreshold: 1_000_000}, DefaultRiskConfig())
	if !hasFlag(r, "MERCHANT_VOLUME_SPIKE") {
		t.Fatalf("expected MERCHANT_VOLUME_SPIKE, got %v", r.Flags)
	}
}

func TestLocationMatchingIsCaseInsensitiveAndDeterministic(t *testing.T) {
	txn := baseTxn()
	txn.Amount = 300_000
	txn.Location = "victoria island, LAGOS"
	for i := 0; i < 20; i++ {
		r := ScoreTransaction(txn, ProfileFacts{}, MerchantFacts{}, DefaultRiskConfig())
		if !hasFlag(r, "HIGH_RISK_REGION_LAGOS") {
			t.Fatalf("iteration %d: expected HIGH_RISK_REGION_LAGOS, got %v", i, r.Flags)
		}
	}
}

func TestRecommendThresholds(t *testing.T) {
	cfg := DefaultRiskConfig()
	cases := map[float64][2]string{
		0:   {LevelLow, ActionApprove},
		30:  {LevelMedium, ActionReview},
		50:  {LevelHigh, ActionMFA},
		80:  {LevelCritical, ActionFreeze},
		100: {LevelCritical, ActionFreeze},
	}
	for score, want := range cases {
		level, action := Recommend(score, cfg)
		if level != want[0] || action != want[1] {
			t.Errorf("score %v: got %s/%s want %s/%s", score, level, action, want[0], want[1])
		}
	}
}

func TestValidateScoreRequest(t *testing.T) {
	if p := ValidateScoreRequest("T1", "A", "B", "WEB", 10); len(p) != 0 {
		t.Fatalf("valid request rejected: %v", p)
	}
	if p := ValidateScoreRequest(" ", "", "B", "", -1); len(p) != 4 {
		t.Fatalf("expected 4 problems, got %v", p)
	}
}

func TestRiskConfigFromEnv(t *testing.T) {
	t.Setenv("EDGE_CRITICAL_AMOUNT", "2000000")
	t.Setenv("EDGE_MFA_SCORE", "not-a-number")
	cfg := RiskConfigFromEnv()
	if cfg.CriticalAmount != 2_000_000 {
		t.Errorf("override not applied: %v", cfg.CriticalAmount)
	}
	if cfg.MFAScore != DefaultRiskConfig().MFAScore {
		t.Errorf("invalid override should be ignored, got %v", cfg.MFAScore)
	}
}

func TestListMatches(t *testing.T) {
	blocked := ScoreTransaction(baseTxn(), ProfileFacts{ListMatch: "block", ListValue: "ACC_B"}, MerchantFacts{}, DefaultRiskConfig())
	if blocked.Score != 100 || blocked.Action != ActionFreeze || blocked.Flags[0] != "BLOCKLIST_MATCH" {
		t.Fatalf("block list not enforced: %+v", blocked)
	}
	watched := ScoreTransaction(baseTxn(), ProfileFacts{ListMatch: "watch"}, MerchantFacts{}, DefaultRiskConfig())
	if watched.Score != 15 || !hasFlag(watched, "WATCHLIST_MATCH") {
		t.Fatalf("watch list not applied: %+v", watched)
	}
}

func TestPolicyBlocks(t *testing.T) {
	base := PolicyFacts{ControlsEnabled: true, CoolDownCap: 20000, DailyLimit: 25_000_000}
	mobile := TxnFacts{Channel: "MOBILE", Amount: 15000}

	if got := PolicyBlocks(mobile, base); len(got) != 0 {
		t.Fatalf("no controls breached, got %v", got)
	}
	cool := base
	cool.InCoolDown, cool.SentInCoolDown = true, 10000
	if got := PolicyBlocks(mobile, cool); len(got) != 1 || got[0] != PolicyNewDeviceLimit {
		t.Fatalf("10k sent + 15k on a new device breaches the 20k cap, got %v", got)
	}
	off := base
	off.InstantDisabled = true
	if got := PolicyBlocks(TxnFacts{Channel: "POS", Amount: 1}, off); len(got) != 0 {
		t.Fatalf("POS is not an instant channel, got %v", got)
	}
	if got := PolicyBlocks(TxnFacts{Channel: "web", Amount: 1}, off); len(got) != 1 || got[0] != PolicyInstantDisabled {
		t.Fatalf("opted-out customer on web must be held, got %v", got)
	}
	limit := base
	limit.SentLast24h = 24_990_000
	if got := PolicyBlocks(mobile, limit); len(got) != 1 || got[0] != PolicyInstantLimit {
		t.Fatalf("daily limit breached, got %v", got)
	}
	disabled := cool
	disabled.ControlsEnabled = false
	if got := PolicyBlocks(mobile, disabled); got != nil {
		t.Fatalf("controls switched off, got %v", got)
	}

	r := RiskResult{Action: ActionApprove, Level: LevelLow}
	ApplyPolicy(&r, []string{PolicyNewDeviceLimit})
	if r.Action != ActionReview || r.Level != LevelLow || r.Flags[0] != "POLICY:NEW_DEVICE_LIMIT" {
		t.Fatalf("held payment must be reviewed without changing the level: %+v", r)
	}
	frozen := RiskResult{Action: ActionFreeze}
	ApplyPolicy(&frozen, []string{PolicyInstantLimit})
	if frozen.Action != ActionFreeze {
		t.Fatalf("a freeze stays a freeze")
	}
}
