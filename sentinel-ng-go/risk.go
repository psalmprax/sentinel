package main

// Tier-1 edge risk engine.
//
// This file intentionally depends only on the standard library so the scoring
// logic can be unit-tested in isolation (see risk_test.go). Levels, actions and
// thresholds mirror the Python core (app/scorers.py, app/rules_engine.py) so a
// transaction gets the same vocabulary whichever service scores it.

import (
	"os"
	"strconv"
	"strings"
)

// Risk levels (match Python RiskLevel).
const (
	LevelLow      = "LOW"
	LevelMedium   = "MEDIUM"
	LevelHigh     = "HIGH"
	LevelCritical = "CRITICAL"
)

// Recommended actions (match Python Action enum values).
const (
	ActionApprove = "APPROVE"
	ActionReview  = "MANUAL_REVIEW"
	ActionMFA     = "MFA_REQUIRED"
	ActionFreeze  = "ACCOUNT_FREEZE"
)

// Account / merchant statuses.
const (
	StatusActive             = "ACTIVE"
	StatusFrozen             = "FROZEN"
	StatusUnderInvestigation = "UNDER_INVESTIGATION"
	StatusSuspended          = "SUSPENDED"
)

// RiskConfig holds tunable thresholds. Defaults are aligned with the Python
// core's defaults (amounts in NGN).
type RiskConfig struct {
	CriticalAmount      float64 // +45 CRITICAL_AMOUNT
	HighAmount          float64 // +25 HIGH_AMOUNT
	ElevatedAmount      float64 // +10 ELEVATED_AMOUNT
	ATMAlertAmount      float64 // +30 for ATM withdrawals above this
	RegionalAlertAmount float64 // regional heat-map boost applies above this
	ReviewScore         float64
	MFAScore            float64
	FreezeScore         float64
}

// DefaultRiskConfig returns production defaults.
func DefaultRiskConfig() RiskConfig {
	return RiskConfig{
		CriticalAmount:      1_000_000,
		HighAmount:          500_000,
		ElevatedAmount:      100_000,
		ATMAlertAmount:      200_000,
		RegionalAlertAmount: 250_000,
		ReviewScore:         30,
		MFAScore:            50,
		FreezeScore:         80,
	}
}

// RiskConfigFromEnv overlays EDGE_* environment variables on the defaults.
func RiskConfigFromEnv() RiskConfig {
	cfg := DefaultRiskConfig()
	read := func(key string, target *float64) {
		if raw := os.Getenv(key); raw != "" {
			if v, err := strconv.ParseFloat(raw, 64); err == nil && v >= 0 {
				*target = v
			}
		}
	}
	read("EDGE_CRITICAL_AMOUNT", &cfg.CriticalAmount)
	read("EDGE_HIGH_AMOUNT", &cfg.HighAmount)
	read("EDGE_ELEVATED_AMOUNT", &cfg.ElevatedAmount)
	read("EDGE_ATM_ALERT_AMOUNT", &cfg.ATMAlertAmount)
	read("EDGE_REGIONAL_ALERT_AMOUNT", &cfg.RegionalAlertAmount)
	read("EDGE_REVIEW_SCORE", &cfg.ReviewScore)
	read("EDGE_MFA_SCORE", &cfg.MFAScore)
	read("EDGE_FREEZE_SCORE", &cfg.FreezeScore)
	return cfg
}

// TxnFacts is the subset of a transaction the engine needs.
type TxnFacts struct {
	Amount            float64
	Currency          string
	SenderID          string
	ReceiverID        string
	Channel           string
	TerminalID        string
	HardwareIMEI      string
	IPAddress         string
	DeviceFingerprint string
	Location          string
	Description       string
	MandateID         string
}

// ProfileFacts is the sender's behavioural baseline *before* this transaction.
type ProfileFacts struct {
	Status                string
	ListMatch             string // "block" or "watch" from the core's lists
	ListValue             string
	TotalDepositVolume    float64
	TotalWithdrawalVolume float64
	LastKnownIMEI         string
	LastKnownIP           string
	LastKnownDeviceID     string
}

// MerchantFacts is the receiving merchant's state *before* this transaction.
type MerchantFacts struct {
	Status          string
	DailyVolume     float64
	VolumeThreshold float64
}

// RiskResult is the engine output.
type RiskResult struct {
	Score    float64
	Flags    []string
	Level    string
	Action   string
	Analysis string
}

var (
	highRiskCountries       = []string{"North Korea", "Iran", "Syria", "Russia", "Belarus"}
	internationalIndicators = []string{"London", "Dubai", "New York", "Accra", "Johannesburg", "Nairobi"}
	// Ordered so iteration (and therefore the flag raised) is deterministic.
	regionalRisk = []struct {
		State string
		Boost float64
	}{
		{"Lagos", 5.0}, {"Abuja", 4.5}, {"Rivers", 4.0}, {"Edo", 4.0},
		{"Delta", 3.5}, {"Anambra", 3.5}, {"Ogun", 3.0}, {"Oyo", 3.0},
	}
	supportedCurrencies = map[string]bool{"NGN": true, "USD": true, "EUR": true, "GBP": true}
)

func containsFold(haystack, needle string) bool {
	return needle != "" && strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

// ScoreTransaction applies the Tier-1 heuristic matrix.
func ScoreTransaction(t TxnFacts, p ProfileFacts, m MerchantFacts, cfg RiskConfig) RiskResult {
	const prefix = "Tier 1 Edge Heuristic Analysis: "

	// Immediate lockdown: frozen senders are always blocked.
	if p.Status == StatusFrozen {
		return RiskResult{
			Score:    100,
			Flags:    []string{"ACCOUNT_LOCKED"},
			Level:    LevelCritical,
			Action:   ActionFreeze,
			Analysis: prefix + "Transaction rejected; sender account is frozen.",
		}
	}

	// Block-listed parties are stopped like frozen accounts.
	if p.ListMatch == "block" {
		return RiskResult{
			Score:    100,
			Flags:    []string{"BLOCKLIST_MATCH"},
			Level:    LevelCritical,
			Action:   ActionFreeze,
			Analysis: prefix + "Transaction rejected; " + p.ListValue + " is on a block list.",
		}
	}

	score := 0.0
	flags := make([]string, 0, 8)
	add := func(points float64, flag string) {
		score += points
		flags = append(flags, flag)
	}
	if p.ListMatch == "watch" {
		add(15, "WATCHLIST_MATCH")
	}

	// Account & merchant state
	if p.Status == StatusUnderInvestigation {
		add(50, "ACTIVE_INVESTIGATION")
	}
	if m.Status == StatusSuspended {
		add(60, "SUSPENDED_MERCHANT_LINK")
	}
	if m.VolumeThreshold > 0 && m.DailyVolume+t.Amount > m.VolumeThreshold {
		add(40, "MERCHANT_VOLUME_SPIKE")
	}

	// Identity & device drift against the stored baseline
	if t.HardwareIMEI != "" && p.LastKnownIMEI != "" && t.HardwareIMEI != p.LastKnownIMEI {
		add(35, "HARDWARE_IMEI_MISMATCH")
	}
	if t.DeviceFingerprint != "" && p.LastKnownDeviceID != "" && t.DeviceFingerprint != p.LastKnownDeviceID {
		add(25, "NEW_DEVICE_FINGERPRINT")
	}
	ipChanged := t.IPAddress != "" && p.LastKnownIP != "" && t.IPAddress != p.LastKnownIP
	if ipChanged {
		add(15, "NEW_IP_ADDRESS")
	}

	// Behavioural velocity: withdrawals racing far ahead of deposits
	if p.TotalDepositVolume > 0 && (p.TotalWithdrawalVolume+t.Amount) > p.TotalDepositVolume*2.0 {
		add(30, "EXCESSIVE_WITHDRAWAL_VELOCITY")
	}

	// Value & channel
	switch {
	case t.Amount >= cfg.CriticalAmount:
		add(45, "CRITICAL_AMOUNT")
	case t.Amount > cfg.HighAmount:
		add(25, "HIGH_AMOUNT")
	case t.Amount > cfg.ElevatedAmount:
		add(10, "ELEVATED_AMOUNT")
	}
	if t.Channel == "ATM" && t.Amount > cfg.ATMAlertAmount {
		add(30, "SUSPICIOUS_ATM_WITHDRAWAL_VELOCITY")
	}

	// Geography
	for _, country := range highRiskCountries {
		if containsFold(t.Location, country) {
			add(35, "HIGH_RISK_JURISDICTION")
			break
		}
	}
	if t.Amount > cfg.RegionalAlertAmount {
		for _, region := range regionalRisk {
			if containsFold(t.Location, region.State) {
				add(region.Boost, "HIGH_RISK_REGION_"+strings.ToUpper(region.State))
				break
			}
		}
	}
	if ipChanged && t.Location != "" && !containsFold(t.Location, "Lagos") {
		add(10, "GEO_IP_LOCATION_DRIFT")
	}
	if t.Channel == "POS" && containsFold(t.Description, "Inter-City") {
		add(20, "INTER_CITY_POS_ANOMALY")
	}
	for _, city := range internationalIndicators {
		if containsFold(t.Location, city) {
			add(20, "INTERNATIONAL_TRANSACTION")
			break
		}
	}

	// Counterparty heuristics
	if strings.HasPrefix(t.ReceiverID, "NEW_") {
		add(20, "NEW_RECIPIENT_ACCOUNT")
	}
	if t.SenderID == t.ReceiverID && t.Channel == "WEB" {
		add(15, "WEB_SELF_TRANSFER_ANOMALY")
	}
	if strings.HasPrefix(t.TerminalID, "TERM_BLACK_") {
		add(50, "BLACKLISTED_TERMINAL")
	}
	if t.Currency != "" && !supportedCurrencies[strings.ToUpper(t.Currency)] {
		add(10, "UNUSUAL_CURRENCY")
	}

	// Micro-mandate probing
	if t.MandateID != "" {
		if t.Amount < 2000 {
			add(15, "MICRO_MANDATE_PROBATION")
		}
		if containsFold(t.Description, "MANDATE") {
			add(10, "MANDATE_INTENT_CONFIRMED")
		}
	}

	if score > 100 {
		score = 100
	}
	level, action := Recommend(score, cfg)

	analysis := prefix + "No anomalies detected."
	if len(flags) > 0 {
		analysis = prefix + "Triggered rules: " + strings.Join(flags, ", ")
	}
	return RiskResult{Score: score, Flags: flags, Level: level, Action: action, Analysis: analysis}
}

// Recommend maps a score to a level/action using the configured thresholds.
func Recommend(score float64, cfg RiskConfig) (string, string) {
	switch {
	case score >= cfg.FreezeScore:
		return LevelCritical, ActionFreeze
	case score >= cfg.MFAScore:
		return LevelHigh, ActionMFA
	case score >= cfg.ReviewScore:
		return LevelMedium, ActionReview
	default:
		return LevelLow, ActionApprove
	}
}

// ValidateScoreRequest returns a list of human-readable validation problems.
func ValidateScoreRequest(id, sender, receiver, channel string, amount float64) []string {
	var problems []string
	if strings.TrimSpace(id) == "" {
		problems = append(problems, "transaction_id is required")
	} else if len(id) > 128 {
		problems = append(problems, "transaction_id must be at most 128 characters")
	}
	if strings.TrimSpace(sender) == "" {
		problems = append(problems, "sender_id is required")
	}
	if strings.TrimSpace(receiver) == "" {
		problems = append(problems, "receiver_id is required")
	}
	if strings.TrimSpace(channel) == "" {
		problems = append(problems, "channel is required")
	}
	if amount < 0 {
		problems = append(problems, "amount must be >= 0")
	}
	return problems
}

// ─────────────────────────────── CBN instant-payment controls ───────────────────────────────

// PolicyFacts are the inputs to the CBN instant-payment controls (circular of 12 March 2026),
// mirroring sentinel-ng-core/app/payment_controls.py so the edge and the core hold the same payments.
type PolicyFacts struct {
	ControlsEnabled bool
	InstantDisabled bool    // the customer switched instant transfers off
	InCoolDown      bool    // a new device was activated less than the cool-down ago
	SentInCoolDown  float64 // outflows since that device was bound
	CoolDownCap     float64 // NGN 20,000 by default
	SentLast24h     float64
	DailyLimit      float64 // 0 = no limit known
}

// Policy block codes (match the Python service).
const (
	PolicyInstantDisabled = "INSTANT_TRANSFERS_DISABLED"
	PolicyNewDeviceLimit  = "NEW_DEVICE_LIMIT"
	PolicyInstantLimit    = "INSTANT_LIMIT_EXCEEDED"
)

// PolicyBlocks returns the controls this payment breaches. Only mobile and web (instant) payments
// are in scope; branch, POS and ATM payments are unaffected.
func PolicyBlocks(t TxnFacts, p PolicyFacts) []string {
	if !p.ControlsEnabled {
		return nil
	}
	ch := strings.ToUpper(strings.TrimSpace(t.Channel))
	if ch != "MOBILE" && ch != "WEB" {
		return nil
	}
	var blocks []string
	if p.InstantDisabled {
		blocks = append(blocks, PolicyInstantDisabled)
	}
	if p.InCoolDown && p.SentInCoolDown+t.Amount > p.CoolDownCap {
		blocks = append(blocks, PolicyNewDeviceLimit)
	}
	if p.DailyLimit > 0 && p.SentLast24h+t.Amount > p.DailyLimit {
		blocks = append(blocks, PolicyInstantLimit)
	}
	return blocks
}

// ApplyFallbackPolicy marks a decision the edge made without the core (flag: CORE_UNAVAILABLE when the core
// didn't answer, RULES_ONLY when the edge runs without one; the core's mule, scam, consortium and sanctions
// checks did not run), and holds a payment the edge would let through (approved, or after step-up
// authentication, which a coached scam victim passes) when it is at least EDGE_FALLBACK_REVIEW_AMOUNT in
// EDGE_FALLBACK_CURRENCY. A payment in another currency is converted with EDGE_FALLBACK_RATES; with no rate
// for its currency it can't be compared, so it is held.
func ApplyFallbackPolicy(r *RiskResult, amount float64, currency, flag string) {
	r.Flags = append(r.Flags, flag)
	limit, set, err := fallbackReviewAmount()
	off := strings.EqualFold(strings.TrimSpace(os.Getenv("EDGE_FALLBACK_REVIEW_AMOUNT")), "off")
	if err != nil || !set || off || (r.Action != ActionApprove && r.Action != ActionMFA) {
		return
	}
	reason := "Held for review: decided without the core, so its checks did not run."
	if rate, ok := fallbackRate(currency); !ok {
		reason = "Held for review: decided without the core, and " + strings.ToUpper(currency) +
			" has no rate in EDGE_FALLBACK_RATES to compare with EDGE_FALLBACK_REVIEW_AMOUNT."
	} else if amount*rate < limit {
		return
	}
	r.Action = ActionReview
	r.Analysis = strings.TrimSpace(r.Analysis + " " + reason)
}

// ApplyPolicy records policy blocks on a result. A held payment is never approved; the risk level
// is left alone because a policy hold is not a risk judgement.
func ApplyPolicy(r *RiskResult, blocks []string) {
	if len(blocks) == 0 {
		return
	}
	for _, b := range blocks {
		r.Flags = append(r.Flags, "POLICY:"+b)
	}
	if r.Action == ActionApprove {
		r.Action = ActionReview
	}
	r.Analysis = strings.TrimSpace(r.Analysis + " Held by CBN instant-payment controls: " + strings.Join(blocks, ", ") + ".")
}
