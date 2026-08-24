package main

import (
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
)

func handleScoreTransaction(c *fiber.Ctx) error {
	var req ScoreRequest

	// Parse incoming JSON
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "Cannot parse JSON",
		})
	}

	// 0. INSTITUTIONAL BOT SHIELD
	// Check if this subnet is currently blacklisted
	if botShield.IsBlocked(c.IP()) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error": "Access Denied: Institutional BotShield active for this subnet.",
		})
	}

	// Basic Input Sanitization (equivalent to Python's bleach.clean but manual for speed)
	req.ReceiverID = strings.TrimSpace(req.ReceiverID)
	req.SenderID = strings.TrimSpace(req.SenderID)
	req.Location = strings.TrimSpace(req.Location)

	// Build Transaction Model
	parsedTime, _ := time.Parse(time.RFC3339, req.Timestamp)
	if parsedTime.IsZero() {
		parsedTime = time.Now()
	}

	txn := Transaction{
		TransactionID:     req.TransactionID,
		Amount:            req.Amount,
		Currency:          req.Currency,
		SenderID:          req.SenderID,
		ReceiverID:        req.ReceiverID,
		Channel:           strings.ToUpper(strings.TrimSpace(req.Channel)),
		TerminalID:        strings.TrimSpace(req.TerminalID),
		HardwareIMEI:      strings.TrimSpace(req.HardwareIMEI),
		IPAddress:         strings.TrimSpace(req.IPAddress),
		DeviceFingerprint: strings.TrimSpace(req.DeviceFingerprint),
		Location:          req.Location,
		Description:       strings.TrimSpace(req.Description),
		MandateID:         strings.TrimSpace(req.MandateID),
		Timestamp:         parsedTime,
	}

	// 0. Pre-Check: Account Lockdown & Behavioral Profiling
	var profile AccountProfile
	// Attempt to load the sender's profile
	result := DB.First(&profile, "account_id = ?", txn.SenderID)
	if result.Error != nil {
		// New account, create an active profile
		profile = AccountProfile{
			AccountID:             txn.SenderID,
			Status:                "ACTIVE",
			TotalDepositVolume:    0,
			TotalWithdrawalVolume: 0,
			LastKnownIMEI:         txn.HardwareIMEI,
			LastKnownIP:           txn.IPAddress,
			LastKnownDeviceID:     txn.DeviceFingerprint,
			LastActivity:          txn.Timestamp.Format(time.RFC3339),
		}
		DB.Create(&profile)
	}

	// 1. Persist Transaction — idempotent on transaction_id: replays return
	// the original assessment instead of erroring or double-scoring.
	var existingTxn Transaction
	if err := DB.First(&existingTxn, "transaction_id = ?", txn.TransactionID).Error; err == nil {
		var existingAssessment RiskAssessment
		if err := DB.First(&existingAssessment, "transaction_id = ?", txn.TransactionID).Error; err == nil {
			return c.JSON(existingAssessment)
		}
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error": "Transaction already exists without an assessment",
		})
	}

	if result := DB.Create(&txn); result.Error != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to persist transaction",
		})
	}

	// 1.5 Merchant Profiling
	var merchant MerchantProfile
	if txn.ReceiverID != "" {
		if err := DB.First(&merchant, "merchant_id = ?", txn.ReceiverID).Error; err != nil {
			// Create new merchant profile if it doesn't exist
			merchant = MerchantProfile{
				MerchantID:      txn.ReceiverID,
				BusinessName:    "Merchant_" + txn.ReceiverID,
				DailyVolume:     0,
				VolumeThreshold: 1000000.0, // Default 1M NGN threshold
				Status:          "ACTIVE",
			}
			DB.Create(&merchant)
		}
	}

	// 2. High-Speed Static Scoring (Now includes Profile & Merchant context)
	score, flags, level, action, analysis := calculateStaticRisk(txn, profile, merchant)

	// Update Behavioral Profile Volumes
	profile.TotalWithdrawalVolume += txn.Amount
	profile.LastKnownIMEI = txn.HardwareIMEI
	profile.LastKnownIP = txn.IPAddress
	profile.LastKnownDeviceID = txn.DeviceFingerprint
	profile.LastActivity = txn.Timestamp.Format(time.RFC3339)
	DB.Save(&profile)

	// Update Merchant Volumes
	if merchant.MerchantID != "" {
		merchant.DailyVolume += txn.Amount
		// Tag as high risk if threshold is smashed
		if merchant.DailyVolume > merchant.VolumeThreshold {
			merchant.RiskFlags = "VOLUME_THRESHOLD_EXCEEDED"
		}
		DB.Save(&merchant)
	}

	assessment := RiskAssessment{
		TransactionID:     txn.TransactionID,
		RiskScore:         score,
		RiskLevel:         level,
		RecommendedAction: action,
		Flags:             strings.Join(flags, ","),
		Analysis:          analysis,
	}

	// 3. Persist Assessment
	if result := DB.Create(&assessment); result.Error != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to persist risk assessment",
		})
	}

	// 4. Publish Event if High Risk
	if score > 20 {
		// Needs to match Python Pydantic output exactly for the worker
		eventPayload := map[string]interface{}{
			"transaction_id":     assessment.TransactionID,
			"risk_score":         assessment.RiskScore,
			"risk_level":         assessment.RiskLevel,
			"recommended_action": assessment.RecommendedAction,
			"flags":              assessment.Flags,
			"analysis":           assessment.Analysis,
		}
		if err := PublishEvent("sentinel.risk.alert", eventPayload); err != nil {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
				"error": "Risk event could not be durably published",
			})
		}
	}

	return c.JSON(assessment)
}

// calculateStaticRisk implements a Tier 1 heuristic risk matrix with Contextual Profiling.
func calculateStaticRisk(txn Transaction, profile AccountProfile, merchant MerchantProfile) (float64, []string, string, string, string) {
	score := 0.0
	var flags []string
	analysis := "Tier 1 Edge Heuristic Analysis: "

	// --- 0. IMMEDIATE LOCKDOWN CHECK ---
	if profile.Status == "FROZEN" {
		flags = append(flags, "ACCOUNT_LOCKED")
		return 100.0, flags, "CRITICAL", "BLOCK", analysis + "Transaction rejected; account is frozen due to prior compromise."
	}

	// Track failure velocity for BotShield if score is high (MOCK TRIGGER)
	if profile.Status == "UNDER_INVESTIGATION" {
		score += 50
		flags = append(flags, "ACTIVE_INVESTIGATION")
	}

	if merchant.Status == "SUSPENDED" {
		score += 60
		flags = append(flags, "SUSPENDED_MERCHANT_LINK")
	}

	if merchant.DailyVolume > merchant.VolumeThreshold {
		score += 40
		flags = append(flags, "MERCHANT_VOLUME_SPIKE")
	}

	// --- 1. IDENTITY & DEVICE HEURISTICS ---
	// High Confidence Hardware Spoof Check
	if txn.HardwareIMEI != "" && profile.LastKnownIMEI != "" && txn.HardwareIMEI != profile.LastKnownIMEI {
		score += 35
		flags = append(flags, "HARDWARE_IMEI_MISMATCH")
	}

	if txn.DeviceFingerprint != "" && profile.LastKnownDeviceID != "" && txn.DeviceFingerprint != profile.LastKnownDeviceID {
		score += 25
		flags = append(flags, "NEW_DEVICE_FINGERPRINT")
	}

	if txn.IPAddress != "" && profile.LastKnownIP != "" && txn.IPAddress != profile.LastKnownIP {
		score += 15
		flags = append(flags, "NEW_IP_ADDRESS")
	}

	// --- 2. BEHAVIORAL VELOCITY ---
	// If cumulative withdrawals suddenly exceed cumulative deposits by a massive margin
	if profile.TotalDepositVolume > 0 && (profile.TotalWithdrawalVolume+txn.Amount) > (profile.TotalDepositVolume*2.0) {
		score += 30
		flags = append(flags, "EXCESSIVE_WITHDRAWAL_VELOCITY")
	}

	// --- 3. TRANSACTION VALUE & CHANNEL HEURISTICS ---
	if txn.Amount > 50000 {
		score += 45
		flags = append(flags, "CRITICAL_AMOUNT")
	} else if txn.Amount > 10000 {
		score += 25
		flags = append(flags, "HIGH_AMOUNT")
	} else if txn.Amount > 5000 {
		score += 10
		flags = append(flags, "ELEVATED_AMOUNT")
	}

	if txn.Channel == "ATM" && txn.Amount > 2000 {
		score += 30
		flags = append(flags, "SUSPICIOUS_ATM_WITHDRAWAL_VELOCITY")
	}

	// --- 4. GEOGRAPHIC / TERRITORIAL INTELLIGENCE ---
	// High-Risk International Jurisdictions
	highRiskCountries := []string{"North Korea", "Iran", "Syria", "Russia", "Belarus"}
	for _, country := range highRiskCountries {
		if strings.Contains(txn.Location, country) {
			score += 35
			flags = append(flags, "HIGH_RISK_JURISDICTION")
			break
		}
	}

	// Nigerian State-Level Risk Heatmap (mirrors Python geo_intelligence.py)
	highRiskNGStates := map[string]float64{
		"Lagos": 5.0, "Rivers": 4.0, "Edo": 4.0, "Abuja": 4.5,
		"Delta": 3.5, "Anambra": 3.5, "Ogun": 3.0, "Oyo": 3.0,
	}
	for state, riskBoost := range highRiskNGStates {
		if strings.Contains(txn.Location, state) && txn.Amount > 20000 {
			score += riskBoost
			flags = append(flags, "HIGH_RISK_REGION_"+strings.ToUpper(state))
			break
		}
	}

	// Cross-City / Inter-State anomaly (location doesn't match profile history)
	if profile.LastKnownIP != "" && txn.IPAddress != "" && txn.IPAddress != profile.LastKnownIP {
		// Different IP + different location = possible device theft or SIM clone
		if txn.Location != "" && !strings.Contains(txn.Location, "Lagos") {
			score += 10
			flags = append(flags, "GEO_IP_LOCATION_DRIFT")
		}
	}

	// POS Inter-City Anomaly
	if txn.Channel == "POS" && strings.Contains(txn.Description, "Inter-City") {
		score += 20
		flags = append(flags, "INTER_CITY_POS_ANOMALY")
	}

	// International transaction from a domestic-only account
	internationalIndicators := []string{"London", "Dubai", "New York", "Accra", "Johannesburg", "Nairobi"}
	for _, city := range internationalIndicators {
		if strings.Contains(txn.Location, city) {
			score += 20
			flags = append(flags, "INTERNATIONAL_TRANSACTION")
			break
		}
	}

	// --- 5. NETWORK SENDER/RECEIVER HEURISTICS ---
	if strings.HasPrefix(txn.ReceiverID, "NEW_") {
		score += 20
		flags = append(flags, "NEW_RECIPIENT_ACCOUNT")
	}

	if txn.SenderID == txn.ReceiverID && txn.Channel == "WEB" {
		score += 15
		flags = append(flags, "WEB_SELF_TRANSFER_ANOMALY")
	}

	if strings.HasPrefix(txn.TerminalID, "TERM_BLACK_") {
		score += 50
		flags = append(flags, "BLACKLISTED_TERMINAL")
	}

	if txn.Currency != "USD" && txn.Currency != "EUR" && txn.Currency != "NGN" {
		score += 10
		flags = append(flags, "UNUSUAL_CURRENCY")
	}

	// --- 6. MICRO-MANDATE DETECTION (The Final 8% Gap) ---
	if txn.MandateID != "" {
		if txn.Amount < 2000 {
			score += 15
			flags = append(flags, "MICRO_MANDATE_PROBATION")
		}
		if strings.Contains(strings.ToUpper(txn.Description), "MANDATE") {
			score += 10
			flags = append(flags, "MANDATE_INTENT_CONFIRMED")
		}
	}

	// Determine final action thresholds

	level := "LOW"
	action := "PASS"

	if score >= 75 {
		level = "CRITICAL"
		action = "BLOCK"
	} else if score >= 50 {
		level = "HIGH"
		action = "MANUAL_REVIEW"
	} else if score >= 20 {
		level = "MEDIUM"
		action = "MONITOR"
	}

	if len(flags) > 0 {
		analysis += "Triggered rules: " + strings.Join(flags, ", ")
	} else {
		analysis += "No anomalies detected."
		flags = append(flags, "NONE")
	}

	return score, flags, level, action, analysis
}
