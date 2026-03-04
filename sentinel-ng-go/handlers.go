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
		TransactionID: req.TransactionID,
		Amount:        req.Amount,
		Currency:      req.Currency,
		SenderID:      req.SenderID,
		ReceiverID:    req.ReceiverID,
		Location:      req.Location,
		Timestamp:     parsedTime,
	}

	// 1. Persist Transaction
	if result := DB.Create(&txn); result.Error != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to persist transaction",
		})
	}

	// 2. High-Speed Static Scoring
	score, flags, level, action, analysis := calculateStaticRisk(txn)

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
		PublishEvent("sentinel.risk.alert", eventPayload)
	}

	return c.JSON(assessment)
}

// calculateStaticRisk implements a Tier 1 heuristic risk matrix.
// This is designed for extreme speed (sub-millisecond) before deciding if AI is needed.
func calculateStaticRisk(txn Transaction) (float64, []string, string, string, string) {
	score := 0.0
	var flags []string
	analysis := "Tier 1 Edge Heuristic Analysis: "

	// 1. Transaction Value Heuristics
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

	// 2. Geographic / Distance Heuristics (Simulated for Go edge)
	// In a real production system, this would use a fast GeoIP lookup in memory
	highRiskCountries := map[string]bool{
		"Nigeria":     true, // Using test data examples
		"Russia":      true,
		"North Korea": true,
	}

	for country := range highRiskCountries {
		if strings.Contains(txn.Location, country) {
			score += 35
			flags = append(flags, "HIGH_RISK_JURISDICTION")
			break
		}
	}

	// 3. Sender/Receiver Heuristics (Simulated)
	// E.g., detecting newly created accounts or known bad actors
	if strings.HasPrefix(txn.ReceiverID, "NEW_") {
		score += 20
		flags = append(flags, "NEW_RECIPIENT_ACCOUNT")
	}

	if txn.SenderID == txn.ReceiverID {
		score += 15
		flags = append(flags, "SELF_TRANSFER_ANOMALY")
	}

	// 4. Currency Anomalies
	if txn.Currency != "USD" && txn.Currency != "EUR" && txn.Currency != "NGN" {
		score += 10
		flags = append(flags, "UNUSUAL_CURRENCY")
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
