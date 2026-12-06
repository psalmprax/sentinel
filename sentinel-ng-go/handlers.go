package main

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// riskConfig is loaded once at startup (see main.go).
var riskConfig = DefaultRiskConfig()

// alertPublishScore mirrors the core's alert_publish_score default.
const alertPublishScore = 20.0

func errorJSON(c *fiber.Ctx, status int, detail string, extra ...fiber.Map) error {
	body := fiber.Map{"detail": detail}
	for _, m := range extra {
		for k, v := range m {
			body[k] = v
		}
	}
	return c.Status(status).JSON(body)
}

func handleScoreTransaction(c *fiber.Ctx) error {
	started := time.Now()
	ctx := c.UserContext()

	if botShield.IsBlocked(ctx, c.IP()) {
		return errorJSON(c, fiber.StatusForbidden, "Access denied: BotShield is blocking this subnet.")
	}

	var req ScoreRequest
	if err := c.BodyParser(&req); err != nil {
		return errorJSON(c, fiber.StatusBadRequest, "Request body must be valid JSON")
	}

	req.TransactionID = strings.TrimSpace(req.TransactionID)
	req.SenderID = strings.TrimSpace(req.SenderID)
	req.ReceiverID = strings.TrimSpace(req.ReceiverID)
	req.Channel = strings.ToUpper(strings.TrimSpace(req.Channel))
	req.Currency = strings.ToUpper(strings.TrimSpace(req.Currency))
	if req.Currency == "" {
		req.Currency = "NGN"
	}
	if problems := ValidateScoreRequest(req.TransactionID, req.SenderID, req.ReceiverID, req.Channel, req.Amount); len(problems) > 0 {
		return errorJSON(c, fiber.StatusUnprocessableEntity, "Invalid transaction", fiber.Map{"errors": problems})
	}

	// The full decision comes from the core when it answers within the budget (core.go).
	coreTried := false
	if core != nil {
		// A retry of a payment the edge already decided gets that decision back, not a second one.
		var decided int64
		if DB.WithContext(ctx).Model(&Transaction{}).Where("tenant_id = ? AND transaction_id = ?", edgeBank(), req.TransactionID).
			Count(&decided).Error == nil && decided > 0 {
			return replayScore(c, Transaction{TransactionID: req.TransactionID, SenderID: req.SenderID,
				ReceiverID: req.ReceiverID, Amount: req.Amount}, started)
		}
		coreTried = true
		answer, cerr := core.Score(ctx, c.Body(), fmt.Sprint(c.Locals("requestid")))
		if cerr == nil && answer.Final {
			c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
			if answer.Status == fiber.StatusOK {
				return c.Status(answer.Status).Send(withEdgeFields(answer.Body, started))
			}
			return c.Status(answer.Status).Send(answer.Body)
		}
		if !errors.Is(cerr, errBreakerOpen) {
			log.Printf("core did not answer for %s (%v): deciding with edge rules", req.TransactionID, cerr)
		}
	}
	original := append([]byte(nil), c.Body()...)

	ts, err := time.Parse(time.RFC3339, req.Timestamp)
	if err != nil || ts.IsZero() {
		ts = time.Now().UTC()
	}

	bank := edgeBank()
	txn := Transaction{
		TenantID:          bank,
		TransactionID:     req.TransactionID,
		Amount:            req.Amount,
		Currency:          req.Currency,
		SenderID:          req.SenderID,
		ReceiverID:        req.ReceiverID,
		Channel:           req.Channel,
		TerminalID:        strings.TrimSpace(req.TerminalID),
		HardwareIMEI:      strings.TrimSpace(req.HardwareIMEI),
		IPAddress:         strings.TrimSpace(req.IPAddress),
		DeviceFingerprint: strings.TrimSpace(req.DeviceFingerprint),
		Location:          strings.TrimSpace(req.Location),
		Description:       strings.TrimSpace(req.Description),
		MandateID:         strings.TrimSpace(req.MandateID),
		Timestamp:         ts,
	}

	// Freezes applied by analysts in the core console are honoured at the edge.
	// (Checked outside the transaction: a missing core table must not abort it.)
	frozenInCore := coreAccountFrozen(DB, txn.SenderID)
	listMatch, listValue := coreListMatch(DB,
		[]string{txn.SenderID, txn.ReceiverID},
		[]string{txn.DeviceFingerprint, txn.HardwareIMEI},
		[]string{txn.IPAddress})
	policyDevice := txn.DeviceFingerprint
	if policyDevice == "" {
		policyDevice = txn.HardwareIMEI
	}
	policy := corePolicyFacts(DB, txn.SenderID, policyDevice, time.Now().UTC())
	known := coreLastKnown(DB, txn.SenderID) // the core's baselines, when the core has been scoring

	var result RiskResult
	var assessment RiskAssessment
	today := time.Now().UTC().Format("2006-01-02")

	err = DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Duplicate protection: a transaction is scored exactly once.
		var existing int64
		if err := tx.Model(&Transaction{}).Where("tenant_id = ? AND transaction_id = ?", bank, txn.TransactionID).Count(&existing).Error; err != nil {
			return err
		}
		if existing > 0 {
			return errDuplicate
		}

		// Sender and receiver profiles, locked for this payment (lockProfiles)
		profile, merchant, err := lockProfiles(tx, bank, txn.SenderID, txn.ReceiverID, today)
		if err != nil {
			return err
		}
		if profile.LastKnownIMEI == "" {
			profile.LastKnownIMEI = known.IMEI
		}
		if profile.LastKnownIP == "" {
			profile.LastKnownIP = known.IP
		}
		if profile.LastKnownDeviceID == "" {
			profile.LastKnownDeviceID = known.Device
		}
		effectiveStatus := profile.Status
		if frozenInCore {
			effectiveStatus = StatusFrozen
		}

		// The merchant's daily volume resets each UTC day.
		if merchant.VolumeDate != today {
			merchant.DailyVolume = 0
			merchant.VolumeDate = today
		}

		result = ScoreTransaction(
			TxnFacts{
				Amount: txn.Amount, Currency: txn.Currency, SenderID: txn.SenderID, ReceiverID: txn.ReceiverID,
				Channel: txn.Channel, TerminalID: txn.TerminalID, HardwareIMEI: txn.HardwareIMEI,
				IPAddress: txn.IPAddress, DeviceFingerprint: txn.DeviceFingerprint, Location: txn.Location,
				Description: txn.Description, MandateID: txn.MandateID,
			},
			ProfileFacts{
				Status: effectiveStatus, ListMatch: listMatch, ListValue: listValue, TotalDepositVolume: profile.TotalDepositVolume,
				TotalWithdrawalVolume: profile.TotalWithdrawalVolume, LastKnownIMEI: profile.LastKnownIMEI,
				LastKnownIP: profile.LastKnownIP, LastKnownDeviceID: profile.LastKnownDeviceID,
			},
			MerchantFacts{Status: merchant.Status, DailyVolume: merchant.DailyVolume, VolumeThreshold: merchant.VolumeThreshold},
			riskConfig,
		)
		// Same CBN instant-payment controls as the core, so a payment can't avoid them by going via the edge.
		ApplyPolicy(&result, PolicyBlocks(TxnFacts{Channel: txn.Channel, Amount: txn.Amount}, policy))
		// Decided without the core: say so, and hold larger payments (EDGE_FALLBACK_REVIEW_AMOUNT)
		if coreTried {
			ApplyFallbackPolicy(&result, txn.Amount, txn.Currency, "CORE_UNAVAILABLE")
		} else if core == nil && rulesOnly() {
			ApplyFallbackPolicy(&result, txn.Amount, txn.Currency, "RULES_ONLY")
		}

		if err := tx.Create(&txn).Error; err != nil {
			return err
		}

		// Blocked transactions do not move money, so they must not shift baselines.
		if result.Action != ActionFreeze {
			profile.TotalWithdrawalVolume += txn.Amount
			if txn.HardwareIMEI != "" {
				profile.LastKnownIMEI = txn.HardwareIMEI
			}
			if txn.IPAddress != "" {
				profile.LastKnownIP = txn.IPAddress
			}
			if txn.DeviceFingerprint != "" {
				profile.LastKnownDeviceID = txn.DeviceFingerprint
			}
			merchant.DailyVolume += txn.Amount
			if merchant.DailyVolume > merchant.VolumeThreshold {
				merchant.RiskFlags = "VOLUME_THRESHOLD_EXCEEDED"
			}
		}
		profile.LastActivity = txn.Timestamp.Format(time.RFC3339)
		// Upserts on (bank, ID): Save would insert whenever the bank is "" (a zero primary key)
		if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&profile).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&merchant).Error; err != nil {
			return err
		}

		assessment = RiskAssessment{
			TenantID:          bank,
			TransactionID:     txn.TransactionID,
			RiskScore:         result.Score,
			RiskLevel:         result.Level,
			RecommendedAction: result.Action,
			Flags:             strings.Join(result.Flags, ","),
			Analysis:          result.Analysis,
		}
		if err := tx.Create(&assessment).Error; err != nil {
			return err
		}
		// Decided without the core: queue the payment so the core still scores it (investigations, alerts).
		if coreTried {
			if err := enqueueRescore(tx, txn.TransactionID, original); err != nil {
				return err
			}
		}
		// The alert is committed with the assessment (transactional outbox), so it survives a NATS outage.
		if result.Score > alertPublishScore {
			return enqueueEvent(tx, "sentinel.risk.alert", alertPayload(txn, assessment))
		}
		return nil
	})

	if errors.Is(err, errDuplicate) {
		return replayScore(c, txn, started)
	}
	if err != nil {
		log.Printf("score %s failed: %v", txn.TransactionID, err)
		return errorJSON(c, fiber.StatusInternalServerError, "Failed to score transaction")
	}

	// Publish now when the broker is up; otherwise the flusher sends it later.
	if result.Score > alertPublishScore {
		FlushOutbox(ctx, DB, 50)
	}

	scoredBy, rescore := "sentinel-ng-go", ""
	if coreTried {
		scoredBy, rescore = "sentinel-ng-go (fallback: core unavailable)", "queued"
	}
	return c.JSON(ScoreResponse{
		CoreRescore:       rescore,
		TransactionID:     assessment.TransactionID,
		RiskScore:         assessment.RiskScore,
		RiskLevel:         assessment.RiskLevel,
		RecommendedAction: assessment.RecommendedAction,
		Flags:             assessment.Flags,
		FlagList:          result.Flags,
		Analysis:          assessment.Analysis,
		LatencyMs:         float64(time.Since(started).Microseconds()) / 1000.0,
		ScoredBy:          scoredBy,
	})
}

var errDuplicate = errors.New("duplicate transaction")

func alertPayload(txn Transaction, a RiskAssessment) map[string]interface{} {
	p := map[string]interface{}{
		"transaction_id":     a.TransactionID,
		"risk_score":         a.RiskScore,
		"risk_level":         a.RiskLevel,
		"recommended_action": a.RecommendedAction,
		"flags":              a.Flags,
		"analysis":           a.Analysis,
		"sender_id":          txn.SenderID,
		"receiver_id":        txn.ReceiverID,
		"amount":             txn.Amount,
		"currency":           txn.Currency,
		"channel":            txn.Channel,
		"location":           txn.Location,
	}
	// The worker investigates in this bank's context; an edge serving one bank says which (EDGE_TENANT_ID)
	if tenant := edgeTenant(); tenant != "" {
		p["tenant_id"] = tenant
	}
	return p
}

// lockProfiles returns the sender's and receiver's profiles at this bank, locked until tx ends (row locks on
// PostgreSQL). A missing profile is created first, without overwriting one another payment created meanwhile,
// so concurrent payments of one customer update its baseline one after another and no update is lost. The
// sender's row is always locked before the receiver's, in every payment, so they can't deadlock.
func lockProfiles(tx *gorm.DB, bank, sender, receiver, today string) (AccountProfile, MerchantProfile, error) {
	var profile AccountProfile
	var merchant MerchantProfile
	if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&AccountProfile{
		TenantID: bank, AccountID: sender, Status: StatusActive}).Error; err != nil {
		return profile, merchant, err
	}
	if err := forUpdate(tx).First(&profile, "tenant_id = ? AND account_id = ?", bank, sender).Error; err != nil {
		return profile, merchant, err
	}
	if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&MerchantProfile{
		TenantID: bank, MerchantID: receiver, BusinessName: "Merchant_" + receiver, VolumeThreshold: 1_000_000,
		Status: StatusActive, VolumeDate: today}).Error; err != nil {
		return profile, merchant, err
	}
	err := forUpdate(tx).First(&merchant, "tenant_id = ? AND merchant_id = ?", bank, receiver).Error
	return profile, merchant, err
}

// replayScore makes retries safe: the same transaction sent again (for example after a
// timeout) gets the original decision rather than an error or a second scoring. A
// different payment reusing the ID is a conflict.
func replayScore(c *fiber.Ctx, req Transaction, started time.Time) error {
	var stored Transaction
	var a RiskAssessment
	bank := edgeBank()
	if err := DB.First(&stored, "tenant_id = ? AND transaction_id = ?", bank, req.TransactionID).Error; err != nil {
		return errorJSON(c, fiber.StatusConflict, "Transaction '"+req.TransactionID+"' has already been scored")
	}
	if stored.SenderID != req.SenderID || stored.ReceiverID != req.ReceiverID || stored.Amount != req.Amount {
		return errorJSON(c, fiber.StatusConflict,
			"Transaction '"+req.TransactionID+"' has already been scored with different details")
	}
	if err := DB.Where("tenant_id = ? AND transaction_id = ?", bank, req.TransactionID).Order("id DESC").First(&a).Error; err != nil {
		return errorJSON(c, fiber.StatusConflict, "Transaction '"+req.TransactionID+"' exists without an assessment")
	}
	c.Set("Idempotent-Replayed", "true")
	var flags []string
	if a.Flags != "" {
		flags = strings.Split(a.Flags, ",")
	}
	return c.JSON(ScoreResponse{
		TransactionID: a.TransactionID, RiskScore: a.RiskScore, RiskLevel: a.RiskLevel,
		RecommendedAction: a.RecommendedAction, Flags: a.Flags, FlagList: flags, Analysis: a.Analysis,
		LatencyMs: float64(time.Since(started).Microseconds()) / 1000.0, ScoredBy: "sentinel-ng-go",
	})
}

// forUpdate adds SELECT ... FOR UPDATE on PostgreSQL (SQLite has no row locks).
func forUpdate(tx *gorm.DB) *gorm.DB {
	if tx.Dialector.Name() == "postgres" {
		return tx.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	return tx
}
