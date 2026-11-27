package main

import (
	"time"

	"gorm.io/gorm"
)

// Transaction is the edge ledger of every transaction scored by this service.
type Transaction struct {
	TransactionID     string    `json:"transaction_id" gorm:"primaryKey;size:128"`
	Amount            float64   `json:"amount"`
	Currency          string    `json:"currency" gorm:"size:8"`
	SenderID          string    `json:"sender_id" gorm:"index;size:128"`
	ReceiverID        string    `json:"receiver_id" gorm:"index;size:128"`
	Channel           string    `json:"channel" gorm:"size:32"`
	TerminalID        string    `json:"terminal_id"`
	HardwareIMEI      string    `json:"hardware_imei"`
	IPAddress         string    `json:"ip_address"`
	DeviceFingerprint string    `json:"device_fingerprint"`
	Location          string    `json:"location"`
	Description       string    `json:"description"`
	MandateID         string    `json:"mandate_id"`
	Timestamp         time.Time `json:"timestamp"`
	CreatedAt         time.Time `json:"created_at"`
}

// AccountProfile is the sender's behavioural baseline.
type AccountProfile struct {
	AccountID             string  `json:"account_id" gorm:"primaryKey;size:128"`
	Status                string  `json:"status"` // ACTIVE, FROZEN, UNDER_INVESTIGATION
	TotalDepositVolume    float64 `json:"total_deposit_volume"`
	TotalWithdrawalVolume float64 `json:"total_withdrawal_volume"`
	LastKnownIMEI         string  `json:"last_known_imei"`
	LastKnownIP           string  `json:"last_known_ip"`
	LastKnownDeviceID     string  `json:"last_known_device_id"`
	LastActivity          string  `json:"last_activity"`
}

// MerchantProfile tracks per-receiver daily volume.
type MerchantProfile struct {
	MerchantID      string  `json:"merchant_id" gorm:"primaryKey;size:128"`
	BusinessName    string  `json:"business_name"`
	DailyVolume     float64 `json:"daily_volume"`
	VolumeDate      string  `json:"volume_date" gorm:"size:10"` // YYYY-MM-DD the DailyVolume belongs to
	VolumeThreshold float64 `json:"volume_threshold"`
	RiskFlags       string  `json:"risk_flags"`
	Status          string  `json:"status"` // ACTIVE, SUSPENDED
}

// RiskAssessment is the edge scoring result.
type RiskAssessment struct {
	gorm.Model
	TransactionID     string  `json:"transaction_id" gorm:"index;size:128"`
	RiskScore         float64 `json:"risk_score"`
	RiskLevel         string  `json:"risk_level"`
	RecommendedAction string  `json:"recommended_action"`
	Flags             string  `json:"flags"`
	Analysis          string  `json:"analysis"`
}

// ScoreRequest is the incoming payload (same shape as the Python /v1/score).
type ScoreRequest struct {
	TransactionID     string  `json:"transaction_id"`
	Amount            float64 `json:"amount"`
	Currency          string  `json:"currency"`
	SenderID          string  `json:"sender_id"`
	ReceiverID        string  `json:"receiver_id"`
	Channel           string  `json:"channel"`
	TerminalID        string  `json:"terminal_id"`
	HardwareIMEI      string  `json:"hardware_imei"`
	IPAddress         string  `json:"ip_address"`
	DeviceFingerprint string  `json:"device_fingerprint"`
	Location          string  `json:"location"`
	Description       string  `json:"description"`
	MandateID         string  `json:"mandate_id"`
	Timestamp         string  `json:"timestamp"`
}

// ScoreResponse is returned to callers.
type ScoreResponse struct {
	TransactionID     string   `json:"transaction_id"`
	RiskScore         float64  `json:"risk_score"`
	RiskLevel         string   `json:"risk_level"`
	RecommendedAction string   `json:"recommended_action"`
	Flags             string   `json:"flags"`
	FlagList          []string `json:"flag_list"`
	Analysis          string   `json:"analysis"`
	LatencyMs         float64  `json:"latency_ms"`
	ScoredBy          string   `json:"scored_by"`
	CoreRescore       string   `json:"core_rescore,omitempty"` // "queued" when the edge decided without the core
}
