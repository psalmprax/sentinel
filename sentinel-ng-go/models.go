package main

import (
	"time"

	"gorm.io/gorm"
)

type Transaction struct {
	TransactionID     string    `json:"transaction_id" gorm:"primaryKey"`
	Amount            float64   `json:"amount"`
	Currency          string    `json:"currency"`
	SenderID          string    `json:"sender_id"`
	ReceiverID        string    `json:"receiver_id"`
	Channel           string    `json:"channel"`
	TerminalID        string    `json:"terminal_id"`
	HardwareIMEI      string    `json:"hardware_imei"`
	IPAddress         string    `json:"ip_address"`
	DeviceFingerprint string    `json:"device_fingerprint"`
	Location          string    `json:"location"`
	Description       string    `json:"description"`
	MandateID         string    `json:"mandate_id"`
	Timestamp         time.Time `json:"timestamp"`
}

type AccountProfile struct {
	AccountID             string  `json:"account_id" gorm:"primaryKey"`
	Status                string  `json:"status"` // ACTIVE, FROZEN, UNDER_INVESTIGATION
	TotalDepositVolume    float64 `json:"total_deposit_volume"`
	TotalWithdrawalVolume float64 `json:"total_withdrawal_volume"`
	LastKnownIMEI         string  `json:"last_known_imei"`
	LastKnownIP           string  `json:"last_known_ip"`
	LastKnownDeviceID     string  `json:"last_known_device_id"`
	LastActivity          string  `json:"last_activity"`
}

type MerchantProfile struct {
	MerchantID      string  `json:"merchant_id" gorm:"primaryKey"`
	BusinessName    string  `json:"business_name"`
	DailyVolume     float64 `json:"daily_volume"`
	VolumeThreshold float64 `json:"volume_threshold"`
	RiskFlags       string  `json:"risk_flags"`
	Status          string  `json:"status"` // ACTIVE, SUSPENDED
}

type RiskAssessment struct {
	gorm.Model
	TransactionID     string  `json:"transaction_id" gorm:"index"`
	RiskScore         float64 `json:"risk_score"`
	RiskLevel         string  `json:"risk_level"`
	RecommendedAction string  `json:"recommended_action"`
	Flags             string  `json:"flags"`
	Analysis          string  `json:"analysis"`
}

// Struct for the incoming score request (matches Python API)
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
