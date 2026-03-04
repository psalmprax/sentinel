package main

import (
	"time"

	"gorm.io/gorm"
)

type Transaction struct {
	TransactionID string    `json:"transaction_id" gorm:"primaryKey"`
	Amount        float64   `json:"amount"`
	Currency      string    `json:"currency"`
	SenderID      string    `json:"sender_id"`
	ReceiverID    string    `json:"receiver_id"`
	Channel       string    `json:"channel"`
	TerminalID    string    `json:"terminal_id"`
	Location      string    `json:"location"`
	Description   string    `json:"description"`
	Timestamp     time.Time `json:"timestamp"`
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
	TransactionID string  `json:"transaction_id"`
	Amount        float64 `json:"amount"`
	Currency      string  `json:"currency"`
	SenderID      string  `json:"sender_id"`
	ReceiverID    string  `json:"receiver_id"`
	Channel       string  `json:"channel"`
	TerminalID    string  `json:"terminal_id"`
	Location      string  `json:"location"`
	Description   string  `json:"description"`
	Timestamp     string  `json:"timestamp"`
}
