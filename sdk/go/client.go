package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Transaction represents the core transaction data for scoring.
type Transaction struct {
	TransactionID     string  `json:"transaction_id"`
	SenderID          string  `json:"sender_id"`
	ReceiverID        string  `json:"receiver_id"`
	Amount            float64 `json:"amount"`
	Timestamp         string  `json:"timestamp"`
	Channel           string  `json:"channel"`
	HardwareIMEI      string  `json:"hardware_imei,omitempty"`
	DeviceFingerprint string  `json:"device_fingerprint,omitempty"`
	IPAddress         string  `json:"ip_address,omitempty"`
	Location          string  `json:"location,omitempty"`
	TerminalID        string  `json:"terminal_id,omitempty"`
	MandateID         string  `json:"mandate_id,omitempty"`
	Currency          string  `json:"currency,omitempty"`
	Description       string  `json:"description,omitempty"`
	USSDIMSI          string  `json:"ussd_imsi,omitempty"`
	USSDLAC           string  `json:"ussd_lac,omitempty"`
	VoiceSampleHash   string  `json:"voice_sample_hash,omitempty"`
	CryptoAsset       string  `json:"crypto_asset,omitempty"`
	VASPName          string  `json:"vasp_name,omitempty"`
	VASPJurisdiction  string  `json:"vasp_jurisdiction,omitempty"`
	MCC               string  `json:"mcc,omitempty"`
	TerminalTenureDays *int   `json:"terminal_tenure_days,omitempty"`
	VideoFacialJitter  *float64 `json:"video_facial_jitter,omitempty"`
	VideoTextureEntropy *float64 `json:"video_texture_entropy,omitempty"`
	VideoBlinkRateBPM   *float64 `json:"video_blink_rate_bpm,omitempty"`
	VideoAudioSyncDiffMs *float64 `json:"video_audio_sync_diff_ms,omitempty"`
}

// RiskAssessment represents the scoring response from SentinelNG.
type RiskAssessment struct {
	TransactionID     string  `json:"transaction_id"`
	RiskScore         float64 `json:"risk_score"`
	RiskLevel         string  `json:"risk_level"`
	RecommendedAction string  `json:"recommended_action"`
	Flags             string  `json:"flags"`
	Analysis          string  `json:"analysis"`
}

// Client is the thread-safe SentinelNG API client.
type Client struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client
}

// NewClient returns a new instance of the SentinelNG client.
func NewClient(apiKey, baseURL string) *Client {
	return &Client{
		APIKey:  apiKey,
		BaseURL: baseURL,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// ScoreTransaction sends a transaction to the SentinelNG core for risk assessment.
func (c *Client) ScoreTransaction(ctx context.Context, txn Transaction) (*RiskAssessment, error) {
	url := fmt.Sprintf("%s/v1/score", c.BaseURL)
	payload, _ := json.Marshal(txn)

	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer(payload))
	if err != nil {
		return nil, err
	}

	req.Header.Set("X-Sentinel-Key", c.APIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("sentinel: invalid API Key")
	}

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("sentinel: api error %d: %s", resp.StatusCode, string(body))
	}

	var assessment RiskAssessment
	if err := json.NewDecoder(resp.Body).Decode(&assessment); err != nil {
		return nil, err
	}

	return &assessment, nil
}

// OnboardIdentity sends registration data for synthetic identity scoring.
func (c *Client) OnboardIdentity(ctx context.Context, regData map[string]interface{}) (map[string]interface{}, error) {
	url := fmt.Sprintf("%s/v1/identity/onboard", c.BaseURL)
	payload, _ := json.Marshal(regData)

	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer(payload))
	if err != nil {
		return nil, err
	}

	req.Header.Set("X-Sentinel-Key", c.APIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	return result, nil
}
