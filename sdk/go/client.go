package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"time"
)

// Transaction represents the core transaction data for scoring.
type Transaction struct {
	TransactionID        string   `json:"transaction_id"`
	SenderID             string   `json:"sender_id"`
	ReceiverID           string   `json:"receiver_id"`
	Amount               float64  `json:"amount"`
	Timestamp            string   `json:"timestamp"`
	Channel              string   `json:"channel"`
	HardwareIMEI         string   `json:"hardware_imei,omitempty"`
	DeviceFingerprint    string   `json:"device_fingerprint,omitempty"`
	IPAddress            string   `json:"ip_address,omitempty"`
	Location             string   `json:"location,omitempty"`
	TerminalID           string   `json:"terminal_id,omitempty"`
	MandateID            string   `json:"mandate_id,omitempty"`
	Currency             string   `json:"currency,omitempty"`
	Description          string   `json:"description,omitempty"`
	USSDIMSI             string   `json:"ussd_imsi,omitempty"`
	USSDLAC              string   `json:"ussd_lac,omitempty"`
	VoiceSampleHash      string   `json:"voice_sample_hash,omitempty"`
	CryptoAsset          string   `json:"crypto_asset,omitempty"`
	VASPName             string   `json:"vasp_name,omitempty"`
	VASPJurisdiction     string   `json:"vasp_jurisdiction,omitempty"`
	MCC                  string   `json:"mcc,omitempty"`
	TerminalTenureDays   *int     `json:"terminal_tenure_days,omitempty"`
	VideoFacialJitter    *float64 `json:"video_facial_jitter,omitempty"`
	VideoTextureEntropy  *float64 `json:"video_texture_entropy,omitempty"`
	VideoBlinkRateBPM    *float64 `json:"video_blink_rate_bpm,omitempty"`
	VideoAudioSyncDiffMs *float64 `json:"video_audio_sync_diff_ms,omitempty"`
	// Direction is "outflow" (default) or "inflow"; SessionID links the payment to session signals.
	Direction string `json:"direction,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	// Names and ISO 3166-1 alpha-2 countries: payee checks, sanctions, cross-border and mule typologies.
	SenderName      string `json:"sender_name,omitempty"`
	ReceiverName    string `json:"receiver_name,omitempty"`
	SenderCountry   string `json:"sender_country,omitempty"`
	ReceiverCountry string `json:"receiver_country,omitempty"`
	// Each party's bank: a BIC or the national bank/sort/routing code, and its name (filings need them).
	SenderBankCode   string `json:"sender_bank_code,omitempty"`
	SenderBankName   string `json:"sender_bank_name,omitempty"`
	ReceiverBankCode string `json:"receiver_bank_code,omitempty"`
	ReceiverBankName string `json:"receiver_bank_name,omitempty"`
	// Confirmation/Verification of Payee result from your scheme: MATCH, CLOSE_MATCH, NO_MATCH, UNAVAILABLE.
	PayeeNameVerdict string   `json:"payee_name_verdict,omitempty"`
	PayeeCheckCode   string   `json:"payee_check_code,omitempty"`
	PayeeAccountType string   `json:"payee_account_type,omitempty"` // personal | business
	PayeeRiskScore   *float64 `json:"payee_risk_score,omitempty"`   // 0-100
	SenderBalance    *float64 `json:"sender_balance,omitempty"`     // available balance before this payment
	Initiation       string   `json:"initiation,omitempty"`         // push, request_to_pay, qr, standing_order, card, direct_debit
	SenderPhone      string   `json:"sender_phone,omitempty"`       // E.164, for the operator SIM-swap check
}

// Typology is a scam or fraud pattern the signals point to, most likely first.
type Typology struct {
	Code       string   `json:"code"`
	Name       string   `json:"name"`
	Family     string   `json:"family,omitempty"`
	Confidence float64  `json:"confidence"`
	Signals    []string `json:"signals,omitempty"`
}

// RiskAssessment represents the scoring response from SentinelNG.
type RiskAssessment struct {
	TransactionID     string                   `json:"transaction_id"`
	RiskScore         float64                  `json:"risk_score"`
	RiskLevel         string                   `json:"risk_level"`
	RecommendedAction string                   `json:"recommended_action"`
	Flags             string                   `json:"flags"`
	Analysis          string                   `json:"analysis"`
	MLScore           *float64                 `json:"ml_score,omitempty"`
	ReasonCodes       []map[string]interface{} `json:"reason_codes,omitempty"`
	InvestigationID   *int                     `json:"investigation_id,omitempty"`
	// CustomerWarning is the scam warning to show before releasing the payment.
	CustomerWarning map[string]interface{} `json:"customer_warning,omitempty"`
	// PolicyBlocks: refuse the payment when non-empty (limits, device caps, opt-outs).
	PolicyBlocks []map[string]interface{} `json:"policy_blocks,omitempty"`
	// Hold is present when the payment must not settle until reviewed (hold_id, expires_at, expiry policy).
	Hold       map[string]interface{} `json:"hold,omitempty"`
	Typologies []Typology             `json:"typologies,omitempty"`
}

// APIError is returned for non-2xx Sentinel API responses. Auth failures
// (401/403) surface as ErrUnauthorized-compatible errors with StatusCode set.
type APIError struct {
	StatusCode int
	Detail     string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("sentinel: api error %d: %s", e.StatusCode, e.Detail)
}

// IsAuthError reports whether the API rejected the caller's credentials.
func IsAuthError(err error) bool {
	var apiErr *APIError
	if ok := asAPIError(err, &apiErr); ok {
		return apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden
	}
	return false
}

// IsRetryable reports whether the request failed transiently and may be retried.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *APIError
	if ok := asAPIError(err, &apiErr); ok {
		switch apiErr.StatusCode {
		case http.StatusTooManyRequests, http.StatusInternalServerError,
			http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return true
		}
		return false
	}
	return true // connection-level failures are retryable
}

func asAPIError(err error, target **APIError) bool {
	for err != nil {
		if apiErr, ok := err.(*APIError); ok {
			*target = apiErr
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapper.Unwrap()
	}
	return false
}

const maxRetryBodyLog = 512

// Client is the thread-safe SentinelNG API client.
type Client struct {
	APIKey      string
	BaseURL     string
	HTTPClient  *http.Client
	MaxRetries  int           // retries for connection errors, 429 and transient 5xx
	BackoffBase time.Duration // base delay for exponential backoff (default 250ms)
}

// NewClient returns a new instance of the SentinelNG client.
func NewClient(apiKey, baseURL string) *Client {
	return &Client{
		APIKey:      apiKey,
		BaseURL:     baseURL,
		HTTPClient:  &http.Client{Timeout: 10 * time.Second},
		MaxRetries:  3,
		BackoffBase: 250 * time.Millisecond,
	}
}

func (c *Client) backoff(attempt int) time.Duration {
	base := c.BackoffBase
	if base <= 0 {
		base = 250 * time.Millisecond
	}
	ceiling := base * time.Duration(1<<attempt)
	if ceiling > 8*time.Second {
		ceiling = 8 * time.Second
	}
	return time.Duration(rand.Int63n(int64(ceiling)))
}

// do performs the request with automatic retries on transient failures.
func (c *Client) do(ctx context.Context, method, url string, payload []byte, out interface{}) error {
	var lastErr error

	for attempt := 0; attempt <= c.MaxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("X-Sentinel-Key", c.APIKey)
		req.Header.Set("Content-Type", "application/json")

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			lastErr = err
		} else if decodeErr := c.decode(resp, out); decodeErr != nil {
			lastErr = decodeErr
			if !IsRetryable(decodeErr) {
				return decodeErr
			}
		} else {
			return nil
		}

		if attempt < c.MaxRetries {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(c.backoff(attempt)):
			}
		}
	}
	return lastErr
}

func (c *Client) decode(resp *http.Response, out interface{}) error {
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRetryBodyLog))
		detail := strings.TrimSpace(string(body))
		if detail == "" {
			detail = http.StatusText(resp.StatusCode)
		}
		return &APIError{StatusCode: resp.StatusCode, Detail: detail}
	}

	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// ScoreTransaction sends a transaction to the SentinelNG core for risk assessment.
func (c *Client) ScoreTransaction(ctx context.Context, txn Transaction) (*RiskAssessment, error) {
	payload, err := json.Marshal(txn)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/v1/score", c.BaseURL)
	var assessment RiskAssessment
	if err := c.do(ctx, http.MethodPost, url, payload, &assessment); err != nil {
		return nil, err
	}
	return &assessment, nil
}

// OnboardIdentity sends registration data for synthetic identity scoring.
func (c *Client) OnboardIdentity(ctx context.Context, regData map[string]interface{}) (map[string]interface{}, error) {
	payload, err := json.Marshal(regData)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("%s/v1/identity/onboard", c.BaseURL)
	result := map[string]interface{}{}
	if err := c.do(ctx, http.MethodPost, url, payload, &result); err != nil {
		return nil, err
	}
	return result, nil
}
