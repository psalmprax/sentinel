package sentinel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// AccessRequest describes a login or a sensitive action to check. Action is one of login, add_beneficiary,
// change_phone, change_email, reset_credentials, enrol_device, high_value_payment (Authorize only). Event
// reports what happened (session_check, login_success, login_failure, step_up_passed...).
type AccessRequest struct {
	AccountID string `json:"account_id"`
	Action    string `json:"action,omitempty"`
	Event     string `json:"event,omitempty"`
	DeviceID  string `json:"device_id,omitempty"`
	IPAddress string `json:"ip_address,omitempty"`
	SessionID string `json:"session_id,omitempty"` // links session SDK signals (remote access, a call)
	Phone     string `json:"phone,omitempty"`      // E.164, for the SIM-swap check
}

// AccessDecision is the answer to Authorize (Decision, StepUpMethods, Reasons) or SessionCheck
// (RecommendedAction).
type AccessDecision struct {
	AccountID         string   `json:"account_id"`
	RiskScore         float64  `json:"risk_score"`
	Flags             []string `json:"flags"`
	AccountFrozen     bool     `json:"account_frozen"`
	FailedLogins15m   int      `json:"failed_logins_15m"`
	RecommendedAction string   `json:"recommended_action,omitempty"`
	Action            string   `json:"action,omitempty"`
	Decision          string   `json:"decision,omitempty"` // ALLOW, STEP_UP or DENY
	StepUpMethods     []string `json:"step_up_methods,omitempty"`
	Reasons           []string `json:"reasons,omitempty"`
}

// StaffEvent is one staff audit event (EventType: customer_lookup, contact_change, account_change, override,
// export, login).
type StaffEvent struct {
	StaffID     string `json:"staff_id"`
	EventType   string `json:"event_type"`
	OccurredAt  string `json:"occurred_at"` // ISO 8601
	AccountID   string `json:"account_id,omitempty"`
	BranchID    string `json:"branch_id,omitempty"`
	RecordCount int    `json:"record_count,omitempty"`
}

// InsiderFinding is one insider-risk finding with its evidence.
type InsiderFinding struct {
	Code     string                 `json:"code"`
	Points   int                    `json:"points"`
	Evidence map[string]interface{} `json:"evidence"`
}

// InsiderScore is a staff member's findings over a window.
type InsiderScore struct {
	StaffID    string           `json:"staff_id"`
	WindowDays int              `json:"window_days"`
	Events     int              `json:"events"`
	RiskScore  float64          `json:"risk_score"`
	Status     string           `json:"status"` // FLAGGED, WATCH or CLEAN
	Findings   []InsiderFinding `json:"findings"`
	Alerts     []string         `json:"alerts"`
}

// InsiderLeads lists staff with findings, highest score first.
type InsiderLeads struct {
	WindowDays        int            `json:"window_days"`
	StaffWithActivity int            `json:"staff_with_activity"`
	Leads             []InsiderScore `json:"leads"`
}

// InsiderCase is the investigation case opened from a staff member's findings.
type InsiderCase struct {
	CaseID  string `json:"case_id"`
	Created bool   `json:"created"`
}

func (c *Client) call(ctx context.Context, method, path string, query url.Values, body interface{}, out interface{}) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	target := c.BaseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	return c.do(ctx, method, target, payload, out)
}

func days(n int) url.Values {
	if n <= 0 {
		n = 30
	}
	return url.Values{"days": {fmt.Sprint(n)}}
}

// Authorize checks a login or sensitive action: ALLOW, STEP_UP (with the methods still safe) or DENY.
func (c *Client) Authorize(ctx context.Context, req AccessRequest) (*AccessDecision, error) {
	if req.Action == "" {
		req.Action = "login"
	}
	var out AccessDecision
	return &out, c.call(ctx, http.MethodPost, "/v1/authorize", nil, req, &out)
}

// SessionCheck returns a session's account-takeover risk and records the reported Event.
func (c *Client) SessionCheck(ctx context.Context, req AccessRequest) (*AccessDecision, error) {
	req.Action = ""
	var out AccessDecision
	return &out, c.call(ctx, http.MethodPost, "/v1/auth/session-check", nil, req, &out)
}

// ReportStaffActivity sends staff audit events (up to 5,000 per call); returns how many were accepted.
func (c *Client) ReportStaffActivity(ctx context.Context, events []StaffEvent) (int, error) {
	var out struct {
		Accepted int `json:"accepted"`
	}
	err := c.call(ctx, http.MethodPost, "/v1/staff-activity", nil, map[string]interface{}{"events": events}, &out)
	return out.Accepted, err
}

// InsiderScore returns one staff member's findings over the last n days (admin keys).
func (c *Client) InsiderScore(ctx context.Context, staffID string, n int) (*InsiderScore, error) {
	var out InsiderScore
	return &out, c.call(ctx, http.MethodGet, "/v1/insider-score/"+url.PathEscape(staffID), days(n), nil, &out)
}

// InsiderLeads lists staff with findings over the last n days, highest score first (admin keys).
func (c *Client) InsiderLeads(ctx context.Context, n int) (*InsiderLeads, error) {
	var out InsiderLeads
	return &out, c.call(ctx, http.MethodGet, "/v1/insider-leads", days(n), nil, &out)
}

// OpenInsiderCase opens an investigation case from a staff member's findings, or returns the open one.
func (c *Client) OpenInsiderCase(ctx context.Context, staffID string, n int) (*InsiderCase, error) {
	var out InsiderCase
	return &out, c.call(ctx, http.MethodPost, "/v1/insider-score/"+url.PathEscape(staffID)+"/case", days(n), nil, &out)
}

// ScoreCrossBorder scores an international wire (receiver_country, amount, currency...).
func (c *Client) ScoreCrossBorder(ctx context.Context, payment map[string]interface{}) (map[string]interface{}, error) {
	out := map[string]interface{}{}
	return out, c.call(ctx, http.MethodPost, "/v1/cross-border/score", nil, payment, &out)
}
