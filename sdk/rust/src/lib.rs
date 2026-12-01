use serde::{Deserialize, Serialize};
use reqwest::{Client as HttpClient, header};
use std::error::Error;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Transaction {
    pub transaction_id: String,
    pub sender_id: String,
    pub receiver_id: String,
    pub amount: f64,
    pub timestamp: String,
    pub channel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_imei: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// None = the bank's reporting currency (the API default); otherwise an ISO 4217 code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ussd_imsi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ussd_lac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voice_sample_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crypto_asset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vasp_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vasp_jurisdiction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal_tenure_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_facial_jitter: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_texture_entropy: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_blink_rate_bpm: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_audio_sync_diff_ms: Option<f64>,
    /// "outflow" (default) or "inflow"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// links the payment to session signals
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// payee checks, sanctions and mule typologies
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_name: Option<String>,
    /// ISO 3166-1 alpha-2
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_country: Option<String>,
    // Each party's bank: a BIC or national bank code, and its name (filings need them)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_bank_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_bank_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_bank_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_bank_name: Option<String>,
    /// Confirmation/Verification of Payee: MATCH, CLOSE_MATCH, NO_MATCH, UNAVAILABLE
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payee_name_verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payee_check_code: Option<String>,
    /// personal | business
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payee_account_type: Option<String>,
    /// 0-100
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payee_risk_score: Option<f64>,
    /// available balance before this payment
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_balance: Option<f64>,
    /// push, request_to_pay, qr, standing_order, card, direct_debit
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiation: Option<String>,
    /// E.164, for the operator SIM-swap check
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_phone: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub transaction_id: String,
    pub risk_score: f64,
    pub risk_level: String,
    pub recommended_action: String,
    pub flags: String,
    pub analysis: String,
    #[serde(default)]
    pub ml_score: Option<f64>,
    #[serde(default)]
    pub reason_codes: Vec<serde_json::Value>,
    #[serde(default)]
    pub investigation_id: Option<i64>,
    /// The scam warning to show before releasing the payment.
    #[serde(default)]
    pub customer_warning: Option<serde_json::Value>,
    /// Refuse the payment when non-empty (limits, device caps, opt-outs).
    #[serde(default)]
    pub policy_blocks: Vec<serde_json::Value>,
    /// Present when the payment must not settle until reviewed: hold_id, expires_at, expiry policy.
    #[serde(default)]
    pub hold: Option<serde_json::Value>,
    /// Scam or fraud typologies the signals point to, most likely first.
    #[serde(default)]
    pub typologies: Vec<Typology>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Typology {
    pub code: String,
    pub name: String,
    #[serde(default)]
    pub family: Option<String>,
    pub confidence: f64,
    #[serde(default)]
    pub signals: Vec<String>,
}

pub struct SentinelClient {
    api_key: String,
    base_url: String,
    http_client: HttpClient,
}

impl SentinelClient {
    pub fn new(api_key: &str, base_url: &str) -> Self {
        let mut headers = header::HeaderMap::new();
        headers.insert(
            "X-Sentinel-Key",
            header::HeaderValue::from_str(api_key).unwrap(),
        );

        Self {
            api_key: api_key.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            http_client: HttpClient::builder()
                .default_headers(headers)
                // A whole-request limit, like the other SDKs: a payment flow must not hang on us.
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap(),
        }
    }

    pub async fn score_transaction(&self, txn: &Transaction) -> Result<RiskAssessment, Box<dyn Error>> {
        let url = format!("{}/v1/score", self.base_url);
        let resp = self.http_client.post(&url)
            .json(txn)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(format!("Sentinel API Error: {}", resp.status()).into());
        }

        let assessment = resp.json::<RiskAssessment>().await?;
        Ok(assessment)
    }

    // ── Logins and sensitive actions ──────────────────────────────────────────

    /// Risk-based authentication before a login or a sensitive action (`login`, `add_beneficiary`,
    /// `change_phone`, `change_email`, `reset_credentials`, `enrol_device`, `high_value_payment`).
    /// `decision` is ALLOW, STEP_UP or DENY, with `step_up_methods` still safe and the `reasons`.
    /// `fields` may carry `device_id`, `ip_address`, `session_id`, `phone` (E.164).
    pub async fn authorize(&self, account_id: &str, action: &str, fields: serde_json::Value)
        -> Result<serde_json::Value, Box<dyn Error>> {
        let body = with(fields, &[("account_id", account_id), ("action", action)]);
        self.call(reqwest::Method::POST, "/v1/authorize", &[], Some(&body)).await
    }

    /// Account-takeover risk of a session; also where login outcomes are reported
    /// (`event`: login_success, login_failure, step_up_passed...).
    pub async fn session_check(&self, account_id: &str, event: &str, fields: serde_json::Value)
        -> Result<serde_json::Value, Box<dyn Error>> {
        let body = with(fields, &[("account_id", account_id), ("event", event)]);
        self.call(reqwest::Method::POST, "/v1/auth/session-check", &[], Some(&body)).await
    }

    // ── Insider risk (admin keys) ─────────────────────────────────────────────

    /// Staff audit events (`staff_id`, `event_type`, `occurred_at`, `account_id`, `record_count`), up to 5,000.
    pub async fn report_staff_activity(&self, events: &[serde_json::Value]) -> Result<serde_json::Value, Box<dyn Error>> {
        let body = serde_json::json!({ "events": events });
        self.call(reqwest::Method::POST, "/v1/staff-activity", &[], Some(&body)).await
    }

    /// One staff member's findings over the last `days` days, with evidence.
    pub async fn insider_score(&self, staff_id: &str, days: u32) -> Result<serde_json::Value, Box<dyn Error>> {
        let path = format!("/v1/insider-score/{}", encode(staff_id));
        self.call(reqwest::Method::GET, &path, &[("days", days.to_string())], None).await
    }

    /// Staff with findings, highest score first.
    pub async fn insider_leads(&self, days: u32) -> Result<serde_json::Value, Box<dyn Error>> {
        self.call(reqwest::Method::GET, "/v1/insider-leads", &[("days", days.to_string())], None).await
    }

    /// Open an investigation case from a staff member's findings, or get the one already open.
    pub async fn open_insider_case(&self, staff_id: &str, days: u32) -> Result<serde_json::Value, Box<dyn Error>> {
        let path = format!("/v1/insider-score/{}/case", encode(staff_id));
        self.call(reqwest::Method::POST, &path, &[("days", days.to_string())], Some(&serde_json::json!({}))).await
    }

    // ── Cross-border ──────────────────────────────────────────────────────────

    /// Score an international wire (`receiver_country`, `amount`, `currency`...).
    pub async fn score_cross_border(&self, payment: &serde_json::Value) -> Result<serde_json::Value, Box<dyn Error>> {
        self.call(reqwest::Method::POST, "/v1/cross-border/score", &[], Some(payment)).await
    }

    async fn call(&self, method: reqwest::Method, path: &str, query: &[(&str, String)],
                  body: Option<&serde_json::Value>) -> Result<serde_json::Value, Box<dyn Error>> {
        let mut req = self.http_client.request(method, format!("{}{}", self.base_url, path)).query(query);
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err(format!("Sentinel API Error: {} {}", status, detail).into());
        }
        Ok(resp.json::<serde_json::Value>().await?)
    }

    pub async fn onboard_identity(&self, reg_data: &serde_json::Value) -> Result<serde_json::Value, Box<dyn Error>> {
        let url = format!("{}/v1/identity/onboard", self.base_url);
        let resp = self.http_client.post(&url)
            .json(reg_data)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(format!("Sentinel API Error: {}", resp.status()).into());
        }

        let result = resp.json::<serde_json::Value>().await?;
        Ok(result)
    }
}

/// `fields` (an object, or null) with the required keys set.
fn with(fields: serde_json::Value, required: &[(&str, &str)]) -> serde_json::Value {
    let mut body = match fields {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    for (key, value) in required {
        body.insert((*key).to_string(), serde_json::Value::String((*value).to_string()));
    }
    serde_json::Value::Object(body)
}

/// Percent-encode one path segment.
fn encode(segment: &str) -> String {
    segment.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{:02X}", b),
    }).collect()
}
