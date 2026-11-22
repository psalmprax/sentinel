use serde::{Deserialize, Serialize};
use reqwest::{Client as HttpClient, header};
use std::error::Error;

#[derive(Debug, Serialize, Deserialize)]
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
    pub currency: String,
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
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub transaction_id: String,
    pub risk_score: f64,
    pub risk_level: String,
    pub recommended_action: String,
    pub flags: String,
    pub analysis: String,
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
