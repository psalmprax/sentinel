// Minimal demonstration of the Sentinel Rust SDK
// Note: In a real environment, you would add this as a dependency in your Cargo.toml

use sentinel_rs::{SentinelClient, Transaction};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api_key = std::env::var("SENTINEL_API_KEY")
        .expect("SENTINEL_API_KEY must be set");
    let base_url = std::env::var("SENTINEL_BASE_URL")
        .unwrap_or_else(|_| "http://localhost:7400".to_string());
    let client = SentinelClient::new(&api_key, &base_url);

    let txn = Transaction {
        transaction_id: "TXN_RUST_SDK_007".to_string(),
        sender_id: "RUST_CLIENT_A".to_string(),
        receiver_id: "MERCHANT_B".to_string(),
        amount: 8800.0,
        timestamp: "2026-03-05T15:45:00Z".to_string(),
        channel: "WEB".to_string(),
        hardware_imei: None,
        device_fingerprint: Some("RUST_FP_123".to_string()),
        ip_address: Some("1.2.3.4".to_string()),
        location: Some("Abuja, Nigeria".to_string()),
        currency: "NGN".to_string(),
    };

    println!("--- Scoring Transaction via Rust SDK ---");
    match client.score_transaction(&txn).await {
        Ok(assessment) => {
            println!("Risk Score: {}", assessment.risk_score);
            println!("Level: {}", assessment.risk_level);
            println!("Action: {}", assessment.recommended_action);
        },
        Err(e) => eprintln!("Error: {}", e),
    }

    Ok(())
}
