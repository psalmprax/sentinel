//! End to end against a running API: cargo run --example live (needs SENTINEL_URL and SENTINEL_API_KEY).
use sentinel_rs::{SentinelClient, Transaction};
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::main]
async fn main() {
    let client = SentinelClient::new(&std::env::var("SENTINEL_API_KEY").unwrap(), &std::env::var("SENTINEL_URL").unwrap());
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let txn = Transaction {
        transaction_id: format!("SDK-RS-{nanos}"),
        sender_id: "SDK-RS-SENDER".into(),
        receiver_id: "SDK-PAYEE".into(),
        amount: 500000.0,
        timestamp: "2026-11-23T12:00:00Z".into(),
        channel: "MOBILE".into(),
        description: Some("guaranteed return crypto investment".into()),
        receiver_name: Some("Global Profit Ltd".into()),
        payee_name_verdict: Some("NO_MATCH".into()),
        receiver_bank_code: Some("GTBINGLA".into()),
        initiation: Some("push".into()),
        ..Default::default()
    };
    let r = client.score_transaction(&txn).await.expect("scoring failed");
    assert!(r.risk_score > 0.0 && !r.recommended_action.is_empty());
    assert!(r.reason_codes.iter().any(|c| c["code"] == "PAYEE_NAME_MISMATCH"));
    assert!(!r.typologies.is_empty() && !r.typologies[0].code.is_empty());
    println!("Rust SDK OK {} {}", r.recommended_action, r.typologies[0].code);
}
