//! End to end against a running API: cargo run --example live (needs SENTINEL_URL and SENTINEL_API_KEY).
use sentinel_rs::{SentinelClient, Transaction};
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

/// Now as an RFC 3339 UTC timestamp (no date crate needed).
fn now_rfc3339() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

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
    let account = format!("SDK-RS-ACC-{nanos}");
    client.session_check(&account, "login_success", json!({"device_id": "PHONE-1", "ip_address": "102.89.10.20"}))
        .await.expect("session check failed");
    let auth = client.authorize(&account, "change_phone", json!({"device_id": "NEW-PHONE"})).await.expect("authorize failed");
    assert_eq!(auth["decision"], "STEP_UP");
    let staff = format!("SDK-RS-STAFF-{nanos}");
    let sent = client.report_staff_activity(&[json!({"staff_id": staff, "event_type": "export", "record_count": 9000,
                                                     "occurred_at": now_rfc3339()})]).await.expect("staff activity failed");
    assert_eq!(sent["accepted"], 1);
    let score = client.insider_score(&staff, 30).await.expect("insider score failed");
    assert!(score["alerts"].as_array().unwrap().iter().any(|a| a == "BULK_EXPORT"));
    let leads = client.insider_leads(30).await.expect("leads failed");
    assert!(leads["leads"].as_array().unwrap().iter().any(|l| l["staff_id"] == staff.as_str()));
    let case = client.open_insider_case(&staff, 30).await.expect("case failed");
    assert_eq!(client.open_insider_case(&staff, 30).await.unwrap()["case_id"], case["case_id"]);
    let wire = client.score_cross_border(&json!({"receiver_country": "KP", "amount": 10000, "currency": "USD"}))
        .await.expect("cross-border failed");
    assert!(wire["flags"].as_array().unwrap().iter().any(|f| f == "CALL_FOR_ACTION_JURISDICTION"));
    println!("Rust SDK OK {} {} {}", r.recommended_action, r.typologies[0].code, auth["decision"]);
}
