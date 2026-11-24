package com.sentinel.sdk;

import lombok.Builder;
import lombok.Data;
import java.util.Map;

@Data
@Builder
public class Transaction {
    private String transaction_id;
    private String sender_id;
    private String receiver_id;
    private Double amount;
    private String timestamp;
    private String channel;
    private String hardware_imei;
    private String device_fingerprint;
    private String ip_address;
    private String location;
    private String terminal_id;
    private String mandate_id;
    private String currency;              // null = the bank's reporting currency (the API default)
    private String description;
    // Channel signal payloads — scorers skip the corresponding checks when null
    private String crypto_asset;
    private String vasp_name;
    private String vasp_jurisdiction;
    private String mcc;
    private Integer terminal_tenure_days;
    private Double video_facial_jitter;
    private Double video_texture_entropy;
    private Double video_blink_rate_bpm;
    private Double video_audio_sync_diff_ms;
    // "outflow" (default) or "inflow"; session_id links the payment to session signals
    private String direction;
    private String session_id;
    // Names and ISO 3166-1 alpha-2 countries: payee checks, sanctions, cross-border and mule typologies
    private String sender_name;
    private String receiver_name;
    private String sender_country;
    private String receiver_country;
    // Each party's bank: a BIC or the national bank/sort/routing code, and its name (filings need them)
    private String sender_bank_code;
    private String sender_bank_name;
    private String receiver_bank_code;
    private String receiver_bank_name;
    // Confirmation/Verification of Payee result from your scheme: MATCH, CLOSE_MATCH, NO_MATCH, UNAVAILABLE
    private String payee_name_verdict;
    private String payee_check_code;
    private String payee_account_type;   // personal | business
    private Double payee_risk_score;      // 0-100
    private Double sender_balance;        // available balance before this payment
    private String initiation;            // push, request_to_pay, qr, standing_order, card, direct_debit
    private String sender_phone;          // E.164, for the operator SIM-swap check
}
