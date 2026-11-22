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
    private String currency;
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
}
