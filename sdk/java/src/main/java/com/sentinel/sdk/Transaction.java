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
}
