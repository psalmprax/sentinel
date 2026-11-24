package com.sentinel.sdk;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.Data;
import java.util.List;
import java.util.Map;

/** The scoring response. Unknown fields are ignored so newer API versions don't break older SDKs. */
@Data
@JsonIgnoreProperties(ignoreUnknown = true)
public class RiskAssessment {
    private Integer id;
    private String transaction_id;
    private Double risk_score;
    private String risk_level;
    private String recommended_action;
    private String flags;
    private String analysis;
    private String created_at;
    private Double ml_score;
    private List<Map<String, Object>> reason_codes;
    private Integer investigation_id;
    /** The scam warning to show before releasing the payment. */
    private Map<String, Object> customer_warning;
    /** Refuse the payment when non-empty (limits, device caps, opt-outs). */
    private List<Map<String, Object>> policy_blocks;
    /** Present when the payment must not settle until reviewed: hold_id, expires_at, expiry policy. */
    private Map<String, Object> hold;
    /** Scam or fraud typologies the signals point to, most likely first. */
    private List<Typology> typologies;

    @Data
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Typology {
        private String code;
        private String name;
        private String family;
        private Double confidence;
        private List<String> signals;
    }
}
