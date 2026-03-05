package com.sentinel.sdk;

import lombok.Data;
import java.util.List;

@Data
public class RiskAssessment {
    private String transaction_id;
    private Double risk_score;
    private String risk_level;
    private String recommended_action;
    private String flags;
    private String analysis;
}
