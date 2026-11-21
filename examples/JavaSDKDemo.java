import com.sentinel.sdk.SentinelClient;
import com.sentinel.sdk.Transaction;
import com.sentinel.sdk.RiskAssessment;

import java.util.HashMap;
import java.util.Map;

public class JavaSDKDemo {
    public static void main(String[] args) {
        // Initialize Client
        String apiKey = System.getenv("SENTINEL_API_KEY");
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalStateException("SENTINEL_API_KEY must be set");
        }
        String baseUrl = System.getenv().getOrDefault("SENTINEL_BASE_URL", "http://localhost:7400");
        SentinelClient client = new SentinelClient(apiKey, baseUrl);

        try {
            // 1. Score Transaction
            Transaction txn = Transaction.builder()
                    .transaction_id("TXN_JAVA_SDK_001")
                    .sender_id("ACC_JAVA_USER")
                    .receiver_id("ACC_ENTERPRISE_B")
                    .amount(150000.00)
                    .channel("POS")
                    .timestamp("2026-03-05T15:30:00Z")
                    .currency("NGN")
                    .build();

            System.out.println("--- Scoring Transaction via Java SDK ---");
            RiskAssessment assessment = client.scoreTransaction(txn);
            System.out.println("Risk Score: " + assessment.getRisk_score());
            System.out.println("Level: " + assessment.getRisk_level());
            System.out.println("Action: " + assessment.getRecommended_action());

            // 2. Identity Onboarding
            Map<String, Object> regData = new HashMap<>();
            regData.put("bvn", "33333333333");
            regData.put("email", "java-sdk@bank.ng");
            regData.put("ip_address", "10.10.1.5");

            System.out.println("\n--- Onboarding Identity via Java SDK ---");
            Map<String, Object> result = client.onboardIdentity(regData);
            System.out.println("Recommendation: " + result.get("recommendation"));

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
