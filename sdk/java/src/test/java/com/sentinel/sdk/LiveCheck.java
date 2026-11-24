package com.sentinel.sdk;

import java.time.Instant;
import java.util.UUID;

/** End to end against a running API (needs SENTINEL_URL and SENTINEL_API_KEY); exits non-zero on failure. */
public class LiveCheck {
    public static void main(String[] args) throws Exception {
        SentinelClient client = new SentinelClient(System.getenv("SENTINEL_API_KEY"), System.getenv("SENTINEL_URL"));
        Transaction txn = Transaction.builder()
                .transaction_id("SDK-JAVA-" + UUID.randomUUID())
                .sender_id("SDK-JAVA-SENDER").receiver_id("SDK-PAYEE")
                .amount(500000.0).channel("MOBILE").timestamp(Instant.now().toString())
                .description("guaranteed return crypto investment").receiver_name("Global Profit Ltd")
                .payee_name_verdict("NO_MATCH").receiver_bank_code("GTBINGLA").initiation("push")
                .build();
        RiskAssessment r = client.scoreTransaction(txn);
        check(r.getRisk_score() != null && r.getRisk_score() > 0, "risk score");
        check(r.getRecommended_action() != null && !r.getRecommended_action().isEmpty(), "action");
        check(r.getReason_codes().stream().anyMatch(c -> "PAYEE_NAME_MISMATCH".equals(c.get("code"))), "reason code");
        check(r.getTypologies() != null && !r.getTypologies().isEmpty()
                && r.getTypologies().get(0).getCode() != null, "typologies");
        System.out.println("Java SDK OK " + r.getRecommended_action() + " " + r.getTypologies().get(0).getCode());
    }

    private static void check(boolean ok, String what) {
        if (!ok) {
            System.err.println("Java SDK check failed: " + what);
            System.exit(1);
        }
    }
}
