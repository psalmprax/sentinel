package com.sentinel.sdk;

import java.time.Instant;
import java.util.List;
import java.util.Map;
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
        String tag = UUID.randomUUID().toString().substring(0, 8);
        String account = "SDK-JAVA-ACC-" + tag;
        client.sessionCheck(account, "login_success", Map.<String, Object>of("device_id", "PHONE-1", "ip_address", "102.89.10.20"));
        Map<String, Object> auth = client.authorize(account, "change_phone", Map.<String, Object>of("device_id", "NEW-PHONE"));
        check("STEP_UP".equals(auth.get("decision")), "authorize decision");
        String staff = "SDK-JAVA-STAFF-" + tag;
        Map<String, Object> sent = client.reportStaffActivity(List.<Map<String, Object>>of(Map.<String, Object>of("staff_id", staff, "event_type", "export",
                "record_count", 9000, "occurred_at", Instant.now().toString())));
        check(Integer.valueOf(1).equals(sent.get("accepted")), "staff activity");
        check(((List<?>) client.insiderScore(staff, 30).get("alerts")).contains("BULK_EXPORT"), "insider score");
        check(((List<?>) client.insiderLeads(30).get("leads")).stream()
                .anyMatch(l -> staff.equals(((Map<?, ?>) l).get("staff_id"))), "insider leads");
        Object caseId = client.openInsiderCase(staff, 30).get("case_id");
        check(caseId != null && caseId.equals(client.openInsiderCase(staff, 30).get("case_id")), "insider case");
        Map<String, Object> wire = client.scoreCrossBorder(Map.<String, Object>of("receiver_country", "KP", "amount", 10000, "currency", "USD"));
        check(((List<?>) wire.get("flags")).contains("CALL_FOR_ACTION_JURISDICTION"), "cross-border");
        System.out.println("Java SDK OK " + r.getRecommended_action() + " " + r.getTypologies().get(0).getCode() + " " + auth.get("decision"));
    }

    private static void check(boolean ok, String what) {
        if (!ok) {
            System.err.println("Java SDK check failed: " + what);
            System.exit(1);
        }
    }
}
