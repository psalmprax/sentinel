package com.sentinel.sdk;

import java.time.Duration;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.*;
import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class SentinelClient {
    private final String apiKey;
    private final String baseUrl;
    private final OkHttpClient httpClient;
    private final ObjectMapper objectMapper;

    public SentinelClient(String apiKey, String baseUrl) {
        this.apiKey = apiKey;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        // A whole-call limit (connect + write + read), like the other SDKs: a payment flow must not hang on us.
        this.httpClient = new OkHttpClient.Builder().callTimeout(Duration.ofSeconds(10)).build();
        // Unset fields are omitted (the API applies its defaults, e.g. the reporting currency), and response
        // fields this SDK doesn't know yet are ignored instead of failing the call.
        this.objectMapper = new ObjectMapper()
                .setSerializationInclusion(JsonInclude.Include.NON_NULL)
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    }

    public RiskAssessment scoreTransaction(Transaction txn) throws IOException {
        String url = baseUrl + "/v1/score";
        String json = objectMapper.writeValueAsString(txn);

        RequestBody body = RequestBody.create(json, MediaType.parse("application/json"));
        Request request = new Request.Builder()
                .url(url)
                .post(body)
                .addHeader("X-Sentinel-Key", apiKey)
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw new IOException("Sentinel API error: " + response.code() + " " + response.body().string());
            }
            return objectMapper.readValue(response.body().string(), RiskAssessment.class);
        }
    }

    /**
     * Risk-based authentication before a login or a sensitive action (login, add_beneficiary, change_phone,
     * change_email, reset_credentials, enrol_device, high_value_payment). The answer's "decision" is ALLOW,
     * STEP_UP or DENY, with "step_up_methods" still safe in this situation and the "reasons".
     *
     * @param fields optional device_id, ip_address, session_id, phone (E.164); may be null
     */
    public Map<String, Object> authorize(String accountId, String action, Map<String, Object> fields) throws IOException {
        Map<String, Object> body = new HashMap<>();
        if (fields != null) {
            body.putAll(fields);
        }
        body.put("account_id", accountId);
        body.put("action", action == null ? "login" : action);
        return call("POST", "/v1/authorize", body);
    }

    /** Account-takeover risk of a session; also where login outcomes are reported (event: login_success...). */
    public Map<String, Object> sessionCheck(String accountId, String event, Map<String, Object> fields) throws IOException {
        Map<String, Object> body = new HashMap<>();
        if (fields != null) {
            body.putAll(fields);
        }
        body.put("account_id", accountId);
        body.put("event", event == null ? "session_check" : event);
        return call("POST", "/v1/auth/session-check", body);
    }

    /** Staff audit events (staff_id, event_type, occurred_at, account_id, record_count), up to 5,000 per call. */
    public Map<String, Object> reportStaffActivity(List<Map<String, Object>> events) throws IOException {
        return call("POST", "/v1/staff-activity", Map.of("events", events));
    }

    /** One staff member's insider-risk findings over the last {@code days} days (admin keys). */
    public Map<String, Object> insiderScore(String staffId, int days) throws IOException {
        return call("GET", "/v1/insider-score/" + encode(staffId) + "?days=" + days, null);
    }

    /** Staff with findings, highest score first (admin keys). */
    public Map<String, Object> insiderLeads(int days) throws IOException {
        return call("GET", "/v1/insider-leads?days=" + days, null);
    }

    /** Open an investigation case from a staff member's findings, or get the one already open (admin keys). */
    public Map<String, Object> openInsiderCase(String staffId, int days) throws IOException {
        return call("POST", "/v1/insider-score/" + encode(staffId) + "/case?days=" + days, Map.of());
    }

    /** Score an international wire (receiver_country, amount, currency...). */
    public Map<String, Object> scoreCrossBorder(Map<String, Object> payment) throws IOException {
        return call("POST", "/v1/cross-border/score", payment);
    }

    private static String encode(String segment) {
        return java.net.URLEncoder.encode(segment, java.nio.charset.StandardCharsets.UTF_8).replace("+", "%20");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> call(String method, String path, Object payload) throws IOException {
        RequestBody body = payload == null ? null
                : RequestBody.create(objectMapper.writeValueAsString(payload), MediaType.parse("application/json"));
        Request request = new Request.Builder().url(baseUrl + path).method(method, body)
                .addHeader("X-Sentinel-Key", apiKey).build();
        try (Response response = httpClient.newCall(request).execute()) {
            String text = response.body().string();
            if (!response.isSuccessful()) {
                throw new IOException("Sentinel API error: " + response.code() + " " + text);
            }
            return objectMapper.readValue(text, Map.class);
        }
    }

    public Map<String, Object> onboardIdentity(Map<String, Object> regData) throws IOException {
        String url = baseUrl + "/v1/identity/onboard";
        String json = objectMapper.writeValueAsString(regData);

        RequestBody body = RequestBody.create(json, MediaType.parse("application/json"));
        Request request = new Request.Builder()
                .url(url)
                .post(body)
                .addHeader("X-Sentinel-Key", apiKey)
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw new IOException("Sentinel API error: " + response.code());
            }
            return objectMapper.readValue(response.body().string(), Map.class);
        }
    }
}
