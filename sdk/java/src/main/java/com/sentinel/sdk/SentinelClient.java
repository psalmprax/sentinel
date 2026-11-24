package com.sentinel.sdk;

import java.time.Duration;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import okhttp3.*;
import java.io.IOException;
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
