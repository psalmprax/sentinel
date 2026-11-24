using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sentinel.Sdk;

public class Transaction
{
    [JsonPropertyName("transaction_id")] public string TransactionId { get; set; } = "";
    [JsonPropertyName("sender_id")] public string SenderId { get; set; } = "";
    [JsonPropertyName("receiver_id")] public string ReceiverId { get; set; } = "";
    [JsonPropertyName("amount")] public double Amount { get; set; }
    [JsonPropertyName("timestamp")] public string Timestamp { get; set; } = "";
    [JsonPropertyName("channel")] public string Channel { get; set; } = "";
    // Null = the bank's reporting currency (the API default); otherwise an ISO 4217 code.
    [JsonPropertyName("currency")] public string? Currency { get; set; }
    [JsonPropertyName("ip_address")] public string? IpAddress { get; set; }
    [JsonPropertyName("hardware_imei")] public string? HardwareImei { get; set; }
    [JsonPropertyName("device_fingerprint")] public string? DeviceFingerprint { get; set; }
    [JsonPropertyName("location")] public string? Location { get; set; }
    [JsonPropertyName("terminal_id")] public string? TerminalId { get; set; }
    [JsonPropertyName("description")] public string? Description { get; set; }
    // "outflow" (default) or "inflow"; SessionId links the payment to session signals
    [JsonPropertyName("direction")] public string? Direction { get; set; }
    [JsonPropertyName("session_id")] public string? SessionId { get; set; }
    // Names and ISO 3166-1 alpha-2 countries: payee checks, sanctions, cross-border and mule typologies
    [JsonPropertyName("sender_name")] public string? SenderName { get; set; }
    [JsonPropertyName("receiver_name")] public string? ReceiverName { get; set; }
    [JsonPropertyName("sender_country")] public string? SenderCountry { get; set; }
    [JsonPropertyName("receiver_country")] public string? ReceiverCountry { get; set; }
    // Each party's bank: a BIC or the national bank/sort/routing code, and its name (filings need them)
    [JsonPropertyName("sender_bank_code")] public string? SenderBankCode { get; set; }
    [JsonPropertyName("sender_bank_name")] public string? SenderBankName { get; set; }
    [JsonPropertyName("receiver_bank_code")] public string? ReceiverBankCode { get; set; }
    [JsonPropertyName("receiver_bank_name")] public string? ReceiverBankName { get; set; }
    // Confirmation/Verification of Payee result from your scheme: MATCH, CLOSE_MATCH, NO_MATCH, UNAVAILABLE
    [JsonPropertyName("payee_name_verdict")] public string? PayeeNameVerdict { get; set; }
    [JsonPropertyName("payee_check_code")] public string? PayeeCheckCode { get; set; }
    [JsonPropertyName("payee_account_type")] public string? PayeeAccountType { get; set; }
    [JsonPropertyName("payee_risk_score")] public double? PayeeRiskScore { get; set; }
    [JsonPropertyName("sender_balance")] public double? SenderBalance { get; set; }
    [JsonPropertyName("initiation")] public string? Initiation { get; set; }
    [JsonPropertyName("sender_phone")] public string? SenderPhone { get; set; }
    [JsonPropertyName("crypto_asset")] public string? CryptoAsset { get; set; }
    [JsonPropertyName("vasp_name")] public string? VaspName { get; set; }
    [JsonPropertyName("vasp_jurisdiction")] public string? VaspJurisdiction { get; set; }
    [JsonPropertyName("mcc")] public string? Mcc { get; set; }
    [JsonPropertyName("terminal_tenure_days")] public int? TerminalTenureDays { get; set; }
    [JsonPropertyName("video_facial_jitter")] public double? VideoFacialJitter { get; set; }
    [JsonPropertyName("video_texture_entropy")] public double? VideoTextureEntropy { get; set; }
    [JsonPropertyName("video_blink_rate_bpm")] public double? VideoBlinkRateBpm { get; set; }
    [JsonPropertyName("video_audio_sync_diff_ms")] public double? VideoAudioSyncDiffMs { get; set; }
}

public class Typology
{
    [JsonPropertyName("code")] public string Code { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("family")] public string? Family { get; set; }
    [JsonPropertyName("confidence")] public double Confidence { get; set; }
    [JsonPropertyName("signals")] public List<string>? Signals { get; set; }
}

public class RiskAssessment
{
    [JsonPropertyName("transaction_id")] public string TransactionId { get; set; } = "";
    [JsonPropertyName("risk_score")] public double RiskScore { get; set; }
    [JsonPropertyName("risk_level")] public string RiskLevel { get; set; } = "";
    [JsonPropertyName("recommended_action")] public string RecommendedAction { get; set; } = "";
    [JsonPropertyName("flags")] public string Flags { get; set; } = "";
    [JsonPropertyName("analysis")] public string Analysis { get; set; } = "";
    [JsonPropertyName("ml_score")] public double? MlScore { get; set; }
    [JsonPropertyName("reason_codes")] public List<Dictionary<string, JsonElement>>? ReasonCodes { get; set; }
    [JsonPropertyName("investigation_id")] public int? InvestigationId { get; set; }
    // The scam warning to show before releasing the payment
    [JsonPropertyName("customer_warning")] public Dictionary<string, JsonElement>? CustomerWarning { get; set; }
    // Refuse the payment when non-empty (limits, device caps, opt-outs)
    [JsonPropertyName("policy_blocks")] public List<Dictionary<string, JsonElement>>? PolicyBlocks { get; set; }
    // Present when the payment must not settle until reviewed: hold_id, expires_at, expiry policy
    [JsonPropertyName("hold")] public Dictionary<string, JsonElement>? Hold { get; set; }
    [JsonPropertyName("typologies")] public List<Typology>? Typologies { get; set; }
}

public class SentinelClient
{
    private readonly string _apiKey;
    private readonly string _baseUrl;
    private readonly HttpClient _httpClient;
    // Unset fields are omitted so the API applies its defaults (e.g. the reporting currency).
    private static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public SentinelClient(string apiKey, string baseUrl = "http://localhost:8000")
    {
        _apiKey = apiKey;
        _baseUrl = baseUrl.TrimEnd('/');
        // HttpClient waits 100 s by default; a payment flow must not hang that long on a fraud check.
        _httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        _httpClient.DefaultRequestHeaders.Add("X-Sentinel-Key", _apiKey);
    }

    public async Task<RiskAssessment?> ScoreTransactionAsync(Transaction txn)
    {
        var response = await _httpClient.PostAsJsonAsync($"{_baseUrl}/v1/score", txn, Json);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<RiskAssessment>();
    }

    public async Task<Dictionary<string, object>?> OnboardIdentityAsync(object regData)
    {
        var response = await _httpClient.PostAsJsonAsync($"{_baseUrl}/v1/identity/onboard", regData, Json);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<Dictionary<string, object>>();
    }
}
