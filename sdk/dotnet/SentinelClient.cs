using System.Net.Http.Json;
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
    [JsonPropertyName("currency")] public string Currency { get; set; } = "NGN";
    [JsonPropertyName("ip_address")] public string? IpAddress { get; set; }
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

public class RiskAssessment
{
    [JsonPropertyName("risk_score")] public double RiskScore { get; set; }
    [JsonPropertyName("risk_level")] public string RiskLevel { get; set; } = "";
    [JsonPropertyName("recommended_action")] public string RecommendedAction { get; set; } = "";
    [JsonPropertyName("analysis")] public string Analysis { get; set; } = "";
}

public class SentinelClient
{
    private readonly string _apiKey;
    private readonly string _baseUrl;
    private readonly HttpClient _httpClient;

    public SentinelClient(string apiKey, string baseUrl = "http://localhost:8000")
    {
        _apiKey = apiKey;
        _baseUrl = baseUrl.TrimEnd('/');
        _httpClient = new HttpClient();
        _httpClient.DefaultRequestHeaders.Add("X-Sentinel-Key", _apiKey);
    }

    public async Task<RiskAssessment?> ScoreTransactionAsync(Transaction txn)
    {
        var response = await _httpClient.PostAsJsonAsync($"{_baseUrl}/v1/score", txn);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<RiskAssessment>();
    }

    public async Task<Dictionary<string, object>?> OnboardIdentityAsync(object regData)
    {
        var response = await _httpClient.PostAsJsonAsync($"{_baseUrl}/v1/identity/onboard", regData);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<Dictionary<string, object>>();
    }
}
