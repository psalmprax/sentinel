// End to end against a running API (needs SENTINEL_URL and SENTINEL_API_KEY); exits non-zero on failure.
using Sentinel.Sdk;

var client = new SentinelClient(Environment.GetEnvironmentVariable("SENTINEL_API_KEY")!,
                                Environment.GetEnvironmentVariable("SENTINEL_URL")!);
var r = await client.ScoreTransactionAsync(new Transaction
{
    TransactionId = $"SDK-NET-{Guid.NewGuid()}", SenderId = "SDK-NET-SENDER", ReceiverId = "SDK-PAYEE",
    Amount = 500000, Channel = "MOBILE", Timestamp = DateTime.UtcNow.ToString("o"),
    Description = "guaranteed return crypto investment", ReceiverName = "Global Profit Ltd",
    PayeeNameVerdict = "NO_MATCH", ReceiverBankCode = "GTBINGLA", Initiation = "push",
});
bool ok = r is not null && r.RiskScore > 0 && !string.IsNullOrEmpty(r.RecommendedAction)
          && r.ReasonCodes!.Any(c => c["code"].GetString() == "PAYEE_NAME_MISMATCH")
          && r.Typologies is { Count: > 0 } && !string.IsNullOrEmpty(r.Typologies[0].Code);
Console.WriteLine(ok ? $".NET SDK OK {r!.RecommendedAction} {r.Typologies![0].Code}" : ".NET SDK check failed");
return ok ? 0 : 1;
