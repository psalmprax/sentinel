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
var tag = Guid.NewGuid().ToString("N")[..8];
var account = $"SDK-NET-ACC-{tag}";
await client.SessionCheckAsync(account, "login_success",
    new Dictionary<string, object> { ["device_id"] = "PHONE-1", ["ip_address"] = "102.89.10.20" });
var auth = await client.AuthorizeAsync(account, "change_phone", new Dictionary<string, object> { ["device_id"] = "NEW-PHONE" });
ok &= auth["decision"].GetString() == "STEP_UP";
var staff = $"SDK-NET-STAFF-{tag}";
var sent = await client.ReportStaffActivityAsync(new[] { new Dictionary<string, object> {
    ["staff_id"] = staff, ["event_type"] = "export", ["record_count"] = 9000, ["occurred_at"] = DateTime.UtcNow.ToString("o") } });
ok &= sent["accepted"].GetInt32() == 1;
ok &= (await client.InsiderScoreAsync(staff))["alerts"].EnumerateArray().Any(a => a.GetString() == "BULK_EXPORT");
ok &= (await client.InsiderLeadsAsync())["leads"].EnumerateArray().Any(l => l.GetProperty("staff_id").GetString() == staff);
var caseId = (await client.OpenInsiderCaseAsync(staff))["case_id"].GetString();
ok &= caseId is not null && (await client.OpenInsiderCaseAsync(staff))["case_id"].GetString() == caseId;
var wire = await client.ScoreCrossBorderAsync(new Dictionary<string, object> { ["receiver_country"] = "KP", ["amount"] = 10000, ["currency"] = "USD" });
ok &= wire["flags"].EnumerateArray().Any(f => f.GetString() == "CALL_FOR_ACTION_JURISDICTION");
Console.WriteLine(ok ? $".NET SDK OK {r!.RecommendedAction} {r.Typologies![0].Code} {auth["decision"]}" : ".NET SDK check failed");
return ok ? 0 : 1;
