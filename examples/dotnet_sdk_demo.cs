using Sentinel.Sdk;

class Program
{
    static async Task Main(string[] args)
    {
        var apiKey = Environment.GetEnvironmentVariable("SENTINEL_API_KEY");
        if (string.IsNullOrWhiteSpace(apiKey))
            throw new InvalidOperationException("SENTINEL_API_KEY must be set");
        var baseUrl = Environment.GetEnvironmentVariable("SENTINEL_BASE_URL") ?? "http://localhost:7400";
        var client = new SentinelClient(apiKey, baseUrl);

        var txn = new Transaction
        {
            TransactionId = "TXN_DOTNET_99",
            SenderId = "CSHARP_USER",
            ReceiverId = "MERCHANT_Y",
            Amount = 1200.50,
            Timestamp = DateTime.UtcNow.ToString("O"),
            Channel = "WEB",
            IpAddress = "127.0.0.1"
        };

        Console.WriteLine("--- Scoring Transaction via .NET SDK ---");
        try
        {
            var assessment = await client.ScoreTransactionAsync(txn);
            if (assessment != null)
            {
                Console.WriteLine($"Risk Score: {assessment.RiskScore}");
                Console.WriteLine($"Level: {assessment.RiskLevel}");
                Console.WriteLine($"Action: {assessment.RecommendedAction}");
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
    }
}
