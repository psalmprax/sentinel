using Sentinel.Sdk;

class Program
{
    static async Task Main(string[] args)
    {
        var client = new SentinelClient("sentinel-dev-key", "http://localhost:8010");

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
