import 'sentinel_sdk.dart';

void main() async {
  final client = SentinelClient(
    apiKey: "sentinel-dev-key",
    baseUrl: "http://localhost:8010",
  );

  print("--- Scoring Transaction via Flutter SDK ---");
  final txn = {
    "transaction_id": "TXN_FLUTTER_001",
    "sender_id": "FLUTTER_USER",
    "receiver_id": "ACC_B",
    "amount": 100.0,
    "timestamp": DateTime.now().toIso8601String(),
    "channel": "MOBILE",
  };

  try {
    final assessment = await client.scoreTransaction(txn);
    print("Risk Level: ${assessment['risk_level']}");
  } catch (e) {
    print("Error: $e");
  }
}
