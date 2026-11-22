import 'sentinel_sdk.dart';

void main() async {
  const apiKey = String.fromEnvironment("SENTINEL_API_KEY");
  const baseUrl = String.fromEnvironment(
    "SENTINEL_BASE_URL",
    defaultValue: "http://localhost:7400",
  );
  if (apiKey.isEmpty) {
    throw StateError("SENTINEL_API_KEY must be supplied with --dart-define");
  }
  final client = SentinelClient(
    apiKey: apiKey,
    baseUrl: baseUrl,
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
