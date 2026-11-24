import 'dart:convert';
import 'package:http/http.dart' as http;

/// SentinelNG client. Requests are plain maps with the API's field names (see the API reference); send only
/// the fields you have: unset ones take the API's defaults (for example the bank's reporting currency).
/// Responses include `risk_score`, `recommended_action`, `reason_codes`, `typologies` (most likely first),
/// `customer_warning`, `policy_blocks` and `hold`.
class SentinelClient {
  final String apiKey;
  final String baseUrl;

  /// Each call gives up after [timeout] (a payment flow must not hang on a fraud check).
  final Duration timeout;

  SentinelClient({required this.apiKey, this.baseUrl = "http://localhost:8000",
      this.timeout = const Duration(seconds: 10)});

  Future<Map<String, dynamic>> scoreTransaction(Map<String, dynamic> txn) async {
    final response = await http.post(
      Uri.parse("$baseUrl/v1/score"),
      headers: {
        "X-Sentinel-Key": apiKey,
        "Content-Type": "application/json",
      },
      body: jsonEncode(txn),
    ).timeout(timeout);

    if (response.statusCode == 200) {
      return jsonDecode(response.body);
    } else {
      throw Exception("Sentinel API Error: ${response.statusCode}");
    }
  }

  Future<Map<String, dynamic>> onboardIdentity(Map<String, dynamic> regData) async {
    final response = await http.post(
      Uri.parse("$baseUrl/v1/identity/onboard"),
      headers: {
        "X-Sentinel-Key": apiKey,
        "Content-Type": "application/json",
      },
      body: jsonEncode(regData),
    ).timeout(timeout);

    if (response.statusCode == 200) {
      return jsonDecode(response.body);
    } else {
      throw Exception("Sentinel API Error: ${response.statusCode}");
    }
  }

  // Mobile-specific Liveness Challenge
  Future<Map<String, dynamic>> getLivenessChallenge(String accountId) async {
    final response = await http.post(
      Uri.parse("$baseUrl/v1/identity/liveness/challenge")
          .replace(queryParameters: {"account_id": accountId}),   // encoded: an ID can't inject parameters
      headers: {
        "X-Sentinel-Key": apiKey,
      },
    ).timeout(timeout);

    if (response.statusCode == 200) {
      return jsonDecode(response.body);
    } else {
      throw Exception("Liveness Error: ${response.statusCode}");
    }
  }
}
