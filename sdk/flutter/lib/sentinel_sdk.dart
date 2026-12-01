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

  /// Risk-based authentication before a login or a sensitive action (login, add_beneficiary, change_phone,
  /// change_email, reset_credentials, enrol_device, high_value_payment): `decision` is ALLOW, STEP_UP or DENY,
  /// with the `step_up_methods` still safe and the `reasons`. [fields]: device_id, ip_address, session_id,
  /// phone (E.164).
  Future<Map<String, dynamic>> authorize(String accountId,
          {String action = 'login', Map<String, dynamic> fields = const {}}) =>
      _call('POST', '/v1/authorize', body: {...fields, 'account_id': accountId, 'action': action});

  /// Account-takeover risk of a session; also where login outcomes are reported
  /// (event: login_success, login_failure, step_up_passed...).
  Future<Map<String, dynamic>> sessionCheck(String accountId,
          {String event = 'session_check', Map<String, dynamic> fields = const {}}) =>
      _call('POST', '/v1/auth/session-check', body: {...fields, 'account_id': accountId, 'event': event});

  /// Score an international wire (receiver_country, amount, currency...).
  Future<Map<String, dynamic>> scoreCrossBorder(Map<String, dynamic> payment) =>
      _call('POST', '/v1/cross-border/score', body: payment);

  // Insider risk needs an admin key: use these from back-office code, never from an app on a phone.

  /// Staff audit events (staff_id, event_type, occurred_at, account_id, record_count), up to 5,000 per call.
  Future<Map<String, dynamic>> reportStaffActivity(List<Map<String, dynamic>> events) =>
      _call('POST', '/v1/staff-activity', body: {'events': events});

  /// One staff member's findings over the last [days] days, with evidence.
  Future<Map<String, dynamic>> insiderScore(String staffId, {int days = 30}) =>
      _call('GET', '/v1/insider-score/${Uri.encodeComponent(staffId)}', query: {'days': '$days'});

  /// Staff with findings, highest score first.
  Future<Map<String, dynamic>> insiderLeads({int days = 30}) =>
      _call('GET', '/v1/insider-leads', query: {'days': '$days'});

  /// Open an investigation case from a staff member's findings, or get the one already open.
  Future<Map<String, dynamic>> openInsiderCase(String staffId, {int days = 30}) =>
      _call('POST', '/v1/insider-score/${Uri.encodeComponent(staffId)}/case', query: {'days': '$days'}, body: {});

  Future<Map<String, dynamic>> _call(String method, String path,
      {Map<String, String>? query, Map<String, dynamic>? body}) async {
    final uri = Uri.parse('$baseUrl$path').replace(queryParameters: query);
    final headers = {'X-Sentinel-Key': apiKey, 'Content-Type': 'application/json'};
    final response = await (method == 'GET'
            ? http.get(uri, headers: headers)
            : http.post(uri, headers: headers, body: jsonEncode(body ?? {})))
        .timeout(timeout);
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    throw Exception('Sentinel API Error: ${response.statusCode} ${response.body}');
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
