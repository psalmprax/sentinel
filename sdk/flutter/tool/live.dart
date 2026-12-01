// End to end against a running API: dart run tool/live.dart (needs SENTINEL_URL and SENTINEL_API_KEY)
import 'dart:io';

import 'package:sentinel_sdk/sentinel_sdk.dart';

Future<void> main() async {
  final client = SentinelClient(
      apiKey: Platform.environment['SENTINEL_API_KEY']!, baseUrl: Platform.environment['SENTINEL_URL']!);
  final r = await client.scoreTransaction({
    'transaction_id': 'SDK-DART-${DateTime.now().microsecondsSinceEpoch}',
    'sender_id': 'SDK-DART-SENDER', 'receiver_id': 'SDK-PAYEE', 'amount': 500000.0, 'channel': 'MOBILE',
    'timestamp': DateTime.now().toUtc().toIso8601String(),
    'description': 'guaranteed return crypto investment', 'receiver_name': 'Global Profit Ltd',
    'payee_name_verdict': 'NO_MATCH', 'receiver_bank_code': 'GTBINGLA', 'initiation': 'push',
  });
  final codes = (r['reason_codes'] as List).map((c) => c['code']).toList();
  final typologies = r['typologies'] as List;
  if (!((r['risk_score'] as num) > 0) || !codes.contains('PAYEE_NAME_MISMATCH') || typologies.isEmpty) {
    stderr.writeln('Dart SDK check failed: $r');
    exit(1);
  }
  void check(bool ok, String what) {
    if (!ok) {
      stderr.writeln('Dart SDK check failed: $what');
      exit(1);
    }
  }

  final tag = DateTime.now().microsecondsSinceEpoch;
  final account = 'SDK-DART-ACC-$tag';
  await client.sessionCheck(account,
      event: 'login_success', fields: {'device_id': 'PHONE-1', 'ip_address': '102.89.10.20'});
  final auth = await client.authorize(account, action: 'change_phone', fields: {'device_id': 'NEW-PHONE'});
  check(auth['decision'] == 'STEP_UP', 'authorize');
  final staff = 'SDK-DART-STAFF-$tag';
  final sent = await client.reportStaffActivity([
    {'staff_id': staff, 'event_type': 'export', 'record_count': 9000,
     'occurred_at': DateTime.now().toUtc().toIso8601String()}
  ]);
  check(sent['accepted'] == 1, 'staff activity');
  check((((await client.insiderScore(staff))['alerts']) as List).contains('BULK_EXPORT'), 'insider score');
  check(((await client.insiderLeads())['leads'] as List).any((l) => l['staff_id'] == staff), 'insider leads');
  final kase = await client.openInsiderCase(staff);
  check((await client.openInsiderCase(staff))['case_id'] == kase['case_id'], 'insider case');
  final wire = await client.scoreCrossBorder({'receiver_country': 'KP', 'amount': 10000, 'currency': 'USD'});
  check((wire['flags'] as List).contains('CALL_FOR_ACTION_JURISDICTION'), 'cross-border');
  print('Dart SDK OK ${r['recommended_action']} ${typologies.first['code']} ${auth['decision']}');
}
