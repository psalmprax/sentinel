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
  print('Dart SDK OK ${r['recommended_action']} ${typologies.first['code']}');
}
