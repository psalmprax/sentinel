<?php
// End to end against a running API: php tests/live.php (needs SENTINEL_URL and SENTINEL_API_KEY)
require __DIR__ . '/../vendor/autoload.php';

$client = new Sentinel\SentinelClient(getenv('SENTINEL_API_KEY'), getenv('SENTINEL_URL'));
$r = $client->scoreTransaction([
    'transaction_id' => 'SDK-PHP-' . bin2hex(random_bytes(6)), 'sender_id' => 'SDK-PHP-SENDER',
    'receiver_id' => 'SDK-PAYEE', 'amount' => 500000.0, 'channel' => 'MOBILE', 'timestamp' => gmdate('c'),
    'description' => 'guaranteed return crypto investment', 'receiver_name' => 'Global Profit Ltd',
    'payee_name_verdict' => 'NO_MATCH', 'receiver_bank_code' => 'GTBINGLA', 'initiation' => 'push',
]);
$codes = array_column($r['reason_codes'], 'code');
if (!($r['risk_score'] > 0) || !in_array('PAYEE_NAME_MISMATCH', $codes, true) || empty($r['typologies'][0]['code'])) {
    fwrite(STDERR, "PHP SDK check failed\n" . json_encode($r) . "\n");
    exit(1);
}
function check(bool $ok, string $what): void
{
    if (!$ok) {
        fwrite(STDERR, "PHP SDK check failed: $what\n");
        exit(1);
    }
}

$tag = bin2hex(random_bytes(4));
$account = "SDK-PHP-ACC-$tag";
$client->sessionCheck($account, 'login_success', ['device_id' => 'PHONE-1', 'ip_address' => '102.89.10.20']);
$auth = $client->authorize($account, 'change_phone', ['device_id' => 'NEW-PHONE']);
check($auth['decision'] === 'STEP_UP', 'authorize');
$staff = "SDK-PHP-STAFF-$tag";
$sent = $client->reportStaffActivity([['staff_id' => $staff, 'event_type' => 'export', 'record_count' => 9000, 'occurred_at' => gmdate('c')]]);
check($sent['accepted'] === 1, 'staff activity');
check(in_array('BULK_EXPORT', $client->insiderScore($staff)['alerts'], true), 'insider score');
check(in_array($staff, array_column($client->insiderLeads()['leads'], 'staff_id'), true), 'insider leads');
$case = $client->openInsiderCase($staff);
check($client->openInsiderCase($staff)['case_id'] === $case['case_id'], 'insider case');
$wire = $client->scoreCrossBorder(['receiver_country' => 'KP', 'amount' => 10000, 'currency' => 'USD']);
check(in_array('CALL_FOR_ACTION_JURISDICTION', $wire['flags'], true), 'cross-border');
echo "PHP SDK OK {$r['recommended_action']} {$r['typologies'][0]['code']} {$auth['decision']}\n";
