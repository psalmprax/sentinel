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
echo "PHP SDK OK {$r['recommended_action']} {$r['typologies'][0]['code']}\n";
