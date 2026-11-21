<?php
require_once __DIR__ . '/../sdk/php/src/SentinelClient.php';
// In real use, use: require 'vendor/autoload.php';

use Sentinel\SentinelClient;

$apiKey = getenv('SENTINEL_API_KEY');
if (!$apiKey) {
    throw new RuntimeException('SENTINEL_API_KEY must be set');
}
$baseUrl = getenv('SENTINEL_BASE_URL') ?: 'http://localhost:7400';
$client = new SentinelClient($apiKey, $baseUrl);

$txn = [
    "transaction_id" => "TXN_PHP_SDK_55",
    "sender_id" => "PHP_MERCHANT",
    "receiver_id" => "ACC_DEST",
    "amount" => 450.00,
    "timestamp" => date('c'),
    "channel" => "WEB",
    "currency" => "NGN"
];

echo "--- Scoring Transaction via PHP SDK ---\n";
try {
    $assessment = $client->scoreTransaction($txn);
    print_r($assessment);
} catch (Exception $e) {
    echo "Error: " . $e->getMessage() . "\n";
}
