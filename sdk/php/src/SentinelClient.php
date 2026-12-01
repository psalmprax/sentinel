<?php

namespace Sentinel;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;

class SentinelClient
{
    private string $apiKey;
    private string $baseUrl;
    private Client $httpClient;

    public function __construct(string $apiKey, string $baseUrl = "http://localhost:8000")
    {
        $this->apiKey = $apiKey;
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->httpClient = new Client([
            'base_uri' => $this->baseUrl,
            'headers' => [
                'X-Sentinel-Key' => $this->apiKey,
                'Content-Type' => 'application/json'
            ],
            'timeout' => 10.0
        ]);
    }

    /**
     * @throws GuzzleException
     */
    public function scoreTransaction(array $txn): array
    {
        $response = $this->httpClient->post('/v1/score', [
            'json' => $txn
        ]);
        return json_decode($response->getBody()->getContents(), true);
    }

    /**
     * Risk-based authentication before a login or a sensitive action (login, add_beneficiary, change_phone,
     * change_email, reset_credentials, enrol_device, high_value_payment): 'decision' is ALLOW, STEP_UP or DENY,
     * with the 'step_up_methods' still safe and the 'reasons'.
     *
     * @param array $fields optional device_id, ip_address, session_id, phone (E.164)
     * @throws GuzzleException
     */
    public function authorize(string $accountId, string $action = 'login', array $fields = []): array
    {
        return $this->call('POST', '/v1/authorize', ['json' => ['account_id' => $accountId, 'action' => $action] + $fields]);
    }

    /**
     * Account-takeover risk of a session; also where login outcomes are reported
     * (event: login_success, login_failure, step_up_passed...).
     *
     * @throws GuzzleException
     */
    public function sessionCheck(string $accountId, string $event = 'session_check', array $fields = []): array
    {
        return $this->call('POST', '/v1/auth/session-check', ['json' => ['account_id' => $accountId, 'event' => $event] + $fields]);
    }

    /**
     * Staff audit events (staff_id, event_type, occurred_at, account_id, record_count), up to 5,000 per call.
     *
     * @throws GuzzleException
     */
    public function reportStaffActivity(array $events): array
    {
        return $this->call('POST', '/v1/staff-activity', ['json' => ['events' => $events]]);
    }

    /**
     * One staff member's insider-risk findings over the last $days days (admin keys).
     *
     * @throws GuzzleException
     */
    public function insiderScore(string $staffId, int $days = 30): array
    {
        return $this->call('GET', '/v1/insider-score/' . rawurlencode($staffId), ['query' => ['days' => $days]]);
    }

    /**
     * Staff with findings, highest score first (admin keys).
     *
     * @throws GuzzleException
     */
    public function insiderLeads(int $days = 30): array
    {
        return $this->call('GET', '/v1/insider-leads', ['query' => ['days' => $days]]);
    }

    /**
     * Open an investigation case from a staff member's findings, or get the one already open (admin keys).
     *
     * @throws GuzzleException
     */
    public function openInsiderCase(string $staffId, int $days = 30): array
    {
        return $this->call('POST', '/v1/insider-score/' . rawurlencode($staffId) . '/case', ['query' => ['days' => $days]]);
    }

    /**
     * Score an international wire (receiver_country, amount, currency...).
     *
     * @throws GuzzleException
     */
    public function scoreCrossBorder(array $payment): array
    {
        return $this->call('POST', '/v1/cross-border/score', ['json' => $payment]);
    }

    /**
     * @throws GuzzleException
     */
    private function call(string $method, string $path, array $options): array
    {
        $response = $this->httpClient->request($method, $path, $options);
        return json_decode($response->getBody()->getContents(), true);
    }

    /**
     * @throws GuzzleException
     */
    public function onboardIdentity(array $regData): array
    {
        $response = $this->httpClient->post('/v1/identity/onboard', [
            'json' => $regData
        ]);
        return json_decode($response->getBody()->getContents(), true);
    }
}
