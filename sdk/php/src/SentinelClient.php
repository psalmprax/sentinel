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
