const axios = require('axios');

class SentinelClient {
    /**
     * @param {string} apiKey - Your Sentinel API Key
     * @param {string} baseUrl - Sentinel API Base URL
     */
    constructor(apiKey, baseUrl = 'http://localhost:8000') {
        this.apiKey = apiKey;
        this.baseUrl = baseUrl.replace(/\/$/, '');
        this.client = axios.create({
            baseURL: this.baseUrl,
            headers: {
                'X-Sentinel-Key': this.apiKey,
                'Content-Type': 'application/json'
            },
            timeout: 10000
        });
    }

    /**
     * Score a transaction for fraud risk.
     * @param {Object} txn - Transaction object
     */
    async scoreTransaction(txn) {
        try {
            const response = await this.client.post('/v1/score', txn);
            return response.data;
        } catch (error) {
            this._handleError(error);
        }
    }

    /**
     * Score a new identity for synthetic risk.
     * @param {Object} regData - Registration data
     */
    async onboardIdentity(regData) {
        try {
            const response = await this.client.post('/v1/identity/onboard', regData);
            return response.data;
        } catch (error) {
            this._handleError(error);
        }
    }

    _handleError(error) {
        if (error.response) {
            throw new Error(`Sentinel API Error ${error.response.status}: ${JSON.stringify(error.response.data.detail || error.response.data)}`);
        } else {
            throw new Error(`Sentinel Connection Error: ${error.message}`);
        }
    }
}

module.exports = SentinelClient;
