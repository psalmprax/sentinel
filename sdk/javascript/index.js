'use strict';

const axios = require('axios');

const RETRYABLE_STATUS_CODES = new Set([429, 500, 502, 503, 504]);

class SentinelError extends Error {
    constructor(message) {
        super(message);
        this.name = 'SentinelError';
    }
}

class SentinelAuthError extends SentinelError {
    constructor(message) {
        super(message);
        this.name = 'SentinelAuthError';
    }
}

class SentinelConnectionError extends SentinelError {
    constructor(message) {
        super(message);
        this.name = 'SentinelConnectionError';
    }
}

class SentinelAPIError extends SentinelError {
    /**
     * @param {number} statusCode
     * @param {string|Object} detail
     */
    constructor(statusCode, detail) {
        super(`Sentinel API Error ${statusCode}: ${JSON.stringify(detail)}`);
        this.name = 'SentinelAPIError';
        this.statusCode = statusCode;
        this.detail = detail;
    }
}

class SentinelClient {
    /**
     * @param {string} apiKey - Your Sentinel API Key
     * @param {string} baseUrl - Sentinel API Base URL
     * @param {Object} [options]
     * @param {number} [options.timeoutMs=10000]
     * @param {number} [options.maxRetries=3] - retries for connection errors,
     *        429 and transient 5xx responses (exponential backoff with jitter)
     */
    constructor(apiKey, baseUrl = 'http://localhost:8000', options = {}) {
        this.apiKey = apiKey;
        this.baseUrl = baseUrl.replace(/\/$/, '');
        this.timeoutMs = options.timeoutMs || 10000;
        this.maxRetries = Math.max(0, options.maxRetries !== undefined ? options.maxRetries : 3);
        this.client = axios.create({
            baseURL: this.baseUrl,
            headers: {
                'X-Sentinel-Key': this.apiKey,
                'Content-Type': 'application/json'
            },
            timeout: this.timeoutMs
        });
    }

    /**
     * Score a transaction for fraud risk.
     * @param {Object} txn - Transaction object
     */
    async scoreTransaction(txn) {
        return this._request('post', '/v1/score', txn);
    }

    /**
     * Score a new identity for synthetic risk.
     * @param {Object} regData - Registration data
     */
    async onboardIdentity(regData) {
        return this._request('post', '/v1/identity/onboard', regData);
    }

    _sleep(ms) {
        return new Promise((resolve) => setTimeout(resolve, ms));
    }

    _backoff(attempt) {
        const ceiling = Math.min(250 * Math.pow(2, attempt), 8000);
        return Math.random() * ceiling;
    }

    async _request(method, path, data) {
        let lastError = null;
        for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
            try {
                const response = await this.client.request({ method, url: path, data });
                return response.data;
            } catch (error) {
                lastError = error;
                if (error.response && !RETRYABLE_STATUS_CODES.has(error.response.status)) {
                    throw this._toTypedError(error);
                }
                if (!error.response && !(error.request)) {
                    throw this._toTypedError(error);
                }
            }
            if (attempt < this.maxRetries) {
                await this._sleep(this._backoff(attempt));
            }
        }
        if (lastError && lastError.response) {
            throw this._toTypedError(lastError);
        }
        throw new SentinelConnectionError(
            `Failed to reach ${this.baseUrl} after ${this.maxRetries + 1} attempts: ` +
            (lastError ? lastError.message : 'unknown error')
        );
    }

    _toTypedError(error) {
        if (error.response) {
            const status = error.response.status;
            const detail = (error.response.data && error.response.data.detail) || error.response.data || 'Unknown error';
            if (status === 401 || status === 403) {
                return new SentinelAuthError(`Sentinel API auth failed (${status}): ${JSON.stringify(detail)}`);
            }
            return new SentinelAPIError(status, detail);
        }
        return new SentinelConnectionError(`Sentinel Connection Error: ${error.message}`);
    }
}

module.exports = SentinelClient;
module.exports.SentinelError = SentinelError;
module.exports.SentinelAuthError = SentinelAuthError;
module.exports.SentinelAPIError = SentinelAPIError;
module.exports.SentinelConnectionError = SentinelConnectionError;
module.exports.SentinelClient = SentinelClient;   // import { SentinelClient } from '@sentinel/sdk'
module.exports.default = SentinelClient;
module.exports.SentinelConnectionError = SentinelConnectionError;
