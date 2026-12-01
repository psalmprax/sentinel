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

    // ── Logins and sensitive actions ──────────────────────────────────────────────

    /**
     * Risk-based authentication before a login or a sensitive action (add_beneficiary, change_phone,
     * change_email, reset_credentials, enrol_device, high_value_payment): decision ALLOW, STEP_UP or DENY,
     * the step-up methods still safe, and the reasons.
     * @param {string} accountId
     * @param {string} [action='login']
     * @param {Object} [fields] - device_id, ip_address, session_id, phone (E.164)
     */
    async authorize(accountId, action = 'login', fields = {}) {
        return this._request('post', '/v1/authorize', { account_id: accountId, action, ...fields });
    }

    /**
     * Account-takeover risk of a session; also where login outcomes are reported
     * (event: login_success, login_failure, step_up_passed, ...).
     */
    async sessionCheck(accountId, event = 'session_check', fields = {}) {
        return this._request('post', '/v1/auth/session-check', { account_id: accountId, event, ...fields });
    }

    // ── Insider risk (admin keys) ─────────────────────────────────────────────────

    /** Staff audit events (staff_id, event_type, account_id, record_count, occurred_at), up to 5,000 per call. */
    async reportStaffActivity(events) {
        return this._request('post', '/v1/staff-activity', { events });
    }

    /** One staff member's findings, each with its evidence. */
    async insiderScore(staffId, days = 30) {
        return this._request('get', `/v1/insider-score/${encodeURIComponent(staffId)}`, undefined, { days });
    }

    /** Staff with findings, highest score first. */
    async insiderLeads(days = 30) {
        return this._request('get', '/v1/insider-leads', undefined, { days });
    }

    /** Open an investigation case from a staff member's findings (or get the one already open). */
    async openInsiderCase(staffId, days = 30) {
        return this._request('post', `/v1/insider-score/${encodeURIComponent(staffId)}/case`, undefined, { days });
    }

    // ── Cross-border ──────────────────────────────────────────────────────────────

    /** Score an international wire: FATF jurisdictions, corridor and correspondent risk. */
    async scoreCrossBorder(payment) {
        return this._request('post', '/v1/cross-border/score', payment);
    }

    _sleep(ms) {
        return new Promise((resolve) => setTimeout(resolve, ms));
    }

    _backoff(attempt) {
        const ceiling = Math.min(250 * Math.pow(2, attempt), 8000);
        return Math.random() * ceiling;
    }

    async _request(method, path, data, params) {
        let lastError = null;
        for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
            try {
                const response = await this.client.request({ method, url: path, data, params });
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
