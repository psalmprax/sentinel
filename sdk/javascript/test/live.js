// End to end against a running API: node test/live.js (needs SENTINEL_URL and SENTINEL_API_KEY)
const assert = require('node:assert/strict');
const { SentinelClient } = require('../index.js');

(async () => {
    const client = new SentinelClient(process.env.SENTINEL_API_KEY, process.env.SENTINEL_URL);
    const r = await client.scoreTransaction({
        transaction_id: `SDK-JS-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        sender_id: 'SDK-JS-SENDER', receiver_id: 'SDK-PAYEE', amount: 500000, channel: 'MOBILE',
        timestamp: new Date().toISOString(), description: 'guaranteed return crypto investment',
        receiver_name: 'Global Profit Ltd', payee_name_verdict: 'NO_MATCH', receiver_bank_code: 'GTBINGLA',
        initiation: 'push',
    });
    assert.ok(r.risk_score > 0 && r.recommended_action);
    assert.ok(r.reason_codes.some((c) => c.code === 'PAYEE_NAME_MISMATCH'));
    assert.ok(r.typologies.length > 0 && r.typologies[0].code && r.typologies[0].name);
    console.log('JavaScript SDK OK', r.recommended_action, r.typologies[0].code);
})().catch((err) => { console.error(err); process.exit(1); });
