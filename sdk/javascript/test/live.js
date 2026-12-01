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
    const tag = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const account = `SDK-JS-ACC-${tag}`;
    await client.sessionCheck(account, 'login_success', { device_id: 'PHONE-1', ip_address: '102.89.10.20' });
    const auth = await client.authorize(account, 'change_phone', { device_id: 'NEW-PHONE' });
    assert.equal(auth.decision, 'STEP_UP');
    assert.ok(auth.reasons.includes('NEW_DEVICE_LOGIN'));
    const staff = `SDK-JS-STAFF-${tag}`;
    const sent = await client.reportStaffActivity([{ staff_id: staff, event_type: 'export', record_count: 9000, occurred_at: new Date().toISOString() }]);
    assert.equal(sent.accepted, 1);
    assert.ok((await client.insiderScore(staff)).alerts.includes('BULK_EXPORT'));
    assert.ok((await client.insiderLeads()).leads.some((l) => l.staff_id === staff));
    const kase = await client.openInsiderCase(staff);
    assert.equal((await client.openInsiderCase(staff)).case_id, kase.case_id);
    const wire = await client.scoreCrossBorder({ receiver_country: 'KP', amount: 10000, currency: 'USD' });
    assert.ok(wire.flags.includes('CALL_FOR_ACTION_JURISDICTION'));
    console.log('JavaScript SDK OK', r.recommended_action, r.typologies[0].code, auth.decision);
})().catch((err) => { console.error(err); process.exit(1); });
