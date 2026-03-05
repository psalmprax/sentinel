const SentinelClient = require('../sdk/javascript/index');

async function runDemo() {
    const client = new SentinelClient('sentinel-dev-key', 'http://localhost:8010');

    const txn = {
        transaction_id: 'TXN_JS_SDK_101',
        sender_id: 'NODE_JS_USER',
        receiver_id: 'ACC_MERCHANT_X',
        amount: 500.25,
        timestamp: new Date().toISOString(),
        channel: 'WEB',
        ip_address: '127.0.0.1'
    };

    console.log('--- Scoring Transaction via Node.js SDK ---');
    try {
        const assessment = await client.scoreTransaction(txn);
        console.log('Risk Score:', assessment.risk_score);
        console.log('Level:', assessment.risk_level);
        console.log('Action:', assessment.recommended_action);
    } catch (error) {
        console.error('Error:', error.message);
    }
}

runDemo();
