import { api } from '../../shared/api.js';
import { ACTION_LABEL, busy, clear, field, h, riskBadge, toast } from '../ui.js';
import { transactionPanel } from './transactions.js';

const newId = () => `TXN_${Date.now().toString(36).toUpperCase()}${Math.random().toString(36).slice(2, 6).toUpperCase()}`;

const PRESETS = {
  'Everyday payment': { amount: 18500, channel: 'MOBILE', receiver_id: 'ACC_GROCER_22', location: 'Ibadan', description: 'Groceries' },
  'Known mule account': { amount: 750000, channel: 'WEB', receiver_id: 'ACC999', location: 'Lagos', description: 'Urgent transfer, send immediately' },
  'Offshore VPN, large value': { amount: 2400000, channel: 'WEB', receiver_id: 'ACC_NEW_771', location: 'PROXIED_VPN_01', description: 'Investment opportunity' },
  'USSD session': { amount: 95000, channel: 'USSD', receiver_id: 'ACC_POS_19', location: 'Kano', description: '*737*2*95000#' },
};

export async function render(view, ctx) {
  ctx.setHeader('Score a transaction', 'Send a transaction through the live engine and see how it is judged');

  const inputs = {
    transaction_id: h('input', { class: 'input', name: 'transaction_id', required: true, maxlength: 128 }),
    sender_id: h('input', { class: 'input', name: 'sender_id', required: true, value: 'ACC_CUST_1042', maxlength: 128 }),
    receiver_id: h('input', { class: 'input', name: 'receiver_id', required: true, maxlength: 128 }),
    amount: h('input', { class: 'input', name: 'amount', type: 'number', min: 0, step: '0.01', required: true }),
    currency: h('select', { class: 'select', name: 'currency' }, ['NGN', 'USD', 'GBP', 'EUR'].map((c) => h('option', { value: c }, c))),
    channel: h('select', { class: 'select', name: 'channel' }, ['MOBILE', 'WEB', 'POS', 'ATM', 'USSD', 'SWIFT'].map((c) => h('option', { value: c }, c))),
    location: h('input', { class: 'input', name: 'location', placeholder: 'City or network origin' }),
    description: h('input', { class: 'input', name: 'description', placeholder: 'Narration on the transfer' }),
  };

  const apply = (preset) => {
    inputs.transaction_id.value = newId();
    for (const [k, v] of Object.entries(preset)) if (inputs[k]) inputs[k].value = v;
  };
  apply(PRESETS['Everyday payment']);

  const submit = h('button', { class: 'btn primary', type: 'submit' }, 'Score transaction');
  const form = h('form', { class: 'pane', novalidate: true },
    h('div', { class: 'pane-head' }, h('h2', {}, 'Transaction')),
    h('div', { class: 'pane-body' },
      h('div', { class: 'presets', role: 'group', 'aria-label': 'Example scenarios' },
        Object.keys(PRESETS).map((name) => h('button', { class: 'btn sm', type: 'button', onclick: () => apply(PRESETS[name]) }, name))),
      h('div', { class: 'form-grid' },
        field('Transaction ID', inputs.transaction_id, 'Each ID can only be scored once.'),
        field('Channel', inputs.channel),
        field('Sender account', inputs.sender_id),
        field('Receiver account', inputs.receiver_id),
        field('Amount', inputs.amount),
        field('Currency', inputs.currency),
        field('Location', inputs.location),
        field('Narration', inputs.description)),
      h('div', { style: { marginTop: '18px', display: 'flex', gap: '8px' } }, submit)));

  const result = h('section', { class: 'pane', 'aria-live': 'polite' },
    h('div', { class: 'result-empty' }, 'The engine’s decision will appear here.'));

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    let invalid = false;
    for (const el of Object.values(inputs)) {
      const bad = !el.checkValidity();
      el.setAttribute('aria-invalid', String(bad));
      invalid ||= bad;
    }
    if (invalid) {
      toast('Fill in the highlighted fields', { error: true });
      return;
    }
    busy(submit, async () => {
      const body = Object.fromEntries(Object.entries(inputs).map(([k, el]) => [k, el.value.trim()]));
      body.amount = Number(body.amount);
      body.timestamp = new Date().toISOString();
      for (const k of ['location', 'description']) if (!body[k]) delete body[k];
      try {
        const assessment = await api('/v1/score', { method: 'POST', body });
        const flags = (assessment.flags || '').split(',').filter(Boolean);
        clear(result,
          h('div', { class: 'detail-head' },
            h('div', {}, h('p', { class: 'meta' }, 'Engine decision'),
              h('p', { class: 'verdict' }, ACTION_LABEL[assessment.recommended_action] || assessment.recommended_action)),
            riskBadge(assessment.risk_level)),
          transactionPanel({ ...body, ...assessment, flags }));
        inputs.transaction_id.value = newId();
      } catch (err) {
        toast(err.message, { error: true });
      }
    });
  });

  clear(view, h('div', { class: 'score-layout' }, form, result));
}
