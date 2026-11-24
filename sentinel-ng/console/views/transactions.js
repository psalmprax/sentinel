import { api } from '../../shared/api.js';
import { state } from '../state.js';
import {
  ACTION_LABEL, busy, clear, confirmDialog, debounce, emptyState, entityLink, errorState, fmt, h, humanize, icon, money,
  openDrawer, reasonList, relativeTime, riskBadge, riskRail, skeletonRows, toast,
} from '../ui.js';

const PAGE = 25;
const LEVELS = [['', 'All levels'], ['CRITICAL', 'Critical'], ['HIGH', 'High'], ['MEDIUM', 'Medium'], ['LOW', 'Low']];

/** Shared detail panel, also used by the score tester. */
export function transactionPanel(t) {
  const freezeBtn = h('button', { class: 'btn danger sm', type: 'button' }, icon('lock'), `Freeze ${t.sender_id}`);
  freezeBtn.addEventListener('click', async () => {
    const ok = await confirmDialog({
      title: `Freeze account ${t.sender_id}?`,
      description: 'Every new transaction from this account will be blocked at the edge and in the core until it is unfrozen.',
      confirmLabel: 'Freeze account',
      danger: true,
    });
    if (!ok) return;
    await busy(freezeBtn, async () => {
      try {
        await api(`/v1/account/${encodeURIComponent(t.sender_id)}/freeze`, {
          method: 'POST', query: { reason: `Frozen from console after reviewing ${t.transaction_id}` },
        });
        toast(`${t.sender_id} frozen`);
      } catch (err) {
        toast(err.message, { error: true });
      }
    });
  });

  const investigateBtn = h('button', { class: 'btn sm', type: 'button' }, 'Open AI investigation');
  investigateBtn.addEventListener('click', () => busy(investigateBtn, async () => {
    try {
      const report = await api(`/v1/investigate/${encodeURIComponent(t.transaction_id)}`);
      toast('Investigation added to the queue');
      if (report.id) window.location.hash = `#/investigations?status=pending&id=${report.id}`;
    } catch (err) {
      toast(err.message, { error: true });
    }
  }));

  const blockBtn = h('button', { class: 'btn sm', type: 'button' }, `Block ${t.receiver_id}`);
  blockBtn.addEventListener('click', async () => {
    const ok = await confirmDialog({
      title: `Add ${t.receiver_id} to the block list?`,
      description: 'Every new payment to or from this account will be stopped at the edge and in the core. You can remove it under Lists.',
      confirmLabel: 'Block account',
      danger: true,
    });
    if (!ok) return;
    await busy(blockBtn, async () => {
      try {
        await api('/v1/admin/lists/', {
          method: 'POST',
          body: { list_type: 'block', entity_type: 'account', value: t.receiver_id, reason: `Blocked after reviewing ${t.transaction_id}` },
        });
        toast(`${t.receiver_id} blocked`);
      } catch (err) {
        toast(err.message, { error: true });
      }
    });
  });

  const POLICY_TEXT = {
    NEW_DEVICE_LIMIT: 'Held: more than NGN 20,000 from a device activated in the last 24 hours (CBN instant-payment rule).',
    NEW_ACCOUNT_LIMIT: 'Held: a new account moving more than its first-24-hour limit (CBN instant-payment rule).',
    INSTANT_TRANSFERS_DISABLED: 'Held: the customer has switched instant transfers off.',
    INSTANT_LIMIT_EXCEEDED: 'Held: above the customer\'s 24-hour instant transfer limit.',
  };
  const WARNING_TEXT = {
    REMOTE_ACCESS: 'Remote-control warning', SAFE_ACCOUNT_CALL: '"Is someone telling you to pay?" warning',
    REPORTED_RECEIVER: 'Reported-receiver warning', URGENT_REQUEST: 'Urgent-request warning', UNUSUAL_PAYMENT: 'Unusual-payment warning',
    COLLECTION_ACCOUNT: 'Collection-account warning', SIM_SWAPPED: 'SIM-swap warning', BANK_DETAILS_CHANGED: 'Changed-bank-details warning',
    NAME_MISMATCH: 'Name-mismatch warning', SEND_BACK_REQUEST: '"Asked to send money back" warning', APPROVE_TO_PAY: 'Payment-request warning',
  };
  const RESPONSE_TEXT = { cancelled: 'the customer cancelled the payment', proceeded: 'the customer went ahead', null: 'no answer recorded yet' };
  const notices = [];
  (t.policy_blocks || []).forEach((code) => notices.push(h('div', { class: 'notice block' }, h('strong', {}, humanize(code)), POLICY_TEXT[code] || 'Held by policy.')));
  if (t.customer_warning) {
    // Stored transactions carry the warning code; a fresh score returns the whole warning object.
    const code = typeof t.customer_warning === 'object' ? t.customer_warning.code : t.customer_warning;
    notices.push(h('div', { class: `notice ${t.warning_response === 'cancelled' ? 'info' : ''}` },
      h('strong', {}, `Customer ${typeof t.customer_warning === 'object' ? 'will see' : 'saw'} the ${WARNING_TEXT[code] || `${humanize(code || 'scam')} warning`}`),
      typeof t.customer_warning === 'object' ? '' : `Response: ${RESPONSE_TEXT[t.warning_response ?? null]}.`));
  }
  if (t.hold && t.hold.hold_id) {
    notices.push(h('div', { class: 'notice block' }, h('strong', {}, 'Payment held for review'),
      `It settles only after someone releases it under Held payments${t.hold.expires_at ? `, or when the hold expires (${relativeTime(t.hold.expires_at)})` : ''}.`));
  }
  const typologies = Array.isArray(t.typologies) ? t.typologies.slice(0, 3) : [];
  if (typologies.length) {
    notices.push(h('div', { class: 'notice info typologies' },
      h('strong', {}, typologies.length === 1 ? 'Looks like' : 'Most likely patterns'),
      h('ul', { class: 'typology-list' }, typologies.map((ty) => h('li', {},
        h('span', {}, ty.name || humanize(ty.code)),
        typeof ty.confidence === 'number' ? h('span', { class: 'muted' }, ` ${Math.round(ty.confidence * 100)}%`) : null)))));
  }

  const facts = [
    ['Amount', money(t.amount, t.currency)], ['Channel', t.channel || '—'],
    ['Direction', t.direction === 'inflow' ? 'Incoming to our customer' : 'Outgoing from our customer'], ['Location', t.location || '—'],
    ['Sender', entityLink(t.sender_id)], ['Receiver', entityLink(t.receiver_id)],
    ['Decision', ACTION_LABEL[t.recommended_action] || t.recommended_action],
  ];
  const canWrite = state.can('write');
  return h('div', {},
    h('div', { class: 'section' }, riskRail(t.risk_score, state.thresholds)),
    notices.length ? h('div', { class: 'section stack' }, notices) : null,
    h('dl', { class: 'facts', style: { margin: 0 } }, facts.map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
    h('div', { class: 'section' }, h('h3', {}, 'Why this score'),
      t.reason_codes?.length ? reasonList(t.reason_codes)
        : (t.flags || []).length ? h('div', {}, t.flags.map((f) => h('span', { class: 'chip' }, humanize(f))))
          : h('p', { style: { color: 'var(--muted)' } }, 'No signals fired. The transaction matched the baseline.'),
      t.ml_score !== null && t.ml_score !== undefined
        ? h('p', { style: { color: 'var(--muted)', fontSize: 'var(--step--1)', marginTop: '10px' } },
          `Model fraud probability ${(t.ml_score * 100).toFixed(1)}%`) : null),
    h('div', { class: 'section' }, h('h3', {}, 'Engine analysis'), h('p', { class: 'narrative' }, t.analysis || '—')),
    canWrite ? h('div', { class: 'section', style: { display: 'flex', gap: '8px', flexWrap: 'wrap' } }, investigateBtn, blockBtn, freezeBtn) : null);
}

export async function render(view, ctx) {
  let offset = 0;
  let level = ctx.params.get('level') || '';
  let q = ctx.params.get('q') || '';

  ctx.setHeader('Transactions', 'Every transaction scored by the core, newest first', [
    h('a', { class: 'btn primary', href: '#/score' }, icon('bolt'), 'Score a transaction'),
  ]);

  const levelSelect = h('select', { class: 'select', style: { width: 'auto' }, 'aria-label': 'Risk level' },
    LEVELS.map(([v, l]) => h('option', { value: v, selected: v === level }, l)));
  const searchInput = h('input', { class: 'input', type: 'search', value: q, placeholder: 'Transaction or account ID', 'aria-label': 'Search transactions' });
  const tablePane = h('section', { class: 'pane' });
  clear(view, h('div', { class: 'toolbar' }, searchInput, levelSelect), tablePane);

  levelSelect.addEventListener('change', () => { level = levelSelect.value; offset = 0; sync(); load(); });
  searchInput.addEventListener('input', debounce(() => { q = searchInput.value.trim(); offset = 0; sync(); load(); }, 300));
  const sync = () => ctx.replaceParams({ level, q });

  async function load() {
    clear(tablePane, skeletonRows(8));
    try {
      const data = await api('/v1/admin/transactions', { query: { limit: PAGE, offset, risk_level: level, q } });
      if (!data.items.length) {
        clear(tablePane, emptyState(q || level ? 'No matching transactions' : 'No transactions yet',
          q || level ? 'Clear the search or level filter.' : 'Scored transactions will be listed here.'));
        return;
      }
      const rows = data.items.map((t) => {
        const tr = h('tr', { class: 'clickable', tabindex: 0 },
          h('td', {}, h('span', { class: 'id' }, t.transaction_id), h('span', { class: 'sub' }, relativeTime(t.scored_at))),
          h('td', { class: 'truncate' }, t.sender_id, h('span', { class: 'sub' }, `to ${t.receiver_id}`)),
          h('td', { class: 'num' }, money(t.amount, t.currency)),
          h('td', {}, t.channel),
          h('td', {}, riskRail(t.risk_score, state.thresholds, { compact: true })),
          h('td', {}, riskBadge(t.risk_level)),
          h('td', {}, ACTION_LABEL[t.recommended_action] || t.recommended_action));
        const open = () => openDrawer({ title: t.transaction_id, subtitle: `Scored ${relativeTime(t.scored_at)}`, body: transactionPanel(t) });
        tr.addEventListener('click', open);
        tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
        return tr;
      });
      const prev = h('button', { class: 'btn sm', disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - PAGE); load(); } }, 'Previous');
      const next = h('button', { class: 'btn sm', disabled: offset + PAGE >= data.total, onclick: () => { offset += PAGE; load(); } }, 'Next');
      clear(tablePane,
        h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
          h('thead', {}, h('tr', {}, ['Transaction', 'Parties', 'Amount', 'Channel', 'Score', 'Level', 'Decision']
            .map((c, i) => h('th', { class: i === 2 ? 'num' : undefined, scope: 'col' }, c)))),
          h('tbody', {}, rows))),
        h('div', { class: 'pager' },
          h('span', {}, `${fmt.int(offset + 1)}–${fmt.int(Math.min(offset + PAGE, data.total))} of ${fmt.int(data.total)}`),
          h('span', { style: { display: 'flex', gap: '8px' } }, prev, next)));
    } catch (err) {
      clear(tablePane, errorState(err, load));
    }
  }
  await load();
}
