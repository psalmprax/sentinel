import { api } from '../../shared/api.js';
import { state } from '../state.js';
import { busy, clear, emptyState, entityLink, errorState, field, h, humanize, money, openDrawer, relativeTime, skeletonRows, toast } from '../ui.js';

/* Payments scored as manual review are held: the bank keeps the funds until a decision here,
   or until the hold expires (released or declined per the deployment's expiry policy). */

function timeLeft(expiresAt) {
  const ms = new Date(expiresAt).getTime() - Date.now();
  if (Number.isNaN(ms)) return { text: '—', tone: '' };
  if (ms <= 0) return { text: 'Expiring', tone: 'breached' };
  const minutes = Math.ceil(ms / 60000);
  const text = minutes < 60 ? `${minutes} min left` : `${Math.floor(minutes / 60)} h ${minutes % 60} min left`;
  return { text, tone: minutes <= 5 ? 'breached' : minutes <= 15 ? 'soon' : '' };
}

function expiryNote(hold) {
  return hold.expiry_action === 'auto_decline'
    ? 'If nobody decides in time, the payment is declined.'
    : 'If nobody decides in time, the payment is released.';
}

function holdDrawer(hold, ctx, reload) {
  const canWrite = state.can('write');
  const notes = h('textarea', { class: 'textarea', placeholder: 'What you checked (for the audit trail)', 'aria-label': 'Decision notes' });
  const release = h('button', { class: 'btn', type: 'button' }, 'Release payment');
  const decline = h('button', { class: 'btn danger', type: 'button' }, 'Decline payment');
  const left = timeLeft(hold.expires_at);
  const drawer = openDrawer({
    title: `Held payment ${money(hold.amount, hold.currency)}`,
    subtitle: `Held ${relativeTime(hold.created_at)} · ${left.text}`,
    body: h('div', {},
      h('dl', { class: 'facts', style: { margin: 0 } },
        [['From', entityLink(hold.sender_id)], ['To', entityLink(hold.receiver_id)], ['Amount', money(hold.amount, hold.currency)],
          ['Risk score', String(Math.round(hold.risk_score))], ['Transaction', hold.transaction_id], ['Reasons', hold.reason ? humanize(hold.reason.split(',')[0]) : '—']]
          .map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
      h('p', { class: 'muted', style: { margin: '12px 20px 0' } }, expiryNote(hold)),
      canWrite ? h('div', { class: 'section decision' }, h('h3', {}, 'Decision'), field('Notes', notes),
        h('div', { style: { display: 'flex', gap: '8px' } }, release, decline)) : null),
  });
  const decide = (button, action) => busy(button, async () => {
    try {
      await api(`/v1/holds/${hold.hold_id}/decision`, { method: 'POST', body: { action, analyst: ctx.analyst, notes: notes.value.trim() } });
      toast(action === 'RELEASE' ? 'Payment released; the bank has been told to settle it' : 'Payment declined; the bank has been told to stop it');
      drawer.close();
      reload();
    } catch (err) {
      toast(err.message, { error: true });
      if (/terminal state|not found/i.test(err.message)) { drawer.close(); reload(); }
    }
  });
  release.addEventListener('click', () => decide(release, 'RELEASE'));
  decline.addEventListener('click', () => decide(decline, 'DECLINE'));
}

export async function render(view, ctx) {
  ctx.setHeader('Held payments', 'Payments waiting for a review decision before they settle');
  const pane = h('section', { class: 'pane' });
  clear(view, pane);
  let timer;

  async function load() {
    clearTimeout(timer);
    clear(pane, skeletonRows(5));
    try {
      const { holds } = await api('/v1/holds/pending', { query: { limit: 200 } });
      if (!holds.length) {
        clear(pane, emptyState('No payments are held', 'Payments the rules send to manual review wait here until someone releases or declines them.'));
      } else {
        const ordered = [...holds].sort((a, b) => new Date(a.expires_at) - new Date(b.expires_at));
        clear(pane, h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
          h('thead', {}, h('tr', {}, ['Payment', 'From', 'To', 'Amount', 'Score', 'Time left'].map((c, i) => h('th', { scope: 'col', class: i === 3 || i === 4 ? 'num' : undefined }, c)))),
          h('tbody', {}, ordered.map((hold) => {
            const left = timeLeft(hold.expires_at);
            const tr = h('tr', { class: 'clickable', tabindex: 0 },
              h('td', {}, h('span', { class: 'id' }, hold.transaction_id), h('span', { class: 'sub' }, `held ${relativeTime(hold.created_at)}`)),
              h('td', {}, hold.sender_id),
              h('td', {}, hold.receiver_id),
              h('td', { class: 'num' }, money(hold.amount, hold.currency)),
              h('td', { class: 'num' }, String(Math.round(hold.risk_score))),
              h('td', {}, h('span', { class: `sla ${left.tone}` }, left.text)));
            const open = () => holdDrawer(hold, ctx, load);
            tr.addEventListener('click', open);
            tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
            return tr;
          })))));
      }
    } catch (err) {
      clear(pane, errorState(err, load));
    }
    // Holds expire on their own; keep the list current while it is open.
    if (view.isConnected) timer = setTimeout(load, 30000);
  }
  await load();
}
