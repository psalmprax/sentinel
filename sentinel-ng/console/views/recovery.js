import { api } from '../../shared/api.js';
import { state } from '../state.js';
import { busy, clear, emptyState, entityLink, errorState, field, h, money, openDrawer, relativeTime, skeletonRows, toast } from '../ui.js';

/* Recovery holds come from tracing stolen money: the traced amount (not the whole account) is blocked in
   each account the money reached, until it is returned to the victim or released. */

const STATUS_LABEL = { ACTIVE: 'Active', RETURNED: 'Returned to victim', RELEASED: 'Released', EXPIRED: 'Expired' };
const STATUSES = [['ACTIVE', 'Active'], ['RETURNED', 'Returned'], ['RELEASED', 'Released'], ['EXPIRED', 'Expired'], ['ALL', 'All']];

function holdDrawer(hold, reload) {
  const canWrite = state.can('write') && hold.status === 'ACTIVE';
  const note = h('textarea', { class: 'textarea', placeholder: 'What happened (for the audit trail)', 'aria-label': 'Closing note' });
  const returned = h('button', { class: 'btn primary', type: 'button' }, 'Money returned to victim');
  const released = h('button', { class: 'btn', type: 'button' }, 'Release hold');
  const drawer = openDrawer({
    title: `Recovery hold ${money(hold.amount)}`,
    subtitle: `${STATUS_LABEL[hold.status] || hold.status} · placed ${relativeTime(hold.created_at)}`,
    body: h('div', {},
      h('dl', { class: 'facts', style: { margin: 0 } },
        [['Account', entityLink(hold.account_id)], ['Amount held', money(hold.amount)], ['Hops from the victim', String(hold.hop)],
          ['Original payment', hold.origin_transaction_id], ['Case', hold.case_reference || '—'],
          ['Expires', hold.expires_at ? relativeTime(hold.expires_at) : '—'], ['Placed by', hold.created_by || '—'],
          ...(hold.closed_at ? [['Closed', `${relativeTime(hold.closed_at)} by ${hold.closed_by || '—'}`], ['Note', hold.note || '—']] : [])]
          .map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
      h('p', { class: 'muted', style: { margin: '12px 20px 0' } },
        'While the hold is active, payments out of this account go to review. Only the traced amount is blocked.'),
      canWrite ? h('div', { class: 'section decision' }, h('h3', {}, 'Close the hold'), field('Note', note),
        h('div', { style: { display: 'flex', gap: '8px' } }, returned, released)) : null),
  });
  const close = (button, outcome) => busy(button, async () => {
    try {
      await api(`/v1/admin/recovery-holds/${hold.id}/close`, { method: 'POST', query: { outcome, note: note.value.trim() } });
      toast(outcome === 'RETURNED' ? 'Hold closed: money returned to the victim' : 'Hold released');
      drawer.close();
      reload();
    } catch (err) {
      toast(err.message, { error: true });
      if (/already/i.test(err.message)) { drawer.close(); reload(); }
    }
  });
  returned.addEventListener('click', () => close(returned, 'RETURNED'));
  released.addEventListener('click', () => close(released, 'RELEASED'));
}

export async function render(view, ctx) {
  ctx.setHeader('Recovery holds', 'Traced fraud money held in the accounts it reached');
  const status = h('select', { class: 'select', 'aria-label': 'Status', style: { width: '180px' } }, STATUSES.map(([v, label]) => h('option', { value: v }, label)));
  const account = h('input', { class: 'input', type: 'search', placeholder: 'Filter by account', 'aria-label': 'Filter by account', style: { width: '260px' } });
  const pane = h('section', { class: 'pane' });
  clear(view, h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: '8px', marginBottom: '12px' } }, status, account), pane);

  async function load() {
    clear(pane, skeletonRows(5));
    try {
      const query = { status: status.value };
      if (account.value.trim()) query.account_id = account.value.trim();
      const holds = await api('/v1/admin/recovery-holds', { query });
      if (!holds.length) {
        clear(pane, emptyState('No recovery holds here',
          'Tracing a confirmed scam from a case places holds on the traced amounts in the accounts the money reached.'));
        return;
      }
      clear(pane, h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['Account', 'Amount', 'Hop', 'Original payment', 'Status', 'Expires'].map((c, i) =>
          h('th', { scope: 'col', class: i === 1 || i === 2 ? 'num' : undefined }, c)))),
        h('tbody', {}, holds.map((hold) => {
          const tr = h('tr', { class: 'clickable', tabindex: 0 },
            h('td', {}, h('span', { class: 'id' }, hold.account_id), h('span', { class: 'sub' }, hold.case_reference || '')),
            h('td', { class: 'num' }, money(hold.amount)),
            h('td', { class: 'num' }, String(hold.hop)),
            h('td', {}, hold.origin_transaction_id),
            h('td', {}, STATUS_LABEL[hold.status] || hold.status),
            h('td', {}, hold.status === 'ACTIVE' && hold.expires_at ? relativeTime(hold.expires_at) : '—'));
          const open = () => holdDrawer(hold, load);
          tr.addEventListener('click', open);
          tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
          return tr;
        })))));
    } catch (err) {
      clear(pane, errorState(err, load));
    }
  }
  status.addEventListener('change', load);
  let debounce;
  account.addEventListener('input', () => { clearTimeout(debounce); debounce = setTimeout(load, 300); });
  await load();
}
