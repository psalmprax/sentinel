import { api } from '../../shared/api.js';
import { state } from '../state.js';
import {
  busy, clear, emptyState, entityLink, errorState, field, formDialog, h, humanize, icon, money, openDrawer,
  relativeTime, skeletonRows, toast,
} from '../ui.js';

const STATUSES = ['SUBMITTED', 'UNDER_REVIEW', 'APPROVED', 'DENIED', 'REFUNDED'];
const TYPES = ['UNAUTHORIZED_TXN', 'CARD_NOT_PRESENT', 'ATM_DISPUTE', 'POS_DISPUTE', 'PHISHING'];
const TONE = { SUBMITTED: 'pending', UNDER_REVIEW: 'pending', APPROVED: 'dismissed', REFUNDED: 'dismissed', DENIED: 'reversed' };

function claimDrawer(claim, reload) {
  const canWrite = state.can('write');
  const statusSel = h('select', { class: 'select', 'aria-label': 'Outcome' },
    STATUSES.filter((s) => s !== 'SUBMITTED').map((s) => h('option', { value: s, selected: s === claim.status }, humanize(s))));
  const notes = h('textarea', { class: 'textarea', placeholder: 'Evidence and decision', 'aria-label': 'Resolution notes' });
  const save = h('button', { class: 'btn primary', type: 'button' }, 'Record decision');
  const drawer = openDrawer({
    title: `Dispute ${claim.id}`,
    subtitle: `${humanize(claim.claim_type)}, submitted ${relativeTime(claim.submitted_at)}`,
    body: h('div', {},
      h('dl', { class: 'facts', style: { margin: 0 } },
        [['Customer', entityLink(claim.claimant_account_id)], ['Amount', money(claim.amount_disputed)], ['Status', humanize(claim.status)],
          ['Transaction', claim.transaction_id], ['Analyst', claim.assigned_analyst || '—'], ['Resolved', claim.resolved_at ? relativeTime(claim.resolved_at) : '—']]
          .map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
      h('div', { class: 'section' }, h('h3', {}, 'Customer statement'), h('p', { class: 'narrative' }, claim.description)),
      claim.resolution_notes ? h('div', { class: 'section' }, h('h3', {}, 'Notes'), h('p', { class: 'narrative' }, claim.resolution_notes)) : null,
      canWrite ? h('div', { class: 'section decision' }, h('h3', {}, 'Decision'), field('Outcome', statusSel), notes, h('div', {}, save)) : null),
  });
  save.addEventListener('click', () => busy(save, async () => {
    if (!notes.value.trim()) { toast('Add a note explaining the decision', { error: true }); return; }
    try {
      await api(`/v1/claims/${claim.id}/resolve`, { method: 'PUT', query: { new_status: statusSel.value, resolution_notes: notes.value.trim() } });
      toast(`Dispute ${claim.id} marked ${humanize(statusSel.value).toLowerCase()}`);
      drawer.close();
      reload();
    } catch (err) { toast(err.message, { error: true }); }
  }));
}

export async function render(view, ctx) {
  let status = ctx.params.get('status') || '';
  const newBtn = h('button', { class: 'btn primary' }, icon('plus'), 'Log a dispute');
  ctx.setHeader('Disputes', 'Customer fraud claims, with a check for first-party (friendly) fraud', state.can('write') ? [newBtn] : []);
  const statusSel = h('select', { class: 'select', style: { width: 'auto' }, 'aria-label': 'Filter by status' },
    h('option', { value: '' }, 'All statuses'), STATUSES.map((s) => h('option', { value: s, selected: s === status }, humanize(s))));
  statusSel.addEventListener('change', () => { status = statusSel.value; ctx.replaceParams({ status }); load(); });
  const pane = h('section', { class: 'pane' });
  clear(view, h('div', { class: 'toolbar' }, statusSel), pane);

  newBtn.addEventListener('click', async () => {
    const r = await formDialog({
      title: 'Log a customer dispute',
      submitLabel: 'Log dispute',
      fields: [
        h('div', { class: 'form-grid' },
          field('Customer account', h('input', { class: 'input', name: 'account', required: true })),
          field('Transaction ID', h('input', { class: 'input', name: 'txn', required: true })),
          field('Type', h('select', { class: 'select', name: 'type' }, TYPES.map((t) => h('option', { value: t }, humanize(t))))),
          field('Amount disputed', h('input', { class: 'input', name: 'amount', type: 'number', min: 0, required: true }))),
        field('What the customer says happened', h('textarea', { class: 'textarea', name: 'description', required: true })),
      ],
      onSubmit: (v) => {
        if (!v.account || !v.txn || !v.amount || !v.description) throw new Error('Fill in every field.');
        return api('/v1/claims/', { method: 'POST', query: {
          transaction_id: v.txn, claimant_account_id: v.account, claim_type: v.type, description: v.description, amount_disputed: v.amount,
        } });
      },
    });
    if (r) { toast(r.status === 'flagged' ? `Dispute ${r.claim_id} logged and flagged for friendly-fraud review` : `Dispute ${r.claim_id} logged`, { error: r.status === 'flagged' }); load(); }
  });

  async function load() {
    clear(pane, skeletonRows(6));
    try {
      const { claims, overdue } = await api('/v1/claims/', { query: { status } });
      if (!claims.length) {
        clear(pane, emptyState('No disputes', 'Customer fraud claims logged by your contact centre appear here.'));
        return;
      }
      clear(pane, overdue ? h('div', { class: 'notice block', style: { margin: '12px' } }, h('strong', {}, `${overdue} dispute${overdue === 1 ? '' : 's'} past the resolution deadline`), 'Resolve them or record why they are waiting.') : null,
        h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['Dispute', 'Customer', 'Amount', 'Type', 'Status', 'Submitted', 'Resolve by'].map((c, i) => h('th', { scope: 'col', class: i === 2 ? 'num' : undefined }, c)))),
        h('tbody', {}, claims.map((c) => {
          const tr = h('tr', { class: 'clickable', tabindex: 0 },
            h('td', {}, h('span', { class: 'id' }, `#${c.id}`), h('span', { class: 'sub' }, c.transaction_id)),
            h('td', {}, c.claimant_account_id),
            h('td', { class: 'num' }, money(c.amount_disputed)),
            h('td', {}, humanize(c.claim_type)),
            h('td', {}, h('span', { class: `status ${TONE[c.status] || ''}` }, humanize(c.status))),
            h('td', {}, relativeTime(c.submitted_at)),
            h('td', {}, c.overdue ? h('span', { class: 'sla breached' }, 'Overdue')
              : c.due_at && ['SUBMITTED', 'UNDER_REVIEW'].includes(c.status) ? new Date(c.due_at).toLocaleDateString('en-GB') : '—'));
          const open = () => claimDrawer(c, load);
          tr.addEventListener('click', open);
          tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
          return tr;
        })))));
    } catch (err) {
      clear(pane, errorState(err, load));
    }
  }
  await load();
}
