import { api } from '../../shared/api.js';
import { busy, clear, emptyState, errorState, h, humanize, icon, relativeTime, skeletonRows, toast } from '../ui.js';

const ACTIONS = [
  'case_resolve', 'update', 'rule_update', 'freeze_account', 'unfreeze_account', 'export', 'create', 'delete',
  'api_key_create', 'api_key_revoke', 'api_key_rotate', 'tenant_create',
];

function details(raw) {
  if (!raw) return '—';
  try {
    const obj = JSON.parse(raw);
    return Object.entries(obj).map(([k, v]) => `${humanize(k)}: ${Array.isArray(v) ? v.join(', ') : typeof v === 'object' && v !== null ? JSON.stringify(v) : v}`).join('; ');
  } catch {
    return raw;
  }
}

export async function render(view, ctx) {
  let action = ctx.params.get('action') || '';
  const verify = h('button', { class: 'btn' }, icon('check'), 'Verify integrity');
  const integrity = h('div', {});
  verify.addEventListener('click', () => busy(verify, async () => {
    try {
      const r = await api('/v1/admin/audit/verify');
      clear(integrity, h('p', { class: r.valid ? 'status dismissed' : 'callout', role: 'status',
        style: { display: 'block', padding: '10px 12px', marginBottom: '14px' } },
      r.valid ? `Intact. ${r.checked} entries verified; each one is hash-linked to the one before it.`
        : `Tampering detected at entry ${r.broken_at_id}: ${r.reason}. Escalate to your security team.`));
      if (!r.valid) toast('Audit log integrity check failed', { error: true });
    } catch (err) { toast(err.message, { error: true }); }
  }));
  ctx.setHeader('Audit log', 'Who changed what, and when. Entries are hash-chained, and personal data is masked.', [
    verify,
    h('button', { class: 'btn', onclick: () => load() }, icon('refresh'), 'Refresh'),
  ]);
  const actionSel = h('select', { class: 'select', style: { width: 'auto' }, 'aria-label': 'Filter by action' },
    h('option', { value: '' }, 'All actions'), ACTIONS.map((a) => h('option', { value: a, selected: a === action }, humanize(a))));
  const pane = h('section', { class: 'pane' });
  clear(view, integrity, h('div', { class: 'toolbar' }, actionSel), pane);
  actionSel.addEventListener('change', () => { action = actionSel.value; ctx.replaceParams({ action }); load(); });

  async function load() {
    clear(pane, skeletonRows(8));
    try {
      const logs = await api('/v1/admin/audit/', { query: { action, limit: 300 } });
      if (!logs.length) {
        clear(pane, emptyState('Nothing recorded yet', 'Decisions, rule changes, freezes and exports will be logged here.'));
        return;
      }
      clear(pane, h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['When', 'Action', 'Target', 'By', 'Details'].map((c) => h('th', { scope: 'col' }, c)))),
        h('tbody', {}, logs.map((l) => h('tr', {},
          h('td', { title: l.timestamp }, relativeTime(l.timestamp)),
          h('td', {}, h('span', { class: 'status' }, humanize(l.action))),
          h('td', {}, l.resource_type ? `${humanize(l.resource_type)} ${l.resource_id || ''}` : '—'),
          h('td', {}, l.actor_id || l.actor_ip || '—'),
          h('td', { class: 'truncate', style: { maxWidth: '420px' }, title: details(l.details) }, details(l.details))))))));
    } catch (err) {
      clear(pane, errorState(err, load));
    }
  }
  await load();
}
