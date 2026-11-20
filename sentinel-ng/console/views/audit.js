import { api } from '../../shared/api.js';
import { clear, emptyState, errorState, h, humanize, icon, relativeTime, skeletonRows } from '../ui.js';

const ACTIONS = [
  'case_resolve', 'rule_update', 'freeze_account', 'unfreeze_account', 'export',
  'api_key_create', 'api_key_revoke', 'api_key_rotate',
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
  ctx.setHeader('Audit log', 'Who changed what, and when. Personal data is masked before it is stored.', [
    h('button', { class: 'btn', onclick: () => load() }, icon('refresh'), 'Refresh'),
  ]);
  const actionSel = h('select', { class: 'select', style: { width: 'auto' }, 'aria-label': 'Filter by action' },
    h('option', { value: '' }, 'All actions'), ACTIONS.map((a) => h('option', { value: a, selected: a === action }, humanize(a))));
  const pane = h('section', { class: 'pane' });
  clear(view, h('div', { class: 'toolbar' }, actionSel), pane);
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
