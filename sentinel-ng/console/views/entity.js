import { api } from '../../shared/api.js';
import { state } from '../state.js';
import {
  busy, clear, confirmDialog, emptyState, entityLink, errorState, field, fmt, formDialog, h, humanize, icon, money,
  relativeTime, riskBadge, s, skeletonRows, toast,
} from '../ui.js';

function riskColour(score) {
  if (score >= 80) return 'var(--risk-critical)';
  if (score >= 50) return 'var(--risk-high)';
  if (score >= 30) return 'var(--risk-medium)';
  return 'var(--risk-low)';
}

/** Radial counterparty graph: the account in the middle, direct counterparties on the inner ring, their counterparties outside. */
function networkGraph(graph, centerId) {
  const W = 760; const H = 520; const cx = W / 2; const cy = H / 2;
  const hop1 = graph.nodes.filter((n) => n.id !== centerId && n.hop === 1);
  const hop2 = graph.nodes.filter((n) => n.id !== centerId && n.hop === 2);
  const pos = { [centerId]: [cx, cy] };
  const place = (nodes, radius, offset = 0) => nodes.forEach((n, i) => {
    const angle = offset + (i / Math.max(nodes.length, 1)) * Math.PI * 2 - Math.PI / 2;
    pos[n.id] = [cx + radius * Math.cos(angle), cy + radius * 0.82 * Math.sin(angle)];
  });
  place(hop1, 150);
  place(hop2, 235, Math.PI / Math.max(hop2.length, 1));

  const svg = s('svg', { class: 'graph', viewBox: `0 0 ${W} ${H}`, role: 'img',
    'aria-label': `Counterparty network of ${centerId}: ${hop1.length} direct and ${hop2.length} second-degree counterparties` });
  const maxAmount = Math.max(...graph.edges.map((e) => e.amount), 1);
  graph.edges.forEach((e) => {
    const a = pos[e.source]; const b = pos[e.target];
    if (!a || !b) return;
    const line = s('line', { x1: a[0], y1: a[1], x2: b[0], y2: b[1], class: e.max_score >= 50 ? 'hot' : '',
      'stroke-width': 1 + 4 * (e.amount / maxAmount), 'stroke-opacity': 0.75 });
    line.append(s('title', {}, `${e.source} to ${e.target}: ${e.count} payment${e.count === 1 ? '' : 's'}, ${money(e.amount)}`));
    svg.append(line);
  });
  graph.nodes.forEach((n) => {
    const [x, y] = pos[n.id] || [cx, cy];
    const isCenter = n.id === centerId;
    const r = isCenter ? 22 : 8 + Math.min(8, Math.log10(1 + n.volume) * 1.4);
    const g = s('g', { class: isCenter ? 'center' : '', tabindex: isCenter ? -1 : 0, role: isCenter ? null : 'link' });
    g.append(s('title', {}, `${n.id}${n.frozen ? ' (frozen)' : ''}${n.list ? ` (on ${n.list} list)` : ''}. Highest score ${Math.round(n.max_score)}`));
    g.append(s('circle', { cx: x, cy: y, r, fill: riskColour(n.max_score),
      stroke: n.list === 'block' || n.frozen ? 'var(--text)' : '#fff', 'stroke-width': n.list === 'block' || n.frozen ? 3 : 2 }));
    const label = n.id.length > 14 ? `${n.id.slice(0, 13)}…` : n.id;
    g.append(s('text', { x, y: y + r + 13, 'text-anchor': 'middle' }, label));
    if (!isCenter) {
      const go = () => { window.location.hash = `#/entity?id=${encodeURIComponent(n.id)}`; };
      g.addEventListener('click', go);
      g.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    }
    svg.append(g);
  });
  return svg;
}

export async function render(view, ctx) {
  const id = ctx.params.get('id');
  const searchInput = h('input', { class: 'input', type: 'search', value: id || '', placeholder: 'Account ID', 'aria-label': 'Account to look up' });
  const go = h('button', { class: 'btn primary', type: 'submit' }, 'Open profile');
  const form = h('form', { class: 'toolbar' }, searchInput, go);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (searchInput.value.trim()) window.location.hash = `#/entity?id=${encodeURIComponent(searchInput.value.trim())}`;
  });
  ctx.setHeader(id ? `Account ${id}` : 'Entity profile', 'Everything known about one account and who it transacts with');

  const body = h('div', {}, id ? skeletonRows(8) : emptyState('Look up an account', 'Enter an account ID, or open one from a transaction or investigation.'));
  clear(view, form, body);
  if (!id) return;

  let data;
  try {
    data = await api(`/v1/admin/entities/${encodeURIComponent(id)}`);
  } catch (err) {
    clear(body, err.status === 404 ? emptyState('No activity for this account', err.message) : errorState(err));
    return;
  }

  const canWrite = state.can('write');
  const actions = [];
  if (canWrite) {
    const freeze = h('button', { class: 'btn danger', type: 'button' }, icon('lock'), data.status === 'FROZEN' ? 'Unfreeze' : 'Freeze account');
    freeze.addEventListener('click', async () => {
      const unfreeze = data.status === 'FROZEN';
      const ok = await confirmDialog({
        title: unfreeze ? `Unfreeze ${id}?` : `Freeze ${id}?`,
        description: unfreeze ? 'The account can transact again immediately.' : 'Every new transaction from this account will be blocked.',
        confirmLabel: unfreeze ? 'Unfreeze' : 'Freeze account',
        danger: !unfreeze,
      });
      if (!ok) return;
      await busy(freeze, async () => {
        try {
          await api(`/v1/account/${encodeURIComponent(id)}/${unfreeze ? 'unfreeze' : 'freeze'}`, { method: 'POST' });
          toast(unfreeze ? 'Account unfrozen' : 'Account frozen');
          render(view, ctx);
        } catch (err) {
          toast(err.message, { error: true });
        }
      });
    });
    const watch = h('button', { class: 'btn', type: 'button' }, 'Add to a list');
    watch.addEventListener('click', async () => {
      const added = await formDialog({
        title: `Add ${id} to a list`,
        submitLabel: 'Add to list',
        fields: [
          field('List', h('select', { class: 'select', name: 'list_type' },
            ['watch', 'block', 'allow'].map((v) => h('option', { value: v }, humanize(v))))),
          field('Reason', h('input', { class: 'input', name: 'reason', placeholder: 'e.g. Linked to mule ring case' })),
          field('Expires after (days)', h('input', { class: 'input', name: 'days', type: 'number', min: 1, placeholder: 'Never' })),
        ],
        onSubmit: (v) => api('/v1/admin/lists/', {
          method: 'POST',
          body: { list_type: v.list_type, entity_type: 'account', value: id, reason: v.reason || null, expires_in_days: v.days ? Number(v.days) : null },
        }),
      });
      if (added) { toast(`${id} added to the ${added.list_type} list`); render(view, ctx); }
    });
    actions.push(watch, freeze);
  }
  if (state.can('admin')) {
    const exportBtn = h('button', { class: 'btn', type: 'button', title: 'Everything held about this account, for a data-subject access request' }, icon('download'), 'Export data');
    exportBtn.addEventListener('click', () => busy(exportBtn, async () => {
      try {
        const dump = await api(`/v1/admin/compliance/subject/${encodeURIComponent(id)}`);
        const url = URL.createObjectURL(new Blob([JSON.stringify(dump, null, 2)], { type: 'application/json' }));
        const a = h('a', { href: url, download: `sentinelng-subject-${id}.json` });
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 2000);
        toast('Export downloaded. The request is recorded in the audit log.');
      } catch (err) { toast(err.message, { error: true }); }
    }));
    actions.unshift(exportBtn);
  }
  ctx.setHeader(`Account ${id}`, 'Everything known about one account and who it transacts with', actions);

  const sm = data.summary;
  const badges = [
    data.status === 'FROZEN' ? h('span', { class: 'status reversed' }, 'Frozen') : h('span', { class: 'status' }, humanize(data.status)),
    ...data.lists.map((l) => h('span', { class: `status ${l.list_type === 'block' ? 'reversed' : l.list_type === 'allow' ? 'dismissed' : 'pending'}` },
      `On ${l.list_type} list${l.reason ? `: ${l.reason}` : ''}`)),
    ...(data.consortium || []).map((c) => h('span', { class: 'status reversed' },
      `Reported by ${c.reporters.length} other bank${c.reporters.length === 1 ? '' : 's'} (${c.categories.map(humanize).join(', ')})`)),
  ];
  const ps = data.payment_settings || {};
  const devices = data.devices || [];
  const dayAgo = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const coolDown = devices.length > 1 && devices.find((d) => d.active && d.bound_at >= dayAgo);
  const controls = h('section', { class: 'pane' }, h('div', { class: 'pane-head' }, h('h2', {}, 'Devices and payment settings')),
    h('div', { class: 'pane-body stack' },
      coolDown ? h('div', { class: 'notice' }, h('strong', {}, 'New device cool-down'),
        `${coolDown.device_id} was activated ${relativeTime(coolDown.bound_at)}. Transfers are capped for 24 hours.`) : null,
      h('dl', { class: 'facts' },
        h('dt', {}, 'Instant transfers'), h('dd', {}, ps.instant_transfers_enabled === false ? 'Switched off by the customer' : 'On'),
        h('dt', {}, '24-hour limit'), h('dd', {}, `${money(ps.daily_limit)}${ps.custom_limit ? ' (custom, after due diligence)' : ''}`),
        h('dt', {}, 'Account type'), h('dd', {}, humanize(ps.account_type || 'individual')),
        ps.opened_at ? [h('dt', {}, 'Opened'), h('dd', {}, relativeTime(ps.opened_at))] : null),
      devices.length
        ? h('ul', { class: 'flag-list' }, devices.map((d) => h('li', {},
          h('span', {}, h('span', { class: 'mono' }, d.device_id), h('span', { class: 'sub', style: { display: 'block', color: 'var(--muted)', fontSize: '12.5px' } },
            `First seen ${relativeTime(d.first_seen)}, last used ${relativeTime(d.last_seen)}`)),
          d.active ? h('span', { class: 'status dismissed' }, 'Bound') : h('span', { class: 'status' }, 'Replaced'))))
        : h('p', { style: { color: 'var(--muted)' } }, 'No mobile or internet banking device recorded yet.')));
  clear(body,
    h('div', { style: { display: 'flex', gap: '8px', flexWrap: 'wrap', marginBottom: '14px' } }, badges),
    h('section', { class: 'kpis' },
      [['Sent', `${fmt.int(sm.sent_count)} payments`, money(sm.sent_value)],
        ['Received', `${fmt.int(sm.received_count)} payments`, `${sm.distinct_senders_in} different senders`],
        ['Counterparties', fmt.int(sm.distinct_counterparties), `Usual amount ${money(sm.average_sent)}`],
        ['Highest score', fmt.score(sm.max_score), sm.channels.length ? `Channels: ${sm.channels.join(', ')}` : ''],
        ['Investigations', fmt.int(sm.investigations), `${sm.confirmed_fraud} confirmed fraud`]]
        .map(([label, value, note], i) => h('div', { class: `kpi${i === 3 && sm.max_score >= 80 ? ' alert' : ''}` },
          h('div', { class: 'label' }, label), h('div', { class: 'value', style: { fontSize: 'var(--step-2)' } }, value),
          h('div', { class: 'note' }, note)))),
    h('div', { class: 'entity-grid' },
      h('section', { class: 'pane' },
        h('div', { class: 'pane-head' }, h('h2', {}, 'Money network'), h('span', { class: 'meta' }, 'Select a node to open its profile')),
        networkGraph(data.graph, id),
        h('div', { class: 'graph-legend' },
          [['var(--risk-low)', 'Low'], ['var(--risk-medium)', 'Medium'], ['var(--risk-high)', 'High'], ['var(--risk-critical)', 'Critical']]
            .map(([c, l]) => h('span', {}, h('i', { style: { background: c } }), l)),
          h('span', {}, 'Dark outline: frozen or blocked. Line width: value moved.'))),
      h('div', { class: 'stack' },
        h('section', { class: 'pane' }, h('div', { class: 'pane-head' }, h('h2', {}, 'Signals on this account')),
          h('div', { class: 'pane-body' }, data.top_flags.length
            ? h('ul', { class: 'flag-list' }, data.top_flags.map((f) => h('li', {}, h('span', {}, f.description), h('strong', {}, fmt.int(f.count)))))
            : h('p', { style: { color: 'var(--muted)' } }, 'No signals have fired on this account.'))),
        controls,
        h('section', { class: 'pane' }, h('div', { class: 'pane-head' }, h('h2', {}, 'Recent activity')),
          h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
            h('tbody', {}, data.recent.map((t) => h('tr', {},
              h('td', {}, h('span', { class: 'id' }, t.direction === 'out' ? 'Sent to ' : 'Received from '),
                entityLink(t.counterparty), h('span', { class: 'sub' }, `${t.channel}, ${relativeTime(t.scored_at)}`)),
              h('td', { class: 'num' }, money(t.amount, t.currency)),
              h('td', {}, riskBadge(t.risk_level)))))))))));
}
