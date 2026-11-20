import { api } from '../../shared/api.js';
import {
  ACTION_LABEL, clear, emptyState, errorState, fmt, h, humanize, icon, money, riskBadge, s,
  skeletonRows,
} from '../ui.js';

const RISK_COLORS = {
  LOW: 'var(--risk-low)', MEDIUM: 'var(--risk-medium)', HIGH: 'var(--risk-high)', CRITICAL: 'var(--risk-critical)',
};

function kpis(data) {
  const t = data.transactions;
  const item = (label, value, note, alert = false) =>
    h('div', { class: `kpi${alert ? ' alert' : ''}` }, h('div', { class: 'label' }, label),
      h('div', { class: 'value' }, value), note ? h('div', { class: 'note' }, note) : null);
  return h('section', { class: 'kpis', 'aria-label': 'Key figures' },
    item('Transactions scored', fmt.int(t.total), `${fmt.int(t.total_all_time)} all time`),
    item('High or critical', fmt.int(t.elevated), `${fmt.pct(t.elevated_rate)} of volume`, t.elevated > 0),
    item('Value at risk', money(t.value_at_risk), `High and critical · ${fmt.int(data.accounts.frozen)} frozen account${data.accounts.frozen === 1 ? '' : 's'}`),
    item('Awaiting decision', fmt.int(data.investigations.pending),
      data.investigations.sla_breached ? `${fmt.int(data.investigations.sla_breached)} past the response SLA` : 'All within SLA',
      data.investigations.sla_breached > 0),
    item('Stopped by scam warnings', fmt.int(data.warnings?.cancelled || 0),
      data.warnings?.shown
        ? `${money(data.warnings.cancelled_value)} kept · ${fmt.int(data.warnings.shown)} warning${data.warnings.shown === 1 ? '' : 's'} shown`
        : 'No warnings shown yet'));
}

function hourlyChart(series) {
  const W = 720; const H = 220; const pad = { l: 34, r: 8, t: 10, b: 24 };
  const max = Math.max(4, ...series.map((d) => d.total));
  const niceMax = Math.ceil(max / 4) * 4;
  const bw = (W - pad.l - pad.r) / series.length;
  const y = (v) => pad.t + (H - pad.t - pad.b) * (1 - v / niceMax);
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img',
    'aria-label': `Transactions per hour over the last ${series.length} hours` });
  for (let i = 0; i <= 4; i++) {
    const v = (niceMax / 4) * i;
    svg.append(s('line', { class: 'grid', x1: pad.l, x2: W - pad.r, y1: y(v), y2: y(v) }),
      s('text', { class: 'axis', x: pad.l - 6, y: y(v) + 4, 'text-anchor': 'end' }, fmt.compact(v)));
  }
  series.forEach((d, i) => {
    const x = pad.l + i * bw + bw * 0.15;
    const w = bw * 0.7;
    const label = `${d.hour.slice(11)}:00 — ${d.total} scored, ${d.elevated} high or critical`;
    const g = s('g', {}, s('title', {}, label));
    if (d.total) g.append(s('rect', { class: 'bar-total', x, width: w, y: y(d.total), height: y(0) - y(d.total), rx: 2 }));
    if (d.elevated) g.append(s('rect', { class: 'bar-elevated', x, width: w, y: y(d.elevated), height: y(0) - y(d.elevated), rx: 2 }));
    svg.append(g);
    if (i % 4 === 0) {
      svg.append(s('text', { class: 'axis', x: x + w / 2, y: H - 6, 'text-anchor': 'middle' }, `${d.hour.slice(11)}h`));
    }
  });
  return svg;
}

function riskMix(dist) {
  const total = Object.values(dist).reduce((a, b) => a + b, 0);
  const order = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  return h('div', {},
    h('div', { class: 'mix', role: 'img', 'aria-label': order.map((k) => `${humanize(k)} ${dist[k]}`).join(', ') },
      total ? order.map((k) => h('span', { style: { width: `${(dist[k] / total) * 100}%`, background: RISK_COLORS[k] } })) : null),
    h('div', { class: 'mix-legend' }, order.map((k) =>
      h('div', {}, h('strong', {}, fmt.int(dist[k])), humanize(k)))));
}

function topFlags(flags) {
  if (!flags.length) return h('p', { style: { color: 'var(--muted)' } }, 'No rules have fired in this window.');
  const max = flags[0].count;
  return h('ul', { class: 'flag-list' }, flags.map((f) =>
    h('li', {}, h('span', {}, f.description || humanize(f.flag)), h('strong', {}, fmt.int(f.count)),
      h('div', { class: 'bar' }, h('span', { style: { width: `${(f.count / max) * 100}%` } })))));
}

function feedItem(event) {
  const level = event.risk_level || 'LOW';
  const who = event.transaction_id || event.account_id || 'Event';
  let what = '';
  if (event.type === 'TRANSACTION_SCORED' || event.type === 'RISK_ALERT') {
    const action = ACTION_LABEL[event.recommended_action] || event.recommended_action;
    what = `${money(event.amount, event.currency)} from ${event.sender_id || 'unknown'} to ${event.receiver_id || 'unknown'}`
      + (action ? `. ${action}` : '');
  } else if (event.type === 'ACCOUNT_FROZEN') {
    what = `Account frozen: ${event.reason || ''}`;
  } else if (event.type === 'INVESTIGATION_COMPLETED') {
    what = 'AI investigation completed';
  } else if (event.type === 'FRAUD_ALERT') {
    what = `Customer alerted (${ACTION_LABEL[event.action] || event.action})`;
  } else {
    what = humanize(event.type || 'event');
  }
  const badge = event.risk_level ? riskBadge(level) : h('span', { class: 'status' }, humanize(event.type));
  return h('li', { class: 'fresh' }, badge, h('span', { class: 'who' }, who),
    h('span', { class: 'what', style: { gridColumn: '2 / -1' } }, what));
}

export async function render(view, ctx) {
  ctx.setHeader('Overview', 'Last 24 hours of scoring activity', [
    h('button', { class: 'btn', onclick: () => load() }, icon('refresh'), 'Refresh'),
  ]);

  const top = h('div', {}, skeletonRows(2));
  const chartPane = h('section', { class: 'pane' });
  const mixPane = h('section', { class: 'pane' });
  const flagsPane = h('section', { class: 'pane' });
  const feedList = h('ul', { class: 'feed', 'aria-live': 'polite' });
  const feedMeta = h('span', { class: 'meta' }, 'Updates as transactions are scored');
  const feedPane = h('section', { class: 'pane' },
    h('div', { class: 'pane-head' }, h('h2', {}, 'Live activity'), feedMeta),
    feedList);

  clear(view, top, h('div', { class: 'overview-grid' },
    h('div', { class: 'stack' }, chartPane, h('div', { class: 'pair' }, mixPane, flagsPane)),
    h('div', { class: 'stack' }, feedPane)));

  async function load() {
    try {
      const data = await api('/v1/admin/overview', { query: { hours: 24 } });
      clear(top, kpis(data));
      clear(chartPane,
        h('div', { class: 'pane-head' }, h('h2', {}, 'Volume by hour'),
          h('div', { class: 'legend' }, h('span', {}, h('i', { style: { background: '#c9d6cf' } }), 'All scored'),
            h('span', {}, h('i', { style: { background: 'var(--risk-high)' } }), 'High or critical'))),
        h('div', { class: 'pane-body' }, data.transactions.total ? hourlyChart(data.hourly)
          : emptyState('Nothing scored yet', 'Score a transaction to see activity here.',
            h('a', { class: 'btn primary', href: '#/score' }, 'Score a transaction'))));
      clear(mixPane, h('div', { class: 'pane-head' }, h('h2', {}, 'Risk mix')), h('div', { class: 'pane-body' }, riskMix(data.risk_distribution)));
      clear(flagsPane, h('div', { class: 'pane-head' }, h('h2', {}, 'Rules firing most')), h('div', { class: 'pane-body' }, topFlags(data.top_flags)));
    } catch (err) {
      clear(top, errorState(err, load));
    }
  }

  // Seed the feed with recent history, then go live.
  try {
    const recent = await api('/v1/admin/transactions', { query: { limit: 12 } });
    if (!recent.items.length) feedList.append(h('li', {}, h('span', { class: 'what' }, 'Waiting for the first transaction…')));
    recent.items.forEach((item) => {
      const li = feedItem({ type: 'TRANSACTION_SCORED', ...item });
      li.classList.remove('fresh');
      feedList.append(li);
    });
  } catch { /* the overview error state already explains */ }

  await load();

  let refreshTimer;
  const onEvent = ({ detail: event }) => {
    if (feedList.firstChild && !feedList.firstChild.querySelector('.risk, .status')) feedList.firstChild.remove();
    feedList.prepend(feedItem(event));
    while (feedList.children.length > 60) feedList.lastChild.remove();
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(load, 1500); // coalesce bursts into one refresh
  };
  window.addEventListener('sentinel:event', onEvent);

  return () => {
    clearTimeout(refreshTimer);
    window.removeEventListener('sentinel:event', onEvent);
  };
}
