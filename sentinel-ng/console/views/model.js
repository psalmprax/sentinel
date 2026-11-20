import { api } from '../../shared/api.js';
import { state } from '../state.js';
import { busy, clear, errorState, fmt, h, humanize, icon, s, skeletonRows, toast } from '../ui.js';

function distributionChart(baseline, recent, bins) {
  const W = 640; const H = 200; const pad = { l: 30, r: 8, t: 10, b: 26 };
  const n = bins.length - 1;
  const max = Math.max(0.05, ...(baseline || []), ...(recent || []));
  const bw = (W - pad.l - pad.r) / n;
  const y = (v) => pad.t + (H - pad.t - pad.b) * (1 - v / max);
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Score distribution, previous 7 days compared with the last 24 hours' });
  [0, 0.5, 1].forEach((f) => svg.append(
    s('line', { class: 'grid', x1: pad.l, x2: W - pad.r, y1: y(max * f), y2: y(max * f) }),
    s('text', { class: 'axis', x: pad.l - 4, y: y(max * f) + 4, 'text-anchor': 'end' }, `${Math.round(max * f * 100)}%`)));
  for (let i = 0; i < n; i++) {
    const x = pad.l + i * bw;
    if (baseline) svg.append(s('rect', { x: x + bw * 0.12, width: bw * 0.36, y: y(baseline[i]), height: y(0) - y(baseline[i]), fill: '#c9d6cf', rx: 2 }));
    if (recent) svg.append(s('rect', { x: x + bw * 0.52, width: bw * 0.36, y: y(recent[i]), height: y(0) - y(recent[i]), fill: 'var(--ink)', rx: 2 }));
    svg.append(s('text', { class: 'axis', x: x + bw / 2, y: H - 8, 'text-anchor': 'middle' }, `${bins[i]}`));
  }
  return svg;
}

export async function render(view, ctx) {
  ctx.setHeader('Model health', 'Is the engine behaving the way it did last week?', [
    h('button', { class: 'btn', onclick: () => render(view, ctx) }, icon('refresh'), 'Refresh'),
  ]);
  clear(view, skeletonRows(8));
  let data;
  try {
    data = await api('/v1/admin/model-health');
  } catch (err) {
    clear(view, errorState(err, () => render(view, ctx)));
    return;
  }
  const d = data.drift;
  const ml = data.ml;
  const statusTone = { stable: 'dismissed', 'moderate shift': 'pending', 'significant shift': 'reversed' }[d.status] || '';

  const toggles = [];
  if (state.can('write')) {
    const toggle = h('button', { class: `btn ${ml.enabled ? '' : 'primary'}`, type: 'button' }, ml.enabled ? 'Turn off model blending' : 'Blend the model into scores');
    toggle.addEventListener('click', () => busy(toggle, async () => {
      try {
        await api('/v1/admin/rules/ml_enabled', { method: 'PUT', body: { value: !ml.enabled } });
        toast(ml.enabled ? 'Model blending turned off' : 'Model blending turned on');
        render(view, ctx);
      } catch (err) { toast(err.message, { error: true }); }
    }));
    toggles.push(toggle);
  }

  clear(view,
    h('section', { class: 'kpis', style: { gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' } },
      h('div', { class: 'kpi' }, h('div', { class: 'label' }, 'Score drift (PSI)'),
        h('div', { class: 'value' }, d.psi === null ? '—' : d.psi.toFixed(3)),
        h('div', { class: 'note' }, d.status ? h('span', { class: `status ${statusTone}` }, humanize(d.status)) : 'Needs 24 h and 7 days of data')),
      h('div', { class: 'kpi' }, h('div', { class: 'label' }, 'Alert rate, last 24 h'),
        h('div', { class: 'value' }, fmt.pct(data.alert_rate.last_24h)), h('div', { class: 'note' }, `Previous 7 days ${fmt.pct(data.alert_rate.previous_7d)}`)),
      h('div', { class: 'kpi' }, h('div', { class: 'label' }, 'Model'),
        h('div', { class: 'value', style: { fontSize: 'var(--step-2)' } }, ml.model.available ? ({ xgboost: 'XGBoost', statistical_fallback: 'Logistic fallback' }[ml.model.type] || humanize(ml.model.type || 'trained')) : 'Not trained'),
        h('div', { class: 'note' }, ml.model.trained_at ? `Trained ${new Date(ml.model.trained_at).toLocaleDateString('en-GB')}` : 'Train from the ML API')),
      h('div', { class: 'kpi' }, h('div', { class: 'label' }, 'Model blending'),
        h('div', { class: 'value', style: { fontSize: 'var(--step-2)' } }, ml.enabled ? `On, ${Math.round((ml.blend_weight || 0) * 100)}%` : 'Off'),
        h('div', { class: 'note' }, ml.avg_probability_24h !== null ? `Average probability ${(ml.avg_probability_24h * 100).toFixed(1)}%` : 'No model scores in 24 h'))),
    h('div', { class: 'overview-grid' },
      h('section', { class: 'pane' },
        h('div', { class: 'pane-head' }, h('h2', {}, 'Score distribution'),
          h('div', { class: 'legend' }, h('span', {}, h('i', { style: { background: '#c9d6cf' } }), `Previous 7 days (${fmt.int(d.baseline_count)})`),
            h('span', {}, h('i', { style: { background: 'var(--ink)' } }), `Last 24 h (${fmt.int(d.recent_count)})`))),
        h('div', { class: 'pane-body' }, d.recent_distribution || d.baseline_distribution
          ? distributionChart(d.baseline_distribution, d.recent_distribution, d.bins)
          : h('p', { style: { color: 'var(--muted)' } }, 'Not enough scored transactions yet.'))),
      h('section', { class: 'pane' },
        h('div', { class: 'pane-head' }, h('h2', {}, 'Reading this page')),
        h('div', { class: 'pane-body narrative', style: { display: 'grid', gap: '10px' } },
          h('p', {}, 'PSI compares how scores are spread today with the week before. Below 0.1 is stable; 0.1 to 0.25 deserves a look; above 0.25 means customer behaviour, fraud patterns or a rule change has shifted the population.'),
          h('p', {}, 'A rising alert rate with a stable PSI usually means a fraud wave. A shifted PSI with a stable alert rate usually means a data or integration change.'),
          ml.model.metrics && Object.keys(ml.model.metrics).length
            ? h('p', {}, `Model validation: ${Object.entries(ml.model.metrics).filter(([, v]) => typeof v === 'number').slice(0, 4)
              .map(([k, v]) => `${humanize(k)} ${v <= 1 ? (v * 100).toFixed(1) + '%' : v}`).join(', ')}.`) : null,
          h('div', { style: { display: 'flex', gap: '8px' } }, toggles)))));
}
