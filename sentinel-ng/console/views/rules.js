import { api } from '../../shared/api.js';
import { refreshThresholds, state } from '../state.js';
import { busy, clear, confirmDialog, errorState, field, h, humanize, icon, riskRail, skeletonRows, toast } from '../ui.js';

const GROUPS = {
  scoring: ['Scoring thresholds', 'Amounts and scores that decide when to review, step up or freeze.'],
  policy: ['CBN instant-payment controls', 'Device binding, the NGN 20,000 cool-down on new devices and accounts, customer opt-out and limits (circular of 12 March 2026).'],
  workflow: ['Investigation workflow', 'When cases open automatically and how long analysts have to decide.'],
  behaviour: ['Customer behaviour', 'Signals measured against each customer\'s own history and against mule patterns.'],
  session: ['Session and device signals', 'Signals from the bank\'s app during the payment, and the scam warnings customers see.'],
  consortium: ['Shared intelligence', 'Fraud indicators exchanged with other banks as one-way hashes.'],
  velocity: ['Velocity', 'How many transactions a sender may make before it counts as unusual.'],
  model: ['Machine-learning model', 'Blend the trained model into the rule score.'],
  kyc: ['KYC and AML screening', null],
  notification: ['Customer notifications', null],
};

function ruleRow(rule, onSaved) {
  const original = rule.rule_value;
  let control;
  let read;
  if (rule.type === 'boolean') {
    const input = h('input', { type: 'checkbox', role: 'switch', checked: original === 'true', 'aria-label': humanize(rule.rule_key) });
    control = h('label', { class: 'switch' }, input, h('span'));
    read = () => String(input.checked);
    input.addEventListener('change', () => markDirty());
  } else {
    const input = h('input', {
      class: 'input', value: original, inputmode: rule.type === 'text' ? 'text' : 'decimal',
      type: rule.type === 'text' ? 'text' : 'number',
      min: rule.min ?? undefined, max: rule.max ?? undefined, step: rule.type === 'integer' ? 1 : 'any',
      'aria-label': humanize(rule.rule_key),
    });
    control = input;
    read = () => input.value.trim();
    input.addEventListener('input', () => markDirty());
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') save.click(); });
  }

  const save = h('button', { class: 'btn sm primary', type: 'button', disabled: true, hidden: !state.can('write') }, 'Save');
  const error = h('p', { class: 'error', role: 'alert', hidden: true });
  const row = h('div', { class: 'rule' },
    h('div', {}, h('h3', {}, humanize(rule.rule_key)), h('p', {}, rule.description || ''),
      rule.default !== null && rule.default !== undefined
        ? h('p', {}, `Default ${rule.default}${rule.unit ? ` ${rule.unit}` : ''}`) : null),
    h('div', { class: 'control' }, control, rule.unit ? h('span', { class: 'unit' }, rule.unit) : null),
    save, error);

  const current = () => read();
  function markDirty() {
    const dirty = current() !== original;
    row.classList.toggle('dirty', dirty);
    save.disabled = !dirty;
    error.hidden = true;
    if (control.tagName === 'INPUT') control.setAttribute('aria-invalid', 'false');
  }

  save.addEventListener('click', () => busy(save, async () => {
    try {
      const res = await api(`/v1/admin/rules/${encodeURIComponent(rule.rule_key)}`, { method: 'PUT', body: { value: current() } });
      toast(`${humanize(rule.rule_key)} saved. New transactions use it within seconds.`);
      onSaved(rule.rule_key, res.new_value);
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
      if (control.tagName === 'INPUT') control.setAttribute('aria-invalid', 'true');
    }
  }));
  return row;
}

export async function render(view, ctx) {
  const resetBtn = h('button', { class: 'btn', hidden: !state.can('admin') }, icon('refresh'), 'Restore defaults');
  ctx.setHeader('Rules & lab', 'Test changes on history, run them silently on live traffic, then publish.', [resetBtn]);

  const preview = h('section', { class: 'pane', style: { marginBottom: '20px' } });
  const lab = h('div', { class: 'lab-grid' });
  const perf = h('section', { class: 'pane', style: { marginBottom: '20px' } });
  const calib = h('section', { class: 'pane', style: { marginBottom: '20px' } });
  const groups = h('div', {});
  clear(view, preview, lab, perf, calib, groups);
  let allRules = [];

  resetBtn.addEventListener('click', async () => {
    const ok = await confirmDialog({
      title: 'Restore every rule to its default?',
      description: 'Your tuned values will be replaced. The change is written to the audit log.',
      confirmLabel: 'Restore defaults',
      danger: true,
    });
    if (!ok) return;
    try {
      await api('/v1/admin/rules/reset', { method: 'POST' });
      toast('Rules restored to defaults');
      load();
    } catch (err) {
      toast(err.message, { error: true });
    }
  });

  function renderPreview() {
    const t = state.thresholds;
    clear(preview,
      h('div', { class: 'pane-head' }, h('h2', {}, 'Current decision bands'),
        h('span', { class: 'meta' }, `Review from ${t.review}, step-up MFA from ${t.mfa}, freeze from ${t.freeze}`)),
      h('div', { class: 'pane-body', style: { maxWidth: '720px' } }, riskRail(null, t)));
  }

  async function load() {
    clear(groups, skeletonRows(8));
    try {
      const [{ rules }] = await Promise.all([api('/v1/admin/rules'), refreshThresholds()]);
      allRules = rules;
      renderPreview();
      renderLab();
      renderPerformance();
      renderCalibration();
      const byCategory = {};
      rules.forEach((r) => (byCategory[r.category] ||= []).push(r));
      const order = [...Object.keys(GROUPS), ...Object.keys(byCategory).filter((c) => !GROUPS[c])];
      clear(groups, order.filter((c) => byCategory[c]).map((cat) => {
        const [title, blurb] = GROUPS[cat] || [humanize(cat), null];
        return h('section', { class: 'pane rule-group' },
          h('div', { class: 'pane-head' }, h('h2', {}, title), blurb ? h('span', { class: 'meta' }, blurb) : null),
          byCategory[cat].map((r) => ruleRow(r, async () => { await refreshThresholds(); load(); })));
      }));
    } catch (err) {
      clear(groups, errorState(err, load));
    }
  }
  /* ---------- Rule lab: backtest + shadow mode ---------- */
  function ruleSelect() {
    return h('select', { class: 'select', name: 'rule' }, allRules.filter((r) => r.type !== 'boolean')
      .map((r) => h('option', { value: r.rule_key, 'data-current': r.rule_value }, humanize(r.rule_key))));
  }

  function compareTable(cur, prop) {
    const row = (label, a, b, lowerIsBetter = true, fmtv = (v) => (v === null || v === undefined ? '—' : String(v))) => {
      let cls = '';
      if (typeof a === 'number' && typeof b === 'number' && a !== b) cls = (b > a) === lowerIsBetter ? 'delta-up' : 'delta-down';
      return h('tr', {}, h('td', {}, label), h('td', {}, fmtv(a)), h('td', { class: cls }, fmtv(b)));
    };
    const pct = (v) => (v === null || v === undefined ? '—' : `${v}%`);
    return h('table', { class: 'compare' },
      h('thead', {}, h('tr', {}, h('th', {}, ''), h('th', {}, 'Today'), h('th', {}, 'Proposed'))),
      h('tbody', {},
        row('Alerts', cur.alerts, prop.alerts),
        row('Alert rate', cur.alert_rate, prop.alert_rate, true, pct),
        row('Confirmed fraud caught', cur.confirmed_fraud_caught, prop.confirmed_fraud_caught, false),
        row('Known false positives', cur.known_false_positives, prop.known_false_positives),
        row('Precision', cur.precision, prop.precision, false, pct),
        ...['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((l) => row(humanize(l), cur.by_level[l], prop.by_level[l], l === 'LOW' ? false : true))));
  }

  async function renderLab() {
    // Backtest
    const sel = ruleSelect();
    const value = h('input', { class: 'input', name: 'value', inputmode: 'decimal' });
    const days = h('select', { class: 'select', name: 'days' }, [7, 30, 90].map((d) => h('option', { value: d }, `Last ${d} days`)));
    const syncValue = () => { value.value = sel.selectedOptions[0]?.dataset.current || ''; };
    sel.addEventListener('change', syncValue);
    syncValue();
    const run = h('button', { class: 'btn primary', type: 'button' }, 'Run backtest');
    const shadowBtn = h('button', { class: 'btn', type: 'button', hidden: !state.can('write') }, 'Run in shadow mode');
    const out = h('div', { style: { marginTop: '14px' } });
    run.addEventListener('click', () => busy(run, async () => {
      try {
        const r = await api('/v1/admin/rules/simulate', { method: 'POST', body: { overrides: { [sel.value]: value.value }, days: Number(days.value) } });
        clear(out,
          h('p', { style: { marginBottom: '8px' } }, r.current.transactions
            ? `Replayed ${r.current.transactions} transactions. ${r.delta.alerts === 0 ? 'Alert volume unchanged.' : `${Math.abs(r.delta.alerts)} ${r.delta.alerts > 0 ? 'more' : 'fewer'} alerts.`}`
            : 'No scored transactions in this period yet.'),
          r.advice ? h('div', { class: 'notice', style: { marginBottom: '10px' } }, h('strong', {}, 'This change can\'t be backtested'), r.advice) : null,
          compareTable(r.current, r.proposed),
          h('p', { style: { color: 'var(--muted)', fontSize: 'var(--step--1)', marginTop: '8px' } }, r.method));
      } catch (err) {
        clear(out, h('p', { class: 'callout', role: 'alert' }, err.message));
      }
    }));
    shadowBtn.addEventListener('click', () => busy(shadowBtn, async () => {
      try {
        await api('/v1/admin/rules/shadow', { method: 'PUT', body: { overrides: { [sel.value]: value.value } } });
        toast('Shadow mode started. Live decisions are unchanged.');
        renderLab();
      } catch (err) { toast(err.message, { error: true }); }
    }));

    // Shadow status
    const shadowPane = h('section', { class: 'pane' });
    clear(lab,
      h('section', { class: 'pane' },
        h('div', { class: 'pane-head' }, h('h2', {}, 'Backtest a change'), h('span', { class: 'meta' }, 'Nothing is changed until you save')),
        h('div', { class: 'pane-body' },
          h('div', { class: 'hint-row' }, field('Rule', sel), field('Proposed value', value), field('History', days)),
          h('div', { style: { display: 'flex', gap: '8px', marginTop: '12px' } }, run, shadowBtn), out)),
      shadowPane);
    try {
      const sh = await api('/v1/admin/rules/shadow');
      if (!sh.active) {
        clear(shadowPane, h('div', { class: 'pane-head' }, h('h2', {}, 'Shadow mode')),
          h('div', { class: 'pane-body' }, h('p', { style: { color: 'var(--muted)' } },
            'Off. Start it from a backtest to score live traffic with the candidate rules alongside the real ones, without affecting customers.')));
        return;
      }
      const promote = h('button', { class: 'btn primary', type: 'button', hidden: !state.can('admin') }, 'Publish to live');
      const stop = h('button', { class: 'btn', type: 'button', hidden: !state.can('write') }, 'Stop');
      promote.addEventListener('click', async () => {
        if (!(await confirmDialog({ title: 'Publish the shadow rules?', description: 'They replace the live values immediately and shadow mode stops.', confirmLabel: 'Publish to live' }))) return;
        await busy(promote, async () => {
          try { await api('/v1/admin/rules/shadow/promote', { method: 'POST' }); toast('Shadow rules are now live'); await refreshThresholds(); load(); } catch (err) { toast(err.message, { error: true }); }
        });
      });
      stop.addEventListener('click', () => busy(stop, async () => {
        try { await api('/v1/admin/rules/shadow', { method: 'PUT', body: { overrides: {} } }); toast('Shadow mode stopped'); renderLab(); } catch (err) { toast(err.message, { error: true }); }
      }));
      const levels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
      clear(shadowPane,
        h('div', { class: 'pane-head' }, h('h2', {}, 'Shadow mode is running'), h('span', { class: 'status pending' }, 'Live decisions unchanged')),
        h('div', { class: 'pane-body', style: { display: 'grid', gap: '12px' } },
          h('div', {}, Object.entries(sh.overrides).map(([k, v]) => h('span', { class: 'chip' }, `${humanize(k)}: ${v}`))),
          h('p', {}, sh.evaluated
            ? `${sh.evaluated} transactions evaluated. Shadow agrees with live ${sh.agreement_rate}% of the time; it would raise ${sh.shadow_alerts} alerts against ${sh.live_alerts} live.`
            : 'Waiting for the first transactions.'),
          sh.evaluated ? h('table', { class: 'compare' },
            h('thead', {}, h('tr', {}, h('th', {}, 'Live \u2193 / Shadow \u2192'), levels.map((l) => h('th', {}, humanize(l))))),
            h('tbody', {}, levels.map((live) => h('tr', {}, h('td', {}, humanize(live)),
              levels.map((sl) => h('td', { style: live === sl ? { fontWeight: 700 } : {} }, (sh.matrix[live] || {})[sl] || 0)))))) : null,
          h('div', { style: { display: 'flex', gap: '8px' } }, promote, stop)));
    } catch (err) {
      clear(shadowPane, errorState(err));
    }
  }

  async function renderPerformance() {
    clear(perf, h('div', { class: 'pane-head' }, h('h2', {}, 'How each signal performs'), h('span', { class: 'meta' }, 'Last 30 days, measured against analyst decisions')), skeletonRows(3));
    try {
      const { rules } = await api('/v1/admin/rules/performance', { query: { days: 30 } });
      const body = rules.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['Signal', 'Fired', 'Avg points', 'Confirmed fraud', 'False positives', 'Precision', ''].map((c, i) => h('th', { class: i > 0 && i < 6 ? 'num' : undefined }, c)))),
        h('tbody', {}, rules.slice(0, 15).map((r) => h('tr', {},
          h('td', {}, h('span', { class: 'id' }, humanize(r.code)), h('span', { class: 'sub' }, r.description)),
          h('td', { class: 'num' }, r.hits), h('td', { class: 'num' }, r.avg_points),
          h('td', { class: 'num' }, r.confirmed_fraud), h('td', { class: 'num' }, r.false_positives),
          h('td', { class: 'num' }, h('span', { class: 'precision' }, r.precision === null ? '—' : `${r.precision}%`)),
          h('td', {}, r.recommendation ? h('span', { class: `status ${r.recommendation.startsWith('Strong') ? 'dismissed' : 'reversed'}` }, r.recommendation) : null))))))
        : h('div', { class: 'pane-body' }, h('p', { style: { color: 'var(--muted)' } }, 'No signals have fired in the last 30 days.'));
      clear(perf, perf.firstChild, body);
    } catch (err) {
      clear(perf, errorState(err));
    }
  }

  async function renderCalibration() {
    const head = h('div', { class: 'pane-head' }, h('div', {}, h('h2', {}, 'What scores mean on your traffic'),
      h('p', { class: 'pane-sub' }, 'Share of labelled payments in each score band that were confirmed fraud, last 90 days. Use it to set thresholds from evidence.')));
    clear(calib, head, skeletonRows(3));
    try {
      const c = await api('/v1/admin/rules/calibration', { query: { days: 90 } });
      if (!c.labelled) {
        clear(calib, head, h('div', { class: 'pane-body' }, h('p', { style: { color: 'var(--muted)' } },
          'No labelled outcomes yet. Decisions on investigations and disputes build this table.')));
        return;
      }
      const max = Math.max(...c.bands.map((b) => b.fraud_rate || 0), 0.01);
      const rows = c.bands.map((b) => h('tr', {},
        h('td', {}, b.band), h('td', { class: 'num' }, b.transactions), h('td', { class: 'num' }, b.labelled),
        h('td', { class: 'num' }, b.fraud),
        h('td', {}, b.fraud_rate === null ? '—' : h('div', { class: 'bar-cell' },
          h('i', { style: { width: `${Math.round((b.fraud_rate / max) * 100)}%` } }), `${(b.fraud_rate * 100).toFixed(0)}%`))));
      const s = c.suggestion;
      clear(calib, head,
        h('div', { class: 'pane-body stack' },
          s ? h('div', { class: 'notice info' }, h('strong', {}, `Evidence supports an alert threshold of ${s.auto_alert_score} (now ${c.current_alert_score})`),
            `${s.note} It would alert on ${(s.alert_rate * 100).toFixed(1)}% of payments and catch ${s.recall === null ? '—' : `${(s.recall * 100).toFixed(0)}%`} of known fraud.`)
            : h('div', { class: 'notice' }, h('strong', {}, 'Not enough labelled outcomes for a recommendation'), 'Keep deciding investigations and disputes.'),
          h('p', { style: { color: 'var(--muted)', fontSize: 'var(--step--1)' } }, c.caveat)),
        h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
          h('thead', {}, h('tr', {}, ['Score band', 'Payments', 'Labelled', 'Fraud', 'Fraud rate'].map((t, i) => h('th', { class: i && i < 4 ? 'num' : undefined }, t)))),
          h('tbody', {}, rows))));
    } catch (err) {
      clear(calib, head, errorState(err));
    }
  }

  await load();
}
