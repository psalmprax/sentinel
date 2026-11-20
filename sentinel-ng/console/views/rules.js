import { api } from '../../shared/api.js';
import { refreshThresholds, state } from '../state.js';
import { busy, clear, confirmDialog, errorState, h, humanize, icon, riskRail, skeletonRows, toast } from '../ui.js';

const GROUPS = {
  scoring: ['Scoring thresholds', 'Amounts and scores that decide when to review, step up or freeze.'],
  velocity: ['Velocity', 'How many transactions a sender may make before it counts as unusual.'],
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

  const save = h('button', { class: 'btn sm primary', type: 'button', disabled: true }, 'Save');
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
  const resetBtn = h('button', { class: 'btn' }, icon('refresh'), 'Restore defaults');
  ctx.setHeader('Rules', 'Tune the risk engine. Changes apply to new transactions without a deployment.', [resetBtn]);

  const preview = h('section', { class: 'pane', style: { marginBottom: '20px' } });
  const groups = h('div', {});
  clear(view, preview, groups);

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
      renderPreview();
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
  await load();
}
