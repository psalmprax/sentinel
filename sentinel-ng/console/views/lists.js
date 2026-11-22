import { api } from '../../shared/api.js';
import { state } from '../state.js';
import {
  busy, clear, confirmDialog, debounce, emptyState, entityLink, errorState, field, formDialog, h, humanize, icon,
  relativeTime, skeletonRows, toast,
} from '../ui.js';

const LISTS = [
  ['block', 'Block', 'Stopped at the edge and in the core'],
  ['watch', 'Watch', 'Adds 15 points so activity gets reviewed'],
  ['allow', 'Allow', 'Trusted beneficiaries; suppresses first-payment and fan-in signals'],
];
const ENTITY_TYPES = ['account', 'device', 'ip', 'phone', 'bvn', 'terminal'];

export async function render(view, ctx) {
  let listType = ctx.params.get('list') || 'block';
  let q = '';
  const canWrite = state.can('write');
  const addBtn = h('button', { class: 'btn primary' }, icon('plus'), 'Add entry');
  const importBtn = h('button', { class: 'btn' }, icon('upload'), 'Import CSV');
  ctx.setHeader('Lists', 'Act on intelligence immediately: block, watch or trust specific accounts, devices and IPs',
    canWrite ? [importBtn, addBtn] : []);
  if (!state.can('admin')) importBtn.hidden = true;

  const tabs = h('div', { class: 'segmented', role: 'group', 'aria-label': 'Choose list' },
    LISTS.map(([value, label]) => h('button', {
      type: 'button', 'aria-pressed': String(value === listType),
      onclick: (e) => {
        listType = value;
        tabs.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b === e.currentTarget)));
        ctx.replaceParams({ list: listType });
        load();
      },
    }, label)));
  const search = h('input', { class: 'input', type: 'search', placeholder: 'Search value', 'aria-label': 'Search list' });
  search.addEventListener('input', debounce(() => { q = search.value.trim(); load(); }, 250));
  const blurb = h('p', { style: { color: 'var(--muted)', margin: '-6px 0 14px' } });
  const pane = h('section', { class: 'pane' });
  clear(view, h('div', { class: 'toolbar' }, tabs, search), blurb, pane);

  addBtn.addEventListener('click', async () => {
    const entry = await formDialog({
      title: 'Add a list entry',
      description: 'Takes effect on the next transaction (within about 5 seconds).',
      submitLabel: 'Add entry',
      fields: [
        h('div', { class: 'form-grid' },
          field('List', h('select', { class: 'select', name: 'list_type' },
            LISTS.map(([v, l]) => h('option', { value: v, selected: v === listType }, l)))),
          field('Type', h('select', { class: 'select', name: 'entity_type' },
            ENTITY_TYPES.map((t) => h('option', { value: t }, humanize(t)))))),
        field('Value', h('input', { class: 'input', name: 'value', required: true, placeholder: 'e.g. ACC_0042 or 41.58.0.12' })),
        field('Reason', h('input', { class: 'input', name: 'reason', placeholder: 'Why this entry exists' })),
        h('div', { class: 'form-grid' },
          field('Source', h('input', { class: 'input', name: 'source', placeholder: 'e.g. NIBSS POI portal' })),
          field('Expires after (days)', h('input', { class: 'input', name: 'days', type: 'number', min: 1, placeholder: 'Never' }))),
      ],
      onSubmit: (v) => {
        if (!v.value?.trim()) throw new Error('Enter the value to list.');
        return api('/v1/admin/lists/', {
          method: 'POST',
          body: { list_type: v.list_type, entity_type: v.entity_type, value: v.value.trim(), reason: v.reason || null,
            source: v.source || null, expires_in_days: v.days ? Number(v.days) : null },
        });
      },
    });
    if (entry) { toast(`${entry.value} added to the ${entry.list_type} list`); load(); }
  });

  importBtn.addEventListener('click', async () => {
    const result = await formDialog({
      title: 'Import a list',
      description: 'One entry per line: type,value,reason,expires_in_days. Types: account, device, ip, phone, bvn, terminal.',
      submitLabel: 'Import',
      fields: [
        field('Add to', h('select', { class: 'select', name: 'list_type' },
          LISTS.map(([v, l]) => h('option', { value: v, selected: v === listType }, l)))),
        field('Source', h('input', { class: 'input', name: 'source', placeholder: 'e.g. NIBSS Person of Interest export' })),
        field('CSV', h('textarea', { class: 'textarea', name: 'csv', rows: 8, required: true,
          placeholder: 'account,0123456789,NIBSS POI\nphone,08031234567,SIM swap syndicate,90' })),
      ],
      onSubmit: async (v) => {
        if (!v.csv?.trim()) throw new Error('Paste at least one line.');
        return api('/v1/admin/lists/import', { method: 'POST', body: { list_type: v.list_type, csv_text: v.csv, source: v.source || 'import' } });
      },
    });
    if (result) {
      toast(`${result.added} imported${result.errors.length ? `, ${result.errors.length} lines skipped` : ''}`, { error: !!result.errors.length && !result.added });
      load();
    }
  });

  async function load() {
    blurb.textContent = LISTS.find(([v]) => v === listType)[2];
    clear(pane, skeletonRows(5));
    try {
      const { entries } = await api('/v1/admin/lists/', { query: { list_type: listType, q, limit: 500 } });
      if (!entries.length) {
        clear(pane, emptyState(q ? 'No matching entries' : `The ${listType} list is empty`,
          listType === 'block' ? 'Block mule accounts and compromised devices as soon as you learn about them.' : null,
          canWrite ? h('button', { class: 'btn primary', onclick: () => addBtn.click() }, 'Add entry') : null));
        return;
      }
      clear(pane, h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['Value', 'Type', 'Reason', 'Added', 'Expires', ''].map((c) => h('th', { scope: 'col' }, c)))),
        h('tbody', {}, entries.map((e) => {
          const remove = h('button', { class: 'btn sm ghost', type: 'button', hidden: !canWrite }, 'Remove');
          remove.addEventListener('click', async () => {
            if (!(await confirmDialog({ title: `Remove ${e.value}?`, description: 'It will stop affecting scores within seconds.', confirmLabel: 'Remove' }))) return;
            await busy(remove, async () => {
              try {
                await api(`/v1/admin/lists/${e.id}`, { method: 'DELETE' });
                toast(`${e.value} removed`);
                load();
              } catch (err) { toast(err.message, { error: true }); }
            });
          });
          return h('tr', {},
            h('td', {}, h('span', { class: 'id' }, e.entity_type === 'account' ? entityLink(e.value) : e.value),
              e.source ? h('span', { class: 'sub' }, e.source) : null),
            h('td', {}, humanize(e.entity_type)),
            h('td', { class: 'truncate' }, e.reason || '—'),
            h('td', {}, relativeTime(e.created_at), h('span', { class: 'sub' }, e.created_by || '')),
            h('td', {}, e.expires_at ? new Date(e.expires_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) : 'Never'),
            h('td', { style: { textAlign: 'right' } }, remove));
        })))));
    } catch (err) {
      clear(pane, errorState(err, load));
    }
  }
  await load();
}
