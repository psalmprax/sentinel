import { api } from '../../shared/api.js';
import {
  busy, clear, confirmDialog, copyText, emptyState, errorState, field, formDialog, h, icon, relativeTime,
  skeletonRows, toast,
} from '../ui.js';

const SCOPES = [
  ['read', 'Read dashboards and reports'],
  ['score', 'Score transactions'],
  ['write', 'Change cases and rules'],
  ['admin', 'Manage keys and accounts'],
];

function revealKey(created, title) {
  const code = h('code', {}, created.key);
  return formDialog({
    title,
    description: 'Copy this key now. For security it is stored hashed and will not be shown again.',
    submitLabel: 'I have stored it',
    cancellable: false,
    fields: [
      h('div', { class: 'secret' }, code, h('button', { class: 'btn sm', type: 'button', onclick: () => copyText(created.key) }, icon('copy'), 'Copy')),
      h('p', { class: 'callout' }, `Key ID ${created.key_id}. Scopes: ${created.scopes.join(', ')}.`),
    ],
  });
}

export async function render(view, ctx) {
  const newBtn = h('button', { class: 'btn primary' }, icon('plus'), 'Create key');
  ctx.setHeader('API keys', 'Credentials for bank systems, gateways and analysts', [newBtn]);
  const pane = h('section', { class: 'pane' });
  clear(view, pane);

  newBtn.addEventListener('click', async () => {
    const created = await formDialog({
      title: 'Create an API key',
      description: 'Give each integration its own key so you can rotate or revoke it on its own.',
      submitLabel: 'Create key',
      fields: [
        field('Name', h('input', { class: 'input', name: 'name', required: true, minlength: 2, maxlength: 100, placeholder: 'e.g. Mobile app gateway' })),
        h('fieldset', { class: 'field', style: { border: 0, padding: 0, margin: 0 } }, h('legend', { style: { fontWeight: 600, fontSize: 'var(--step--1)', marginBottom: '6px' } }, 'Permissions'),
          SCOPES.map(([value, label]) => h('label', { class: 'check' },
            h('input', { type: 'checkbox', name: `scope_${value}`, checked: value === 'read' }), label))),
        h('div', { class: 'form-grid' },
          field('Requests per minute', h('input', { class: 'input', name: 'rate_limit', type: 'number', min: 1, value: 100 })),
          field('Expires after (days)', h('input', { class: 'input', name: 'expires_days', type: 'number', min: 1, placeholder: 'Never' }))),
      ],
      onSubmit: async (v) => {
        const scopes = SCOPES.map(([s]) => s).filter((s) => v[`scope_${s}`]);
        if (!v.name || v.name.trim().length < 2) throw new Error('Name the key so you can recognise it later.');
        if (!scopes.length) throw new Error('Choose at least one permission.');
        return api('/v1/admin/api-keys/', {
          method: 'POST',
          query: { name: v.name.trim(), scopes: scopes.join(','), rate_limit: v.rate_limit || 100, expires_days: v.expires_days || undefined },
        });
      },
    });
    if (created) {
      await revealKey(created, 'Key created');
      load();
    }
  });

  async function load() {
    clear(pane, skeletonRows(5));
    try {
      const keys = await api('/v1/admin/api-keys/');
      if (!keys.length) {
        clear(pane, emptyState('No managed keys yet', 'The deployment master key still works. Create per-integration keys so each can be revoked independently.',
          h('button', { class: 'btn primary', onclick: () => newBtn.click() }, 'Create key')));
        return;
      }
      clear(pane, h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['Name', 'Permissions', 'Status', 'Last used', 'Created', ''].map((c) => h('th', { scope: 'col' }, c)))),
        h('tbody', {}, keys.map((k) => {
          const expired = k.expires_at && new Date(k.expires_at) < new Date();
          const rotate = h('button', { class: 'btn sm', type: 'button', disabled: !k.is_active }, 'Rotate');
          const revoke = h('button', { class: 'btn sm ghost', type: 'button', disabled: !k.is_active }, 'Revoke');
          rotate.addEventListener('click', async () => {
            const ok = await confirmDialog({
              title: `Rotate ${k.name}?`,
              description: 'A new key is issued with the same permissions and the current one stops working immediately.',
              confirmLabel: 'Rotate key',
            });
            if (!ok) return;
            await busy(rotate, async () => {
              try {
                const created = await api(`/v1/admin/api-keys/${k.key_id}/rotate`, { method: 'POST' });
                await revealKey(created, 'Key rotated');
                load();
              } catch (err) {
                toast(err.message, { error: true });
              }
            });
          });
          revoke.addEventListener('click', async () => {
            const ok = await confirmDialog({
              title: `Revoke ${k.name}?`,
              description: 'Any system using this key will be refused from now on. This cannot be undone.',
              confirmLabel: 'Revoke key',
              danger: true,
            });
            if (!ok) return;
            try {
              await api(`/v1/admin/api-keys/${k.key_id}`, { method: 'DELETE' });
              toast(`${k.name} revoked`);
              load();
            } catch (err) {
              toast(err.message, { error: true });
            }
          });
          const status = !k.is_active ? ['dismissed', 'Revoked'] : expired ? ['reversed', 'Expired'] : ['pending', 'Active'];
          return h('tr', {},
            h('td', {}, h('span', { class: 'id' }, k.name), h('span', { class: 'sub' }, k.key_id)),
            h('td', {}, k.scopes.map((s) => h('span', { class: 'chip' }, s))),
            h('td', {}, h('span', { class: `status ${status[0] === 'pending' ? '' : status[0]}` }, status[1])),
            h('td', {}, relativeTime(k.last_used_at)),
            h('td', {}, relativeTime(k.created_at)),
            h('td', { style: { textAlign: 'right', whiteSpace: 'nowrap' } }, rotate, ' ', revoke));
        })))));
    } catch (err) {
      clear(pane, errorState(err, load));
    }
  }
  await load();
}
