import { api } from '../shared/api.js';

/** Shared, lazily loaded console state. */
const IMPLIED = { admin: ['admin', 'write', 'read'], write: ['write', 'read'], read: ['read'], score: ['score'] };

export const state = {
  thresholds: { review: 30, mfa: 50, freeze: 80 },
  pendingCount: 0,
  slaBreached: 0,
  me: null,
  listeners: new Set(),
  /** Whether the signed-in principal holds a permission (mirrors the server policy). */
  can(scope) {
    const scopes = this.me?.scopes || ['*'];
    if (scopes.includes('*')) return true;
    return scopes.some((s) => (IMPLIED[s] || [s]).includes(scope));
  },
};

export async function refreshWhoami() {
  try {
    state.me = await api('/v1/auth/whoami');
  } catch {
    state.me = null;
  }
  return state.me;
}

export async function refreshThresholds() {
  try {
    const { rules } = await api('/v1/admin/rules');
    const value = (key, fallback) => Number(rules.find((r) => r.rule_key === key)?.rule_value ?? fallback);
    state.thresholds = {
      review: value('review_threshold_score', 30),
      mfa: value('mfa_threshold_score', 50),
      freeze: value('auto_freeze_score', 80),
    };
  } catch {
    /* keep defaults */
  }
  return state.thresholds;
}

export async function refreshPendingCount() {
  try {
    const { cases } = await api('/v1/admin/cases', { query: { status: 'pending', limit: 500 } });
    state.pendingCount = cases.length;
    state.slaBreached = cases.filter((c) => c.sla_state === 'breached').length;
  } catch {
    /* ignore */
  }
  state.listeners.forEach((fn) => fn(state));
  return state.pendingCount;
}

export function onStateChange(fn) {
  state.listeners.add(fn);
  return () => state.listeners.delete(fn);
}
