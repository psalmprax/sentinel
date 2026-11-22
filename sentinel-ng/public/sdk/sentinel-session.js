/*!
 * SentinelNG session SDK (web) v2.4.0
 *
 * Observes how a payment is made — never what is typed — so SentinelNG can spot
 * coached (APP) scams, remote-control sessions and bots.
 *
 * What it collects
 *   pasted_fields        names of payment fields that received a paste
 *   typing               keystroke count and timing in those fields (no key values)
 *   pointer              pointer moves, clicks, clicks with no preceding movement
 *   session_duration_ms  time from start() to payload()
 *   focus_changes        times the page was hidden (customer switched app or tab)
 *   hidden_ms            total time hidden
 *   automation           navigator.webdriver
 *   timezone, language
 *   device_id            random ID kept in localStorage, else a hash of stable browser traits
 *
 * Usage
 *   const s = SentinelSession.start({
 *     accountId: 'CUST_123',
 *     fields: { beneficiary_account: '#acct', amount: '#amount', narration: '#narration' },
 *   });
 *   // when the customer presses Pay:
 *   const payload = await s.payload();
 *   await fetch('/your-backend/session-signals', { method: 'POST', body: JSON.stringify(payload) });
 *   // your backend forwards it to POST /v1/session/signals with its API key, then scores the
 *   // transaction with `session_id: payload.session_id`.
 *
 * Never put a SentinelNG API key in browser code; send through your own backend.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.SentinelSession = api;
})(typeof globalThis !== 'undefined' ? globalThis : typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const VERSION = '2.4.0';
  const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());

  function randomId() {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID();
    return 'xxxxxxxxxxxx4xxxyxxxxxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = (Math.random() * 16) | 0;
      return (c === 'x' ? r : (r & 0x3) | 0x8).toString(16);
    });
  }

  async function sha256(text) {
    if (typeof crypto === 'undefined' || !crypto.subtle) return null;
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function deviceId() {
    try {
      let id = localStorage.getItem('sng_did');
      if (!id) {
        id = 'web-' + randomId();
        localStorage.setItem('sng_did', id);
      }
      return id;
    } catch (_) {
      const traits = [
        navigator.userAgent, navigator.language, navigator.platform, navigator.hardwareConcurrency,
        navigator.deviceMemory, screen.width, screen.height, screen.colorDepth,
        Intl.DateTimeFormat().resolvedOptions().timeZone,
      ].join('|');
      const hash = await sha256(traits);
      return hash ? 'webfp-' + hash.slice(0, 32) : null;
    }
  }

  function stats(values) {
    if (!values.length) return { mean: 0, std: 0 };
    const mean = values.reduce((a, b) => a + b, 0) / values.length;
    const variance = values.reduce((a, b) => a + (b - mean) ** 2, 0) / values.length;
    return { mean, std: Math.sqrt(variance) };
  }

  function start(options) {
    const opts = options || {};
    if (!opts.accountId) throw new Error('SentinelSession.start: accountId is required');
    const fields = opts.fields || {};
    const sessionId = opts.sessionId || 'sng-' + randomId();
    const startedAt = now();
    const pasted = new Set();
    const keyTimes = [];
    let moves = 0;
    let clicks = 0;
    let blindClicks = 0;
    let lastMove = -Infinity;
    let focusChanges = 0;
    let hiddenMs = 0;
    let hiddenSince = typeof document !== 'undefined' && document.hidden ? now() : null;
    const cleanups = [];

    const on = (target, type, fn, opt) => {
      target.addEventListener(type, fn, opt);
      cleanups.push(() => target.removeEventListener(type, fn, opt));
    };

    Object.entries(fields).forEach(([name, selector]) => {
      const el = typeof selector === 'string' ? document.querySelector(selector) : selector;
      if (!el) return;
      on(el, 'paste', () => pasted.add(name));
      on(el, 'keydown', (e) => {
        // Timing only. Modifier and navigation keys are ignored; the key itself is never read.
        if (e.key && e.key.length > 1 && e.key !== 'Backspace') return;
        keyTimes.push(now());
      });
    });

    on(document, 'pointermove', () => { moves += 1; lastMove = now(); }, { passive: true });
    on(document, 'pointerdown', (e) => {
      clicks += 1;
      if (e.pointerType === 'mouse' && now() - lastMove > 1000) blindClicks += 1;
    }, { passive: true });
    on(document, 'visibilitychange', () => {
      if (document.hidden) {
        focusChanges += 1;
        hiddenSince = now();
      } else if (hiddenSince !== null) {
        hiddenMs += now() - hiddenSince;
        hiddenSince = null;
      }
    });

    function signals() {
      const intervals = [];
      for (let i = 1; i < keyTimes.length; i += 1) {
        const gap = keyTimes[i] - keyTimes[i - 1];
        if (gap < 5000) intervals.push(gap); // pauses between fields aren't typing rhythm
      }
      const rhythm = stats(intervals);
      const away = hiddenMs + (hiddenSince !== null ? now() - hiddenSince : 0);
      let tz = null;
      try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (_) { /* unavailable */ }
      return {
        pasted_fields: Array.from(pasted),
        typing: {
          keystrokes: keyTimes.length,
          mean_interval_ms: Math.round(rhythm.mean),
          std_interval_ms: Math.round(rhythm.std),
        },
        pointer: { moves, clicks, clicks_without_movement: blindClicks },
        session_duration_ms: Math.round(now() - startedAt),
        focus_changes: focusChanges,
        hidden_ms: Math.round(away),
        automation: navigator.webdriver === true,
        timezone: tz,
        language: navigator.language || null,
      };
    }

    return {
      sessionId,
      /** Signals so far, ready for POST /v1/session/signals. `extra` merges native or test signals. */
      async payload(extra) {
        return {
          session_id: sessionId,
          account_id: String(opts.accountId),
          device_id: await deviceId(),
          platform: 'web',
          signals: { ...signals(), ...(extra || {}) },
          sdk_version: VERSION,
        };
      },
      /** Stop listening (call after the payment is submitted or abandoned). */
      stop() {
        cleanups.splice(0).forEach((fn) => fn());
      },
    };
  }

  return { start, version: VERSION };
});
