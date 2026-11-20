/* OIDC Authorization Code + PKCE for the analyst console (no client secret in the browser). */

const PKCE_KEY = 'sentinel.pkce';

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomString(length = 64) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return base64url(bytes).slice(0, length);
}

function redirectUri() {
  return `${window.location.origin}${window.location.pathname}`;
}

export async function startSso(config) {
  if (!config?.authorize_url || !config?.client_id) {
    throw new Error('Single sign-on is enabled on the server but OIDC_AUTHORIZE_URL or OIDC_CLIENT_ID is missing.');
  }
  const verifier = randomString(64);
  const state = randomString(24);
  const challenge = base64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier, state, tokenUrl: config.token_url, clientId: config.client_id }));
  const url = new URL(config.authorize_url);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: config.client_id,
    redirect_uri: redirectUri(),
    scope: config.scope || 'openid profile email',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state,
  }).toString();
  window.location.assign(url.toString());
}

/** Completes the redirect. Returns a token, null when not a callback, or throws. */
export async function completeSso() {
  const params = new URLSearchParams(window.location.search);
  if (!params.has('code') && !params.has('error')) return null;
  const saved = JSON.parse(sessionStorage.getItem(PKCE_KEY) || 'null');
  sessionStorage.removeItem(PKCE_KEY);
  history.replaceState(null, '', `${window.location.pathname}${window.location.hash}`);

  if (params.has('error')) throw new Error(params.get('error_description') || params.get('error'));
  if (!saved || saved.state !== params.get('state')) throw new Error('Sign-in response did not match this browser session. Try again.');

  const response = await fetch(saved.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.get('code'),
      redirect_uri: redirectUri(),
      client_id: saved.clientId,
      code_verifier: saved.verifier,
    }),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error_description || data.error || 'The identity provider refused the sign-in.');
  // Prefer a JWT access token; fall back to the ID token for IdPs that issue opaque access tokens.
  const isJwt = (t) => typeof t === 'string' && t.split('.').length === 3;
  const token = isJwt(data.access_token) ? data.access_token : data.id_token;
  if (!token) throw new Error('The identity provider did not return a usable token.');
  return token;
}
