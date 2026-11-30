// Small helpers the page scripts share.

/** csrfToken is the signed-in session's token, from <meta name="csrf-token">; empty when signed out. */
export function csrfToken() {
  const m = document.querySelector('meta[name="csrf-token"]');
  return m ? m.content : '';
}

/** api sends a same-origin JSON request and returns the parsed answer (null for 204). It throws an Error whose message is the server's sentence. */
export async function api(method, url, body, opts = {}) {
  const target = new URL(url, location.origin);
  if (target.origin !== location.origin) throw new Error('Refusing a cross-origin request.');
  const headers = { Accept: 'application/json' };
  const token = csrfToken();
  if (token) headers['X-CSRF-Token'] = token;
  const init = { method, credentials: 'same-origin', headers };
  if (opts.signal) init.signal = opts.signal;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(target, init);
  } catch (err) {
    if (err && err.name === 'AbortError') throw err; // the caller aborted it
    throw new Error('The server could not be reached.');
  }
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error((data.error && data.error.message) || `The server answered ${res.status}.`);
    err.code = data.error && data.error.code;
    throw err;
  }
  return data;
}
