// /settings: email and password (the account section), the single sign-on
// link and the session list. It is the page's one entry module: two-factor is
// js/mfa.js, imported below, and both share proof.js and webauthn.js. Text from the server is only ever set with
// textContent. The password change replaces this browser's session, and so
// its CSRF token: the page reloads afterwards.
import { pbToast } from '/static/vendor/patchbay/patchbay.mjs';
import { api } from './lib.js';
import { ask } from './proof.js';
import './mfa.js'; // the two-factor section; the page's only other script

const done = (title, body) => pbToast({ title, body, status: 'ok' });
const fail = (title, err) => pbToast({ title, body: err instanceof Error ? err.message : String(err), status: 'down' });

// bind runs send(FormData) when the form is submitted and shows the outcome
// in the form's status line.
function bind(form, send) {
  if (!form) return;
  const status = form.querySelector('[data-status-line]');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = form.querySelector('button[type=submit]');
    btn.disabled = true;
    status.textContent = 'saving…';
    try {
      await send(new FormData(form));
      status.textContent = 'saved';
    } catch (x) {
      status.textContent = x.message;
    } finally {
      btn.disabled = false;
    }
  });
}

const text = (f, k) => String(f.get(k) || '');

bind(document.querySelector('[data-settings-email]'), async (f) => {
  const email = text(f, 'email').trim();
  const res = await ask({
    title: 'Change your email address?', sub: 'Confirm it’s you. Reset links sent to the old address stop working, and it is told about the change.', go: 'Change email',
    run: (proof) => api('POST', '/api/me/email', { email, ...proof }).then(() => true),
  });
  if (!res) throw new Error('Not changed.');
  done('Email changed', 'Reset links sent to the old address no longer work.');
  setTimeout(() => location.reload(), 600);
});

bind(document.querySelector('[data-settings-password]'), async (f) => {
  await api('POST', '/api/me/password', { current: text(f, 'current'), new: text(f, 'new') });
  done('Password changed', 'Your other sessions were signed out.');
  setTimeout(() => location.reload(), 600);
});

// Sessions.
const sessions = document.getElementById('sessions');
sessions?.addEventListener('click', async (e) => {
  const b = e.target instanceof Element ? e.target.closest('button') : null;
  if (!b) return;
  try {
    if (b.matches('[data-session-revoke]')) {
      const row = b.closest('[data-session-row]');
      await api('DELETE', `/api/me/sessions/${encodeURIComponent(row.dataset.sessionId)}`);
      row.remove();
      done('Session signed out');
    } else if (b.matches('[data-sessions-revoke-others]')) {
      await api('DELETE', '/api/me/sessions');
      for (const row of sessions.querySelectorAll('[data-session-row]:not(:has([data-session-current]))')) row.remove();
      done('Other sessions signed out');
    }
  } catch (x) {
    fail('Not changed', x);
  }
});

// Single sign-on: link or unlink. Both ask "confirm it's you" first
// (proof.js). Linking then goes to the provider and comes back to
// /settings#sso.
document.querySelector('[data-sso-link]')?.addEventListener('click', (e) => {
  const name = e.currentTarget.dataset.ssoName;
  ask({
    title: `Link your ${name} account`, sub: `Then ${name} asks you to sign in there, and you come back here.`, go: `Continue to ${name}`,
    run: async (p) => {
      const res = await api('POST', '/api/me/sso/link', p);
      location.assign(res.url);
    },
  });
});

document.querySelector('[data-sso-unlink]')?.addEventListener('click', (e) => {
  const { ssoName: name, provider } = e.currentTarget.dataset;
  ask({
    title: `Unlink your ${name} account?`, sub: `You won't be able to sign in with ${name} until you link it again.`, go: 'Unlink',
    run: async (p) => {
      await api('POST', '/api/me/sso/unlink', { ...p, provider });
      location.reload();
    },
  });
});
