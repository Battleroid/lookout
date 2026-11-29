// /settings: email and password (the account section), the single sign-on
// link and the session list. Two-factor is js/mfa.js, loaded by the page too;
// this file never imports it. Text from the server is only ever set with
// textContent. The password change replaces this browser's session, and so
// its CSRF token: the page reloads afterwards.
import { pbToast } from '/static/vendor/patchbay/patchbay.mjs';
import { api } from './lib.js';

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
  await api('POST', '/api/me/email', { email: text(f, 'email').trim(), current: text(f, 'current'), code: text(f, 'code').trim() });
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
// (dialog#sso-proof: the password and a second factor; an account with no
// password sends nothing, and a recent sign-in covers it). Linking goes to the
// provider and comes back to /settings#sso.
const proofDlg = document.getElementById('sso-proof');
let pending = null; // { run, passkey }

function showErr(msg) {
  const box = proofDlg.querySelector('[data-sso-err]');
  box.querySelector('[data-sso-err-text]').textContent = msg || '';
  box.hidden = !msg;
}

function proof() {
  const f = new FormData(proofDlg.querySelector('form'));
  return { current: text(f, 'current'), code: text(f, 'code').trim(), passkey: pending?.passkey || '' };
}

function ask(title, sub, go, run) {
  proofDlg.querySelector('form').reset();
  proofDlg.querySelector('[data-sso-proof-title]').textContent = title;
  proofDlg.querySelector('[data-sso-proof-sub]').textContent = sub;
  proofDlg.querySelector('[data-sso-proof-go]').textContent = go;
  showErr('');
  pending = { run, passkey: '' };
  proofDlg.showModal();
  proofDlg.querySelector('input[name=current]')?.focus();
}

async function runProof(btn) {
  const form = proofDlg.querySelector('form');
  if (!form.reportValidity()) return;
  showErr('');
  btn.disabled = true;
  try {
    await pending.run(proof());
  } catch (x) {
    showErr(x.message);
    pending.passkey = ''; // a proof works once
  } finally {
    btn.disabled = false;
  }
}

if (proofDlg) {
  proofDlg.querySelector('form').addEventListener('submit', (e) => {
    if (e.submitter?.value !== 'go') return; // Cancel and Close just close
    e.preventDefault();
    runProof(e.submitter);
  });
  proofDlg.addEventListener('close', () => {
    pending = null;
  });
  const pk = proofDlg.querySelector('[data-sso-proof-passkey]');
  if (pk) {
    // The same module mfa.js imports: the browser loads it once.
    import('./webauthn.js').then(({ assertion, message, supported }) => {
      if (supported()) pk.hidden = false;
      pk.addEventListener('click', async () => {
        const pw = proofDlg.querySelector('input[name=current]');
        if (pw && !pw.reportValidity()) return;
        showErr('');
        try {
          const opts = await api('POST', '/api/me/mfa/reauth/passkey');
          pending.passkey = JSON.stringify(await assertion(opts));
        } catch (x) {
          showErr(message(x) || x.message);
          return;
        }
        runProof(proofDlg.querySelector('[data-sso-proof-go]'));
      });
    });
  }
}

document.querySelector('[data-sso-link]')?.addEventListener('click', (e) => {
  const name = e.currentTarget.dataset.ssoName;
  ask(`Link your ${name} account`, `Then ${name} asks you to sign in there, and you come back here.`, `Continue to ${name}`, async (p) => {
    const res = await api('POST', '/api/me/sso/link', p);
    location.assign(res.url);
  });
});

document.querySelector('[data-sso-unlink]')?.addEventListener('click', (e) => {
  const { ssoName: name, provider } = e.currentTarget.dataset;
  ask(`Unlink your ${name} account?`, `You won't be able to sign in with ${name} until you link it again.`, 'Unlink', async (p) => {
    await api('POST', '/api/me/sso/unlink', { ...p, provider });
    proofDlg.close();
    location.assign('/settings#sso');
    location.reload();
  });
});
