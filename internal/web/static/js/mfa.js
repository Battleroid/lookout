// Settings, two-factor authentication (the [data-mfa] section):
// authenticator app (TOTP) setup with the kit's QR code, passkeys,
// recovery codes. Every change asks "confirm it's you" through proof.js (the
// password and, once a factor is on, a code or a passkey), whose answer is
// sent with the change as accounts.Proof. The page reloads after
// a change so it always shows the server's view.
import { pbQRCode, pbToast } from '/static/vendor/patchbay/patchbay.mjs';
import { api } from './lib.js';
import { attestation, supported } from './webauthn.js';
import { ask } from './proof.js';

const root = document.querySelector('[data-mfa]');

const fail = (title, err) => pbToast({ title, body: err instanceof Error ? err.message : String(err), status: 'down' });
const done = (title, body) => pbToast({ title, body, status: 'ok' });

// Enter in a field clicks the dialog's main button, not the head's Close.
function enterClicks(dlg, pick) {
  dlg.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.defaultPrevented || e.isComposing) return;
    const t = e.target;
    if (!(t instanceof HTMLInputElement) || ['checkbox', 'radio', 'button', 'submit', 'reset'].includes(t.type)) return;
    e.preventDefault();
    const b = pick(t);
    if (b && !b.disabled) b.click();
  });
}

function errBox(dlg) {
  const box = dlg.querySelector('[data-mfa-err]');
  return (msg) => {
    box.querySelector('[data-mfa-err-text]').textContent = msg || '';
    box.hidden = !msg;
  };
}

// Recovery codes, shown once. Closing the dialog reloads the page.
const codesDlg = document.getElementById('mfa-codes');
function showCodes(codes) {
  const list = codesDlg.querySelector('[data-mfa-codes]');
  list.replaceChildren(...codes.map((c) => Object.assign(document.createElement('li'), { textContent: c })));
  const copy = codesDlg.querySelector('[data-mfa-codes-copy]');
  if (copy) copy.dataset.copyValue = codes.join('\n'); // the kit's Copy would join the items with nothing
  codesDlg.addEventListener('close', () => location.reload(), { once: true });
  codesDlg.showModal();
}
codesDlg?.querySelector('[data-mfa-codes-download]')?.addEventListener('click', () => {
  const codes = [...codesDlg.querySelectorAll('[data-mfa-codes] li')].map((li) => li.textContent);
  const text = `lookout recovery codes for ${location.host}\nEach one works once.\n\n${codes.join('\n')}\n`;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  a.download = `lookout-recovery-codes-${location.hostname}.txt`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

function finished(res, title, body) {
  if (res?.recoveryCodes?.length) {
    showCodes(res.recoveryCodes);
    return;
  }
  done(title, body);
  setTimeout(() => location.reload(), 600);
}

// Authenticator app.
const totpDlg = document.getElementById('mfa-totp');

async function totpSetup() {
  const enabled = root.dataset.mfaEnabled === 'true';
  const setup = await ask({
    title: 'Set up an authenticator app',
    sub: enabled ? 'Confirm it’s you. Codes from an app set up before stop working once the new one is on.' : 'Confirm it’s you with your password.',
    run: (proof) => api('POST', '/api/me/mfa/totp', proof),
  });
  if (!setup) return;
  const fig = totpDlg.querySelector('[data-mfa-qr]');
  fig.dataset.qr = setup.uri;
  fig.querySelector('.pb-qr__code').replaceChildren();
  pbQRCode(fig);
  totpDlg.querySelector('[data-mfa-account]').textContent = setup.account;
  totpDlg.querySelector('[data-mfa-secret]').value = setup.secret;
  const form = totpDlg.querySelector('form');
  form.reset();
  totpDlg.querySelector('[data-mfa-secret]').value = setup.secret;
  errBox(totpDlg)('');
  totpDlg.showModal();
  totpDlg.querySelector('input[name=code]').focus();
}

totpDlg?.querySelector('form').addEventListener('submit', async (e) => {
  if (e.submitter?.value !== 'go') return;
  e.preventDefault();
  const form = e.currentTarget;
  if (!form.reportValidity()) return;
  const btn = e.submitter;
  const show = errBox(totpDlg);
  show('');
  btn.disabled = true;
  try {
    const res = await api('POST', '/api/me/mfa/totp/confirm', { code: String(new FormData(form).get('code') || '') });
    totpDlg.close('done');
    finished(res, 'Authenticator app set up', 'Sign-ins now ask for a code from it.');
  } catch (x) {
    show(x.message);
  } finally {
    btn.disabled = false;
  }
});

// Passkeys.
async function passkeyAdd() {
  if (!supported()) {
    fail('No passkeys here', new Error("This browser can't use passkeys."));
    return;
  }
  const res = await ask({
    title: 'Add a passkey',
    sub: 'Confirm it’s you, then your browser asks where to save the passkey.',
    register: true,
    run: async (proof) => {
      const opts = await api('POST', '/api/me/passkeys/begin', proof);
      const credential = await attestation(opts);
      return api('POST', '/api/me/passkeys/finish', { credential });
    },
  });
  if (res) finished(res, 'Passkey added', `${res.passkey?.name || 'Passkey'} signs you in now.`);
}

const renameDlg = document.getElementById('mfa-rename');
let renaming = null;
renameDlg?.querySelector('form').addEventListener('submit', async (e) => {
  if (e.submitter?.value !== 'go') return;
  e.preventDefault();
  const form = e.currentTarget;
  if (!form.reportValidity()) return;
  const btn = e.submitter;
  btn.disabled = true;
  try {
    await api('PATCH', `/api/me/passkeys/${encodeURIComponent(renaming)}`, { name: String(new FormData(form).get('name') || '') });
    renameDlg.close('done');
    location.reload();
  } catch (x) {
    errBox(renameDlg)(x.message);
  } finally {
    btn.disabled = false;
  }
});

root?.addEventListener('click', async (e) => {
  const b = e.target instanceof Element ? e.target.closest('button') : null;
  if (!b) return;
  try {
    if (b.matches('[data-mfa-totp-setup]')) await totpSetup();
    else if (b.matches('[data-mfa-totp-remove]')) {
      const res = await ask({
        title: 'Turn off the authenticator app?', go: 'Turn off',
        sub: 'Codes from it stop working. Without a passkey, your password alone signs you in again.',
        run: (proof) => api('POST', '/api/me/mfa/totp/remove', proof),
      });
      if (res) finished(res, 'Authenticator app removed');
    } else if (b.matches('[data-mfa-recovery-new]')) {
      const res = await ask({
        title: 'Make new recovery codes?', go: 'Make new codes',
        sub: 'The codes you have now stop working.',
        run: (proof) => api('POST', '/api/me/mfa/recovery', proof),
      });
      if (res) finished(res, 'New recovery codes');
    } else if (b.matches('[data-mfa-passkey-add]')) await passkeyAdd();
    else if (b.matches('[data-mfa-passkey-rename]')) {
      const row = b.closest('[data-mfa-passkey-row]');
      renaming = row.dataset.passkeyId;
      renameDlg.querySelector('form').reset();
      renameDlg.querySelector('input[name=name]').value = row.dataset.passkeyName;
      errBox(renameDlg)('');
      renameDlg.showModal();
    } else if (b.matches('[data-mfa-passkey-remove]')) {
      const row = b.closest('[data-mfa-passkey-row]');
      const res = await ask({
        title: `Remove ${row.dataset.passkeyName}?`, go: 'Remove passkey',
        sub: 'It stops working for this account at once. The passkey stays on your device until you delete it there.',
        run: (proof) => api('DELETE', `/api/me/passkeys/${encodeURIComponent(row.dataset.passkeyId)}`, proof),
      });
      if (res) finished(res, 'Passkey removed');
    }
  } catch (x) {
    pbToast({ title: 'Not changed', body: x.message, status: 'down' });
  }
});

// Enter in a field clicks the dialog's main button, not the head's Close.
for (const [dlg, sel] of [[totpDlg, '[data-mfa-totp-confirm]'], [renameDlg, '[data-mfa-rename-go]']]) {
  if (dlg) enterClicks(dlg, () => dlg.querySelector(sel));
}
