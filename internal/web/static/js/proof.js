// "Confirm it's you": the one dialog (#proof-dialog, templates/_layout/proof.html)
// every sensitive change asks through: email change, passkeys and the
// authenticator app (mfa.js), single sign-on link and unlink, and an admin
// resetting someone's two-factor. Its fields are sent with the change as
// accounts.Proof: the password, a code, and/or a passkey assertion against
// this browser's reauth challenge (POST /api/me/mfa/reauth/passkey).
import { api } from './lib.js';
import { assertion, message, supported } from './webauthn.js';

const dlg = document.getElementById('proof-dialog');
let pending = null; // { run, resolve, register, passkey }

function showErr(msg) {
  const box = dlg.querySelector('[data-proof-err]');
  box.querySelector('[data-proof-err-text]').textContent = msg || '';
  box.hidden = !msg;
}

function resetPasskeyButton() {
  const pk = dlg.querySelector('[data-proof-passkey]');
  if (pk) {
    pk.disabled = false;
    pk.lastChild.textContent = 'Use a passkey';
  }
}

/**
 * ask opens the dialog: ask({title, sub, go, run, register}). run(proof) does
 * the change; its answer resolves the promise, and a failure stays in the
 * dialog. It resolves null when cancelled. With register set, a passkey proof
 * waits for Continue: making a passkey is a second ceremony, which needs its
 * own click.
 */
export function ask(opts) {
  const form = dlg.querySelector('form');
  form.reset();
  dlg.querySelector('[data-proof-title]').textContent = opts.title;
  dlg.querySelector('[data-proof-sub]').textContent = opts.sub || '';
  dlg.querySelector('[data-proof-go]').textContent = opts.go || 'Continue';
  resetPasskeyButton();
  showErr('');
  return new Promise((resolve) => {
    pending = { ...opts, resolve, passkey: '' };
    dlg.showModal();
    (form.querySelector('input[name=current]') || form.querySelector('input[name=code]') || dlg.querySelector('[data-proof-go]')).focus();
  });
}

function proofOf(form) {
  const f = new FormData(form);
  return { current: String(f.get('current') || ''), code: String(f.get('code') || '').trim(), passkey: pending?.passkey || '' };
}

async function runProof(btn) {
  const form = dlg.querySelector('form');
  if (!form.reportValidity()) return;
  showErr('');
  btn.disabled = true;
  try {
    const out = await pending.run(proofOf(form));
    const p = pending;
    pending = null;
    dlg.close('done');
    p.resolve(out);
  } catch (x) {
    showErr(message(x) || x.message);
    if (pending) pending.passkey = ''; // a proof works once
    resetPasskeyButton();
  } finally {
    btn.disabled = false;
  }
}

if (dlg) {
  dlg.addEventListener('close', () => {
    if (pending) {
      const p = pending;
      pending = null;
      p.resolve(null);
    }
  });
  dlg.querySelector('form').addEventListener('submit', (e) => {
    if (e.submitter?.value !== 'go') return; // Cancel and Close just close
    e.preventDefault();
    runProof(e.submitter);
  });
  dlg.querySelector('[data-proof-passkey]')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const form = dlg.querySelector('form');
    const pw = form.querySelector('input[name=current]');
    if (pw && !pw.reportValidity()) return;
    showErr('');
    if (!supported()) {
      showErr("This browser can't use passkeys.");
      return;
    }
    btn.disabled = true;
    try {
      const opts = await api('POST', '/api/me/mfa/reauth/passkey');
      pending.passkey = JSON.stringify(await assertion(opts));
    } catch (x) {
      showErr(message(x) || x.message);
      btn.disabled = false;
      return;
    }
    const code = form.querySelector('input[name=code]');
    if (code) {
      code.value = '';
      code.required = false;
    }
    if (pending.register) {
      btn.lastChild.textContent = 'Passkey confirmed';
      dlg.querySelector('[data-proof-go]').focus();
      return;
    }
    runProof(dlg.querySelector('[data-proof-go]'));
  });
  // Enter in a field clicks the dialog's main button, not the head's Close.
  dlg.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.defaultPrevented || e.isComposing) return;
    const t = e.target;
    if (!(t instanceof HTMLInputElement) || ['checkbox', 'radio', 'button', 'submit', 'reset'].includes(t.type)) return;
    e.preventDefault();
    const go = dlg.querySelector('[data-proof-go]');
    if (!go.disabled) go.click();
  });
}
