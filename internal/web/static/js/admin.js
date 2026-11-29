// /admin/users: invites, roles, disabling, removal, two-factor reset and the
// test mail. Every change is one JSON call; the page reloads afterwards so it
// always shows the server's view. A refusal (the last admin above all) shows
// in the page's Notice. Server text is only ever set with textContent.
import { pbConfirm, pbToast } from '/static/vendor/patchbay/patchbay.mjs';
import { api } from './lib.js';

const notice = document.querySelector('[data-admin-notice]');
function showNotice(msg) {
  notice.querySelector('[data-admin-notice-text]').textContent = msg || '';
  notice.hidden = !msg;
  if (msg) notice.scrollIntoView({ block: 'nearest' });
}
const done = (title, body) => pbToast({ title, body, status: 'ok' });
const reload = () => setTimeout(() => location.reload(), 500);

// run does one change and reports a refusal in the Notice.
async function run(fn, okTitle) {
  showNotice('');
  try {
    await fn();
    if (okTitle) done(okTitle);
    reload();
  } catch (x) {
    showNotice(x.message);
  }
}

const table = document.querySelector('[data-users-table]');
table?.addEventListener('click', async (e) => {
  const b = e.target instanceof Element ? e.target.closest('button') : null;
  const row = b?.closest('[data-user-row]');
  if (!b || !row) return;
  const { userId: id, username } = row.dataset;
  const url = `/api/admin/users/${encodeURIComponent(id)}`;
  document.getElementById(`user-menu-${id}`)?.hidePopover?.();
  if (b.matches('[data-user-set-role]')) {
    const role = b.dataset.userSetRole;
    const self = row.hasAttribute('data-self');
    if (role === 'reader' && self) {
      const ok = await pbConfirm({ title: 'Make yourself a reader?', body: 'You lose access to these pages and are signed out at once.', confirm: 'Make me a reader', danger: true });
      if (!ok) return;
    }
    run(() => api('POST', `${url}/role`, { role }), `${username} is now a ${role}`);
  } else if (b.matches('[data-user-set-status]')) {
    const status = b.dataset.userSetStatus;
    if (status === 'disabled') {
      const ok = await pbConfirm({ title: `Disable ${username}?`, body: 'They are signed out at once and cannot sign in until you enable them again.', confirm: 'Disable', danger: true });
      if (!ok) return;
    }
    run(() => api('POST', `${url}/status`, { status }), status === 'active' ? `${username} enabled` : `${username} disabled`);
  } else if (b.matches('[data-user-remove]')) {
    const ok = await pbConfirm({
      title: `Remove ${username}?`,
      body: 'The account, its sessions, passkeys and links are deleted for good. They are told by email when the server can send it.',
      confirm: 'Remove account', danger: true, typeToConfirm: username,
    });
    if (ok) run(() => api('DELETE', url), `${username} removed`);
  } else if (b.matches('[data-user-mfa-reset]')) {
    resetMFA(id, username);
  }
});

// Revoke an invite.
document.querySelector('[data-invites-table]')?.addEventListener('click', async (e) => {
  const b = e.target instanceof Element ? e.target.closest('[data-invite-revoke]') : null;
  const row = b?.closest('[data-invite-row]');
  if (!row) return;
  const ok = await pbConfirm({ title: `Revoke the invite for ${row.dataset.inviteEmail}?`, body: 'Its link stops working.', confirm: 'Revoke', danger: true });
  if (ok) run(() => api('DELETE', `/api/admin/invites/${encodeURIComponent(row.dataset.inviteId)}`), 'Invite revoked');
});

// Test mail.
document.querySelector('[data-mail-test]')?.addEventListener('click', async (e) => {
  const b = e.currentTarget;
  b.disabled = true;
  showNotice('');
  try {
    const res = await api('POST', '/api/admin/mail/test');
    done('Test mail sent', `To ${res.sentTo}.`);
  } catch (x) {
    showNotice(x.message);
  } finally {
    b.disabled = false;
  }
});

// Invite. With mail off the 201 carries the link, this once: it goes into a
// CopyField and nowhere else; it is never built from the list.
const inviteDlg = document.getElementById('invite-dialog');
const linkDlg = document.getElementById('invite-link-dialog');
function inviteErr(msg) {
  const box = inviteDlg.querySelector('[data-invite-err]');
  box.querySelector('[data-invite-err-text]').textContent = msg || '';
  box.hidden = !msg;
}
inviteDlg?.querySelector('form').addEventListener('submit', async (e) => {
  if (e.submitter?.value !== 'go') return;
  e.preventDefault();
  const form = e.currentTarget;
  if (!form.reportValidity()) return;
  const f = new FormData(form);
  const btn = e.submitter;
  btn.disabled = true;
  inviteErr('');
  try {
    const res = await api('POST', '/api/admin/invites', { email: String(f.get('email') || '').trim(), role: String(f.get('role') || 'reader') });
    inviteDlg.close('done');
    form.reset();
    if (res.link) {
      linkDlg.querySelector('[data-invite-link]').value = res.link;
      linkDlg.querySelector('[data-invite-link-who]').textContent = res.invite.email;
      linkDlg.addEventListener('close', () => location.reload(), { once: true });
      linkDlg.showModal();
    } else {
      done('Invite sent', res.invite.email);
      reload();
    }
  } catch (x) {
    inviteErr(x.message);
  } finally {
    btn.disabled = false;
  }
});

// Reset someone's two-factor: the admin proves it's them first.
const resetDlg = document.getElementById('mfa-reset-dialog');
let resetting = null;
function resetMFA(id, username) {
  resetting = id;
  const form = resetDlg.querySelector('form');
  form.reset();
  resetDlg.querySelector('[data-mfa-reset-err]').hidden = true;
  const sub = resetDlg.querySelector('[data-mfa-reset-sub]');
  sub.textContent = `${username}'s authenticator app, passkeys and recovery codes stop working and they are signed out everywhere. Their password alone signs them in next time.`;
  resetDlg.showModal();
  form.querySelector('input[name=current]')?.focus();
}
resetDlg?.querySelector('form').addEventListener('submit', async (e) => {
  if (e.submitter?.value !== 'go') return;
  e.preventDefault();
  const form = e.currentTarget;
  if (!form.reportValidity()) return;
  const f = new FormData(form);
  const box = resetDlg.querySelector('[data-mfa-reset-err]');
  const btn = e.submitter;
  btn.disabled = true;
  box.hidden = true;
  try {
    await api('POST', `/api/admin/users/${encodeURIComponent(resetting)}/reset-mfa`, {
      current: String(f.get('current') || ''), code: String(f.get('code') || '').trim(),
    });
    resetDlg.close('done');
    done('Two-factor reset');
    reload();
  } catch (x) {
    box.querySelector('[data-mfa-reset-err-text]').textContent = x.message;
    box.hidden = false;
  } finally {
    btn.disabled = false;
  }
});
