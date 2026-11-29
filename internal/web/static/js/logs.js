// The stack page's Logs tab: a LogExplorer filled from /api/stacks/{name}/logs
// for the TimeRange, an optional live tail over EventSource, and a link to
// Grafana Explore. Nothing is fetched until the tab is first shown. Log text
// is untrusted: it only ever reaches the page through the kit's pbAppend (which
// escapes it) and Notice text is fixed or the server's fixed sentence.
import pbInit, { pbNoticeInto } from '/static/vendor/patchbay/patchbay.mjs';
import { api } from './lib.js';

const HIDDEN_CLOSE_MS = 60 * 1000; // a tail left unseen this long is closed

const panel = document.getElementById('panel-logs');
if (panel) init(panel);

function init(panel) {
  const stack = panel.dataset.stackName;
  const path = `/api/stacks/${encodeURIComponent(stack)}/logs`;
  const range = panel.querySelector('[data-trange]');
  const live = panel.querySelector('[data-logs-live]');
  const slot = panel.querySelector('[data-logs-notice]');
  const link = panel.querySelector('[data-logs-grafana]');
  const base = grafanaBase(panel.dataset.grafanaBase);

  // The kit has no way to empty an explorer, so a refetch swaps in a fresh
  // copy of the markup as it was at page load.
  let explorer = panel.querySelector('[data-logx]');
  const pristine = explorer.cloneNode(true);

  let started = false; // the first activation has happened
  let fetched = false; // a fetch has filled the explorer
  let seq = 0; // the newest fetch; older answers are dropped
  let newest = 0n; // newest line time (ns) shown, so the tail adds no repeats
  let source = null; // the open EventSource
  let unseenTimer = 0;
  let shown = ''; // what the Notice slot holds: "", "fetch" or "tail"

  function showNotice(kind, title, body) {
    pbNoticeInto(slot, { status: 'warn', title, body });
    shown = kind;
  }
  function clearNotice(kind) {
    if (shown !== kind) return;
    slot.replaceChildren();
    slot.hidden = true;
    shown = '';
  }

  // append adds lines to the explorer. Each pbAppend redraws the whole list,
  // so a batch goes in while the explorer's own Pause holds the lines, and one
  // Resume draws them together.
  function append(lines) {
    const pause = explorer.querySelector('[data-logx-pause]');
    const batch = lines.length > 1 && pause && pause.getAttribute('aria-pressed') !== 'true';
    if (batch) pause.click();
    for (const l of lines) explorer.pbAppend({ t: l.t, labels: l.labels || {}, line: l.line });
    if (batch) pause.click();
  }

  function nsOf(l) {
    try {
      return BigInt(l.ns);
    } catch {
      return 0n;
    }
  }

  function reset() {
    const fresh = pristine.cloneNode(true);
    explorer.replaceWith(fresh);
    explorer = fresh;
    pbInit(explorer);
  }

  async function load() {
    const mine = ++seq;
    if (fetched) reset();
    fetched = true;
    newest = 0n;
    const r = range.pbRange();
    const qs = new URLSearchParams({ from: String(Math.round(r.fromMs)), to: String(Math.round(r.toMs)) });
    let res;
    try {
      res = await api('GET', `${path}?${qs}`);
    } catch (err) {
      if (mine === seq) showNotice('fetch', 'Logs unavailable', err.message);
      return;
    }
    if (mine !== seq) return;
    clearNotice('fetch');
    const lines = res.lines || [];
    for (const l of lines) newest = nsOf(l) > newest ? nsOf(l) : newest;
    append(lines);
    refreshLink();
  }

  // exploreURL is the LogQL of the explorer, scoped to this stack, in Grafana
  // Explore over the current range. "" without a usable Grafana base.
  function exploreURL() {
    if (!base) return '';
    const r = range.pbRange();
    let expr = explorer.pbQuery();
    const scope = `compose_project=${JSON.stringify(stack)}`;
    expr = expr.startsWith('{}') ? `{${scope}}${expr.slice(2)}` : expr.replace(/^\{/, `{${scope}, `);
    const panes = {
      a: {
        datasource: 'loki',
        queries: [{ refId: 'A', expr, datasource: { type: 'loki', uid: 'loki' } }],
        range: { from: String(Math.round(r.fromMs)), to: String(Math.round(r.toMs)) },
      },
    };
    const u = new URL(base.href);
    u.pathname = u.pathname.replace(/\/+$/, '') + '/explore';
    u.search = new URLSearchParams({ schemaVersion: '1', orgId: '1', panes: JSON.stringify(panes) }).toString();
    return u.href;
  }
  function refreshLink() {
    if (!link || !base) return;
    link.href = exploreURL();
    link.hidden = false;
  }
  if (link && base) {
    for (const ev of ['mouseenter', 'focus', 'pointerdown', 'click']) link.addEventListener(ev, refreshLink);
  }

  function startTail() {
    if (source) return;
    const es = new EventSource(`${path}/tail`);
    source = es;
    es.addEventListener('lines', (e) => {
      let lines;
      try {
        lines = JSON.parse(e.data);
      } catch {
        return;
      }
      if (!Array.isArray(lines)) return;
      const floor = newest;
      const fresh = lines.filter((l) => nsOf(l) > floor);
      for (const l of fresh) newest = nsOf(l) > newest ? nsOf(l) : newest;
      if (fresh.length) append(fresh);
    });
    es.addEventListener('status', (e) => {
      let st;
      try {
        st = JSON.parse(e.data);
      } catch {
        return;
      }
      if (st.state === 'down') showNotice('tail', 'Live tail interrupted', 'Logs are unavailable. The tail keeps retrying.');
      else if (st.state === 'ok') clearNotice('tail');
    });
    es.onerror = () => {
      // Closed for good (a refused tail, such as too many open): the browser
      // retries by itself in every other case.
      if (es.readyState !== EventSource.CLOSED) return;
      stopTail();
      live.checked = false;
      showNotice('tail', 'Live tail unavailable', 'The live tail could not be opened. Close other tails and try again.');
    };
    syncUnseen();
  }
  function stopTail() {
    if (source) source.close();
    source = null;
    clearTimeout(unseenTimer);
    unseenTimer = 0;
    clearNotice('tail');
  }

  // A tail nobody can see is closed after a minute and the switch goes off.
  function syncUnseen() {
    const seen = !panel.hidden && !document.hidden;
    if (!source || seen) {
      clearTimeout(unseenTimer);
      unseenTimer = 0;
    } else if (!unseenTimer) {
      unseenTimer = setTimeout(() => {
        stopTail();
        live.checked = false;
      }, HIDDEN_CLOSE_MS);
    }
  }

  function activate() {
    if (started || panel.hidden) return;
    started = true;
    load();
  }

  range.addEventListener('pb:change', () => {
    if (started) load();
  });
  live.addEventListener('change', () => (live.checked ? startTail() : stopTail()));
  document.addEventListener('pb:tabchange', () => {
    activate();
    syncUnseen();
  });
  document.addEventListener('visibilitychange', syncUnseen);
  window.addEventListener('pagehide', stopTail);
  window.addEventListener('pageshow', (e) => {
    if (e.persisted && live.checked) startTail();
  });
  activate(); // the tab may already be open from the URL
}

// grafanaBase is the parsed Grafana base URL, or null when it is empty, does
// not parse or is not http or https.
function grafanaBase(raw) {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u : null;
  } catch {
    return null;
  }
}
