// The stack page's Logs tab: a LogExplorer filled from /api/stacks/{name}/logs
// for the TimeRange, an optional live tail over EventSource, and a link to
// Grafana Explore. Nothing is fetched until the tab is first shown. A
// "contains" (|=) line filter, applied with Enter or by picking the operator,
// is sent to the server so the fetch and the tail search the whole window, not
// only the newest 1000 lines; the other operators filter the fetched lines in
// the explorer. Log text is untrusted: it only ever reaches the page through
// the kit's pbAppend (which escapes it) and Notice text is fixed or the
// server's fixed sentence.
import pbInit, { pbNoticeInto } from '/static/vendor/patchbay/patchbay.mjs';
import { api } from './lib.js';

const HIDDEN_CLOSE_MS = 60 * 1000; // a tail left unseen this long is closed
const MAX_LINE_FILTER = 200; // runes; the API refuses a longer filter
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/; // the API refuses these in a filter

const panel = document.getElementById('panel-logs');
if (panel) init(panel);

function init(panel) {
  const stack = panel.dataset.stackName;
  const path = `/api/stacks/${encodeURIComponent(stack)}/logs`;
  const range = panel.querySelector('[data-trange]');
  const live = panel.querySelector('[data-logs-live]');
  const slot = panel.querySelector('[data-logs-notice]');
  const link = panel.querySelector('[data-logs-grafana]');
  const hint = panel.querySelector('[data-logs-live-hint]');
  const truncated = panel.querySelector('[data-logs-truncated]');
  const base = grafanaBase(panel.dataset.grafanaBase);

  // The kit has no way to empty an explorer, so a fetch swaps in a fresh
  // copy of the markup as it was at page load.
  let explorer = panel.querySelector('[data-logx]');
  const pristine = explorer.cloneNode(true);

  let started = false; // the first activation has happened
  let seq = 0; // the newest fetch; older answers are dropped
  let newest = 0n; // newest line time (ns) shown, so the tail adds no repeats
  let source = null; // the open EventSource
  let unseenTimer = 0;
  let shown = ''; // what the Notice slot holds: "", "fetch" or "tail"
  // The server-side line filter: applied is the one the last successful fetch
  // used, and the one a range change keeps; sent is the newest fetch's, which
  // the tail uses; failed says that fetch failed, so Enter retries it.
  let applied = '';
  let sent = '';
  let failed = false;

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

  // append adds tail lines one by one: the kit redraws on each.
  function append(lines) {
    for (const l of lines) explorer.pbAppend({ t: l.t, labels: l.labels || {}, line: l.line });
  }

  function nsOf(l) {
    try {
      return BigInt(l.ns);
    } catch {
      return 0n;
    }
  }

  // swap replaces the explorer with a fresh copy of the page-load markup,
  // seeded with lines as a data block (set through textContent, never run),
  // and carries the line filter and its operator over. Matchers, level
  // toggles, open details, Pause and any held lines reset.
  function swap(lines) {
    const fresh = pristine.cloneNode(true);
    for (const old of fresh.querySelectorAll('script[type="application/json"]')) old.remove();
    const seed = document.createElement('script');
    seed.type = 'application/json';
    seed.textContent = JSON.stringify({ lines: lines.map((l) => ({ t: l.t, labels: l.labels || {}, line: l.line })) });
    fresh.append(seed);
    const text = explorer.querySelector('[data-logx-line]');
    const op = explorer.querySelector('[data-logx-op] input:checked');
    const focused = text && text === document.activeElement;
    if (text) fresh.querySelector('[data-logx-line]').value = text.value;
    if (op) {
      for (const r of fresh.querySelectorAll('[data-logx-op] input')) r.checked = r.value === op.value;
    }
    explorer.replaceWith(fresh);
    explorer = fresh;
    pbInit(explorer);
    if (focused) fresh.querySelector('[data-logx-line]').focus(); // an applied filter keeps the caret in the box
  }

  // serverFilter is the line filter the API should apply: the box's text for
  // the |= operator when the API accepts it, else "" (the explorer alone
  // filters the fetched lines).
  function serverFilter() {
    const text = explorer.querySelector('[data-logx-line]');
    const op = explorer.querySelector('[data-logx-op] input:checked');
    const v = text ? text.value : '';
    if (!op || op.value !== '|=' || !v || [...v].length > MAX_LINE_FILTER || CONTROL.test(v)) return '';
    return v;
  }
  const tailURL = () => (sent ? `${path}/tail?${new URLSearchParams({ q: sent })}` : `${path}/tail`);

  const endsNow = () => range.pbRange().to === 'now';
  function syncLive() {
    const ok = endsNow();
    live.disabled = !ok;
    hint.hidden = ok;
    // The hint describes the switch only while it explains why it is off.
    if (ok) live.removeAttribute('aria-describedby');
    else live.setAttribute('aria-describedby', hint.id);
    if (!ok && live.checked) live.checked = false;
  }

  // load fetches the range with the server-side line filter, by default the
  // one last applied: text typed but not applied stays in the explorer.
  async function load(filter = applied) {
    const mine = ++seq;
    stopTail(); // restarted below once the fetch has settled
    syncLive();
    const r = range.pbRange();
    const qs = new URLSearchParams({ from: String(Math.round(r.fromMs)), to: String(Math.round(r.toMs)) });
    sent = filter;
    if (filter) qs.set('q', filter);
    let res;
    try {
      res = await api('GET', `${path}?${qs}`);
    } catch (err) {
      if (mine !== seq) return;
      failed = true;
      swap([]); // the previous range's lines must not stay on screen
      newest = 0n; // nothing is shown, so the tail must not skip any line
      truncated.hidden = true;
      showNotice('fetch', 'Logs unavailable', err.message);
      if (live.checked) startTail();
      return;
    }
    if (mine !== seq) return;
    applied = filter;
    failed = false;
    clearNotice('fetch');
    const lines = res.lines || [];
    newest = 0n;
    for (const l of lines) newest = nsOf(l) > newest ? nsOf(l) : newest;
    swap(lines);
    truncated.hidden = !res.truncated;
    refreshLink();
    if (live.checked) startTail();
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
    link.parentElement.hidden = false;
  }
  if (link && base) {
    for (const ev of ['mouseenter', 'focus', 'pointerdown', 'click']) link.addEventListener(ev, refreshLink);
  }

  function startTail() {
    if (source) return;
    const es = new EventSource(tailURL());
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
      // Closed for good (a refused tail): the browser retries by itself in
      // every other case.
      if (es.readyState !== EventSource.CLOSED) return;
      stopTail();
      live.checked = false;
      tailRefused().then((msg) => showNotice('tail', 'Live tail unavailable', msg));
    };
    syncUnseen();
  }
  // tailRefused asks the tail URL why it was refused and answers with a fixed
  // sentence. The stream is dropped as soon as the status is known.
  async function tailRefused() {
    const ctl = new AbortController();
    try {
      const res = await fetch(tailURL(), { credentials: 'same-origin', signal: ctl.signal });
      const type = res.headers.get('Content-Type') || '';
      if (res.status === 429) return 'Too many live tails are open. Close one and try again.';
      if (res.status === 401 || res.status === 403 || (res.ok && !type.startsWith('text/event-stream'))) return 'Your session ended. Reload the page.';
    } catch {
      // fall through to the generic sentence
    } finally {
      ctl.abort();
    }
    return 'Logs are unavailable.';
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
    else syncLive();
  });
  live.addEventListener('change', () => (live.checked ? startTail() : stopTail()));
  // Applying a line filter (Enter in the box, or another operator) refetches
  // when what the server should filter on has changed, or when the last fetch
  // failed. Leaving the box does not: a refetch resets the explorer's matchers
  // and open lines, and a click on a tag or a line is what usually takes the
  // focus away. Enter that ends an IME composition is not an apply.
  function applyFilter(e) {
    if (!started) return;
    const t = e.target;
    const enter = e.type === 'keydown' && e.key === 'Enter' && !e.isComposing && t.matches('[data-logx] [data-logx-line]');
    const op = e.type === 'change' && t.matches('[data-logx] [data-logx-op] input');
    if (!enter && !op) return;
    const f = serverFilter();
    if (f !== applied || failed) load(f);
  }
  panel.addEventListener('change', applyFilter);
  panel.addEventListener('keydown', applyFilter);
  syncLive();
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
