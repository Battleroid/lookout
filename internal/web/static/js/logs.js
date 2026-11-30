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
const MAX_LINES = 1000; // what the explorer keeps (its data-max)
// A tail without a cursor starts 10s back on the server, so Live switched on
// longer than this after the last fetch refetches first.
const TAIL_START_MS = 10 * 1000;
// The kit redraws all its lines on every pbAppend, so a tail batch reseeds
// the explorer once instead, except that with something a reseed would lose
// (label filters, focus in the explorer, an open line or label browser) a
// batch up to this size is appended line by line, keeping it.
const APPEND_MAX = 5;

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
  let ring = []; // the lines the explorer holds, newest last, at most MAX_LINES
  let fetchedTo = 0; // the end (unix ms) of the last successful fetch; 0 for none
  let lastGood = null; // {from, to} of the last range the API accepted
  let resetSeq = 0; // the seq of the fetch that follows a bad-window reset; 0 for none
  let source = null; // the open EventSource
  let unseenTimer = 0;
  // The Notice slot's notices by kind: "fetch" and "tail" replace each other;
  // "catchup" (label filters were cleared) is shown beside either.
  const notes = new Map();
  // The server-side line filter: applied is the one the last successful fetch
  // used, and the one a range change keeps; sent is the newest fetch's, which
  // the tail uses; failed says that fetch failed, so Enter retries it.
  let applied = '';
  let sent = '';
  let failed = false;
  let composing = false; // an IME composition is active in the line-filter box

  function showNotice(kind, title, body, status = 'warn') {
    for (const k of kind === 'catchup' ? ['catchup'] : ['fetch', 'tail']) {
      if (notes.has(k)) notes.get(k).remove();
      notes.delete(k);
    }
    notes.set(kind, pbNoticeInto(slot, { status, title, body, append: true }));
  }
  function clearNotice(kind) {
    const n = notes.get(kind);
    if (!n) return;
    n.remove();
    notes.delete(kind);
    if (!slot.children.length) slot.hidden = true;
  }

  // append adds tail lines to the ring and the explorer. The kit redraws all
  // its lines on every pbAppend, so a batch is shown with one reseed from the
  // ring: one redraw, whatever its size. A reseed resets label matchers and
  // level toggles (as a refetch does), closes open lines and the label
  // browser and drops focus in the explorer, so with any of those, a batch of
  // at most APPEND_MAX lines is appended line by line instead (the kit keeps
  // all of them across its redraw), and a larger one reseeds and says what was
  // lost; focus that was in the explorer and that swap does not carry moves to
  // the new line list rather than being dropped.
  // While the explorer is paused, pbAppend only holds lines, with no redraw,
  // and a reseed would lose the pause, so a paused explorer always takes them
  // one by one.
  function append(lines) {
    const shaped = lines.map((l) => ({ t: l.t, labels: l.labels || {}, line: l.line }));
    ring = ring.concat(shaped).slice(-MAX_LINES);
    const filtered = hasLabelFilters();
    const focused = explorerFocused();
    const open = hasOpenPart();
    const cut = focused && composing; // swap carries the box, not its composition
    if (explorer.hasAttribute('data-paused') || ((filtered || focused || open) && shaped.length <= APPEND_MAX)) {
      for (const l of shaped) explorer.pbAppend({ ...l, labels: { ...l.labels } });
      return;
    }
    swap(ring, true);
    let moved = false;
    if (focused && !explorer.contains(document.activeElement)) {
      const body = explorer.querySelector('.pb-log__body');
      body.tabIndex = -1; // focusable from script only; the lines stay the tab stop
      body.focus({ preventScroll: true });
      moved = true;
    }
    // The place is reset when something swap does not carry was lost: an open
    // line or label browser, focus it had to move, or a composition.
    const placed = open || moved || cut;
    let msg = '';
    if (filtered && placed) msg = 'Live view caught up; label filters were cleared and your place in the list was reset.';
    else if (filtered) msg = 'Live view caught up; label filters were cleared.';
    else if (placed) msg = 'Live view caught up; your place in the list was reset.';
    if (msg) showNotice('catchup', '', msg, 'info');
  }

  // explorerFocused says focus is anywhere in the explorer, except in the
  // line-filter box outside an IME composition: swap carries that box's
  // value, caret and focus. hasOpenPart says a line's labels are open (its
  // time button is expanded) or the label browser is.
  function explorerFocused() {
    const a = document.activeElement;
    if (!a || !explorer.contains(a)) return false;
    return !(a.matches('[data-logx-line]') && !composing);
  }
  function hasOpenPart() {
    const br = explorer.querySelector('.pb-logx__browser');
    return explorer.querySelector('.pb-log__body [aria-expanded="true"]') !== null || (!!br && !br.hidden);
  }

  // hasLabelFilters says the explorer has a label matcher (its LogQL selector
  // is not empty) or a level turned off.
  function hasLabelFilters() {
    return !explorer.pbQuery().startsWith('{}') || explorer.querySelector('[data-lv][aria-pressed="false"]') !== null;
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
  // and carries the line filter (value, caret and focus), its operator and
  // the half-typed label matcher (value, caret and focus) over. Matchers,
  // level toggles, open details, the label browser, Pause and any held lines
  // reset. keepScroll (a tail reseed) keeps a reader who has scrolled up
  // where they were, as the kit's own append does; otherwise the new explorer
  // starts at the newest line.
  function swap(lines, keepScroll = false) {
    ring = lines.slice(-MAX_LINES);
    const oldBody = explorer.querySelector('.pb-log__body');
    const top = oldBody.scrollTop;
    const atEnd = oldBody.scrollHeight - oldBody.scrollTop - oldBody.clientHeight < 24;
    const fresh = pristine.cloneNode(true);
    for (const old of fresh.querySelectorAll('script[type="application/json"]')) old.remove();
    const seed = document.createElement('script');
    seed.type = 'application/json';
    seed.textContent = JSON.stringify({ lines: ring.map((l) => ({ t: l.t, labels: l.labels || {}, line: l.line })) });
    fresh.append(seed);
    const text = explorer.querySelector('[data-logx-line]');
    const op = explorer.querySelector('[data-logx-op] input:checked');
    const focused = text && text === document.activeElement;
    if (text) fresh.querySelector('[data-logx-line]').value = text.value;
    const add = explorer.querySelector('.pb-logx__add');
    const addFocused = add && add === document.activeElement;
    if (add) fresh.querySelector('.pb-logx__add').value = add.value;
    if (op) {
      for (const r of fresh.querySelectorAll('[data-logx-op] input')) r.checked = r.value === op.value;
    }
    explorer.replaceWith(fresh);
    explorer = fresh;
    composing = false; // the composing box is gone, and may never say so
    pbInit(explorer);
    if (keepScroll && !atEnd) fresh.querySelector('.pb-log__body').scrollTop = top;
    // An applied filter keeps the caret in the box; a half-typed matcher too.
    for (const [sel, old, had] of [['[data-logx-line]', text, focused], ['.pb-logx__add', add, addFocused]]) {
      if (!had) continue;
      const box = fresh.querySelector(sel);
      box.focus({ preventScroll: true });
      box.setSelectionRange(old.selectionStart, old.selectionEnd, old.selectionDirection);
    }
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
      fetchedTo = 0;
      if (err.code === 'bad_window' && mine !== resetSeq) {
        // Back to the last range that worked: pbSet fires the one refetch,
        // which is the next seq, and that restarts the tail.
        const back = lastGood || { from: 'now-1h', to: 'now' };
        const next = seq + 1;
        if (range.pbSet(back.from, back.to) && seq === next) {
          resetSeq = next;
          return;
        }
      }
      swap([]); // the previous range's lines must not stay on screen
      newest = 0n; // nothing is shown, so the tail must not skip any line
      truncated.hidden = true;
      if (err.code === 'bad_window') {
        resetSeq = 0;
        showNotice('fetch', 'Time range not available', 'That range is not allowed. Pick a range from 5 minutes to 30 days.');
      } else if (err.code === 'busy') {
        showNotice('fetch', 'Logs busy', 'Logs are busy. Try again in a moment.');
      } else {
        showNotice('fetch', 'Logs unavailable', err.message);
      }
      if (live.checked) startTail();
      return;
    }
    if (mine !== seq) return;
    applied = filter;
    failed = false;
    fetchedTo = r.toMs;
    lastGood = { from: r.from, to: r.to };
    clearNotice('catchup');
    if (mine === resetSeq) {
      resetSeq = 0;
      showNotice('fetch', 'Time range not available', 'That range is not allowed, so the last one was restored. Use a range from 5 minutes to 30 days.');
    } else {
      clearNotice('fetch');
    }
    const lines = res.lines || [];
    newest = 0n;
    for (const l of lines) newest = nsOf(l) > newest ? nsOf(l) : newest;
    swap(lines);
    const limit = Number.isInteger(res.limit) && res.limit > 0 ? res.limit : MAX_LINES;
    truncated.textContent = `Showing the newest ${limit} lines. Narrow the time range to see older ones.`;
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
  // goLive starts the tail, after a refetch when the last fetch ended longer
  // ago than the tail looks back (or failed): otherwise the lines in between
  // would be neither fetched nor tailed. The refetch resets the explorer's
  // matchers and toggles, as a range change does.
  function goLive() {
    if (started && (!fetchedTo || Date.now() - fetchedTo > TAIL_START_MS)) load();
    else startTail();
  }
  live.addEventListener('change', () => (live.checked ? goLive() : stopTail()));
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
  panel.addEventListener('compositionstart', (e) => {
    if (e.target.matches('[data-logx-line]')) composing = true;
  });
  panel.addEventListener('compositionend', (e) => {
    if (e.target.matches('[data-logx-line]')) composing = false;
  });
  syncLive();
  document.addEventListener('pb:tabchange', () => {
    activate();
    syncUnseen();
  });
  document.addEventListener('visibilitychange', syncUnseen);
  window.addEventListener('pagehide', stopTail);
  window.addEventListener('pageshow', (e) => {
    if (e.persisted && live.checked) goLive();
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
