// The Metrics tab of the stack page and the Metrics section of the container
// page: time-series charts filled from the metrics API for the TimeRange, with
// the kit's auto-refresh group. On the stack page nothing is fetched until the
// tab is first shown. Series names come from Prometheus labels and are
// untrusted: they only reach the page through the kit's pbSetData, which
// escapes them. Notice and "+N more" text is fixed or a server sentence, set
// as text.
import pbInit, { pbNoticeInto } from '/static/vendor/patchbay/patchbay.mjs';
import { api } from './lib.js';

const MAX_SERIES = 4; // chart-1 .. chart-4
const MIN_SPAN_MS = 5 * 60 * 1000; // the API refuses a shorter window

const root = document.querySelector('[data-metrics]');
if (root) init(root);

function init(root) {
  const stack = root.dataset.stackName;
  const container = root.dataset.containerName;
  const path = container
    ? `/api/stacks/${encodeURIComponent(stack)}/c/${encodeURIComponent(container)}/metrics`
    : `/api/stacks/${encodeURIComponent(stack)}/metrics`;
  const range = root.querySelector('[data-trange]');
  const rangeLabel = range.querySelector('.pb-trange__label');
  const slot = root.querySelector('[data-metrics-notice]');
  const lazy = root.hasAttribute('data-lazy');

  // One entry per chart, keyed by chart ID. The kit reads a chart's unit once,
  // from its data block, so a chart whose unit changes is swapped for a fresh
  // copy of its page-load markup, seeded with the data as a JSON block.
  const charts = new Map();
  for (const fig of root.querySelectorAll('figure[data-chart]')) {
    const pristine = fig.cloneNode(true);
    pristine.querySelector('.pb-ts__plot').replaceChildren();
    pristine.querySelector('.pb-ts__legend').replaceChildren();
    const card = fig.parentElement;
    charts.set(fig.dataset.chart, {
      fig,
      pristine,
      unit: null, // the unit the kit chart was set up with
      title: fig.dataset.title,
      more: card.querySelector('[data-metrics-more]'),
      linkWrap: card.querySelector('[data-metrics-link-wrap]'),
      link: card.querySelector('[data-metrics-link]'), // absent without Grafana
      empty: card.querySelector('[data-metrics-empty]'),
      emptyTitle: card.querySelector('[data-metrics-empty-title]'),
      emptyBody: card.querySelector('[data-metrics-empty-body]'),
    });
  }

  let started = false; // the first fetch has been made
  let seq = 0; // the newest fetch; older answers are dropped
  let stale = false; // a refresh came while the tab was hidden
  let ctl = null; // the AbortController of the fetch in flight
  let lastGood = null; // {from, to} of the last window the API answered
  let resetSeq = 0; // the seq of the fetch that follows a bad-window reset; 0 for none

  const visible = () => !root.hidden && !document.hidden;

  function notice(title, body) {
    pbNoticeInto(slot, { variant: 'warn', title, body });
  }
  function clearNotice() {
    slot.replaceChildren();
    slot.hidden = true;
  }

  // scale picks a binary prefix for byte units from the largest value, so the
  // axis reads "512 MiB" and not "536.9kbytes". Other units pass through.
  // The kit writes the unit into the legend and tooltip unescaped, so only
  // the units the API can send get through; anything else is "".
  const UNITS = new Set(['cores', 'bytes', 'bytes/s', 'req/s', '']);
  function scale(unit, max) {
    if (!UNITS.has(unit)) return { div: 1, unit: '' };
    if (unit !== 'bytes' && unit !== 'bytes/s') return { div: 1, unit };
    const names = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    let d = 1;
    while (i < names.length - 1 && max / d >= 1024) {
      d *= 1024;
      i++;
    }
    return { div: d, unit: unit === 'bytes' ? names[i] : `${names[i]}/s` };
  }

  function finite(p) {
    return Array.isArray(p) && Number.isFinite(p[0]) && Number.isFinite(p[1]);
  }

  function grafanaHref(raw) {
    if (!raw) return '';
    try {
      const u = new URL(raw);
      return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : '';
    } catch {
      return '';
    }
  }

  function showEmpty(c, title, body) {
    c.fig.hidden = true;
    c.more.hidden = true;
    if (c.linkWrap) c.linkWrap.hidden = true;
    c.emptyTitle.textContent = title;
    c.emptyBody.textContent = body;
    c.empty.hidden = false;
  }

  function showChart(c, data) {
    const series = (data.series || [])
      .map((s) => ({ name: String(s.name), data: (s.points || []).filter(finite) }))
      .filter((s) => s.data.length > 0)
      .slice(0, MAX_SERIES);
    if (series.length === 0) {
      showEmpty(c, 'No data', 'No samples in this time range.');
      c.more.textContent = '';
      return;
    }
    let max = 0;
    for (const s of series) for (const p of s.data) max = Math.max(max, p[1]);
    const limit = Number.isFinite(data.limit) && data.limit > 0 ? data.limit : null;
    if (limit !== null) max = Math.max(max, limit);
    const sc = scale(data.unit, max);
    const d = {
      series: series.map((s, i) => ({
        name: s.name,
        c: `var(--chart-${i + 1})`,
        data: s.data.map((p) => [p[0], p[1] / sc.div]),
      })),
      unit: sc.unit,
    };
    if (limit !== null) d.threshold = { v: limit / sc.div, label: 'limit' };

    c.empty.hidden = true;
    c.fig.hidden = false;
    if (c.unit !== sc.unit) {
      const fresh = c.pristine.cloneNode(true);
      const seed = document.createElement('script');
      seed.type = 'application/json';
      seed.textContent = JSON.stringify(d);
      fresh.append(seed);
      c.fig.replaceWith(fresh);
      c.fig = fresh;
      c.unit = sc.unit;
      pbInit(fresh);
    } else {
      c.fig.pbSetData(d);
    }
    c.fig.querySelector('.pb-eyebrow').textContent = `${c.title} · ${rangeLabel.textContent} · ${sc.unit}`;

    const more = Number.isFinite(data.more) ? data.more : 0;
    // "in Grafana" only where there is a Grafana link to follow.
    c.more.textContent = more > 0 ? (c.link ? `+${more} more in Grafana` : `+${more} more`) : '';
    c.more.hidden = more <= 0;
    const href = grafanaHref(data.grafana);
    if (c.link) {
      if (href) c.link.href = href;
      c.linkWrap.hidden = !href;
    }
  }

  async function load() {
    const mine = ++seq;
    if (ctl) ctl.abort();
    ctl = new AbortController();
    const signal = ctl.signal;
    started = true;
    stale = false;
    const r = range.pbRange();
    const qs = new URLSearchParams({ from: String(Math.round(r.fromMs)), to: String(Math.round(r.toMs)) });
    let res;
    try {
      res = await api('GET', `${path}?${qs}`, undefined, { signal });
    } catch (err) {
      if (err.name === 'AbortError' || mine !== seq) return;
      if (err.code === 'bad_window') {
        if (mine === resetSeq) {
          // The restored window was refused too: stop here.
          resetSeq = 0;
          notice('Time range not available', 'That range is not allowed. Pick a range from 5 minutes to 30 days.');
          for (const c of charts.values()) showEmpty(c, 'Metrics unavailable', 'The metrics could not be loaded.');
          return;
        }
        // Back to the last window that worked: pbSet fires the one refetch,
        // which is the next seq.
        const back = lastGood || { from: 'now-1h', to: 'now' };
        const next = seq + 1;
        if (range.pbSet(back.from, back.to) && seq === next) {
          resetSeq = next;
          return;
        }
      }
      notice('Metrics unavailable', err.message);
      for (const c of charts.values()) showEmpty(c, 'Metrics unavailable', 'The metrics could not be loaded.');
      return;
    }
    if (mine !== seq) return;
    lastGood = { from: r.from, to: r.to };
    const problems = Array.isArray(res.problems) ? res.problems.map(String) : [];
    if (mine === resetSeq) {
      resetSeq = 0;
      notice('Time range not available', 'That range is not allowed, so the last one was restored. Use a range from 5 minutes to 30 days.');
    } else if (problems.length > 0) notice('Some metrics are unavailable', problems.join('; '));
    else clearNotice();
    const byID = new Map((res.charts || []).map((ch) => [ch.id, ch]));
    for (const [id, c] of charts) {
      const data = byID.get(id);
      if (data) showChart(c, data);
      else if (problems.length > 0) showEmpty(c, 'Metrics unavailable', 'This chart could not be loaded.');
      else showEmpty(c, 'No data', 'Nothing to show for this chart.');
    }
  }

  // stamp is a local time the TimeRange parses back to the same second.
  function stamp(ms) {
    const d = new Date(ms);
    const p = (n, w = 2) => String(n).padStart(w, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  range.addEventListener('pb:change', () => {
    if (lazy && !started) return;
    load();
  });
  root.addEventListener('pb:refresh', () => {
    if (lazy && !started) return;
    if (visible()) load();
    else stale = true;
  });
  // A zoom sets the TimeRange, which fires pb:change and so the one refetch.
  // A reset goes back to the TimeRange's own range.
  root.addEventListener('pb:zoom', (e) => {
    if (!e.target.closest('[data-chart]')) return;
    const z = e.detail;
    if (!z || !Number.isFinite(z.fromMs) || !Number.isFinite(z.toMs)) {
      load();
      return;
    }
    let a = Math.floor(z.fromMs / 1000) * 1000;
    let b = Math.ceil(z.toMs / 1000) * 1000;
    if (b - a < MIN_SPAN_MS) {
      const mid = (a + b) / 2;
      a = Math.floor((mid - MIN_SPAN_MS / 2) / 1000) * 1000;
      b = a + MIN_SPAN_MS;
    }
    const now = Math.floor(Date.now() / 1000) * 1000;
    if (b > now) {
      b = now;
      a = Math.min(a, b - MIN_SPAN_MS);
    }
    if (!range.pbSet(stamp(a), stamp(b))) load();
  });

  function activate() {
    if (started || root.hidden) return;
    load();
  }
  document.addEventListener('pb:tabchange', () => {
    if (!started) activate();
    else if (stale && visible()) load();
  });
  document.addEventListener('visibilitychange', () => {
    if (stale && visible()) load();
  });
  if (lazy) activate(); // the tab may already be open from the URL
  else load();
}
