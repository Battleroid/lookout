// The Diagrams tab of the stack page: draws the edges of each Flow diagram.
// The server places the nodes (data-style, applied here with pbStyled) and
// lists the edges in a hidden ul[data-edges]; this island draws each edge as
// an SVG path with an arrowhead and a label, built with createElementNS and
// textContent only. The tab is hidden at load, so its nodes measure 0x0 until
// it is shown: a diagram draws only while it has a size, and redraws on its
// first show, on resize and once fonts load. Every draw replaces the last.
import { pbStyled, pbDiagramText } from '/static/vendor/patchbay/patchbay.mjs';

const NS = 'http://www.w3.org/2000/svg';
const LANE = 24; // how far a same-column edge runs out to the right of its nodes
const LANE_STEP = 16; // how much further the second lane of a column runs
const LANES = 2; // lanes per column: the right margin is 48px, so further edges share the last
const GAP = 2; // space between an arrow tip and the node it points at

// Per edge state (data-state; "" is a plain edge): its path modifier, its
// marker suffix and the word pbDiagramText says for it. An async edge labelled
// "unknown" is an entry of unknown exposure, not scheduled work: its label
// already says so, so it gets no word ("Internet to Router, unknown").
const STATES = {
  '': { cls: '', marker: 'arrow', word: '' },
  active: { cls: 'pb-edge--active', marker: 'arrow-accent', word: '' },
  async: { cls: 'pb-edge--async', marker: 'arrow', word: 'scheduled' },
  down: { cls: 'pb-edge--down', marker: 'arrow-down', word: 'down' },
};
const stateOf = (s) => (Object.hasOwn(STATES, s) ? STATES[s] : STATES['']);
const stateWord = (state, label) => (state === 'async' && label === 'unknown' ? '' : stateOf(state).word);

const panel = document.getElementById('panel-diagrams');
if (panel) init(panel);

function init(panel) {
  const diagrams = [...panel.querySelectorAll('.pb-diagram[data-flow]')].map(setup);
  const redrawAll = () => diagrams.forEach((d) => d.schedule());

  let shown = false;
  function activate() {
    if (shown || panel.hidden) return;
    shown = true;
    redrawAll();
  }
  document.addEventListener('pb:tabchange', activate);
  if (document.fonts) document.fonts.ready.then(redrawAll);
  activate(); // the tab may already be open from the URL
}

function setup(diagram) {
  pbStyled(diagram);
  const svg = diagram.querySelector(':scope > svg');
  const prefix = diagram.dataset.diagram;
  const nodes = new Map();
  for (const n of diagram.querySelectorAll('.pb-node[data-id]')) nodes.set(n.dataset.id, n);
  // An edge whose node is missing is neither drawn nor spoken (Go sends none).
  const edges = [...diagram.querySelectorAll('ul[data-edges] > li')]
    .map((li) => ({
      from: li.dataset.from,
      to: li.dataset.to,
      state: Object.hasOwn(STATES, li.dataset.state) ? li.dataset.state : '',
      label: li.textContent,
    }))
    .filter((e) => nodes.has(e.from) && nodes.has(e.to));

  let frame = 0;
  let described = false;

  function draw() {
    frame = 0;
    const box = diagram.getBoundingClientRect();
    if (!box.width || !box.height) return; // hidden: nothing measures yet
    const ox = box.left + diagram.clientLeft;
    const oy = box.top + diagram.clientTop;
    const rects = new Map();
    for (const [id, el] of nodes) {
      const r = el.getBoundingClientRect();
      rects.set(id, { l: r.left - ox, r: r.right - ox, cy: r.top - oy + r.height / 2 });
    }

    // How many edges leave each node's right side and enter each node's left
    // side, so a label can go on the end that belongs to its edge alone. A
    // same-column edge leaves and enters on the right: it gets the next lane
    // of its column (keyed by the column's right edge), so a -> b and b -> a
    // draw apart, up to LANES lanes.
    const out = new Map();
    const into = new Map();
    const lanes = new Map();
    const plans = edges.map((e) => {
      const a = rects.get(e.from);
      const b = rects.get(e.to);
      if (b.l < a.r) {
        const col = Math.round(Math.max(a.r, b.r));
        const k = lanes.get(col) || 0;
        lanes.set(col, k + 1);
        return { e, a, b, lane: Math.min(k, LANES - 1) };
      }
      out.set(e.from, (out.get(e.from) || 0) + 1);
      into.set(e.to, (into.get(e.to) || 0) + 1);
      return { e, a, b, lane: -1 };
    });

    svg.replaceChildren();
    svg.setAttribute('width', String(Math.round(diagram.clientWidth)));
    svg.setAttribute('height', String(Math.round(diagram.clientHeight)));
    svg.append(markers(prefix));

    const labels = []; // added after every path, so no line crosses a label
    for (const { e, a, b, lane } of plans) {
      const end = lane >= 0 ? 'lane' : out.get(e.from) === 1 ? 'source' : into.get(e.to) === 1 ? 'target' : 'middle';
      const { d, label, room } = route(a, b, end, lane);
      const st = stateOf(e.state);
      svg.append(svgEl('path', {
        class: st.cls ? `pb-edge ${st.cls}` : 'pb-edge',
        d,
        'marker-end': `url(#${prefix}-${st.marker})`,
      }));
      // A dependency lane draws no text: lanes sit close together, so their
      // labels would collide. The legend names them, and the spoken list
      // keeps each edge's label.
      if (e.label && end !== 'lane') {
        const text = svgEl('text', { class: 'pb-edge-label', ...label });
        text.textContent = e.label;
        labels.push({ text, room, full: e.label });
      }
    }
    svg.append(...labels.map((l) => l.text));
    for (const l of labels) fit(l.text, l.full, l.room);

    if (!described) {
      described = true;
      pbDiagramText(diagram, edges.map((e) => [e.from, e.to, e.state, e.label]), (e) => stateWord(e[2], e[3]));
    }
  }

  function schedule() {
    if (!frame) frame = requestAnimationFrame(draw);
  }
  new ResizeObserver(schedule).observe(diagram);
  return { schedule };
}

// route is the orthogonal path from a's right-middle to b's left-middle:
// across to the midpoint x, down or up, and across again, with the room its
// label has. The label's attributes depend on end:
// - "source": above the first segment, from the source (this edge alone leaves it);
// - "target": above the last segment, up to the arrow (this edge alone enters it);
// - "middle": centred on the path's midpoint, as many edges share both ends.
// For end "lane" (b not to the right of a: both in one column, as with
// depends_on), the path runs out LANE px (plus LANE_STEP on the column's
// second lane) to the right of both nodes and back into b's right-middle; it
// has no label.
function route(a, b, end, lane) {
  const n = (v) => Math.round(v * 10) / 10;
  const x1 = n(a.r);
  const y1 = n(a.cy);
  const y2 = n(b.cy);
  if (end === 'lane') {
    const x = n(Math.max(a.r, b.r) + LANE + LANE_STEP * lane);
    return { d: `M${x1} ${y1}H${x}V${y2}H${n(b.r + GAP)}` };
  }
  const x2 = n(b.l - GAP);
  const mx = n((x1 + x2) / 2);
  const flat = Math.abs(y1 - y2) < 1;
  const d = flat ? `M${x1} ${y1}H${x2}` : `M${x1} ${y1}H${mx}V${y2}H${x2}`;
  const room = x2 - x1 - 12; // the gap between the columns, clear of the arrowhead
  if (end === 'source') return { d, room, label: { x: n(x1 + 4), y: n(y1 - 6), 'text-anchor': 'start' } };
  if (end === 'target') return { d, room, label: { x: n(x2 - 8), y: n(y2 - 6), 'text-anchor': 'end' } };
  return { d, room, label: { x: mx, y: flat ? n(y1 - 6) : n((y1 + y2) / 2 + 4), 'text-anchor': 'middle' } };
}

// fit cuts a label that is wider than room px to fit, ending it with an
// ellipsis, so no label runs under the next column's nodes. It finds the
// longest prefix that fits by binary search over code points (a few
// measurements, and no split surrogate pair). The full text stays in a
// <title>, shown on hover (app.css lets labels take the pointer), and in
// pbDiagramText's list.
function fit(text, full, room) {
  if (room <= 0 || text.getComputedTextLength() <= room) return;
  const chars = Array.from(full);
  const cut = (k) => `${chars.slice(0, k).join('').trimEnd()}…`;
  let lo = 1; // the longest prefix known to fit, or 1 when none does
  let hi = chars.length - 1; // the longest prefix that may still fit
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    text.textContent = cut(mid);
    if (text.getComputedTextLength() <= room) lo = mid;
    else hi = mid - 1;
  }
  text.textContent = cut(lo);
  const title = document.createElementNS(NS, 'title');
  title.textContent = full;
  text.append(title);
}

// markers is the diagram's <defs>: one arrowhead per edge colour, with ids
// prefixed by the diagram so no two diagrams on the page share one.
function markers(prefix) {
  const defs = svgEl('defs', {});
  for (const [suffix, mod] of [['arrow', ''], ['arrow-accent', 'pb-arrowhead--accent'], ['arrow-down', 'pb-arrowhead--down']]) {
    const m = svgEl('marker', {
      id: `${prefix}-${suffix}`,
      viewBox: '0 0 10 10',
      refX: 9,
      refY: 5,
      markerUnits: 'userSpaceOnUse',
      markerWidth: 10,
      markerHeight: 10,
      orient: 'auto-start-reverse',
    });
    m.append(svgEl('path', { class: mod ? `pb-arrowhead ${mod}` : 'pb-arrowhead', d: 'M1 1L9 5L1 9' }));
    defs.append(m);
  }
  return defs;
}

function svgEl(name, attrs) {
  const el = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  return el;
}
