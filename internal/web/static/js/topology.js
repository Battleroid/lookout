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
const GAP = 2; // space between an arrow tip and the node it points at

// Per edge state (data-state; "" is a plain edge): its path modifier, its
// marker suffix and the word pbDiagramText says for it.
const STATES = {
  '': { cls: '', marker: 'arrow', word: '' },
  active: { cls: 'pb-edge--active', marker: 'arrow-accent', word: '' },
  async: { cls: 'pb-edge--async', marker: 'arrow', word: 'scheduled' },
  down: { cls: 'pb-edge--down', marker: 'arrow-down', word: 'down' },
};
const stateOf = (s) => (Object.hasOwn(STATES, s) ? STATES[s] : STATES['']);
const stateWord = (s) => stateOf(s).word;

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
  const edges = [...diagram.querySelectorAll('ul[data-edges] > li')].map((li) => ({
    from: li.dataset.from,
    to: li.dataset.to,
    state: Object.hasOwn(STATES, li.dataset.state) ? li.dataset.state : '',
    label: li.textContent,
  }));

  let frame = 0;
  let described = false;

  function draw() {
    frame = 0;
    const box = diagram.getBoundingClientRect();
    if (!box.width || !box.height) return; // hidden: nothing measures yet
    const ox = box.left + diagram.clientLeft;
    const oy = box.top + diagram.clientTop;
    const rect = (el) => {
      const r = el.getBoundingClientRect();
      return { l: r.left - ox, r: r.right - ox, cy: r.top - oy + r.height / 2 };
    };

    svg.replaceChildren();
    svg.setAttribute('width', String(Math.round(diagram.clientWidth)));
    svg.setAttribute('height', String(Math.round(diagram.clientHeight)));
    svg.append(markers(prefix));

    const labels = []; // added after every path, so no line crosses a label
    for (const e of edges) {
      const a = nodes.get(e.from);
      const b = nodes.get(e.to);
      if (!a || !b) continue;
      const { d, lx, ly, turn } = route(rect(a), rect(b));
      const st = stateOf(e.state);
      const path = svgEl('path', {
        class: st.cls ? `pb-edge ${st.cls}` : 'pb-edge',
        d,
        'marker-end': `url(#${prefix}-${st.marker})`,
      });
      svg.append(path);
      if (e.label) {
        const text = svgEl('text', { class: 'pb-edge-label', x: lx, y: ly, 'text-anchor': 'middle' });
        if (turn) text.setAttribute('transform', turn);
        text.textContent = e.label;
        labels.push(text);
      }
    }
    svg.append(...labels);

    if (!described) {
      described = true;
      pbDiagramText(diagram, edges.map((e) => [e.from, e.to, e.state, e.label]), (e) => stateWord(e[2]));
    }
  }

  function schedule() {
    if (!frame) frame = requestAnimationFrame(draw);
  }
  new ResizeObserver(schedule).observe(diagram);
  return { schedule };
}

// route is the orthogonal path from a's right-middle to b's left-middle:
// across to the midpoint x, down or up, and across again. Its label is centred
// on the path's midpoint, just above it when the path is flat. When b is not to
// the right of a (both in one column, as with depends_on between containers),
// the path runs out LANE px to the right of both nodes and back into b's
// right-middle.
function route(a, b) {
  const n = (v) => Math.round(v * 10) / 10;
  const x1 = n(a.r);
  const y1 = n(a.cy);
  const y2 = n(b.cy);
  if (b.l >= a.r) {
    const x2 = n(b.l - GAP);
    const mx = n((x1 + x2) / 2);
    const my = n((y1 + y2) / 2);
    const flat = Math.abs(y1 - y2) < 1;
    return {
      d: flat ? `M${x1} ${y1}H${x2}` : `M${x1} ${y1}H${mx}V${y2}H${x2}`,
      lx: mx,
      ly: flat ? n(y1 - 6) : n(my + 4),
    };
  }
  // The lane is only LANE wide before the diagram's edge, so its label runs
  // along it, turned to read upwards.
  const lane = n(Math.max(a.r, b.r) + LANE);
  const x2 = n(b.r + GAP);
  const lx = n(lane + 14);
  const ly = n((y1 + y2) / 2);
  return { d: `M${x1} ${y1}H${lane}V${y2}H${x2}`, lx, ly, turn: `rotate(-90 ${lx} ${ly})` };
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
