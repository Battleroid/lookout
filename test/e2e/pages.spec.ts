// End-to-end walk of the core pages against lookout-fakes (deploy/e2e/compose.yml).
//
// One browser context signs in once and walks every test in order: TOTP codes are
// single-use (the server keeps the last used time step), and the passkey test needs the
// virtual authenticator that lives in this context. E2E_USER and E2E_PASS name the admin
// that scripts/e2e.sh creates; LOOKOUT_REQUIRE_MFA=all sends its first sign-in to MFA setup.
import { readFileSync } from 'node:fs';
import { test, expect, type Browser, type BrowserContext, type Locator, type Page, type Response } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { hotp, step, totp } from './totp';

const USER = process.env.E2E_USER || '';
const PASS = process.env.E2E_PASS || '';

// The fixture secrets internal/fakes plants in shop-api's env, command, healthcheck and
// labels. None may reach any page.
const SECRETS = ['hunter2', '$2y$', 'requirepass', 'curl -u', 'fakehash'];

// What deploy/e2e/compose.yml sets LOOKOUT_GRAFANA_URL to.
const GRAFANA = 'https://grafana.example.com';
// The fake Loki's planted hostile line and label value (internal/fakes/loki.go), and the hostile Caddy route
// host of the crowd stack (internal/fakes/prom.go, testdata/Caddyfile.crowd).
const HOSTILE_LINE = '<img src=x onerror=alert(1)>';
const HOSTILE_LABEL = '"><script>alert(1)</script>.example.com';
const HOSTILE_HOST = '<img>.crowd.example.com';
// The fake Alertmanager's hostile annotation: the shop-web alert's summary (internal/fakes/testdata/alerts.json).
const HOSTILE_SUMMARY = 'shop-web restarted 3 times in 10 minutes <img src=x onerror=alert(1)>';
const CHARTS = ['cpu', 'memory', 'network', 'blockio', 'requests', 'status'];

const PHONE = { width: 390, height: 844 };
const DESKTOP = { width: 1280, height: 800 };
const SCHEMES = ['light', 'dark'] as const;

test.describe.configure({ mode: 'serial' });

let context: BrowserContext;
let page: Page;
let secret = '';
let lastStep = 0; // the newest TOTP step the server has seen used
const seen = new Map<string, string>(); // url -> HTML, for the secrets scan
const dialogs: string[] = []; // every alert, confirm or prompt any page opened: there must be none

// code returns a TOTP code for a step the server has not seen used yet. The server
// accepts one step either side of now, so the next step works at once.
function code(): string {
  const s = Math.max(step(), lastStep + 1);
  lastStep = s;
  return totp(secret, s);
}

// stackLink is a stack's row in the host page's stacks table.
const stackLink = (name: string) => page.locator(`td.pb-table__name > a[href="/stacks/${name}"]`);

// stackCell is the text in a stack's row of the host page's stacks table, in the column with that heading.
async function stackCell(name: string, column: string): Promise<string> {
  const table = page.locator('table', { has: stackLink(name) });
  const heads = (await table.locator('thead th').allTextContents()).map((h) => h.trim());
  const i = heads.indexOf(column);
  expect(i, `the stacks table has a ${column} column`).toBeGreaterThanOrEqual(0);
  return ((await table.locator('tbody tr', { has: stackLink(name) }).locator('td').nth(i).textContent()) || '').trim();
}

// palette is the command palette. openPalette opens it with Ctrl+K and waits until its index has loaded.
const palette = () => page.locator('dialog.pb-cmd');
async function openPalette() {
  await page.keyboard.press('Control+k');
  await expect(palette(), 'Ctrl+K opens the palette').toBeVisible();
  await expect(palette().locator('input')).toBeFocused();
  await expect(palette().locator('.pb-cmd__list')).not.toHaveAttribute('aria-busy', 'true');
  await expect(palette().locator('.pb-cmd__item').first()).toBeAttached();
  // The kit's dialog fades in (pb-pop, from opacity 0): until it ends, axe can measure half-faded text.
  await palette().evaluate((d) => Promise.all(d.getAnimations({ subtree: true })
    .filter((a) => a.effect?.getTiming().iterations !== Infinity).map((a) => a.finished)));
}

// panels are the stack page's tab panels. showPanel opens one by its hash and asserts that it, and only it, is on screen.
const PANELS = ['panel-overview', 'panel-containers', 'panel-logs', 'panel-metrics', 'panel-diagrams', 'panel-networks', 'panel-storage', 'panel-alerts', 'panel-history'];
async function showPanel(target: string, where = target) {
  await page.goto(target);
  const id = target.split('#')[1];
  if (!id) return;
  await expect(page.locator(`#${id}`), `${where}: #${id} is visible`).toBeVisible();
  for (const other of PANELS.filter((p) => p !== id)) {
    await expect(page.locator(`#${other}`), `${where}: #${other} is hidden`).toBeHidden();
  }
}

// touching lists the pairs of stacked components with less than 4px between them, found the way the kit's
// tests/k-spacing.spec.mjs does it: in the page column, in a stack, in the open tab panel, in a card, in a form and in the auth card, each pair of
// neighboring visible block-level children that share a column. Inline children (a paragraph's spans) are not components.
async function touching(p: Page = page): Promise<string[]> {
  return p.evaluate((min) => {
    const out: string[] = [];
    const blockish = new Set(['block', 'grid', 'flex', 'table', 'flow-root', 'list-item']);
    const name = (el: Element) => {
      const cls = [...el.classList].map((c) => `.${c}`).join('');
      return `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${cls}`;
    };
    const shown = (el: Element) => {
      const cs = getComputedStyle(el);
      const r = el.getBoundingClientRect();
      return !(el as HTMLElement).hidden && cs.display !== 'none' && blockish.has(cs.display)
        && cs.position !== 'absolute' && cs.position !== 'fixed' && cs.visibility !== 'hidden' && r.height > 0 && r.width > 0;
    };
    for (const parent of document.querySelectorAll('.pb-shell__inner, .pb-stack, .pb-tabpanel:not([hidden]), .pb-card, .pb-form, .pb-auth__card, .pb-settings__main')) {
      const kids = [...parent.children].filter(shown);
      for (let i = 0; i + 1 < kids.length; i++) {
        const a = kids[i].getBoundingClientRect();
        const b = kids[i + 1].getBoundingClientRect();
        if (Math.min(a.right, b.right) - Math.max(a.left, b.left) <= 0 || b.top < a.top) continue; // side by side, or out of flow order
        const gap = Math.round(b.top - a.bottom);
        if (gap < min) out.push(`${name(kids[i])} then ${name(kids[i + 1])} in ${name(parent)}: ${gap}px apart`);
      }
    }
    return [...new Set(out)];
  }, 4);
}

async function keep(p: Page = page) {
  seen.set(p.url(), await p.content());
}

async function visit(path: string) {
  const res = await page.goto(path);
  expect(res?.ok(), `${path} answers ${res?.status()}`).toBe(true);
  await keep();
}

// theme picks the kit ThemeSwitch's radio (light, dark or system).
async function theme(choice: 'light' | 'dark' | 'system') {
  await page.locator(`[data-theme-switch] input[value="${choice}"]`).check({ force: true });
  await expect(page.locator('html')).toHaveAttribute('data-theme-choice', choice);
}

async function axe(where: string) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  const lines = violations.flatMap((v) => v.nodes.map((n) => `${v.id} (${v.impact}): ${n.target.join(' ')}: ${n.html.slice(0, 160)}`));
  expect.soft(lines, `axe on ${where}`).toEqual([]);
}

// failOnDialog records and dismisses every dialog a context's pages open; afterEach fails the test on any.
function failOnDialog(ctx: BrowserContext) {
  ctx.on('dialog', (d) => {
    dialogs.push(`${d.type()} on ${d.page()?.url()}: ${d.message()}`);
    d.dismiss().catch(() => {});
  });
}

test.beforeAll(async ({ browser }: { browser: Browser }, info) => {
  expect(USER && PASS, 'E2E_USER and E2E_PASS are set').toBeTruthy();
  context = await browser.newContext({ baseURL: info.project.use.baseURL, viewport: DESKTOP });
  failOnDialog(context);
  page = await context.newPage();
});

test.afterEach(async ({}, info) => {
  if (info.status !== info.expectedStatus && page && !page.isClosed()) {
    await info.attach('page', { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' });
  }
  const opened = dialogs.splice(0);
  expect(opened, 'no page opened a dialog').toEqual([]);
});

// fresh loads path as a new document. A goto that only changes the hash would keep the page, and with it
// any filter or range an earlier test left behind.
async function fresh(path: string) {
  await page.goto('about:blank');
  await page.goto(path);
}

// drawn waits until the islands of target have drawn what their API sent: log lines on a Logs tab, every edge of
// every diagram on a Diagrams tab, and on a Metrics tab or container page every chart either plotted or showing
// its empty state. showPanel to a hash of
// the page already open is a same-document navigation, so networkidle alone returns before any fetch lands.
async function drawn(target: string, where: string) {
  if (target.endsWith('#panel-diagrams')) await diagramsDrawn(where);
  if (target.endsWith('#panel-logs')) {
    await expect(page.locator('#panel-logs .pb-log__body .pb-log__line').first(), `${where}: log lines drawn`).toBeVisible();
  }
  const scope = target.endsWith('#panel-metrics') ? page.locator('#panel-metrics') : /\/c\//.test(target) ? page.locator('section[data-metrics]') : null;
  if (!scope) return;
  const ids = await scope.locator('figure[data-chart]').evaluateAll((fs) => fs.map((f) => f.getAttribute('data-chart') || ''));
  expect(ids.length, `${where}: charts`).toBeGreaterThan(0);
  for (const id of ids) {
    const card = chart(scope, id);
    await expect.poll(async () => (await lineCount(card)) > 0 || (await card.locator('[data-metrics-empty]').isVisible()), { message: `${where}: ${id} drawn or empty` }).toBe(true);
  }
}

// diagramsDrawn waits until every Flow diagram on the Diagrams tab has drawn: one path per edge the server
// listed, and the kit's spoken list of the edges (pbDiagramText, added after the first real draw). A diagram may
// have no edges, so the list is what says it has drawn.
async function diagramsDrawn(where: string) {
  const diagrams = page.locator('#panel-diagrams .pb-diagram[data-flow]');
  const n = await diagrams.count();
  for (let i = 0; i < n; i++) {
    const d = diagrams.nth(i);
    const name = `${where}: ${await d.getAttribute('data-diagram')} diagram`;
    await expect(d.locator('ul.pb-sr'), `${name} lists its edges for screen readers`).toHaveCount(1);
    const want = await d.locator('ul[data-edges] > li').count();
    await expect(d.locator('svg path.pb-edge'), `${name} draws one path per edge`).toHaveCount(want);
  }
}

// edgeErrors checks every drawn edge against the nodes it joins: it starts at the source's right-middle and
// ends 2px short of the target's left-middle, or, for a target not to the right of its source, of the target's
// right-middle. It returns the edges that do not, and any path that starts at the origin.
async function edgeErrors(): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    for (const d of document.querySelectorAll<HTMLElement>('#panel-diagrams .pb-diagram[data-flow]')) {
      const o = d.getBoundingClientRect();
      const box = (id: string) => {
        const n = [...d.querySelectorAll<HTMLElement>('.pb-node')].find((x) => x.dataset.id === id)!;
        const r = n.getBoundingClientRect();
        return { l: r.left - o.left, r: r.right - o.left, cy: r.top - o.top + r.height / 2 };
      };
      const lis = [...d.querySelectorAll<HTMLElement>('ul[data-edges] > li')];
      const paths = [...d.querySelectorAll('svg path.pb-edge')];
      lis.forEach((li, i) => {
        const dd = paths[i]?.getAttribute('d') || '';
        const nums = (dd.match(/-?\d+(\.\d+)?/g) || []).map(Number);
        const a = box(li.dataset.from!);
        const b = box(li.dataset.to!);
        const [x1, y1] = nums;
        const end = { x: 0, y: 0 };
        // H x and V y alternate after the move, so the last H and V numbers are the end point.
        for (const m of dd.matchAll(/([HV])(-?\d+(?:\.\d+)?)/g)) {
          if (m[1] === 'H') end.x = Number(m[2]);
          else end.y = Number(m[2]);
        }
        if (!dd.includes('V')) end.y = y1;
        const tx = b.l >= a.r ? b.l - 2 : b.r + 2;
        const near = (p: number, q: number) => Math.abs(p - q) <= 1.5;
        if (/^M0 0/.test(dd) || !near(x1, a.r) || !near(y1, a.cy) || !near(end.x, tx) || !near(end.y, b.cy)) {
          out.push(`${d.dataset.diagram} edge ${i}: d="${dd}" from ${JSON.stringify(a)} to ${JSON.stringify(b)}`);
        }
      });
    }
    return out;
  });
}

// labelErrors checks every edge label: it is not under any node, it overlaps no other label, and it sits on its
// own edge, within 12px of the edge's start or end height or of its midpoint. Same-column (dependency) lanes draw
// no label at all.
async function labelErrors(): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    for (const d of document.querySelectorAll<HTMLElement>('#panel-diagrams .pb-diagram[data-flow]')) {
      const o = d.getBoundingClientRect();
      const nodes = [...d.querySelectorAll<HTMLElement>('.pb-node')];
      const box = (id: string) => {
        const r = nodes.find((x) => x.dataset.id === id)!.getBoundingClientRect();
        return { l: r.left - o.left, r: r.right - o.left, t: r.top - o.top, b: r.bottom - o.top, cy: r.top - o.top + r.height / 2 };
      };
      const lane = (li: HTMLElement) => box(li.dataset.to!).l < box(li.dataset.from!).r;
      const labelled = [...d.querySelectorAll<HTMLElement>('ul[data-edges] > li')].filter((li) => li.textContent && !lane(li));
      const texts = [...d.querySelectorAll<SVGTextElement>('svg text.pb-edge-label')];
      if (texts.length !== labelled.length) out.push(`${d.dataset.diagram}: ${texts.length} labels for ${labelled.length} labelled edges between columns`);
      const rects = texts.map((t) => t.getBoundingClientRect());
      rects.forEach((p, i) => rects.slice(i + 1).forEach((q, j) => {
        if (p.left < q.right - 1 && p.right > q.left + 1 && p.top < q.bottom - 1 && p.bottom > q.top + 1) {
          out.push(`${d.dataset.diagram} labels "${texts[i].textContent}" and "${texts[i + 1 + j].textContent}" overlap`);
        }
      }));
      texts.forEach((t, i) => {
        const li = labelled[i];
        const r = t.getBoundingClientRect();
        const l = { l: r.left - o.left, r: r.right - o.left, t: r.top - o.top, b: r.bottom - o.top, cy: r.top - o.top + r.height / 2 };
        const what = `${d.dataset.diagram} label "${t.textContent}"`;
        for (const n of nodes) {
          const b = box(n.dataset.id!);
          if (l.l < b.r - 1 && l.r > b.l + 1 && l.t < b.b - 1 && l.b > b.t + 1) out.push(`${what} is under ${n.querySelector('.pb-node__name')?.textContent}`);
        }
        if (!li) return;
        const a = box(li.dataset.from!);
        const c = box(li.dataset.to!);
        const near = [a.cy, c.cy, (a.cy + c.cy) / 2].some((y) => Math.abs(l.cy - y) <= 12);
        if (!near) out.push(`${what} is not on its edge ${li.dataset.from} -> ${li.dataset.to}`);
      });
    }
    return out;
  });
}

// keepScrubbed keeps the page for the secrets scan without the Logs tab's lines: the explorer's line list and
// its data block. Log lines are shown as logged, by design (readers are trusted, and Lookout does not scrub
// logs), and the fake plants a secret in one (internal/fakes/loki.go), so the lines are what the scan must
// leave out. The line list also holds each line's label tags and open label table, so those go with it; the
// label browser, the common-labels row, the LogQL and everything else on the page are still scanned.
async function keepScrubbed() {
  const html = await page.evaluate(() => {
    const doc = document.documentElement.cloneNode(true) as HTMLElement;
    for (const el of doc.querySelectorAll('.pb-logx .pb-log__body, .pb-logx script[type="application/json"]')) el.replaceChildren();
    return doc.outerHTML;
  });
  seen.set(page.url(), html);
}

// setRange types a range into a TimeRange's absolute fields and applies it.
async function setRange(scope: Locator, from: string, to: string) {
  const range = scope.locator('[data-trange]');
  await range.locator('[data-trange-open]').click();
  const pop = range.locator('.pb-trange__pop');
  await expect(pop).toBeVisible();
  await pop.locator('[data-tr-from]').fill(from);
  await pop.locator('[data-tr-to]').fill(to);
  await pop.locator('[data-tr-apply]').click();
  await expect(pop).toBeHidden();
}

// metricsResponse waits for the next answer from a metrics API path, such as /api/stacks/shop/metrics.
const metricsResponse = (path: string) => page.waitForResponse((r) => new URL(r.url()).pathname === path && r.request().method() === 'GET');
const logsResponse = (stack: string) => page.waitForResponse((r) => new URL(r.url()).pathname === `/api/stacks/${stack}/logs`);

// windowOf reads from and to (unix ms) off a metrics or logs request URL.
function windowOf(url: string) {
  const q = new URL(url).searchParams;
  return { from: Number(q.get('from')), to: Number(q.get('to')) };
}

// panesOf decodes a Grafana Explore link to its first pane.
function panesOf(href: string | null) {
  expect(href, 'link has an href').toBeTruthy();
  const u = new URL(href!);
  expect(u.origin + u.pathname).toBe(`${GRAFANA}/explore`);
  return JSON.parse(u.searchParams.get('panes') || '{}').a;
}

// promExpr is the PromQL a chart's Grafana link must carry (internal/readings/chartqueries.go), for a matcher
// built as internal/pages/metricsapi.go does: each value regexp-quoted, joined with |, the whole string-quoted.
const quoteMeta = (v: string) => v.replace(/[\\.+*?()|[\]{}^$]/g, '\\$&');
const matcher = (vals: string[]) => JSON.stringify([...vals].sort().map(quoteMeta).join('|'));
function promExpr(id: string, names: string[], hosts: string[]): string {
  const n = matcher(names);
  const h = matcher(hosts);
  return {
    cpu: `sum by (name) (rate(container_cpu_usage_seconds_total{job="cadvisor",name=~${n}}[5m]))`,
    memory: `sum by (name) (container_memory_working_set_bytes{job="cadvisor",name=~${n}})`,
    network: `sum by (name) (rate(container_network_receive_bytes_total{job="cadvisor",name=~${n}}[5m]))`,
    blockio: `sum by (name) (rate(container_fs_reads_bytes_total{job="cadvisor",name=~${n}}[5m]))`,
    requests: `sum by (host) (rate(caddy_http_requests_total{host=~${h}}[5m]))`,
    status: `sum by (host, code) (rate(caddy_http_request_duration_seconds_count{host=~${h}}[5m]))`,
  }[id]!;
}

// chart is the card of one chart; plotted means its figure shows with a drawn line. The fake's series are
// flat, and a flat path has no height, which Playwright counts as hidden: so lines are counted, not seen.
const chart = (scope: Locator, id: string) => scope.locator(`figure[data-chart="${id}"]`).locator('xpath=..');
const lineCount = (card: Locator) => card.locator('figure[data-chart]:visible svg path.pb-ts__line[d^="M"]').count();
async function expectPlotted(scope: Locator, id: string) {
  const card = chart(scope, id);
  await expect(card.locator('figure[data-chart]'), `${id} is drawn`).toBeVisible();
  await expect.poll(() => lineCount(card), { message: `${id} has a line` }).toBeGreaterThan(0);
  await expect(card.locator('[data-metrics-empty]'), `${id} shows no empty state`).toBeHidden();
}
async function expectEmpty(scope: Locator, id: string, title: string) {
  const card = chart(scope, id);
  await expect(card.locator('[data-metrics-empty]'), `${id} shows its empty state`).toBeVisible();
  await expect(card.locator('[data-metrics-empty-title]'), id).toHaveText(title);
  await expect(card.locator('figure[data-chart]'), `${id} shows no plot`).toBeHidden();
  await expect(card.locator('[data-metrics-more]'), `${id} shows no more note`).toBeHidden();
}

// fakeURL is a fake's address, from the exports the fakes write to the shared volume.
function fakeURL(name: 'PROMETHEUS' | 'LOKI'): string {
  const env = readFileSync('/shared/env', 'utf8');
  const m = env.match(new RegExp(`^export LOOKOUT_${name}_URL=(\\S+)$`, 'm'));
  expect(m, `the fakes export LOOKOUT_${name}_URL`).toBeTruthy();
  return m![1];
}
const promURL = () => fakeURL('PROMETHEUS');
// lokiBurst adds n shop-api lines to the fake Loki, one per millisecond ending now; 0 removes every burst.
async function lokiBurst(n: number) {
  const res = await fetch(`${fakeURL('LOKI')}/-/fake/burst?n=${n}`, { method: 'POST' });
  expect(res.status, 'the fake Loki takes the burst switch').toBe(204);
}
async function promOutage(down: boolean) {
  const res = await fetch(`${promURL()}/-/fake/outage?down=${down ? 1 : 0}`, { method: 'POST' });
  expect(res.status, 'the fake Prometheus takes the outage switch').toBe(204);
}
// fakeDocker changes the fake Docker world (restart, recreate, stop, start, oom, oom_restart or image on one
// container). Each op is a transition a real daemon makes: image recreates the container under a new ID, and
// oom_restart is an OOM kill under a restart policy, which leaves the container running with State.OOMKilled clear.
// The fake Docker listens on a unix socket only, so its switch is also served on the fake Prometheus's port. Each
// change emits Docker events, and Lookout rebuilds its inventory after a 2s debounce.
async function fakeDocker(op: 'restart' | 'recreate' | 'stop' | 'start' | 'oom' | 'oom_restart' | 'image', name: string) {
  const res = await fetch(`${promURL()}/-/fake/docker`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ op, name }) });
  expect(res.status, `the fake Docker takes ${op} ${name}`).toBe(204);
}

test.afterAll(async () => {
  await context?.close();
  // The outage and burst cases restore their fake in a finally; this covers a body abandoned on a timeout.
  await promOutage(false).catch(() => {});
  await lokiBurst(0).catch(() => {});
  await fakeDocker('start', 'shop-api').catch(() => {});
});

test('totp matches the RFC 6238 SHA-1 vector', () => {
  // RFC 6238 appendix B, T = 59 s: 94287082, whose last six digits are the 6-digit code.
  expect(hotp(Buffer.from('12345678901234567890'), step(59_000))).toBe('287082');
});

test('password sign-in enrols an authenticator app and lands on the host page', async () => {
  await page.goto('/login');
  await page.getByLabel('Username or email').fill(USER);
  await page.locator('#login-password').fill(PASS);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  // LOOKOUT_REQUIRE_MFA=all: the password session may only set up two-factor first.
  await expect(page).toHaveURL(/\/settings(#2fa)?$/);
  await expect(page.locator('[data-mfa-gate]')).toBeVisible();
  await page.goto('/');
  await expect(page).toHaveURL(/\/settings(#2fa)?$/);
  await keep();

  await page.locator('[data-mfa-totp-setup]').click();
  const proof = page.locator('#proof-dialog');
  await expect(proof).toBeVisible();
  await proof.locator('#proof-current').fill(PASS);
  await proof.locator('[data-proof-go]').click();

  const setup = page.locator('#mfa-totp');
  await expect(setup).toBeVisible();
  await expect(setup.locator('input#mfa-secret[data-mfa-secret]')).not.toHaveValue('');
  secret = await setup.locator('#mfa-secret').inputValue();
  await setup.locator('#mfa-totp-code').fill(code());
  await setup.locator('[data-mfa-totp-confirm]').click();

  const codes = page.locator('#mfa-codes');
  await expect(codes).toBeVisible();
  await expect(codes.locator('[data-mfa-codes] li')).toHaveCount(10);
  await codes.locator('[data-mfa-codes-done]').click();
  await expect(page.locator('[data-mfa-state="totp-on"]')).toBeVisible();

  await page.goto('/');
  await expect(page).toHaveURL(/\/$/);
  // The first inventory build may still be running: the loading page reloads itself.
  await expect(stackLink('shop')).toBeVisible({ timeout: 30_000 });
  await keep();
});

test('host page lists the stacks and the theme switch works', async () => {
  await visit('/');
  await expect(page.getByRole('heading', { level: 1, name: 'Host' })).toBeVisible();
  for (const name of ['shop', 'wiki', 'edge']) {
    await expect(stackLink(name)).toHaveText(name);
  }

  const html = page.locator('html');
  const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await theme('light');
  await expect(html).toHaveAttribute('data-theme', 'light');
  const light = await background();
  await theme('dark');
  await expect(html).toHaveAttribute('data-theme', 'dark');
  expect(await background()).not.toBe(light);
  await page.reload();
  await expect(html).toHaveAttribute('data-theme', 'dark'); // kept across loads
  await theme('system');
});

test('stack page tabs switch and the URL hash follows them', async () => {
  await visit('/stacks/shop');
  await expect(page.getByRole('heading', { level: 1, name: 'shop' })).toBeVisible();
  const tab = (name: RegExp) => page.getByRole('tab', { name });
  await expect(tab(/^Overview/)).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#panel-overview')).toBeVisible();

  for (const [name, id] of [[/^Containers/, 'panel-containers'], [/^Networks/, 'panel-networks'], [/^Storage/, 'panel-storage'], [/^Overview/, 'panel-overview']] as const) {
    await tab(name).click();
    await expect(tab(name)).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator(`#${id}`)).toBeVisible();
    await expect(page.locator('[role=tabpanel]:visible')).toHaveCount(1);
    await expect(page).toHaveURL(new RegExp(`#${id}$`));
  }

  await tab(/^Storage/).click();
  await expect(page).toHaveURL(/\/stacks\/shop#panel-storage$/);

  // A link with the hash opens that tab.
  await page.goto('/stacks/shop#panel-networks');
  await expect(tab(/^Networks/)).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#panel-networks')).toBeVisible();
  await expect(page.locator('#panel-overview')).toBeHidden();
});

test('change history starts empty: the first inventory build is a silent baseline', async () => {
  await visit('/');
  expect(await stackCell('shop', 'Last change'), 'shop has no change yet').toBe('—');
  await showPanel('/stacks/shop#panel-history');
  const panel = page.locator('#panel-history');
  await expect(panel.locator('.pb-empty__title')).toHaveText('No changes recorded yet');
  await expect(panel.locator('.pb-event')).toHaveCount(0);
  await keep();
  await visit('/changes');
  await expect(page.locator('main .pb-empty__title')).toHaveText('No changes recorded yet');
  await expect(page.locator('main .pb-timeline')).toHaveCount(0);
});

test('the Alerts tab and /alerts list firing and silenced alerts, silences and rules, with annotations as text', async () => {
  const section = (scope: Locator, id: string) => scope.locator(`section[aria-labelledby="alerts-${id}-title"]`);
  const row = (scope: Locator, id: string, text: string) => section(scope, id).locator('tbody tr', { hasText: text });

  await showPanel('/stacks/shop#panel-alerts');
  const tab = page.locator('#panel-alerts');
  await expect(row(tab, 'firing', 'HighErrorRate'), 'the shop project alert is firing').toHaveCount(1);
  await expect(row(tab, 'firing', 'ContainerRestarting'), 'the shop-web alert is firing').toHaveCount(1);
  await expect(row(tab, 'firing', 'ProbeFailed'), 'the wiki alert is not on shop').toHaveCount(0);
  await expect(row(tab, 'firing', 'ContainerRestarting').locator('td').last(), 'the hostile summary is text').toHaveText(HOSTILE_SUMMARY);
  const shopFiring = await section(tab, 'firing').locator('tbody tr').count();
  await expect(page.getByRole('tab', { name: /^Alerts/ }).locator('.pb-count'), 'the tab counts what fires').toHaveText(String(shopFiring));
  await expect(row(tab, 'silenced', 'DiskSpaceLow'), 'the silenced host alert is not on shop').toHaveCount(0);
  await expect(row(tab, 'rules', 'ShopApiDown'), 'the rule that references shop is listed').toHaveCount(1);
  await expect(row(tab, 'rules', 'HostDiskFull'), 'the host rule is not').toHaveCount(0);
  await expect(tab.locator('img, [onerror]')).toHaveCount(0);
  await keep();

  await visit('/alerts');
  const main = page.locator('main');
  for (const name of ['HighErrorRate', 'ProbeFailed', 'ContainerRestarting']) {
    await expect(row(main, 'firing', name), `${name} is firing`).toHaveCount(1);
  }
  await expect(row(main, 'firing', 'DiskSpaceLow'), 'the silenced alert is not firing').toHaveCount(0);
  await expect(row(main, 'firing', 'ContainerRestarting').locator('td').last(), 'the hostile summary is text').toHaveText(HOSTILE_SUMMARY);
  const silenced = row(main, 'silenced', 'DiskSpaceLow');
  await expect(silenced, 'the silenced alert is in the silenced section').toHaveCount(1);
  await expect(silenced.locator('.pb-pill')).toHaveText('silenced');
  await expect(row(main, 'silences', 'alertname="DiskSpaceLow"'), 'its silence is listed').toContainText('known, cleanup scheduled');
  await expect(row(main, 'rules', 'ShopApiDown').locator('td').first(), 'the shop rule names its stack').toHaveText('shop');
  await expect(row(main, 'rules', 'HostDiskFull').locator('td').first(), 'the host rule names none').toHaveText('host');
  await expect(main.locator('img, [onerror]')).toHaveCount(0);
  const firing = await section(main, 'firing').locator('tbody tr').count();
  expect(firing, 'three fake alerts fire').toBe(3);
  await expect(page.locator('.pb-nav__item[href="/alerts"] .pb-count'), 'the nav counts what fires').toHaveText(String(firing));
});

test('the palette fetches its index once, Escape closes it, and Ctrl+K, a name and Enter open that container', async () => {
  const asked: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname === '/api/search') asked.push(r.url()); };
  await fresh('/');
  page.on('request', onReq);
  try {
    await page.locator('button[data-pb-open="#cmd"]').click();
    await expect(palette(), 'the header button opens the palette').toBeVisible();
    await expect(palette().locator('.pb-cmd__item').first()).toBeAttached();
    await page.keyboard.press('Escape');
    await expect(palette(), 'Escape closes the palette').toBeHidden();
    await openPalette();
    await page.keyboard.press('Escape');
    await expect(palette()).toBeHidden();
    await page.waitForLoadState('networkidle');
    expect(asked, 'the index is fetched once, on the first open').toHaveLength(1);
  } finally {
    page.off('request', onReq);
  }

  await openPalette();
  await page.keyboard.type('shop-api');
  await expect(palette().locator('.pb-cmd__item[aria-selected="true"] .pb-cmd__label'), 'the container is the first match').toHaveText('shop-api');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/stacks\/shop\/c\/shop-api$/);
  await expect(page.getByRole('heading', { level: 1, name: 'shop-api' })).toBeVisible();
  await expect(palette()).toBeHidden();
});

test('palette entries are text: the index leaves out a hostile hostname, and one served anyway shows as text', async () => {
  // The index lists only plain hostnames (internal/pages/search.go), so the crowd stack's hostile route host is left out.
  const res = await page.request.get('/api/search');
  expect(res.ok()).toBe(true);
  const idx: { sections: { label: string; items: { label: string }[] }[] } = await res.json();
  const labels = idx.sections.flatMap((s) => s.items.map((i) => i.label));
  expect(labels, 'the crowd stack\'s plain hostname is listed').toContain('crowd.example.com');
  expect(labels.filter((l) => /[<>"']/.test(l)), 'no entry carries markup').toEqual([]);

  // The kit draws entries as text: serve the index with the hostile host added, as a looser index would.
  const glob = '**/api/search';
  await page.route(glob, async (route) => {
    const r = await route.fetch();
    const body: { sections: { label: string; items: object[] }[] } = await r.json();
    const hosts = body.sections.find((s) => s.label === 'Hostnames');
    hosts?.items.push({ label: HOSTILE_HOST, href: '/stacks/crowd', keywords: 'crowd', hint: 'internet', icon: 'link' });
    await route.fulfill({ response: r, json: body });
  });
  try {
    await fresh('/');
    await openPalette();
    const item = palette().locator('.pb-cmd__item:not([hidden])', { hasText: HOSTILE_HOST });
    await page.keyboard.type('crowd');
    await expect(item, 'the hostile host is listed').toHaveCount(1);
    await expect(item.locator('.pb-cmd__label')).toHaveText(HOSTILE_HOST);
    // A query that is itself markup marks the match as text too.
    await palette().locator('input').fill('<img>');
    await expect(item.locator('.pb-cmd__label')).toHaveText(HOSTILE_HOST);
    await expect(palette().locator('img, script, [onerror]')).toHaveCount(0);
    await page.keyboard.press('Escape');
    await expect(palette()).toBeHidden();
  } finally {
    await page.unroute(glob);
  }
});

test('metrics tab fetches once on first show and draws charts', async () => {
  const seen: string[] = [];
  const onReq = (r: { url(): string }) => { if (r.url().includes('/metrics?')) seen.push(r.url()); };
  page.on('request', onReq);
  try {
    await page.goto('/stacks/shop');
    await page.waitForLoadState('networkidle');
    expect(seen, 'nothing fetched while the tab is hidden').toEqual([]);
    await page.getByRole('tab', { name: /^Metrics/ }).click();
    await expect(page.locator('#panel-metrics')).toBeVisible();
    await expect(page.locator('#panel-metrics figure[data-chart]')).toHaveCount(6);
    await expect.poll(() => seen.length).toBe(1);
    // Every chart settles into a figure or its empty state, and nothing is left blank.
    for (const id of ['cpu', 'memory', 'network', 'blockio', 'requests', 'status']) {
      const card = page.locator(`#panel-metrics figure[data-chart="${id}"]`).locator('xpath=..');
      await expect(card.locator('figure:not([hidden]), [data-metrics-empty]:not([hidden])').first(), id).toBeVisible();
    }
    await expect(page.locator('#panel-metrics').getByRole('heading', { name: 'Targets' })).toBeVisible();
    const cpu = page.locator('#panel-metrics figure[data-chart="cpu"]');
    await expect(cpu.locator('.pb-ts__line')).not.toHaveCount(0);
    await expect(cpu.locator('.pb-ts__legend button').first()).toBeVisible();
  } finally {
    page.off('request', onReq);
  }
});

test('logs tab shows lines, refetches on a line filter and links to Grafana Explore', async () => {
  const first = logsResponse('shop');
  await fresh('/stacks/shop');
  await page.getByRole('tab', { name: /^Logs/ }).click();
  const panel = page.locator('#panel-logs');
  await expect(panel).toBeVisible();
  const firstRes = await first;
  expect(firstRes.status()).toBe(200);
  const lines = panel.locator('.pb-log__body .pb-log__line');
  await expect(lines.first()).toBeVisible();
  // The last hour holds more lines than one fetch returns: the note names the limit the API used.
  const firstBody = await firstRes.json();
  expect(firstBody.truncated, 'the last hour is truncated').toBe(true);
  expect(firstBody.limit).toBe(1000);
  await expect(panel.locator('[data-logs-truncated]')).toBeVisible();
  await expect(panel.locator('[data-logs-truncated]')).toHaveText(`Showing the newest ${firstBody.limit} lines. Narrow the time range to see older ones.`);

  // Applying a "contains" filter asks the server for it, and only matching lines come back.
  const box = panel.locator('[data-logx-line]');
  // Text alone filters the fetched lines; leaving the box sends nothing.
  const before = await lines.count();
  const typed: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname === '/api/stacks/shop/logs') typed.push(r.url()); };
  page.on('request', onReq);
  await box.fill('upstream timeout');
  await expect.poll(() => lines.count(), { message: 'the explorer filters as you type' }).toBeLessThan(before);
  await box.blur();
  await page.waitForTimeout(500);
  page.off('request', onReq);
  expect(typed, 'no fetch until the filter is applied').toEqual([]);
  const filtered = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/stacks/shop/logs' && new URL(r.url()).searchParams.get('q') === 'upstream timeout');
  await box.fill('upstream timeout');
  await box.press('Enter');
  const res = await filtered;
  expect(res.status()).toBe(200);
  const body = await res.json();
  expect(body.lines.length, 'the filter finds the fake error lines').toBeGreaterThan(0);
  expect(body.lines.filter((l: { line: string }) => !l.line.includes('upstream timeout'))).toEqual([]);
  await expect(lines).toHaveCount(body.lines.length);
  await expect(box, 'the filter stays in the box').toHaveValue('upstream timeout');

  const link = panel.locator('[data-logs-grafana]');
  await expect(link).toBeVisible();
  await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
  await expect(link).toHaveAttribute('target', '_blank');
  const href = await link.getAttribute('href');
  expect(href!.startsWith(`${GRAFANA}/`), href!).toBe(true);
  const pane = panesOf(href);
  expect(pane.datasource).toBe('loki');
  expect(pane.queries[0].datasource).toEqual({ type: 'loki', uid: 'loki' });
  expect(pane.queries[0].expr).toContain('compose_project="shop"');
  expect(pane.queries[0].expr).toContain('upstream timeout');
});

test('live tail adds new lines, and turning it off stops the tail', async () => {
  test.setTimeout(90_000);
  const tails: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname.endsWith('/logs/tail')) tails.push(r.url()); };
  page.on('request', onReq);
  try {
    const initial = logsResponse('shop');
    await fresh('/stacks/shop#panel-logs');
    const panel = page.locator('#panel-logs');
    await expect(panel).toBeVisible();
    expect((await initial).status(), 'the first fetch, for the last hour').toBe(200);
    // A short range ending now: the explorer keeps 1000 lines and the last hour holds more. The waiter matches
    // the 5-minute fetch by its span, so it cannot take the first one.
    const fetched = page.waitForResponse((r) => {
      if (new URL(r.url()).pathname !== '/api/stacks/shop/logs') return false;
      const w = windowOf(r.url());
      return Math.abs(w.to - w.from - 5 * 60_000) < 2_000;
    });
    await setRange(panel, 'now-5m', 'now');
    expect((await fetched).status()).toBe(200);
    const lines = panel.locator('.pb-log__body .pb-log__line');
    await expect(lines.first()).toBeVisible();
    const before = await lines.count();
    expect(before).toBeLessThan(1000);

    const live = panel.getByRole('switch', { name: 'Live' });
    await expect(live).toBeEnabled();
    await expect(live, 'the hint describes the switch only while it is off').not.toHaveAttribute('aria-describedby');
    await live.check();
    await expect.poll(() => tails.length, { message: 'a tail opens' }).toBeGreaterThan(0);
    // Each tail poll reads up to now-3s every 2s, and the fake adds a line every few seconds.
    await expect.poll(() => lines.count(), { message: 'a new fake line appears', timeout: 20_000 }).toBeGreaterThan(before);

    await live.uncheck();
    const opened = tails.length;
    await page.waitForTimeout(8_000); // longer than the tail's 3s retry
    expect(tails.length, 'no tail request after Live is off').toBe(opened);

    // A range that does not end now turns Live off, and the hint then describes the switch.
    await setRange(panel, 'now-2h', 'now-1h');
    await expect(live).toBeDisabled();
    await expect(live).toHaveAttribute('aria-describedby', 'logs-live-hint');
    await expect(panel.locator('#logs-live-hint')).toBeVisible();
  } finally {
    page.off('request', onReq);
  }
});

test('turning Live on long after the fetch refetches first, so no lines are skipped', async () => {
  test.setTimeout(60_000);
  const events: string[] = [];
  const onReq = (r: { url(): string }) => {
    const p = new URL(r.url()).pathname;
    if (p === '/api/stacks/shop/logs/tail') events.push('tail');
    else if (p === '/api/stacks/shop/logs') events.push('fetch');
  };
  const onRes = (r: { url(): string }) => { if (new URL(r.url()).pathname === '/api/stacks/shop/logs') events.push('fetched'); };
  const initial = logsResponse('shop');
  await fresh('/stacks/shop#panel-logs');
  expect((await initial).status()).toBe(200);
  const panel = page.locator('#panel-logs');
  await expect(panel.locator('.pb-log__body .pb-log__line').first()).toBeVisible();
  const live = panel.getByRole('switch', { name: 'Live' });
  page.on('request', onReq);
  page.on('response', onRes);
  try {
    // A tail starts 10s back, so lines between the fetch and then would be skipped without a refetch.
    await page.waitForTimeout(11_000);
    const refetched = logsResponse('shop');
    await live.check();
    expect((await refetched).status(), 'Live refetches the range').toBe(200);
    await expect.poll(() => events.includes('tail'), { message: 'a tail opens' }).toBe(true);
    expect(events.indexOf('fetched'), `the tail opens after the refetch: ${events}`).toBeGreaterThanOrEqual(0);
    expect(events.indexOf('fetched'), `the tail opens after the refetch: ${events}`).toBeLessThan(events.indexOf('tail'));
    await live.uncheck();
  } finally {
    page.off('request', onReq);
    page.off('response', onRes);
  }
});

// watchTail instruments the Logs tab before Live is turned on. It counts the tail's batches (wrapping the
// EventSource the island creates), the explorer's reseeds (each swaps in a new [data-logx]) and the longest task.
// tailStats then gives, for each batch that carried burst lines, how many reseeds it caused.
async function watchTail() {
  await page.evaluate(() => {
    type Stats = { batches: { n: number; burst: number; at: number }[]; reseeds: number; longest: number };
    const w = window as unknown as { lx: Stats; EventSource: typeof EventSource };
    w.lx = { batches: [], reseeds: 0, longest: 0 };
    const Base = w.EventSource;
    w.EventSource = class extends Base {
      constructor(url: string | URL, init?: EventSourceInit) {
        super(url, init);
        // Registered before the island's own listener, so it sees each batch before the explorer does.
        this.addEventListener('lines', (e) => {
          let ls: { line: string }[] = [];
          try { ls = JSON.parse((e as MessageEvent).data); } catch { /* counted as empty */ }
          w.lx.batches.push({ n: ls.length, burst: ls.filter((l) => String(l.line).includes('burst line')).length, at: w.lx.reseeds });
        });
      }
    };
    new MutationObserver((ms) => {
      for (const m of ms) for (const n of m.addedNodes) if (n instanceof Element && n.matches('[data-logx]')) w.lx.reseeds++;
    }).observe(document.getElementById('panel-logs')!, { childList: true });
    new PerformanceObserver((l) => { for (const e of l.getEntries()) w.lx.longest = Math.max(w.lx.longest, e.duration); }).observe({ type: 'longtask' });
  });
}
async function tailStats() {
  return page.evaluate(() => {
    const { batches, reseeds, longest } = (window as unknown as { lx: { batches: { n: number; burst: number; at: number }[]; reseeds: number; longest: number } }).lx;
    const burst = batches.flatMap((b, i) => (b.burst > 0 ? [{ n: b.n, burst: b.burst, reseeds: (i + 1 < batches.length ? batches[i + 1].at : reseeds) - b.at }] : []));
    return { burst, longest: Math.round(longest), batches: batches.length };
  });
}

test('with no label filter, every tail batch is one reseed, and a 600-line burst keeps the page responsive', async () => {
  test.setTimeout(90_000);
  const tails: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname.endsWith('/logs/tail')) tails.push(r.url()); };
  page.on('request', onReq);
  try {
    const initial = logsResponse('shop');
    await fresh('/stacks/shop#panel-logs');
    expect((await initial).status()).toBe(200);
    const panel = page.locator('#panel-logs');
    await expect(panel.locator('.pb-log__body .pb-log__line').first()).toBeVisible();
    await watchTail();
    await panel.getByRole('switch', { name: 'Live' }).check();
    await expect.poll(() => tails.length, { message: 'a tail opens' }).toBeGreaterThan(0);
    const burst = panel.locator('.pb-log__body .pb-log__line', { hasText: 'burst line' });
    // A small batch, which was once appended line by line, and then a burst over one poll's cap of 500.
    await lokiBurst(20);
    await expect.poll(() => burst.count(), { message: 'the small burst is shown', timeout: 30_000 }).toBe(20);
    await lokiBurst(600);
    await expect.poll(() => burst.count(), { message: 'the 600-line burst is shown', timeout: 30_000 }).toBe(620);
    const st = await tailStats();
    test.info().annotations.push({ type: 'tail stats', description: JSON.stringify(st) });
    expect(st.burst.map((b) => b.reseeds), `one reseed per batch: ${JSON.stringify(st)}`).toEqual(st.burst.map(() => 1));
    expect(Math.max(...st.burst.map((b) => b.n)), 'one batch carried a full poll').toBeGreaterThanOrEqual(400);
    expect(st.longest, 'no task blocked the page for 500ms').toBeLessThan(500);
    await expect(panel.locator('[data-logs-notice]'), 'nothing was lost, so nothing is said').not.toContainText('Live view caught up');
    const tab = page.getByRole('tab', { name: /^Containers/ });
    const t0 = Date.now();
    await tab.click({ timeout: 2_000 });
    await expect(tab).toHaveAttribute('aria-selected', 'true', { timeout: 2_000 });
    expect(Date.now() - t0, 'a tab click answers within 2s').toBeLessThan(2_000);
  } finally {
    page.off('request', onReq);
    await lokiBurst(0);
  }
});

test('with a label filter set, a 6-line tail batch reseeds and says the filters were cleared, beside a fetch notice', async () => {
  test.setTimeout(90_000);
  const tails: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname.endsWith('/logs/tail')) tails.push(r.url()); };
  page.on('request', onReq);
  try {
    const initial = logsResponse('shop');
    await fresh('/stacks/shop#panel-logs');
    expect((await initial).status()).toBe(200);
    const panel = page.locator('#panel-logs');
    await expect(panel.locator('.pb-log__body .pb-log__line').first()).toBeVisible();
    const notice = panel.locator('[data-logs-notice]');
    // A refused range leaves a fetch notice up ("the last one was restored").
    await setRange(panel, 'now-60d', 'now');
    await expect(notice).toContainText('Time range not available');
    await expect(panel.locator('.pb-log__body .pb-log__line').first()).toBeVisible();
    // Live within 10s of that fetch starts the tail without a refetch, so the fetch notice stays.
    await watchTail();
    await panel.getByRole('switch', { name: 'Live' }).check();
    await expect.poll(() => tails.length, { message: 'a tail opens' }).toBeGreaterThan(0);
    const add = panel.locator('.pb-logx__add');
    await add.fill('container="shop-api"');
    await add.press('Enter');
    const chips = panel.locator('.pb-logx__m');
    await expect(chips).toHaveCount(1);
    await page.waitForTimeout(4_000); // a poll or two of ordinary lines, appended one by one
    await expect(chips, 'small batches keep the matcher').toHaveCount(1);
    await lokiBurst(6);
    await expect(notice).toContainText('Live view caught up; label filters were cleared.', { timeout: 30_000 });
    await expect(notice, 'the fetch notice stays').toContainText('Time range not available');
    await expect(chips, 'the matcher was cleared').toHaveCount(0);
    const st = await tailStats();
    test.info().annotations.push({ type: 'tail stats', description: JSON.stringify(st) });
    expect(st.burst.length, `the burst arrived: ${JSON.stringify(st)}`).toBeGreaterThan(0);
    expect(st.burst[0].reseeds, 'its batch reseeded once').toBe(1);
    await panel.getByRole('switch', { name: 'Live' }).uncheck();
  } finally {
    page.off('request', onReq);
    await lokiBurst(0);
  }
});

test('a focused log line keeps its focus through small tail batches; a larger one moves focus to the list and says so', async () => {
  test.setTimeout(120_000);
  const tails: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname.endsWith('/logs/tail')) tails.push(r.url()); };
  page.on('request', onReq);
  const panel = page.locator('#panel-logs');
  const lines = panel.locator('.pb-log__body .pb-log__line');
  // The focused log line, by its id in the explorer and its time.
  const focusedLine = () => page.evaluate(() => {
    const ln = document.activeElement && document.activeElement.closest('#panel-logs .pb-log__line');
    return ln instanceof HTMLElement ? { id: ln.dataset.id, t: ln.querySelector('.pb-log__time')?.textContent } : null;
  });
  const reseeds = () => page.evaluate(() => (window as unknown as { lx: { reseeds: number } }).lx.reseeds);
  try {
    // wiki logs a line every few seconds, so its tail batches are small.
    const initial = logsResponse('wiki');
    await fresh('/stacks/wiki#panel-logs');
    expect((await initial).status()).toBe(200);
    await expect(lines.first()).toBeVisible();
    await watchTail();
    await panel.getByRole('switch', { name: 'Live' }).check();
    await expect.poll(() => tails.length, { message: 'a tail opens' }).toBeGreaterThan(0);
    await lines.last().focus();
    const held = await focusedLine();
    expect(held, 'a line has focus').toBeTruthy();
    const before = await lines.count();
    const seeded = await reseeds();
    await expect.poll(() => lines.count(), { message: 'a tail batch adds lines', timeout: 60_000 }).toBeGreaterThan(before);
    const now = await focusedLine();
    expect(now, 'focus is still on a log line').toBeTruthy();
    expect(now!.id === held!.id || now!.t === held!.t, `the same line keeps focus: ${JSON.stringify({ held, now })}`).toBe(true);
    expect(await reseeds(), 'small batches were appended, not reseeded').toBe(seeded);

    // A batch over 5 lines reseeds: focus goes to the line list, and the tab says the place was reset.
    const shop = logsResponse('shop');
    await fresh('/stacks/shop#panel-logs');
    expect((await shop).status()).toBe(200);
    await expect(lines.first()).toBeVisible();
    await watchTail();
    const opened = tails.length;
    await panel.getByRole('switch', { name: 'Live' }).check();
    await expect.poll(() => tails.length, { message: 'a shop tail opens' }).toBeGreaterThan(opened);
    await lines.last().focus();
    await lokiBurst(6);
    await expect(panel.locator('[data-logs-notice]')).toContainText('Live view caught up; your place in the list was reset.', { timeout: 30_000 });
    await expect.poll(() => page.evaluate(() => !!document.activeElement && document.activeElement.matches('#panel-logs .pb-log__body')), { message: 'focus moved to the line list' }).toBe(true);
    await panel.getByRole('switch', { name: 'Live' }).uncheck();
  } finally {
    page.off('request', onReq);
    await lokiBurst(0);
  }
});

test('a half-typed label matcher and an open label browser survive tail batches', async () => {
  test.setTimeout(120_000);
  const tails: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname.endsWith('/logs/tail')) tails.push(r.url()); };
  page.on('request', onReq);
  const panel = page.locator('#panel-logs');
  const lines = panel.locator('.pb-log__body .pb-log__line');
  const reseeds = () => page.evaluate(() => (window as unknown as { lx: { reseeds: number } }).lx.reseeds);
  // nextBatch waits until a tail batch has added lines to the explorer.
  async function nextBatch(what: string) {
    const before = await lines.count();
    await expect.poll(() => lines.count(), { message: `${what}: a tail batch adds lines`, timeout: 60_000 }).toBeGreaterThan(before);
  }
  try {
    // wiki logs a line every few seconds, so its tail batches are small.
    const initial = logsResponse('wiki');
    await fresh('/stacks/wiki#panel-logs');
    expect((await initial).status()).toBe(200);
    await expect(lines.first()).toBeVisible();
    await watchTail();
    const live = panel.getByRole('switch', { name: 'Live' });
    await live.check();
    await expect.poll(() => tails.length, { message: 'a tail opens' }).toBeGreaterThan(0);
    const seeded = await reseeds();

    const add = panel.locator('.pb-logx__add');
    await add.click();
    await add.pressSequentially('container="wi');
    await nextBatch('typing a matcher');
    await expect(add, 'the half-typed matcher stays').toHaveValue('container="wi');
    await expect(add, 'and keeps focus').toBeFocused();
    await add.fill('');

    const labels = panel.locator('[data-logx-labels]');
    await labels.click();
    await expect(panel.locator('.pb-logx__browser')).toBeVisible();
    await live.focus(); // focus outside the explorer: the open browser alone must hold the explorer
    await nextBatch('the label browser open');
    await expect(panel.locator('.pb-logx__browser'), 'the label browser stays open').toBeVisible();
    await expect(labels).toHaveAttribute('aria-expanded', 'true');
    expect(await reseeds(), 'small batches were appended, not reseeded').toBe(seeded);
    await live.uncheck();
  } finally {
    page.off('request', onReq);
  }
});

test('a refused logs range goes back to the last good one, with a notice', async () => {
  const initial = logsResponse('shop');
  await fresh('/stacks/shop#panel-logs');
  expect((await initial).status()).toBe(200);
  const panel = page.locator('#panel-logs');
  const lines = panel.locator('.pb-log__body .pb-log__line');
  await expect(lines.first()).toBeVisible();
  const path = (r: Response) => new URL(r.url()).pathname === '/api/stacks/shop/logs';
  const refused = page.waitForResponse((r) => path(r) && r.status() === 400);
  const restored = page.waitForResponse((r) => {
    if (!path(r) || r.status() !== 200) return false;
    const w = windowOf(r.url());
    return Math.abs(w.to - w.from - 60 * 60_000) < 2_000;
  });
  await setRange(panel, 'now-60d', 'now');
  const bad = await refused;
  expect((await bad.json()).error.code).toBe('bad_window');
  const notice = panel.locator('[data-logs-notice]');
  await expect(notice).toContainText('Time range not available');
  await restored;
  await expect(notice).not.toContainText('Logs unavailable');
  await expect(lines.first(), 'the restored range shows its lines').toBeVisible();
  await expect(panel.locator('.pb-trange__label')).toHaveText('Last 1 hour');
});

test('hostile log lines and labels render as text', async () => {
  // wiki has a few hundred lines an hour, so every planted line is in the default range.
  const fetched = logsResponse('wiki');
  await fresh('/stacks/wiki#panel-logs');
  const res = await fetched;
  expect(res.status()).toBe(200);
  const body = await res.json();
  const texts: string[] = body.lines.map((l: { line: string }) => l.line);
  expect(texts.some((t) => t.includes(HOSTILE_LINE)), 'the planted img line is fetched').toBe(true);
  const big = texts.find((t) => t.startsWith('big '));
  expect(big, 'the planted 1 MiB line is fetched').toBeTruthy();
  expect(big!.length, 'and cut to 8 KiB').toBeLessThanOrEqual(8 * 1024 + 4);

  const panel = page.locator('#panel-logs');
  const explorer = panel.locator('.pb-logx');
  const line = explorer.locator('.pb-log__line', { hasText: HOSTILE_LINE }).first();
  await expect(line, 'the img line shows as text').toBeVisible();
  await line.click(); // opens its labels
  const detail = explorer.locator('.pb-log__detail').first();
  await expect(detail).toBeVisible();
  await expect(detail, 'the planted label value shows as text').toContainText(HOSTILE_LABEL);
  await expect(page.locator('.pb-logx img')).toHaveCount(0);
  await expect(page.locator('.pb-logx script:not([type="application/json"])')).toHaveCount(0);
  await expect(page.locator('.pb-logx [onerror]')).toHaveCount(0);
  await keepScrubbed();
});

test('metrics tab draws or empties every chart, refetches on a new range and links each chart to its query', async () => {
  const first = metricsResponse('/api/stacks/shop/metrics');
  await fresh('/stacks/shop#panel-metrics');
  const panel = page.locator('#panel-metrics');
  const res = await first;
  expect(res.status()).toBe(200);
  const body = await res.json();
  for (const id of CHARTS) {
    const card = chart(panel, id);
    await expect.poll(async () => (await lineCount(card)) > 0 || (await card.locator('[data-metrics-empty]').isVisible()), { message: `${id} is drawn or empty` }).toBe(true);
  }
  await expectPlotted(panel, 'cpu');

  // Each chart's Grafana link opens its query, scoped to the stack's containers or route hosts.
  const names = ['shop-api', 'shop-db', 'shop-migrate', 'shop-web'];
  const hosts = ['api.example.com', 'shop.example.com'];
  for (const ch of body.charts) {
    const link = chart(panel, ch.id).locator('[data-metrics-link]');
    await expect(link, ch.id).toBeVisible();
    await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    const pane = panesOf(await link.getAttribute('href'));
    expect(pane.datasource, ch.id).toBe('prometheus');
    expect(pane.queries[0].expr, ch.id).toBe(promExpr(ch.id, names, hosts));
    expect(pane.range, ch.id).toEqual({ from: String(body.window.from), to: String(body.window.to) });
  }
  expect(body.charts.map((c: { id: string }) => c.id).sort()).toEqual([...CHARTS].sort());

  // A new range refetches once, with its own from and to.
  const was = windowOf(res.url());
  await page.waitForLoadState('networkidle');
  const sent: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname === '/api/stacks/shop/metrics') sent.push(r.url()); };
  page.on('request', onReq);
  const again = metricsResponse('/api/stacks/shop/metrics');
  await setRange(panel, 'now-6h', 'now');
  const res2 = await again;
  expect(res2.status()).toBe(200);
  await page.waitForTimeout(1_000);
  page.off('request', onReq);
  expect(sent, 'one fetch for the new range').toHaveLength(1);
  const now = windowOf(res2.url());
  expect(now.from).not.toBe(was.from);
  expect(now.to - now.from).toBeGreaterThanOrEqual(6 * 3600_000 - 5_000);
  expect(now.to - now.from).toBeLessThanOrEqual(6 * 3600_000 + 5_000);
  await expect(chart(panel, 'cpu').locator('.pb-eyebrow')).toContainText('6 hours');
  await keep();
});

test('a stack with more containers than a chart shows: four series, a more note, and hostile hosts as text', async () => {
  const fetched = metricsResponse('/api/stacks/crowd/metrics');
  await fresh('/stacks/crowd#panel-metrics');
  const panel = page.locator('#panel-metrics');
  expect((await fetched).status()).toBe(200);
  // Six containers whose CPU and memory grow with creation order: the newest four are the top four.
  for (const id of ['cpu', 'memory']) {
    await expectPlotted(panel, id);
    const card = chart(panel, id);
    const legend = card.locator('.pb-ts__legend li');
    await expect(legend, `${id} legend`).toHaveCount(4);
    const shown = await card.locator('.pb-ts__legend button').evaluateAll((bs) => bs.map((b) => b.getAttribute('data-n')).sort());
    expect(shown, id).toEqual(['crowd-cache', 'crowd-queue', 'crowd-worker-a', 'crowd-worker-b']);
    await expect(card.locator('[data-metrics-more]'), id).toBeVisible();
    await expect(card.locator('[data-metrics-more]'), id).toHaveText('+2 more in Grafana');
    await expect(card.locator('[data-metrics-link]'), id).toBeVisible();
  }

  // The hostile Caddy host is a legend entry and a tooltip row, as text.
  await expectPlotted(panel, 'requests');
  const req = chart(panel, 'requests');
  await expect(req.locator('.pb-ts__legend button', { hasText: HOSTILE_HOST })).toHaveCount(1);
  const plot = req.locator('.pb-ts__plot');
  await plot.hover(); // scrolls the chart into view and points at its middle
  const tip = plot.locator('.pb-ts__tip');
  await expect(tip).toBeVisible();
  await expect(tip).toContainText(HOSTILE_HOST);
  await page.mouse.move(0, 0);
  await expect(panel.locator('.pb-ts__legend img, .pb-ts__tip img, .pb-ts__legend script')).toHaveCount(0);
  await keep();
});

test('a chart with no data shows its empty state, not the last plot', async () => {
  // An exited container has no samples at all.
  const fetched = metricsResponse('/api/stacks/shop/c/shop-migrate/metrics');
  await fresh('/stacks/shop/c/shop-migrate');
  expect((await fetched).status()).toBe(200);
  const section = page.locator('section[data-metrics]');
  for (const id of ['cpu', 'memory', 'network', 'blockio']) await expectEmpty(section, id, 'No data');

  // A range older than the fake Prometheus keeps (15 days) empties charts that were drawn.
  const first = metricsResponse('/api/stacks/crowd/metrics');
  await fresh('/stacks/crowd#panel-metrics');
  const panel = page.locator('#panel-metrics');
  expect((await first).status()).toBe(200);
  for (const id of CHARTS) await expectPlotted(panel, id);
  const old = metricsResponse('/api/stacks/crowd/metrics');
  await setRange(panel, 'now-25d', 'now-20d');
  const res = await old;
  expect(res.status()).toBe(200);
  for (const id of CHARTS) await expectEmpty(panel, id, 'No data');
  await expect(panel.locator('figure[data-chart]:visible'), 'no plot is left on screen').toHaveCount(0);
  await expect(panel.locator('[data-metrics-notice]')).toBeHidden();
});

test('a zoom at the right edge of a chart fetches once, for a valid window ending now', async () => {
  const first = metricsResponse('/api/stacks/shop/metrics');
  await fresh('/stacks/shop#panel-metrics');
  const panel = page.locator('#panel-metrics');
  expect((await first).status()).toBe(200);
  await expectPlotted(panel, 'cpu');
  await page.waitForLoadState('networkidle');

  const sent: string[] = [];
  const onReq = (r: { url(): string }) => { if (new URL(r.url()).pathname === '/api/stacks/shop/metrics') sent.push(r.url()); };
  page.on('request', onReq);
  try {
    const plot = chart(panel, 'cpu').locator('.pb-ts__plot');
    await plot.scrollIntoViewIfNeeded();
    const box = (await plot.boundingBox())!;
    const zoomed = metricsResponse('/api/stacks/shop/metrics');
    // A drag of about 30px at the right edge is well under the 5-minute minimum window.
    const y = box.y + box.height / 2;
    await page.mouse.move(box.x + box.width - 42, y);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width - 26, y, { steps: 4 });
    await page.mouse.move(box.x + box.width - 10, y, { steps: 4 });
    const at = Date.now();
    await page.mouse.up();
    const res: Response = await zoomed;
    expect(res.status()).toBe(200);
    const w = windowOf(res.url());
    expect(w.to - w.from, 'widened to the 5-minute minimum').toBe(5 * 60_000);
    expect(w.to, 'ends no later than now').toBeLessThanOrEqual(Date.now());
    expect(w.to, 'ends near now').toBeGreaterThan(at - 60_000);
    await page.waitForTimeout(2_000);
    expect(sent, 'exactly one metrics request').toHaveLength(1);
    await expectPlotted(panel, 'cpu');
  } finally {
    page.off('request', onReq);
  }
});

test('container page draws its four charts, a memory limit line where there is a limit, and links to cadvisor', async () => {
  const fetched = metricsResponse('/api/stacks/shop/c/shop-web/metrics');
  await fresh('/stacks/shop/c/shop-web');
  expect((await fetched).status()).toBe(200);
  const section = page.locator('section[data-metrics]');
  await expect(section.locator('figure.pb-ts')).toHaveCount(4);
  for (const id of ['cpu', 'memory', 'network', 'blockio']) await expectPlotted(section, id);
  // shop-web has a 256 MiB limit.
  const mem = chart(section, 'memory');
  await expect(mem.locator('.pb-ts__threshold')).toHaveCount(1);
  await expect(mem.locator('.pb-ts__thlabel')).toHaveText('limit');

  const dash = page.locator('.pb-pagehead__actions a', { hasText: 'Open in Grafana' });
  await expect(dash).toHaveAttribute('rel', 'noopener noreferrer');
  const u = new URL((await dash.getAttribute('href'))!);
  expect(u.origin + u.pathname).toBe(`${GRAFANA}/d/cadvisor`);
  expect(u.searchParams.get('var-container')).toBe('shop-web');
  await keep();

  // shop-db has none.
  const db = metricsResponse('/api/stacks/shop/c/shop-db/metrics');
  await fresh('/stacks/shop/c/shop-db');
  expect((await db).status()).toBe(200);
  const dbSection = page.locator('section[data-metrics]');
  await expectPlotted(dbSection, 'memory');
  await expect(chart(dbSection, 'memory').locator('.pb-ts__threshold')).toHaveCount(0);
  const dbDash = new URL((await page.locator('.pb-pagehead__actions a', { hasText: 'Open in Grafana' }).getAttribute('href'))!);
  expect(dbDash.searchParams.get('var-container')).toBe('shop-db');
});

test('container page lists env keys and says values are never read', async () => {
  await visit('/stacks/shop');
  await page.getByRole('tab', { name: /^Containers/ }).click();
  await page.locator('#panel-containers').getByRole('link', { name: 'shop-api', exact: true }).click();
  await expect(page).toHaveURL(/\/stacks\/shop\/c\/shop-api$/);
  await keep();
  await expect(page.getByRole('heading', { level: 1, name: 'shop-api' })).toBeVisible();
  await expect(page.getByText('Values are never read.')).toBeVisible();
  await expect(page.locator('.pb-pill', { hasText: 'DB_PASSWORD' })).toBeVisible();
});

test('diagrams tab draws each of its three diagrams: one arrow per edge, between the nodes it joins, and a spoken list', async () => {
  await fresh('/stacks/shop#panel-diagrams');
  const panel = page.locator('#panel-diagrams');
  await expect(panel).toBeVisible();
  const diagrams = panel.locator('.pb-diagram[data-flow]');
  await expect(diagrams).toHaveCount(3);
  expect(await diagrams.evaluateAll((ds) => ds.map((d) => d.getAttribute('data-diagram')))).toEqual(['traffic', 'logging', 'storage']);
  await diagramsDrawn('shop');
  for (const name of ['traffic', 'logging', 'storage']) {
    const d = panel.locator(`.pb-diagram[data-diagram="${name}"]`);
    const edges = await d.locator('ul[data-edges] > li').count();
    expect(edges, `${name} has edges`).toBeGreaterThan(0);
    await expect(d.locator('ul.pb-sr > li'), `${name}: one spoken line per edge`).toHaveCount(edges);
    await expect(d.locator('svg'), `${name}: the drawing is hidden from assistive tech`).toHaveAttribute('aria-hidden', 'true');
    // pbStyled has placed the diagram and its nodes: no data-style is left.
    await expect(d.locator('[data-style]'), `${name}: every node placed`).toHaveCount(0);
    expect(await d.getAttribute('data-style'), `${name}: the diagram is sized`).toBeNull();
    const svg = await d.locator('svg').evaluate((s) => ({
      defs: s.querySelectorAll(':scope > defs').length,
      markers: [...s.querySelectorAll('defs > marker')].map((m) => m.id),
      heads: [...s.querySelectorAll('defs > marker > path')].map((p) => p.getAttribute('class')),
      ends: [...new Set([...s.querySelectorAll('path.pb-edge')].map((p) => p.getAttribute('marker-end')))],
      // A label cut to fit keeps its full text in a <title>.
      labels: [...s.querySelectorAll('text.pb-edge-label')].map((t) => t.querySelector('title')?.textContent ?? t.textContent),
    }));
    expect(svg.defs, `${name}: one defs`).toBe(1);
    expect(svg.markers).toEqual([`${name}-arrow`, `${name}-arrow-accent`, `${name}-arrow-down`]);
    expect(svg.heads).toEqual(['pb-arrowhead', 'pb-arrowhead pb-arrowhead--accent', 'pb-arrowhead pb-arrowhead--down']);
    for (const end of svg.ends) expect(svg.markers.map((m) => `url(#${m})`), `${name}: marker-end ${end}`).toContain(end);
    // Every labelled edge between columns shows its label; a same-column (dependency) lane shows none.
    const labels = await d.evaluate((dg) => {
      const at = (id: string) => [...dg.querySelectorAll<HTMLElement>('.pb-node')].find((n) => n.dataset.id === id)!.getBoundingClientRect();
      return [...dg.querySelectorAll<HTMLElement>('ul[data-edges] > li')]
        .filter((li) => li.textContent && at(li.dataset.to!).left >= at(li.dataset.from!).right)
        .map((li) => li.textContent);
    });
    expect(svg.labels, `${name}: one label per labelled edge between columns`).toEqual(labels);
  }
  expect(await edgeErrors()).toEqual([]);
  expect(await labelErrors()).toEqual([]);
  // Mount labels lead with their mode, so a label cut to fit keeps it; labels take the pointer, so a cut one's
  // <title> shows on hover.
  const mounts = await panel.locator('.pb-diagram[data-diagram="storage"] svg text.pb-edge-label').evaluateAll((ts) => ts.map((t) => t.textContent || ''));
  expect(mounts.filter((t) => !t.startsWith('newest ')).every((t) => /^(rw|ro) \//.test(t)), `mount labels ${mounts.join(', ')}`).toBe(true);
  expect(await panel.locator('svg text.pb-edge-label').first().evaluate((t) => getComputedStyle(t).pointerEvents)).toBe('auto');
  // Long names are cut to the node, with the full text in the DOM and in a title.
  const spill = await panel.locator('.pb-node').evaluateAll((ns) => ns.flatMap((n) => {
    const box = n.getBoundingClientRect();
    return [...n.querySelectorAll<HTMLElement>('.pb-node__name, .pb-node__host')]
      .filter((t) => t.getBoundingClientRect().right > box.right + 0.5 || t.title !== (t.querySelector('.pb-sr')?.textContent ?? t.textContent))
      .map((t) => `${t.className}: ${t.textContent}`);
  }));
  expect(spill, 'node text inside its node, titled with its full text').toEqual([]);
  // Container log rates: the short form on screen, the long one in the title and for screen readers.
  const rates = await panel.locator('.pb-diagram[data-diagram="logging"] .pb-node__host:has(.pb-sr)').evaluateAll((hs) => hs.map((h) => ({
    shown: h.querySelector('[aria-hidden="true"]')?.textContent, spoken: h.querySelector('.pb-sr')?.textContent, title: h.getAttribute('title'),
  })));
  expect(rates.length, 'shop containers have log rates').toBeGreaterThan(0);
  for (const r of rates) {
    expect(r.shown).toMatch(/^[\d.]+\/min( · [\d.]+ err)?$/);
    expect(r.spoken).toMatch(/^[\d.]+ lines\/min( · [\d.]+ errors\/min)?$/);
    expect(r.title).toBe(r.spoken);
  }
});

test('diagrams draw when their tab was hidden at load, and a resize redraws them without duplicates', async () => {
  await fresh('/stacks/shop#panel-overview');
  await expect(page.locator('#panel-diagrams')).toBeHidden();
  await expect(page.locator('#panel-diagrams svg path'), 'nothing is drawn while the tab is hidden').toHaveCount(0);
  await page.getByRole('tab', { name: /^Diagrams/ }).click();
  await expect(page.locator('#panel-diagrams')).toBeVisible();
  await diagramsDrawn('shop, shown after load');
  expect(await edgeErrors()).toEqual([]);

  const paths = page.locator('#panel-diagrams svg path.pb-edge');
  const count = await paths.count();
  expect(count).toBeGreaterThan(0);
  // Every fake stack's diagrams are wider than the page column at any viewport, so a viewport change leaves their
  // boxes, and so their nodes, where they were: it must not add paths. Then each diagram is made wider, which its
  // ResizeObserver sees: every marked path must go, replaced one for one, still joining its nodes.
  const mark = () => page.evaluate(() => document.querySelectorAll('#panel-diagrams svg path.pb-edge').forEach((p) => p.setAttribute('data-old', '')));
  try {
    for (const size of [PHONE, { width: 1920, height: 1000 }]) {
      await page.setViewportSize(size);
      await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
      await expect(paths, `${size.width}px: no duplicate paths`).toHaveCount(count);
      await expect(page.locator('#panel-diagrams svg > defs'), `${size.width}px: one defs per diagram`).toHaveCount(3);
      expect(await edgeErrors(), `${size.width}px`).toEqual([]);
    }
    await mark();
    await page.evaluate(() => document.querySelectorAll<HTMLElement>('#panel-diagrams .pb-diagram[data-flow]').forEach((d) => {
      d.style.minWidth = `${d.offsetWidth + 200}px`;
    }));
    await expect(page.locator('#panel-diagrams svg path.pb-edge[data-old]'), 'every diagram redrew on its resize').toHaveCount(0);
    await expect(paths, 'no duplicate paths after the redraw').toHaveCount(count);
    await expect(page.locator('#panel-diagrams svg > defs')).toHaveCount(3);
    expect(await edgeErrors(), 'after the redraw').toEqual([]);
    expect(await labelErrors(), 'after the redraw').toEqual([]);
  } finally {
    await page.setViewportSize(DESKTOP);
  }
});

// servedWith opens path with its HTML passed through edit, for shapes the fakes don't have. The handler only
// records and always fulfils; the caller checks what it recorded, so a broken edit fails with its message
// instead of hanging the navigation.
async function servedWith(path: string, edit: (html: string) => string): Promise<string[]> {
  const bodies: string[] = [];
  const glob = `**${path.split('#')[0]}`;
  await page.route(glob, async (route) => {
    const res = await route.fetch();
    const body = edit(await res.text());
    bodies.push(body);
    await route.fulfill({ response: res, body });
  });
  try {
    await fresh(path);
  } finally {
    await page.unroute(glob);
  }
  return bodies;
}

// nodeIdOf is the data-id of the diagram node whose name links to container c of the shop stack.
function nodeIdOf(html: string, c: string): string {
  const m = new RegExp(`data-id="(n[0-9a-f]{12})"[^>]*>(?:(?!</div>).)*?href="/stacks/shop/c/${c}"`).exec(html);
  return m ? m[1] : '';
}

// laneXs is the x of each "depends on" edge's vertical run (its path's first H) in shop's traffic diagram.
async function laneXs() {
  return page.locator('#panel-diagrams .pb-diagram[data-diagram="traffic"]').evaluate((d) => {
    const lis = [...d.querySelectorAll<HTMLElement>('ul[data-edges] > li')];
    const paths = [...d.querySelectorAll('svg path.pb-edge')];
    return {
      xs: lis.flatMap((li, i) => (li.textContent === 'depends on' ? [Number(/H(-?[\d.]+)/.exec(paths[i].getAttribute('d') || '')![1])] : [])),
      texts: [...d.querySelectorAll('svg text.pb-edge-label')].filter((t) => (t.textContent || '').startsWith('dep')).length,
      width: d.clientWidth,
    };
  });
}

test('a depends_on cycle draws its two edges on separate lanes, without text', async () => {
  // The fakes have one depends_on (shop-api on shop-db); serve the shop page with the reverse edge added too.
  const re = /(<li data-from="(n[0-9a-f]{12})" data-to="(n[0-9a-f]{12})" data-state="">depends on<\/li>)/;
  const bodies = await servedWith('/stacks/shop#panel-diagrams', (html) => html.replace(re, '$1<li data-from="$3" data-to="$2" data-state="">depends on</li>'));
  expect(bodies).toHaveLength(1);
  expect(bodies[0].match(/>depends on<\/li>/g), 'the cycle is in the page').toHaveLength(2);
  await diagramsDrawn('shop with a cycle');
  const lanes = await laneXs();
  expect(lanes.xs).toHaveLength(2);
  expect(Math.abs(lanes.xs[0] - lanes.xs[1]), 'a -> b and b -> a use different lanes').toBe(16);
  for (const x of lanes.xs) expect(x, 'each lane is inside the diagram').toBeLessThan(lanes.width);
  expect(lanes.texts, 'no lane draws text').toBe(0);
  expect(await edgeErrors()).toEqual([]);
  expect(await labelErrors()).toEqual([]);
});

test('three dependencies all draw, with no lane text, the legend naming them and the spoken list keeping them', async () => {
  // web -> api and web -> db, beside the fakes' api -> db.
  const bodies = await servedWith('/stacks/shop#panel-diagrams', (html) => {
    const web = nodeIdOf(html, 'shop-web');
    const api = nodeIdOf(html, 'shop-api');
    const db = nodeIdOf(html, 'shop-db');
    if (!web || !api || !db) return html;
    return html.replace(/(<li data-from="n[0-9a-f]{12}" data-to="n[0-9a-f]{12}" data-state="">depends on<\/li>)/,
      `$1<li data-from="${web}" data-to="${api}" data-state="">depends on</li><li data-from="${web}" data-to="${db}" data-state="">depends on</li>`);
  });
  expect(bodies).toHaveLength(1);
  expect(bodies[0].match(/>depends on<\/li>/g), 'three dependencies are in the page').toHaveLength(3);
  await diagramsDrawn('shop with three dependencies');
  const traffic = page.locator('#panel-diagrams .pb-diagram[data-diagram="traffic"]');
  const lanes = await laneXs();
  expect(lanes.xs, 'every dependency is drawn').toHaveLength(3);
  expect(lanes.texts, 'no lane draws text').toBe(0);
  await expect(traffic.locator('svg text.pb-edge-label', { hasText: 'depends on' })).toHaveCount(0);
  const legend = page.locator('#panel-diagrams section:has(.pb-diagram[data-diagram="traffic"]) .pb-legend');
  await expect(legend, 'the legend names the dependency lanes').toContainText('depends on');
  await expect(traffic.locator('ul.pb-sr > li', { hasText: 'depends on' }), 'each dependency is spoken').toHaveCount(3);
  expect(await edgeErrors()).toEqual([]);
  expect(await labelErrors()).toEqual([]);
});

test('an entry of unknown exposure is spoken once as unknown, not scheduled', async () => {
  // The fakes' routes all have a known exposure: serve shop with its Internet -> Router edge marked unknown, as
  // the server marks it for a route whose exposure is unknown.
  const bodies = await servedWith('/stacks/shop#panel-diagrams', (html) => html.replace(
    /(<div class="pb-diagram" data-flow data-diagram="traffic"(?:(?!<\/ul>).)*?<li data-from="n[0-9a-f]{12}" data-to="n[0-9a-f]{12}" data-state=")active(">)(<\/li>)/s,
    '$1async$2unknown$3'));
  expect(bodies).toHaveLength(1);
  expect(bodies[0], 'an unknown entry edge is in the page').toMatch(/data-state="async">unknown<\/li>/);
  await diagramsDrawn('shop with an unknown entry');
  const spoken = await page.locator('#panel-diagrams .pb-diagram[data-diagram="traffic"] ul.pb-sr > li').allTextContents();
  const unknown = spoken.filter((l) => l.includes(', unknown'));
  expect(unknown, 'the edge says unknown').toHaveLength(1);
  expect(unknown[0], 'its label says unknown, with no state word after it').toMatch(/^Internet to Router, unknown$/);
  expect(spoken.filter((l) => l.includes('scheduled')), 'nothing is called scheduled').toEqual([]);
});

test('a container link in a diagram shows its focus ring on its node', async () => {
  await fresh('/stacks/shop#panel-diagrams');
  await diagramsDrawn('shop');
  await page.getByRole('tab', { name: /^Diagrams/ }).focus();
  let inNode = false;
  for (let i = 0; i < 40 && !inNode; i++) {
    await page.keyboard.press('Tab');
    inNode = await page.evaluate(() => !!document.activeElement?.matches('#panel-diagrams .pb-node .pb-link'));
  }
  expect(inNode, 'Tab reaches a container link in a diagram').toBe(true);
  const ring = await page.evaluate(() => {
    const node = document.activeElement!.closest('.pb-node')!;
    const cs = getComputedStyle(node);
    return { style: cs.outlineStyle, width: parseFloat(cs.outlineWidth) };
  });
  expect(ring.style, 'the node draws the focus ring').not.toBe('none');
  expect(ring.width).toBeGreaterThan(0);
});

test('hostile route hosts in a diagram are text, in the node and in the spoken list', async () => {
  await fresh('/stacks/crowd#panel-diagrams');
  await diagramsDrawn('crowd');
  const panel = page.locator('#panel-diagrams');
  await expect(panel.locator('img'), 'no image was made from a host name').toHaveCount(0);
  await expect(panel.locator('.pb-node__name').filter({ hasText: HOSTILE_HOST }), 'the hostile host is a node name').toHaveCount(1);
  await expect(panel.locator('.pb-node__name').filter({ hasText: HOSTILE_HOST })).toHaveText(HOSTILE_HOST);
  const spoken = await panel.locator('.pb-diagram[data-diagram="traffic"] ul.pb-sr').textContent();
  expect(spoken, 'the spoken list names the hostile host as text').toContain(HOSTILE_HOST);
  expect(await edgeErrors()).toEqual([]);
  expect(await labelErrors()).toEqual([]);
});

test('a route whose probe is down draws a failing edge to a node marked down', async () => {
  // admin.example.com routes to the wiki stack, and its fake blackbox probe always fails. The diagram is drawn from
  // the server's readings, which may not have landed on the first load, so reload until they have.
  const traffic = page.locator('#panel-diagrams .pb-diagram[data-diagram="traffic"]');
  const node = traffic.locator('.pb-node').filter({ has: page.locator('.pb-node__name', { hasText: /^admin\.example\.com$/ }) });
  await expect.poll(async () => {
    await fresh('/stacks/wiki#panel-diagrams');
    await diagramsDrawn('wiki');
    return node.getAttribute('data-status');
  }, { message: 'the admin.example.com node is down', timeout: 30_000, intervals: [1_000, 2_000, 5_000] }).toBe('down');
  await expect(node.locator('.pb-dot[data-status="down"]')).toHaveCount(1);
  await expect(node.locator('.pb-dot')).toHaveAttribute('aria-hidden', 'true');
  await expect(node.locator('.pb-sr')).toHaveText('down');
  // The edge into it is drawn failing, with the failing arrowhead.
  const id = await node.getAttribute('data-id');
  const into = await traffic.evaluate((d, to) => {
    const lis = [...d.querySelectorAll<HTMLElement>('ul[data-edges] > li')];
    const paths = [...d.querySelectorAll('svg path.pb-edge')];
    return lis.flatMap((li, i) => (li.dataset.to === to ? [{ state: li.dataset.state, cls: paths[i].getAttribute('class'), end: paths[i].getAttribute('marker-end') }] : []));
  }, id);
  expect(into).toEqual([{ state: 'down', cls: 'pb-edge pb-edge--down', end: 'url(#traffic-arrow-down)' }]);
  const spoken = await traffic.locator('ul.pb-sr > li').allTextContents();
  expect(spoken.filter((l) => l.includes(' to admin.example.com,') && l.endsWith(', down')), 'the spoken list says the link is down').toHaveLength(1);
});

test('a restart, a recreate, an image change and an OOM kill of shop-api show on shop\'s History tab and on /changes, newest first', async () => {
  // This changes the fake world, so it runs after every case that needs shop-api as it was, and starts shop-api
  // again at the end. The pages after it (spacing, axe, secrets) then see a History tab with events.
  test.setTimeout(150_000);
  const RESTARTED = 'shop-api restarted';
  const RECREATED = 'shop-api was recreated';
  const IMAGE = 'shop-api image changed';
  const OOM = 'shop-api was killed for running out of memory';
  const titles = (scope: Locator) => scope.locator('.pb-event__title').allTextContents();
  const times = (scope: Locator) => scope.locator('.pb-event__time').evaluateAll((ts) => ts.map((t) => Date.parse(t.getAttribute('datetime') || '')));
  const history = page.locator('#panel-history');
  // recorded reloads shop's History tab until the change shows n times: the 2s debounce, the inventory build and
  // the history run. Each change is waited for before the next, so no two land in one build.
  async function recorded(title: string, n = 1) {
    await expect.poll(async () => {
      await fresh('/stacks/shop#panel-history');
      return (await titles(history)).filter((t) => t === title).length;
    }, { message: `shop's History shows "${title}" ${n} times`, timeout: 20_000, intervals: [1_000] }).toBe(n);
  }

  await visit('/');
  const containers = await stackCell('shop', 'Containers');
  try {
    await fakeDocker('restart', 'shop-api');
    await recorded(RESTARTED);
    await fakeDocker('recreate', 'shop-api');
    await recorded(RECREATED);
    // A new image arrives as a recreate, under a new container ID, as a compose deploy makes it.
    await fakeDocker('image', 'shop-api');
    await recorded(IMAGE);
    await recorded(RECREATED, 2);
    // Under a restart policy the daemon restarts the container at once and clears its OOM flag; the oom event
    // still records the kill, next to the restart the policy made.
    await fakeDocker('oom_restart', 'shop-api');
    await recorded(OOM);
    await recorded(RESTARTED, 2);

    const tab = await titles(history);
    // Each change by its newest event; the first restart and recreate are the oldest.
    const at = [tab.indexOf(OOM), tab.indexOf(IMAGE), tab.lastIndexOf(RECREATED), tab.lastIndexOf(RESTARTED)];
    expect(at.every((i) => i >= 0), `the History tab lists every change: ${tab.join(' | ')}`).toBe(true);
    expect(at, `the History tab lists them newest first: ${tab.join(' | ')}`).toEqual([...at].sort((a, b) => a - b));
    const tabTimes = await times(history);
    expect(tabTimes.every((t) => !Number.isNaN(t)), 'every event has a time').toBe(true);
    expect(tabTimes, 'every event is newest first').toEqual([...tabTimes].sort((a, b) => b - a));
    expect(tab.filter((t) => t === 'shop-api was removed' || t === 'shop-api was created'), 'a recreate is one change').toEqual([]);
    await keep();

    await visit('/changes');
    const main = page.locator('main');
    const all = await titles(main);
    const onAll = [all.indexOf(`${OOM} in shop`), all.indexOf(`${IMAGE} in shop`), all.lastIndexOf(`${RECREATED} in shop`), all.lastIndexOf(`${RESTARTED} in shop`)];
    expect(onAll.every((i) => i >= 0), `/changes lists all four: ${all.join(' | ')}`).toBe(true);
    expect(onAll, '/changes lists them newest first').toEqual([...onAll].sort((a, b) => a - b));
    const allTimes = await times(main);
    expect(allTimes, 'every event is newest first').toEqual([...allTimes].sort((a, b) => b - a));
    // Each is recorded as its kind: the OOM kill's restart is a second restart, the image change's recreate a
    // second recreate.
    for (const [kind, title, n] of [['restarted', RESTARTED, 2], ['container_recreated', RECREATED, 2], ['image_changed', IMAGE, 1], ['oom_killed', OOM, 1]] as const) {
      await visit(`/changes?stack=shop&kind=${kind}`);
      const ts = await titles(main);
      expect(ts.length, `${kind}: ${n} changes`).toBe(n);
      for (const t of ts) expect([title, `${title} in shop`], `${kind}: ${t}`).toContain(t);
    }
    await visit('/changes?stack=shop&kind=image_changed');
    expect(await main.locator('.pb-event__body').allTextContents(), 'the image change names the old and new image').toEqual([expect.stringMatching(/^\S+ → \S+$/)]);

    await visit('/');
    expect(await stackCell('shop', 'Last change'), 'shop has a last change').not.toBe('—');
  } finally {
    await fakeDocker('start', 'shop-api');
  }
  // shop-api runs again, so the cases after this one see the containers they did before.
  await expect.poll(async () => {
    await fresh('/');
    return stackCell('shop', 'Containers');
  }, { message: 'shop-api runs again', timeout: 20_000, intervals: [1_000] }).toBe(containers);
});

test('stacked components never touch, on every page, at desktop and phone width', async ({ browser }, info) => {
  test.setTimeout(300_000);
  const targets = ['/', '/stacks/shop#panel-overview', '/stacks/shop#panel-containers', '/stacks/shop#panel-logs', '/stacks/wiki#panel-logs', '/stacks/shop#panel-metrics', '/stacks/crowd#panel-metrics', '/stacks/shop#panel-diagrams', '/stacks/crowd#panel-diagrams', '/stacks/shop#panel-networks', '/stacks/shop#panel-storage', '/stacks/shop#panel-alerts', '/stacks/shop#panel-history', '/stacks/shop/c/shop-api', '/stacks/shop/c/shop-web', '/alerts', '/changes', '/settings', '/admin/users', '/admin/audit'];
  // The sign-in page needs no session: a fresh context sees it, where this one would be sent on.
  const anon = await browser.newContext({ baseURL: info.project.use.baseURL });
  failOnDialog(anon);
  const login = await anon.newPage();
  try {
    for (const size of [DESKTOP, PHONE]) {
      await page.setViewportSize(size);
      for (const target of targets) {
        const where = `${target} ${size.width}px`;
        await showPanel(target, where);
        await drawn(target, where);
        await page.waitForLoadState('networkidle');
        expect.soft(await touching(), `components touch on ${where}`).toEqual([]);
      }
      await login.setViewportSize(size);
      await login.goto('/login');
      expect.soft(await touching(login), `components touch on /login ${size.width}px`).toEqual([]);
    }
  } finally {
    await anon.close();
  }
  await page.setViewportSize(DESKTOP);
});

test('axe finds nothing in light and dark, at phone and desktop width, and nothing overflows on a phone', async () => {
  test.setTimeout(480_000);
  await visit('/');
  await theme('system'); // follow emulateMedia below

  // wiki's Logs tab always holds the planted 8 KiB unbroken line, the widest thing a phone has to fit.
  const targets = ['/', '/stacks/shop#panel-overview', '/stacks/shop#panel-containers', '/stacks/shop#panel-logs', '/stacks/wiki#panel-logs', '/stacks/shop#panel-metrics', '/stacks/crowd#panel-metrics', '/stacks/shop#panel-diagrams', '/stacks/crowd#panel-diagrams', '/stacks/shop#panel-networks', '/stacks/shop#panel-storage', '/stacks/shop#panel-alerts', '/stacks/shop#panel-history', '/stacks/shop/c/shop-api', '/stacks/shop/c/shop-web', '/alerts', '/changes'];
  const overflow = async (where: string) => {
    const { scroll, inner } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, inner: window.innerWidth }));
    expect.soft(scroll, `${where}: page scrolls sideways`).toBeLessThanOrEqual(inner);
  };
  for (const size of [PHONE, DESKTOP]) {
    await page.setViewportSize(size);
    for (const scheme of SCHEMES) {
      await page.emulateMedia({ colorScheme: scheme });
      for (const target of targets) {
        const where = `${target} ${scheme} ${size.width}x${size.height}`;
        await showPanel(target, where);
        await expect(page.locator('html'), where).toHaveAttribute('data-theme', scheme);
        await drawn(target, where);
        await page.waitForLoadState('networkidle');
        await axe(where);
        if (size === PHONE) {
          await overflow(where);
          if (target.endsWith('#panel-diagrams')) {
            // The diagrams are wider than a phone: their scrollers scroll instead of the page.
            const wide = await page.locator('#panel-diagrams .lk-flow-scroll').evaluateAll((ss) => ss.filter((s) => s.scrollWidth > s.clientWidth).length);
            expect.soft(wide, `${where}: a diagram scrolls sideways in its scroller`).toBeGreaterThan(0);
          }
        }
      }
      // The open command palette, over the last page.
      const where = `the open palette ${scheme} ${size.width}x${size.height}`;
      await openPalette();
      await axe(where);
      if (size === PHONE) await overflow(where);
      await page.keyboard.press('Escape');
      await expect(palette(), where).toBeHidden();
    }
  }
  await page.setViewportSize(DESKTOP);
  await page.emulateMedia({ colorScheme: null });
});

test('no planted secret reaches any page', async () => {
  // Every stack, and every container of every stack, as linked from the pages themselves.
  await visit('/');
  const stacks = await page.locator('a.pb-link[href^="/stacks/"]').evaluateAll((as) => [...new Set(as.map((a) => a.getAttribute('href') || ''))]);
  expect(stacks).toEqual(expect.arrayContaining(['/stacks/shop', '/stacks/wiki']));
  for (const s of stacks) {
    await visit(s);
    const containers = await page.locator(`#panel-containers a.pb-link[href^="${s}/c/"]`).evaluateAll((as) => as.map((a) => a.getAttribute('href') || ''));
    for (const c of containers) await visit(c);
  }
  expect([...seen.keys()]).toContain(new URL('/stacks/shop/c/shop-api', page.url()).href);
  // The Logs and Metrics tabs, once their islands have drawn what the APIs sent.
  for (const name of ['shop', 'wiki', 'edge', 'crowd']) {
    const s = `/stacks/${name}`;
    const logs = logsResponse(name);
    await fresh(`${s}#panel-logs`);
    expect((await logs).ok(), `${s} logs`).toBe(true);
    await drawn('#panel-logs', `${s}#panel-logs`);
    if (name === 'shop') {
      // The planted log secret is on screen, as logged: proof that the scrubbing below is what keeps it out.
      expect(await page.locator('#panel-logs .pb-log__body').textContent(), 'the planted log line is shown').toContain('hunter2');
    }
    await keepScrubbed();
    const metrics = metricsResponse(`/api/stacks/${name}/metrics`);
    await fresh(`${s}#panel-metrics`);
    expect((await metrics).ok(), `${s} metrics`).toBe(true);
    await drawn('#panel-metrics', `${s}#panel-metrics`);
    await page.waitForLoadState('networkidle');
    await keep();
    await fresh(`${s}#panel-diagrams`);
    await drawn('#panel-diagrams', `${s}#panel-diagrams`);
    await keep();
  }
  await visit('/settings');
  await visit('/alerts');
  await visit('/changes');
  for (const path of ['/api/stacks', '/api/stacks/shop/logs', '/api/stacks/shop/metrics', '/api/stacks/shop/c/shop-api/metrics', '/api/stacks/crowd/metrics', '/api/search']) {
    const api = await page.request.get(path);
    expect(api.ok(), path).toBe(true);
    let text = await api.text();
    if (path.endsWith('/logs')) {
      // As on the page, line text is left out (see keepScrubbed); labels are kept.
      expect(text, 'the planted log line comes back as logged').toContain('hunter2');
      const body = JSON.parse(text);
      for (const l of body.lines) l.line = '';
      text = JSON.stringify(body);
    }
    seen.set(path, text);
  }

  const found = [...seen].flatMap(([url, html]) => SECRETS.filter((s) => html.includes(s)).map((s) => `${url}: ${s}`));
  expect(found).toEqual([]);
  expect(seen.size).toBeGreaterThan(8);
});

test('with Prometheus unreachable the metrics tab shows empty states and one notice, and the page works', async () => {
  // The fake Prometheus closes every connection while its test-only outage switch is on.
  await promOutage(true);
  try {
    const panel = page.locator('#panel-metrics');
    const unavailable = panel.getByText('Scrape targets are unavailable while Prometheus is down.');
    // The page's own readings are cached for 15s, so reload until the outage shows in the Targets card.
    await expect.poll(async () => {
      await fresh('/stacks/crowd#panel-metrics');
      return unavailable.isVisible();
    }, { message: 'the Targets card says Prometheus is down', timeout: 45_000, intervals: [1_000, 2_000, 5_000] }).toBe(true);
    await expect(panel.getByText('Prometheus has no scrape targets')).toHaveCount(0);
    await page.waitForLoadState('networkidle');
    // Lookout keeps chart answers for 15s per window, so ask for one no test has fetched. The waiter matches it
    // by its end, two hours back, so it cannot take the tab's first fetch.
    const down = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/stacks/crowd/metrics' && windowOf(r.url()).to < Date.now() - 90 * 60_000);
    await setRange(panel, 'now-3h', 'now-2h');
    const res = await down;
    expect(res.status(), 'a degraded answer, not a 5xx').toBe(200);
    const body = await res.json();
    expect(body.charts).toEqual([]);
    expect(body.problems.length).toBeGreaterThan(0);
    for (const id of CHARTS) await expectEmpty(panel, id, 'Metrics unavailable');
    const notices = panel.locator('[data-metrics-notice] .pb-notice');
    await expect(notices).toHaveCount(1);
    await expect(notices).toBeVisible();
    await expect(notices).toContainText('Some metrics are unavailable');
    // The rest of the page still works.
    await expect(panel.getByRole('heading', { name: 'Targets', exact: true })).toBeVisible();
    await page.getByRole('tab', { name: /^Containers/ }).click();
    await expect(page.locator('#panel-containers').getByRole('link', { name: 'crowd-web', exact: true })).toBeVisible();
    const logs = logsResponse('crowd');
    await page.getByRole('tab', { name: /^Logs/ }).click();
    expect((await logs).status()).toBe(200);
    await expect(page.locator('#panel-logs .pb-log__line').first()).toBeVisible();
  } finally {
    await promOutage(false);
  }
});

test('a passkey added in settings signs in on its own', async () => {
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });

  await page.goto('/settings#2fa');
  const add = page.locator('[data-mfa-passkey-add]');
  await expect(add).toBeVisible();
  await add.click();
  const proof = page.locator('#proof-dialog');
  await expect(proof).toBeVisible();
  await proof.locator('#proof-current').fill(PASS);
  await proof.locator('#proof-code').fill(code());
  await proof.locator('[data-proof-go]').click();
  await expect(page.locator('[data-mfa-passkey-row]')).toHaveCount(1, { timeout: 15_000 });
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  expect(credentials).toHaveLength(1);
  expect(credentials[0].isResidentCredential).toBe(true);

  await page.getByRole('button', { name: `Account menu for ${USER}` }).click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.goto('/');
  await expect(page).toHaveURL(/\/login/);

  await page.locator('[data-webauthn="login"]').click();
  await expect(page).toHaveURL(/\/$/);
  await expect(stackLink('shop')).toBeVisible();
  await keep();
});
