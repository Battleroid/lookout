// End-to-end walk of the core pages against lookout-fakes (deploy/e2e/compose.yml).
//
// One browser context signs in once and walks every test in order: TOTP codes are
// single-use (the server keeps the last used time step), and the passkey test needs the
// virtual authenticator that lives in this context. E2E_USER and E2E_PASS name the admin
// that scripts/e2e.sh creates; LOOKOUT_REQUIRE_MFA=all sends its first sign-in to MFA setup.
import { test, expect, type Browser, type BrowserContext, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { hotp, step, totp } from './totp';

const USER = process.env.E2E_USER || '';
const PASS = process.env.E2E_PASS || '';

// The fixture secrets internal/fakes plants in shop-api's env, command, healthcheck and
// labels. None may reach any page.
const SECRETS = ['hunter2', '$2y$', 'requirepass', 'curl -u', 'fakehash'];

const PHONE = { width: 390, height: 844 };
const DESKTOP = { width: 1280, height: 800 };
const SCHEMES = ['light', 'dark'] as const;

test.describe.configure({ mode: 'serial' });

let context: BrowserContext;
let page: Page;
let secret = '';
let lastStep = 0; // the newest TOTP step the server has seen used
const seen = new Map<string, string>(); // url -> HTML, for the secrets scan

// code returns a TOTP code for a step the server has not seen used yet. The server
// accepts one step either side of now, so the next step works at once.
function code(): string {
  const s = Math.max(step(), lastStep + 1);
  lastStep = s;
  return totp(secret, s);
}

// stackLink is a stack's row in the host page's stacks table.
const stackLink = (name: string) => page.locator(`td.pb-table__name > a[href="/stacks/${name}"]`);

// panels are the stack page's tab panels. showPanel opens one by its hash and asserts that it, and only it, is on screen.
const PANELS = ['panel-overview', 'panel-containers', 'panel-metrics', 'panel-networks', 'panel-storage'];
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

test.beforeAll(async ({ browser }: { browser: Browser }, info) => {
  expect(USER && PASS, 'E2E_USER and E2E_PASS are set').toBeTruthy();
  context = await browser.newContext({ baseURL: info.project.use.baseURL, viewport: DESKTOP });
  page = await context.newPage();
});

test.afterEach(async ({}, info) => {
  if (info.status !== info.expectedStatus && page && !page.isClosed()) {
    await info.attach('page', { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' });
  }
});

test.afterAll(async () => {
  await context?.close();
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

test('stacked components never touch, on every page, at desktop and phone width', async ({ browser }, info) => {
  test.setTimeout(180_000);
  const targets = ['/', '/stacks/shop#panel-overview', '/stacks/shop#panel-containers', '/stacks/shop#panel-metrics', '/stacks/shop#panel-networks', '/stacks/shop#panel-storage', '/stacks/shop/c/shop-api', '/settings', '/admin/users', '/admin/audit'];
  // The sign-in page needs no session: a fresh context sees it, where this one would be sent on.
  const anon = await browser.newContext({ baseURL: info.project.use.baseURL });
  const login = await anon.newPage();
  try {
    for (const size of [DESKTOP, PHONE]) {
      await page.setViewportSize(size);
      for (const target of targets) {
        const where = `${target} ${size.width}px`;
        await showPanel(target, where);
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
  test.setTimeout(240_000);
  await visit('/');
  await theme('system'); // follow emulateMedia below

  const targets = ['/', '/stacks/shop#panel-overview', '/stacks/shop#panel-containers', '/stacks/shop#panel-metrics', '/stacks/shop#panel-networks', '/stacks/shop#panel-storage', '/stacks/shop/c/shop-api'];
  for (const size of [PHONE, DESKTOP]) {
    await page.setViewportSize(size);
    for (const scheme of SCHEMES) {
      await page.emulateMedia({ colorScheme: scheme });
      for (const target of targets) {
        const where = `${target} ${scheme} ${size.width}x${size.height}`;
        await showPanel(target, where);
        await expect(page.locator('html'), where).toHaveAttribute('data-theme', scheme);
        await page.waitForLoadState('networkidle');
        await axe(where);
        if (size === PHONE) {
          const { scroll, inner } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, inner: window.innerWidth }));
          expect.soft(scroll, `${where}: page scrolls sideways`).toBeLessThanOrEqual(inner);
        }
      }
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
  await visit('/settings');
  const api = await page.request.get('/api/stacks');
  expect(api.ok()).toBe(true);
  seen.set('/api/stacks', await api.text());

  const found = [...seen].flatMap(([url, html]) => SECRETS.filter((s) => html.includes(s)).map((s) => `${url}: ${s}`));
  expect(found).toEqual([]);
  expect(seen.size).toBeGreaterThan(8);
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
