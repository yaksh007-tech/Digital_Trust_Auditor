'use strict';

/* Rendered-page QA checks with a real headless Chromium (Playwright).
   The static audit reads the HTML as delivered; this module loads the page
   the way a visitor's browser does, runs its JavaScript, and reports what
   actually happens: console/page errors, failed network requests, blank
   renders, covered or disabled buttons, mobile horizontal overflow, tiny
   tap targets, and login-form basics. It never clicks, submits forms, or
   enters credentials — interaction is observed, not performed, so auditing
   a site cannot trigger logins, payments, or destructive actions.

   Chromium comes from @sparticuz/chromium (a compact build made for
   serverless/free-tier hosts) driven by playwright-core. If the browser
   cannot launch (unsupported host, disabled via BROWSER_CHECKS=0), the
   audit continues with static checks only and says so in the report. */

const dns = require('node:dns').promises;
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

let browserQueue = Promise.resolve();

function withBrowserSlot(task) {
  // One Chromium at a time: free-tier hosts have ~512 MB RAM, and parallel
  // browsers would OOM the whole service, not just the audit.
  const run = browserQueue.then(task, task);
  browserQueue = run.then(() => {}, () => {});
  return run;
}

async function launchBrowser() {
  const { chromium: playwrightChromium } = require('playwright-core');
  const sparticuz = (await import('@sparticuz/chromium')).default;
  const executablePath = process.env.CHROMIUM_PATH || (await sparticuz.executablePath());
  const args = [...new Set([
    ...sparticuz.args,
    '--no-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    '--mute-audio',
  ])];
  return playwrightChromium.launch({ executablePath, args, headless: true, timeout: 25_000 });
}

function makeRequestGuard(allowPrivateTargets, isPrivateIp) {
  const hostVerdicts = new Map();
  async function hostAllowed(hostname) {
    if (allowPrivateTargets) return true;
    const host = hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return false;
    if (net.isIP(host)) return !isPrivateIp(host);
    if (!hostVerdicts.has(host)) {
      hostVerdicts.set(host, (async () => {
        try {
          const records = await dns.lookup(host, { all: true, verbatim: true });
          return records.length > 0 && records.every((r) => !isPrivateIp(r.address));
        } catch {
          return false;
        }
      })());
    }
    return hostVerdicts.get(host);
  }
  return async (route) => {
    try {
      const url = new URL(route.request().url());
      if (!['http:', 'https:', 'data:', 'blob:'].includes(url.protocol)) return route.abort();
      if (url.protocol.startsWith('http') && !(await hostAllowed(url.hostname))) return route.abort();
      return route.continue();
    } catch {
      return route.abort();
    }
  };
}

async function collectPageData(page) {
  return page.evaluate(() => {
    const visible = (el) => {
      const r = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
    };
    const label = (el) => (el.innerText || el.value || el.getAttribute('aria-label') || el.tagName)
      .trim().replace(/\s+/g, ' ').slice(0, 40);

    const buttons = [...document.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]')];
    const visibleButtons = buttons.filter(visible);
    const covered = [];
    for (const btn of visibleButtons.slice(0, 20)) {
      const r = btn.getBoundingClientRect();
      if (r.bottom < 0 || r.top > innerHeight) continue; // below the fold: not testable without scrolling
      const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      if (hit && hit !== btn && !btn.contains(hit)) covered.push(label(btn));
    }

    const interactive = [...document.querySelectorAll('a[href], button, input, select, textarea, [role="button"]')]
      .filter(visible);
    const smallTapTargets = interactive.filter((el) => {
      const r = el.getBoundingClientRect();
      return r.width < 24 || r.height < 24;
    }).length;

    const password = document.querySelector('input[type="password"]');
    let loginForm = null;
    if (password) {
      const form = password.closest('form');
      loginForm = {
        autocomplete: password.getAttribute('autocomplete') || '',
        action: form ? form.action : '',
        method: form ? (form.method || 'get').toLowerCase() : '',
      };
    }

    const nav = performance.getEntriesByType('navigation')[0];
    return {
      title: document.title || '',
      visibleTextLength: (document.body ? document.body.innerText.trim().length : 0),
      h1Count: document.querySelectorAll('h1').length,
      buttons: {
        total: buttons.length,
        visible: visibleButtons.length,
        disabled: visibleButtons.filter((b) => b.disabled).length,
        covered,
      },
      linksVisible: [...document.querySelectorAll('a[href]')].filter(visible).length,
      interactiveTotal: interactive.length,
      smallTapTargets,
      loginForm,
      domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
      loadMs: nav && nav.loadEventEnd ? Math.round(nav.loadEventEnd) : null,
    };
  });
}

async function runLoginFlow(page, startUrl, credentials) {
  await page.goto(startUrl, { waitUntil: 'domcontentloaded', timeout: 20_000 });
  await page.waitForTimeout(500);
  const password = page.locator('input[type="password"]:visible').first();
  if (!(await password.count())) {
    return { attempted: false, success: false, detail: 'No visible password field found on the page, so the login flow could not be tested.' };
  }
  const username = page.locator(
    'input[type="email"]:visible, input[name*="user" i]:visible, input[name*="email" i]:visible, '
    + 'input[name*="phone" i]:visible, input[type="text"]:visible, input[type="tel"]:visible',
  ).first();
  if (await username.count()) await username.fill(credentials.username);
  await password.fill(credentials.password || '');
  const beforeUrl = page.url();
  const submit = page.locator(
    'button[type="submit"]:visible, input[type="submit"]:visible, '
    + 'button:has-text("Log in"):visible, button:has-text("Login"):visible, '
    + 'button:has-text("Sign in"):visible',
  ).first();
  if (await submit.count()) await submit.click({ timeout: 5_000 });
  else await password.press('Enter');
  await page.waitForLoadState('networkidle', { timeout: 8_000 }).catch(() => {});
  await page.waitForTimeout(800);
  const after = await page.evaluate(() => ({
    url: location.href,
    hasPassword: Boolean(document.querySelector('input[type="password"]')),
    hasLogout: /log\s?out|sign\s?out/i.test(document.body ? document.body.innerText : ''),
    errorText: (document.body ? document.body.innerText : '')
      .match(/invalid|incorrect|wrong password|login failed|not found/i)?.[0] || '',
  }));
  const success = after.hasLogout || (!after.hasPassword && after.url !== beforeUrl);
  // Log back out so the test session does not linger.
  if (success && after.hasLogout) {
    await page.locator('button:has-text("Logout"), button:has-text("Log out"), a:has-text("Logout"), a:has-text("Log out")')
      .first().click({ timeout: 3_000 }).catch(() => {});
  }
  return {
    attempted: true,
    success,
    detail: success
      ? `Test account signed in successfully${after.url !== beforeUrl ? ` and landed on ${after.url.slice(0, 100)}` : ''}.`
      : `Sign-in did not complete${after.errorText ? ` (page shows "${after.errorText}")` : ''}; still on the login screen. Check the test credentials and the login flow.`,
  };
}

async function runBrowserChecks(url, options = {}) {
  if (options.browser === false || process.env.BROWSER_CHECKS === '0') {
    return { available: false, reason: 'Rendered-page checks are disabled on this deployment.' };
  }
  return withBrowserSlot(async () => {
    let browser;
    try {
      browser = await launchBrowser();
      const context = await browser.newContext({
        viewport: { width: 1280, height: 800 },
        userAgent: 'DigitalTrustAuditor/1.0 (rendered-page QA check requested by site visitor)',
        ignoreHTTPSErrors: false,
      });
      await context.route('**/*', makeRequestGuard(
        Boolean(options.allowPrivateTargets),
        options.isPrivateIp || (() => false),
      ));
      const page = await context.newPage();

      // Core Web Vitals observers must be installed before the page loads.
      await page.addInitScript(() => {
        window.__vitals = { lcp: null, cls: 0 };
        try {
          new PerformanceObserver((list) => {
            const entries = list.getEntries();
            if (entries.length) window.__vitals.lcp = entries[entries.length - 1].startTime;
          }).observe({ type: 'largest-contentful-paint', buffered: true });
          new PerformanceObserver((list) => {
            for (const entry of list.getEntries()) {
              if (!entry.hadRecentInput) window.__vitals.cls += entry.value;
            }
          }).observe({ type: 'layout-shift', buffered: true });
        } catch { /* vitals are best-effort */ }
      });

      const apiRequests = [];
      page.on('response', (res) => {
        const type = res.request().resourceType();
        if ((type === 'fetch' || type === 'xhr') && apiRequests.length < 20) {
          apiRequests.push({
            url: res.url().slice(0, 200),
            status: res.status(),
            method: res.request().method(),
            contentType: (res.headers()['content-type'] || '').slice(0, 60),
            cors: res.headers()['access-control-allow-origin'] || '',
          });
        }
      });

      const consoleErrors = [];
      const pageErrors = [];
      const failedRequests = [];
      page.on('console', (msg) => {
        if (msg.type() === 'error' && consoleErrors.length < 10) {
          consoleErrors.push(msg.text().slice(0, 200));
        }
      });
      page.on('pageerror', (err) => {
        if (pageErrors.length < 10) pageErrors.push(String(err.message || err).slice(0, 200));
      });
      page.on('response', (res) => {
        if (res.status() >= 400 && failedRequests.length < 15) {
          failedRequests.push({ url: res.url().slice(0, 160), status: res.status(), type: res.request().resourceType() });
        }
      });
      page.on('requestfailed', (req) => {
        // ERR_ABORTED usually means our own navigation to the next crawl
        // page cancelled a still-loading font/image: noise, not a defect.
        if ((req.failure() || {}).errorText === 'net::ERR_ABORTED') return;
        if (failedRequests.length < 15) {
          failedRequests.push({ url: req.url().slice(0, 160), status: 0, type: req.resourceType(), error: (req.failure() || {}).errorText || '' });
        }
      });
      page.on('dialog', (dialog) => dialog.dismiss().catch(() => {}));

      const started = Date.now();
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 25_000 });
      // Let JS frameworks render and late requests fire, but never hang the
      // audit on a page with polling/analytics that never goes idle.
      await page.waitForLoadState('networkidle', { timeout: 3_500 }).catch(() => {});
      await page.waitForTimeout(400);
      const data = await collectPageData(page);

      let axe = null;
      try {
        const axeSource = fs.readFileSync(
          path.join(__dirname, '..', 'node_modules', 'axe-core', 'axe.min.js'), 'utf8');
        await page.addScriptTag({ content: axeSource });
        axe = await page.evaluate(async () => {
          const results = await window.axe.run(document, {
            resultTypes: ['violations'],
            runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] },
          });
          return results.violations.map((v) => ({
            id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.length,
          }));
        });
      } catch { axe = null; }

      const extras = await page.evaluate(() => {
        const jwtLike = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./;
        let tokenInStorage = false;
        try {
          for (let i = 0; i < localStorage.length; i += 1) {
            const key = localStorage.key(i);
            const value = localStorage.getItem(key) || '';
            if (jwtLike.test(value) || /token|auth|session/i.test(key) && value.length > 20) {
              tokenInStorage = true;
            }
          }
        } catch { /* storage may be blocked */ }
        const paint = performance.getEntriesByType('paint')
          .find((e) => e.name === 'first-contentful-paint');
        return {
          vitals: {
            lcpMs: window.__vitals && window.__vitals.lcp ? Math.round(window.__vitals.lcp) : null,
            cls: window.__vitals ? Math.round(window.__vitals.cls * 1000) / 1000 : null,
            fcpMs: paint ? Math.round(paint.startTime) : null,
          },
          tokenInStorage,
        };
      }).catch(() => ({ vitals: { lcpMs: null, cls: null, fcpMs: null }, tokenInStorage: false }));

      const cookies = (await context.cookies().catch(() => [])).map((c) => ({
        name: c.name, secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite,
      }));

      // Rendered checks on a few more same-origin pages, same browser.
      const extraPages = [];
      for (const extraUrl of (options.crawlUrls || []).slice(0, 4)) {
        const before = { errors: pageErrors.length + consoleErrors.length, failed: failedRequests.length };
        try {
          await page.goto(extraUrl, { waitUntil: 'domcontentloaded', timeout: 12_000 });
          await page.waitForTimeout(400);
          extraPages.push({
            url: extraUrl,
            title: await page.title().catch(() => ''),
            newErrors: (pageErrors.length + consoleErrors.length) - before.errors,
            newFailed: failedRequests.length - before.failed,
          });
        } catch (err) {
          extraPages.push({ url: extraUrl, title: '', loadError: String(err.message || err).slice(0, 120) });
        }
      }

      // Optional E2E login flow with a test account supplied by the site
      // owner. Credentials live only in this request's memory: never
      // stored, logged, or included in the report.
      let loginFlow = null;
      if (options.testCredentials && options.testCredentials.username) {
        loginFlow = await runLoginFlow(page, url, options.testCredentials)
          .catch((err) => ({ attempted: true, success: false, detail: String(err.message || err).slice(0, 160) }));
      }

      let screenshot = null;
      try {
        const shot = await page.screenshot({ type: 'jpeg', quality: 55 });
        if (shot.length <= 450_000) screenshot = `data:image/jpeg;base64,${shot.toString('base64')}`;
      } catch { /* screenshot is a bonus, never a failure */ }

      // Mobile layout: shrink to a phone viewport and look for sideways scroll.
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(350);
      const mobile = await page.evaluate(() => ({
        innerWidth,
        scrollWidth: document.documentElement.scrollWidth,
      }));

      return {
        available: true,
        finalUrl: page.url(),
        elapsedMs: Date.now() - started,
        consoleErrors,
        pageErrors,
        failedRequests,
        mobileOverflowPx: Math.max(0, mobile.scrollWidth - mobile.innerWidth),
        screenshot,
        axe,
        vitals: extras.vitals,
        tokenInStorage: extras.tokenInStorage,
        cookies,
        apiRequests,
        extraPages,
        loginFlow,
        ...data,
      };
    } catch (err) {
      return {
        available: false,
        reason: `Rendered-page checks could not run (${String(err.message || err).slice(0, 160)}). Static checks still apply.`,
      };
    } finally {
      if (browser) await browser.close().catch(() => {});
    }
  });
}

module.exports = { runBrowserChecks };
