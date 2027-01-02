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
        if (failedRequests.length < 15) {
          failedRequests.push({ url: req.url().slice(0, 160), status: 0, type: req.resourceType(), error: (req.failure() || {}).errorText || '' });
        }
      });
      page.on('dialog', (dialog) => dialog.dismiss().catch(() => {}));

      const started = Date.now();
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 25_000 });
      // Let JS frameworks render and late requests fire, but never hang the
      // audit on a page with polling/analytics that never goes idle.
      await page.waitForLoadState('networkidle', { timeout: 6_000 }).catch(() => {});
      await page.waitForTimeout(750);
      const data = await collectPageData(page);

      let screenshot = null;
      try {
        const shot = await page.screenshot({ type: 'jpeg', quality: 55 });
        if (shot.length <= 450_000) screenshot = `data:image/jpeg;base64,${shot.toString('base64')}`;
      } catch { /* screenshot is a bonus, never a failure */ }

      // Mobile layout: shrink to a phone viewport and look for sideways scroll.
      await page.setViewportSize({ width: 390, height: 844 });
      await page.waitForTimeout(600);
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
