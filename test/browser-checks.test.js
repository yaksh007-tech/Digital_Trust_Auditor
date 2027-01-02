'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { buildBrowserFindings } = require('../lib/audit');

const healthy = {
  available: true,
  title: 'Example',
  visibleTextLength: 1200,
  consoleErrors: [],
  pageErrors: [],
  failedRequests: [],
  buttons: { total: 3, visible: 3, disabled: 0, covered: [] },
  interactiveTotal: 20,
  smallTapTargets: 0,
  mobileOverflowPx: 0,
  loadMs: 900,
  domContentLoadedMs: 500,
  elapsedMs: 1500,
  loginForm: null,
};

test('healthy rendered page passes every browser check', () => {
  const findings = buildBrowserFindings(healthy);
  assert.ok(findings.length >= 6);
  assert.ok(findings.every((f) => f.status === 'pass'));
});

test('JS errors, blank render and mobile overflow fail', () => {
  const findings = buildBrowserFindings({
    ...healthy,
    pageErrors: ['boom', 'bang', 'crash'],
    visibleTextLength: 0,
    mobileOverflowPx: 140,
    failedRequests: [{ url: 'https://x.test/app.js', status: 404, type: 'script' }],
  });
  const byId = Object.fromEntries(findings.map((f) => [f.id, f.status]));
  assert.equal(byId['js-errors'], 'fail');
  assert.equal(byId['rendered-content'], 'fail');
  assert.equal(byId['mobile-overflow'], 'fail');
  assert.equal(byId['failed-requests'], 'warn');
});

test('insecure login form fails, missing autocomplete warns', () => {
  const insecure = buildBrowserFindings({
    ...healthy,
    loginForm: { autocomplete: '', action: 'http://x.test/login', method: 'post' },
  }).find((f) => f.id === 'login-form');
  assert.equal(insecure.status, 'fail');

  const noAutocomplete = buildBrowserFindings({
    ...healthy,
    loginForm: { autocomplete: '', action: 'https://x.test/login', method: 'post' },
  }).find((f) => f.id === 'login-form');
  assert.equal(noAutocomplete.status, 'warn');
});

test('unavailable browser adds no findings, so sites are not penalised', () => {
  assert.deepEqual(buildBrowserFindings({ available: false, reason: 'no chromium' }), []);
  assert.deepEqual(buildBrowserFindings(null), []);
});

const { buildDeepFindings } = require('../lib/audit');

test('deep findings: crawl, api surface, concurrency', () => {
  const findings = buildDeepFindings({
    crawl: { pages: [
      { url: 'https://x.test/about', status: 200, title: 'About' },
      { url: 'https://x.test/gone', status: 404, title: '' },
    ] },
    apiProbe: { endpoints: [
      { url: 'https://x.test/api/me', method: 'GET', status: 401, cors: '' },
      { url: 'https://x.test/api/public', method: 'GET', status: 200, cors: '*' },
    ] },
    concurrency: { errors: 0, medianMs: 300, p95Ms: 900 },
  });
  const byId = Object.fromEntries(findings.map((f) => [f.id, f.status]));
  assert.equal(byId['crawl-pages'], 'warn');
  assert.equal(byId['api-surface'], 'warn');
  assert.equal(byId['concurrency'], 'pass');
});
