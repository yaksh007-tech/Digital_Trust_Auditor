'use strict';

const assert = require('node:assert/strict');
const http = require('node:http');
const test = require('node:test');
const zlib = require('node:zlib');
const { auditSite, normalizeUrl, isPrivateIp, parsePage, decodeBody } = require('../lib/audit');
const { createServer } = require('../server');

test('normalizeUrl adds https and rejects unsafe schemes and credentials', () => {
  assert.equal(normalizeUrl('example.com').toString(), 'https://example.com/');
  assert.throws(() => normalizeUrl('file:///etc/passwd'), /Only http and https/);
  assert.throws(() => normalizeUrl('https://user:pass@example.com'), /embedded/);
  assert.throws(() => normalizeUrl(''), /Enter a website URL/);
});

test('isPrivateIp covers loopback, LAN, link-local and mapped addresses', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '172.16.0.1', '192.168.1.1', '169.254.169.254', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1']) {
    assert.equal(isPrivateIp(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111']) {
    assert.equal(isPrivateIp(ip), false, ip);
  }
});

test('parsePage extracts title, meta, forms, links and images', () => {
  const page = parsePage(`<!doctype html><html lang="en"><head>
    <title>Test Site Title</title><meta name="viewport" content="width=device-width">
    <meta name="description" content="A description that is long enough to matter here.">
    </head><body><h1>Hello</h1><a href="/about">About</a>
    <img src="/x.png"><form action="/login" method="post">
    <label for="pw">Password</label><input id="pw" type="password"></form></body></html>`,
  'https://example.com/');
  assert.equal(page.title, 'Test Site Title');
  assert.equal(page.lang, 'en');
  assert.equal(page.hasViewport, true);
  assert.equal(page.links[0].resolved, 'https://example.com/about');
  assert.equal(page.images[0].alt, null);
  assert.equal(page.forms[0].hasPassword, true);
});

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

test('full audit against a local fixture site, without leaking exposed secrets', async (t) => {
  const secret = 'fixture-value-that-must-not-appear';
  const target = http.createServer((req, res) => {
    if (req.url === '/.env') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end(`APP_MODE=fixture
FIXTURE_KEY=${secret}
`);
    }
    if (req.url === '/robots.txt') { res.writeHead(200); return res.end('User-agent: *\nSitemap: /sitemap.xml'); }
    if (req.url === '/sitemap.xml') { res.writeHead(200); return res.end('<urlset></urlset>'); }
    if (req.url === '/missing') { res.writeHead(404); return res.end('nope'); }
    if (req.url === '/about') { res.writeHead(200, { 'Content-Type': 'text/html' }); return res.end('<title>About</title>'); }
    res.writeHead(200, {
      'Content-Type': 'text/html',
      'X-Content-Type-Options': 'nosniff',
      'Set-Cookie': 'session=abc; Path=/',
    });
    return res.end(`<!doctype html><html lang="en"><head>
      <title>Fixture Business Website</title>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <meta name="description" content="A fixture business website used to verify the trust auditor end to end.">
      </head><body><h1>Fixture</h1>
      <a href="/about">About</a><a href="/missing">Broken</a>
      <a href="/privacy">Privacy</a><a href="/terms">Terms</a>
      <a href="/services">Services</a><a href="/pricing">Pricing</a>
      <a href="/blog">Blog</a><a href="/faq">FAQ</a>
      <a href="mailto:hi@example.com">Contact</a>
      <img src="/hero.png">
      </body></html>`);
  });
  const port = await listen(target);
  t.after(() => target.close());

  const report = await auditSite(`http://127.0.0.1:${port}/`, { allowPrivateTargets: true, ai: false });
  assert.equal(report.reachable, true);
  assert.ok(report.findings.length >= 20, `expected 20+ checks, got ${report.findings.length}`);
  const exposed = report.findings.find((f) => f.id === 'exposed-files');
  assert.equal(exposed.status, 'fail');
  assert.ok(report.score <= 49, 'exposed .env must cap the score');
  assert.ok(!JSON.stringify(report).includes(secret), 'secret value must never appear in the report');
  const broken = report.findings.find((f) => f.id === 'broken-links');
  assert.equal(broken.status, 'warn');
  assert.equal(report.categories.length, 5);
  assert.ok(report.summary.topFixes.length > 0);
  // Scoring basis, improvement areas and security plan are part of the report.
  assert.equal(Object.values(report.scoringBasis.weights).reduce((a, b) => a + b, 0), 100);
  assert.equal(report.improvementAreas.length, 5);
  assert.ok(report.improvementAreas[0].recoverablePoints >= report.improvementAreas[4].recoverablePoints);
  assert.ok(report.improvementAreas.every((a) => a.priority));
  assert.ok(report.securityPlan.some((s) => s.id === 'exposed-files' && s.severity === 'critical'));
  assert.ok(report.securityPlan.every((s) => s.fix && s.why));
});

test('SSRF protection blocks private targets by default', async () => {
  await assert.rejects(
    () => auditSite('http://127.0.0.1:9/', { ai: false }),
    (err) => err.code === 'SSRF_BLOCKED'
  );
  await assert.rejects(
    () => auditSite('http://169.254.169.254/latest/meta-data/', { ai: false }),
    (err) => err.code === 'SSRF_BLOCKED'
  );
});

test('server serves the UI, health check and rejects private audit targets', async (t) => {
  const server = createServer();
  const port = await listen(server);
  t.after(() => server.close());
  const base = `http://127.0.0.1:${port}`;

  const health = await fetch(`${base}/health`).then((r) => r.json());
  assert.equal(health.ok, true);

  const home = await fetch(base).then((r) => r.text());
  assert.match(home, /Digital Trust Auditor/);
  assert.match(home, /Nobody tests/);

  const blocked = await fetch(`${base}/api/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'http://127.0.0.1:9/' }),
  });
  assert.equal(blocked.status, 400);
  const body = await blocked.json();
  assert.equal(body.code, 'SSRF_BLOCKED');

  const traversal = await fetch(`${base}/../server.js`);
  assert.equal(traversal.status, 404);
});

test('sleeping free-tier site is retried until awake, not scored on its loading page', async (t) => {
  let hits = 0;
  const target = http.createServer((req, res) => {
    if (req.url === '/') {
      hits += 1;
      if (hits <= 2) {
        res.writeHead(503, { 'Content-Type': 'text/html' });
        return res.end('<title>Render - Application loading</title>');
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(`<!doctype html><html lang="en"><head>
        <title>Awake Business Website</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="description" content="An awake business website used to verify wake-up retry handling.">
        </head><body><h1>Awake</h1></body></html>`);
    }
    res.writeHead(404);
    return res.end('nope');
  });
  const port = await listen(target);
  t.after(() => target.close());

  const report = await auditSite(`http://127.0.0.1:${port}/`, {
    allowPrivateTargets: true, ai: false, wakeRetries: 5, wakeDelayMs: 10,
  });
  assert.equal(report.reachable, true);
  assert.equal(report.title, 'Awake Business Website');
  assert.equal(report.findings.find((f) => f.id === 'status').status, 'pass');
});

test('site that never wakes gets an honest unreachable report, not a fake score', async (t) => {
  const target = http.createServer((req, res) => {
    res.writeHead(503, { 'Content-Type': 'text/html' });
    res.end('<title>Render - Application loading</title>');
  });
  const port = await listen(target);
  t.after(() => target.close());

  const report = await auditSite(`http://127.0.0.1:${port}/`, {
    allowPrivateTargets: true, ai: false, wakeRetries: 2, wakeDelayMs: 10,
  });
  assert.equal(report.reachable, false);
  assert.match(report.findings[0].evidence, /still waking up/);
});

test('link to a sleeping host is not counted as a broken link', async (t) => {
  const target = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end(`<!doctype html><html lang="en"><head>
        <title>Site Linking To A Sleeping Host</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="description" content="A website whose contact link points at a sleeping free-tier host.">
        </head><body><h1>Home</h1>
        <a href="/sleeping">Contact</a> <a href="/privacy">Privacy Policy</a>
        </body></html>`);
    }
    if (req.url === '/sleeping') {
      res.writeHead(503, { 'Content-Type': 'text/html' });
      return res.end('<title>Render - Application loading</title>');
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end('<title>Privacy</title>');
  });
  const port = await listen(target);
  t.after(() => target.close());

  const report = await auditSite(`http://127.0.0.1:${port}/`, {
    allowPrivateTargets: true, ai: false, linkWakeDelayMs: 10,
  });
  const brokenLinks = report.findings.find((f) => f.id === 'broken-links');
  assert.equal(brokenLinks.status, 'pass');
  assert.match(brokenLinks.evidence, /0 broken/);
  assert.match(brokenLinks.evidence, /temporarily unavailable/);
});

test('truncated gzip body still decompresses the head instead of parsing as garbage', async () => {
  const html = `<!doctype html><html lang="en"><head><title>Big Portfolio Page</title>`
    + `<meta name="viewport" content="width=device-width, initial-scale=1"></head>`
    + `<body>${'<p>filler content for a very large page</p>'.repeat(20000)}</body></html>`;
  const gzipped = zlib.gzipSync(html);
  const truncated = gzipped.subarray(0, Math.floor(gzipped.length * 0.6));
  const decoded = await decodeBody(truncated, 'gzip');
  const page = parsePage(decoded.toString('utf8'), 'https://example.com/');
  assert.equal(page.title, 'Big Portfolio Page');
  assert.equal(page.hasViewport, true);
  assert.equal(page.lang, 'en');
});
