'use strict';

const dns = require('node:dns').promises;
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const zlib = require('node:zlib');
const { runBrowserChecks } = require('./browser-checks');

const CATEGORY_WEIGHTS = {
  security: 35,
  qa: 25,
  performance: 15,
  accessibility: 10,
  trust: 15,
};

const CATEGORY_LABELS = {
  security: 'Security',
  qa: 'Testing & QA',
  performance: 'Performance',
  accessibility: 'Accessibility',
  trust: 'Trust & SEO',
};

class AuditError extends Error {
  constructor(message, code = 'AUDIT_ERROR', status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

function normalizeUrl(input) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new AuditError('Enter a website URL to audit.', 'INVALID_URL');
  }
  let value = input.trim();
  if (value.length > 2048) throw new AuditError('That URL is too long.', 'INVALID_URL');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = `https://${value}`;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new AuditError('That does not look like a valid URL.', 'INVALID_URL');
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new AuditError('Only http and https websites can be audited.', 'INVALID_URL');
  }
  if (url.username || url.password) {
    throw new AuditError('URLs with embedded usernames or passwords are not accepted.', 'INVALID_URL');
  }
  if (!url.hostname) throw new AuditError('That URL has no hostname.', 'INVALID_URL');
  url.hash = '';
  return url;
}

function isPrivateIp(ip) {
  if (!ip) return true;
  const clean = String(ip).toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (net.isIPv4(clean)) {
    const [a, b] = clean.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51) ||
      (a === 203 && b === 0) ||
      a >= 224
    );
  }
  if (net.isIPv6(clean)) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('::ffff:')) return isPrivateIp(clean.slice(7));
    if (/^fe[89ab]/.test(clean)) return true; // link-local
    if (/^f[cd]/.test(clean)) return true; // unique local
    if (clean.startsWith('2001:db8')) return true; // documentation
    if (clean.startsWith('ff')) return true; // multicast
    return false;
  }
  return true;
}

async function resolveTarget(hostname, allowPrivateTargets) {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  const blockedName =
    host === 'localhost' || host.endsWith('.localhost') ||
    host.endsWith('.local') || host.endsWith('.internal');
  if (blockedName && !allowPrivateTargets) {
    throw new AuditError('Private or internal addresses cannot be audited.', 'SSRF_BLOCKED');
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host) && !allowPrivateTargets) {
      throw new AuditError('Private or internal addresses cannot be audited.', 'SSRF_BLOCKED');
    }
    return { address: host, family: net.isIPv6(host) ? 6 : 4 };
  }
  let records;
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new AuditError(`Could not resolve ${host}. Check the domain and try again.`, 'DNS_FAILED', 422);
  }
  if (!records.length) {
    throw new AuditError(`Could not resolve ${host}. Check the domain and try again.`, 'DNS_FAILED', 422);
  }
  // If any answer is private, refuse: this blocks DNS answers that mix
  // public and internal addresses. The validated address is then pinned
  // into the request lookup below, so the socket cannot be rebound.
  if (!allowPrivateTargets && records.some((r) => isPrivateIp(r.address))) {
    throw new AuditError('That hostname resolves to a private or internal address, so it cannot be audited.', 'SSRF_BLOCKED');
  }
  return records.find((r) => r.family === 4) || records[0];
}

function decodeBody(buffer, encoding) {
  // Returns a Promise<Buffer>. Large pages are truncated at the audit byte
  // cap before decompression, so a strict one-shot gunzip would fail and
  // leave compressed garbage that parses as "no title, no viewport, ...".
  // Streaming decompression recovers everything up to the truncation point,
  // which always includes the <head> checks that matter most.
  const enc = String(encoding || '').toLowerCase();
  const factory = enc.includes('gzip') ? zlib.createGunzip
    : enc.includes('deflate') ? zlib.createInflate
    : enc.includes('br') ? zlib.createBrotliDecompress
    : null;
  if (!factory) return Promise.resolve(buffer);
  return new Promise((resolve) => {
    const stream = factory();
    const chunks = [];
    let settled = false;
    const done = () => {
      if (!settled) { settled = true; resolve(chunks.length ? Buffer.concat(chunks) : buffer); }
    };
    stream.on('data', (chunk) => chunks.push(chunk));
    stream.on('end', done);
    stream.on('error', done);
    stream.end(buffer);
  });
}

async function requestOnce(url, options = {}) {
  const {
    method = 'GET',
    timeoutMs = 8000,
    maxBytes = 2_000_000,
    allowPrivateTargets = false,
  } = options;
  const target = await resolveTarget(url.hostname, allowPrivateTargets);
  const started = Date.now();

  return new Promise((resolve, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: `${url.pathname || '/'}${url.search || ''}`,
        method,
        servername: net.isIP(url.hostname) ? undefined : url.hostname,
        rejectUnauthorized: true,
        lookup: (_host, opts, callback) => {
          if (opts && opts.all) callback(null, [{ address: target.address, family: target.family }]);
          else callback(null, target.address, target.family);
        },
        headers: {
          'User-Agent': 'DigitalTrustAuditor/1.0 (website audit requested by site visitor)',
          Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
          'Accept-Encoding': 'gzip, deflate, br',
          Connection: 'close',
        },
      },
      (res) => {
        const chunks = [];
        let total = 0;
        let truncated = false;
        let settled = false;
        const finish = async () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          const raw = Buffer.concat(chunks);
          const body = method === 'HEAD' ? Buffer.alloc(0) : await decodeBody(raw, res.headers['content-encoding']);
          let cert = null;
          try {
            if (res.socket && typeof res.socket.getPeerCertificate === 'function') {
              const peer = res.socket.getPeerCertificate();
              if (peer && peer.valid_to) {
                cert = {
                  validFrom: peer.valid_from || null,
                  validTo: peer.valid_to,
                  issuer: peer.issuer && (peer.issuer.O || peer.issuer.CN) || null,
                  subject: peer.subject && peer.subject.CN || null,
                };
              }
            }
          } catch { /* certificate details are best-effort */ }
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            body,
            text: body.toString('utf8'),
            bytes: body.length,
            truncated,
            cert,
            responseTimeMs: Date.now() - started,
            url: url.toString(),
          });
        };
        res.on('data', (chunk) => {
          if (total >= maxBytes) return;
          const room = maxBytes - total;
          chunks.push(chunk.length > room ? chunk.subarray(0, room) : chunk);
          total += Math.min(chunk.length, room);
          if (chunk.length > room) {
            truncated = true;
            finish();
            res.destroy();
          }
        });
        res.on('end', finish);
        res.on('error', (err) => {
          if (!settled) { settled = true; clearTimeout(timer); reject(err); }
        });
      }
    );
    const timer = setTimeout(() => {
      const err = new Error(`Request to ${url.hostname} timed out.`);
      err.code = 'AUDIT_TIMEOUT';
      req.destroy(err);
    }, timeoutMs);
    req.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    req.end();
  });
}

async function fetchWithRedirects(startUrl, options = {}) {
  let url = startUrl;
  let method = options.method || 'GET';
  const redirects = [];
  for (let hop = 0; hop <= 5; hop += 1) {
    const res = await requestOnce(url, { ...options, method });
    const location = res.headers.location;
    if ([301, 302, 303, 307, 308].includes(res.status) && location) {
      if (hop === 5) return { ...res, finalUrl: url.toString(), redirects, tooManyRedirects: true };
      let next;
      try {
        next = new URL(location, url);
      } catch {
        return { ...res, finalUrl: url.toString(), redirects };
      }
      if (!['http:', 'https:'].includes(next.protocol) || next.username || next.password) {
        throw new AuditError('The site redirects to an unsupported or unsafe address.', 'SSRF_BLOCKED');
      }
      redirects.push({ from: url.toString(), to: next.toString(), status: res.status });
      if (res.status === 303) method = 'GET';
      url = next;
      continue;
    }
    return { ...res, finalUrl: url.toString(), redirects };
  }
  throw new AuditError('Too many redirects.', 'TOO_MANY_REDIRECTS', 422);
}

async function mapPool(items, limit, worker) {
  const results = new Array(items.length);
  let index = 0;
  async function run() {
    while (index < items.length) {
      const current = index;
      index += 1;
      results[current] = await worker(items[current], current);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length || 1) }, run));
  return results;
}

/* ---------------- HTML helpers (dependency-free, best-effort) ---------------- */

function decodeEntities(text) {
  return String(text || '')
    .replace(/&amp;/gi, '&').replace(/&lt;/gi, '<').replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ').replace(/\s+/g, ' ').trim();
}

function getAttr(tag, name) {
  const match = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
  return match ? decodeEntities(match[1] ?? match[2] ?? match[3] ?? '') : null;
}

function findTags(html, name) {
  return html.match(new RegExp(`<${name}\\b[^>]*>`, 'gi')) || [];
}

function stripTags(fragment) {
  return decodeEntities(String(fragment || '').replace(/<[^>]+>/g, ' '));
}

function parsePage(html, finalUrl) {
  const base = new URL(finalUrl);
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  const meta = {};
  for (const tag of findTags(html, 'meta')) {
    const key = (getAttr(tag, 'name') || getAttr(tag, 'property') || '').toLowerCase();
    if (key) meta[key] = getAttr(tag, 'content') || '';
  }
  const links = [];
  const anchorRe = /<a\b([^>]*)>([\s\S]*?)<\/a>/gi;
  let anchor;
  while ((anchor = anchorRe.exec(html)) !== null) {
    const href = getAttr(`<a${anchor[1]}>`, 'href');
    links.push({
      href,
      text: stripTags(anchor[2]),
      ariaLabel: getAttr(`<a${anchor[1]}>`, 'aria-label'),
    });
  }
  const resolve = (value) => {
    if (!value) return null;
    try { return new URL(value, base).toString(); } catch { return null; }
  };
  const scripts = findTags(html, 'script').map((tag) => ({
    src: resolve(getAttr(tag, 'src')),
    defer: /\bdefer\b/i.test(tag),
    async: /\basync\b/i.test(tag),
    inHead: html.toLowerCase().indexOf(tag.toLowerCase()) < html.toLowerCase().indexOf('</head>'),
  }));
  const stylesheets = findTags(html, 'link')
    .filter((tag) => /stylesheet/i.test(getAttr(tag, 'rel') || ''))
    .map((tag) => resolve(getAttr(tag, 'href')));
  const images = findTags(html, 'img').map((tag) => ({
    src: resolve(getAttr(tag, 'src')),
    alt: getAttr(tag, 'alt'),
    loading: getAttr(tag, 'loading'),
  }));
  const forms = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let form;
  while ((form = formRe.exec(html)) !== null) {
    const openTag = `<form${form[1]}>`;
    const inputs = findTags(form[2], 'input').map((tag) => ({
      type: (getAttr(tag, 'type') || 'text').toLowerCase(),
      id: getAttr(tag, 'id'),
      name: getAttr(tag, 'name'),
      ariaLabel: getAttr(tag, 'aria-label'),
      placeholder: getAttr(tag, 'placeholder'),
      autocomplete: getAttr(tag, 'autocomplete'),
    }));
    forms.push({
      action: resolve(getAttr(openTag, 'action') || finalUrl),
      method: (getAttr(openTag, 'method') || 'get').toLowerCase(),
      inputs,
      hasPassword: inputs.some((i) => i.type === 'password'),
    });
  }
  const labelFors = new Set(findTags(html, 'label').map((t) => getAttr(t, 'for')).filter(Boolean));
  const ids = [...html.matchAll(/\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/gi)].map((m) => m[1] || m[2]);
  const htmlTag = findTags(html, 'html')[0] || '';
  const favicon = findTags(html, 'link').some((tag) => /icon/i.test(getAttr(tag, 'rel') || ''));
  const canonicalTag = findTags(html, 'link').find((tag) => /canonical/i.test(getAttr(tag, 'rel') || ''));
  const resourceUrls = [
    ...scripts.map((s) => s.src),
    ...stylesheets,
    ...images.map((i) => i.src),
  ].filter(Boolean);

  return {
    title: titleMatch ? stripTags(titleMatch[1]) : '',
    meta,
    links: links.map((l) => ({ ...l, resolved: resolve(l.href) })),
    scripts,
    stylesheets,
    images,
    forms,
    labelFors,
    ids,
    lang: getAttr(htmlTag, 'lang'),
    favicon,
    canonical: canonicalTag ? resolve(getAttr(canonicalTag, 'href')) : null,
    h1Count: findTags(html, 'h1').length,
    resourceUrls,
    hasViewport: Boolean(meta.viewport),
  };
}

/* ---------------- Findings & scoring ---------------- */

function addFinding(list, category, id, title, status, weight, evidence, explanation, fix) {
  const severity = status === 'pass' ? 'info'
    : weight >= 8 ? 'critical'
    : weight >= 5 ? 'high'
    : weight >= 3 ? 'medium' : 'low';
  list.push({
    id, category, categoryLabel: CATEGORY_LABELS[category], title, status,
    severity: status === 'warn' && severity === 'critical' ? 'high' : severity,
    weight,
    points: status === 'pass' ? weight : status === 'warn' ? weight / 2 : 0,
    evidence: evidence || '',
    explanation,
    fix,
  });
}

function headerValue(headers, name) {
  const value = headers[name.toLowerCase()];
  return Array.isArray(value) ? value.join(', ') : value || '';
}

function buildFindings(ctx) {
  const f = [];
  const { page, response, finalUrl, linkResults, exposed, robots, sitemap } = ctx;
  const headers = response.headers;
  const isHttps = finalUrl.startsWith('https://');
  const csp = headerValue(headers, 'content-security-policy');

  /* Security */
  addFinding(f, 'security', 'https', 'HTTPS encryption', isHttps ? 'pass' : 'fail', 10,
    isHttps ? 'Final page is served over HTTPS.' : 'Final page is served over plain HTTP.',
    'HTTPS encrypts data between the visitor and the website, so passwords and form data cannot be read in transit.',
    'Install a TLS certificate (free via Let’s Encrypt or your host) and redirect all HTTP traffic to HTTPS.');
  if (isHttps && response.cert && response.cert.validTo) {
    const days = Math.floor((new Date(response.cert.validTo) - Date.now()) / 86_400_000);
    addFinding(f, 'security', 'tls-expiry', 'TLS certificate validity',
      days > 30 ? 'pass' : days >= 0 ? 'warn' : 'fail', 5,
      `Certificate expires in ${days} day${days === 1 ? '' : 's'}${response.cert.issuer ? ` (issuer: ${response.cert.issuer})` : ''}.`,
      'An expired certificate shows visitors a full-page browser warning and destroys trust instantly.',
      'Enable automatic certificate renewal with your host or Let’s Encrypt.');
  }
  const hsts = headerValue(headers, 'strict-transport-security');
  addFinding(f, 'security', 'hsts', 'HSTS header', isHttps && hsts ? 'pass' : isHttps ? 'warn' : 'fail', 4,
    hsts ? `Strict-Transport-Security: ${hsts.slice(0, 90)}` : 'No Strict-Transport-Security header found.',
    'HSTS tells browsers to always use HTTPS for this site, blocking downgrade attacks.',
    'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains');
  addFinding(f, 'security', 'csp', 'Content Security Policy',
    csp && !/unsafe-inline|unsafe-eval/i.test(csp) ? 'pass' : csp ? 'warn' : 'fail', 6,
    csp ? `CSP present${/unsafe-inline|unsafe-eval/i.test(csp) ? ' but allows unsafe-inline/unsafe-eval' : ''}.` : 'No Content-Security-Policy header found.',
    'A CSP limits where scripts and styles can load from, which reduces the damage of cross-site scripting (XSS) attacks.',
    'Start with: Content-Security-Policy: default-src \'self\'; then allow only the CDNs you actually use.');
  const xcto = headerValue(headers, 'x-content-type-options');
  addFinding(f, 'security', 'nosniff', 'MIME sniffing protection', /nosniff/i.test(xcto) ? 'pass' : 'fail', 3,
    xcto ? `X-Content-Type-Options: ${xcto}` : 'No X-Content-Type-Options header found.',
    'Without nosniff, browsers may guess a file’s type and execute an uploaded file as script.',
    'Add: X-Content-Type-Options: nosniff');
  const xfo = headerValue(headers, 'x-frame-options');
  const frameAncestors = /frame-ancestors/i.test(csp);
  addFinding(f, 'security', 'clickjacking', 'Clickjacking protection', xfo || frameAncestors ? 'pass' : 'fail', 4,
    xfo ? `X-Frame-Options: ${xfo}` : frameAncestors ? 'CSP frame-ancestors is set.' : 'Site can be embedded in a frame on another website.',
    'Clickjacking protection stops attackers from hiding your site inside a fake page to trick clicks.',
    'Add: X-Frame-Options: SAMEORIGIN (or CSP frame-ancestors \'self\').');
  const referrer = headerValue(headers, 'referrer-policy');
  addFinding(f, 'security', 'referrer', 'Referrer policy', referrer ? 'pass' : 'warn', 2,
    referrer ? `Referrer-Policy: ${referrer}` : 'No Referrer-Policy header found.',
    'A referrer policy controls how much of your URL is shared with other sites when visitors click links.',
    'Add: Referrer-Policy: strict-origin-when-cross-origin');
  const permissions = headerValue(headers, 'permissions-policy');
  addFinding(f, 'security', 'permissions', 'Permissions policy', permissions ? 'pass' : 'warn', 2,
    permissions ? 'Permissions-Policy header is set.' : 'No Permissions-Policy header found.',
    'This header restricts browser features like camera, microphone and location for your site and embeds.',
    'Add: Permissions-Policy: camera=(), microphone=(), geolocation=()');
  const cookies = headers['set-cookie'] || [];
  if (cookies.length) {
    const weak = cookies.filter((c) => !/;\s*secure/i.test(c) || !/;\s*httponly/i.test(c) || !/;\s*samesite/i.test(c));
    addFinding(f, 'security', 'cookies', 'Cookie security flags', weak.length ? 'warn' : 'pass', 5,
      `${cookies.length} cookie(s) set; ${weak.length} missing Secure, HttpOnly or SameSite.`,
      'Secure keeps cookies on HTTPS, HttpOnly hides them from scripts, and SameSite reduces cross-site request forgery.',
      'Set cookies with: Secure; HttpOnly; SameSite=Lax (or Strict for sensitive sessions).');
  }
  const mixed = isHttps ? page.resourceUrls.filter((u) => u.startsWith('http://')) : [];
  if (isHttps) {
    addFinding(f, 'security', 'mixed-content', 'Mixed content', mixed.length ? 'fail' : 'pass', 5,
      mixed.length ? `${mixed.length} resource(s) load over insecure HTTP.` : 'All page resources load over HTTPS.',
      'Insecure resources on an HTTPS page can be tampered with and trigger browser warnings.',
      'Change every http:// resource URL to https://.');
  }
  const exposedNames = exposed.filter((e) => e.exposed).map((e) => e.path);
  addFinding(f, 'security', 'exposed-files', 'Exposed sensitive files', exposedNames.length ? 'fail' : 'pass', 10,
    exposedNames.length
      ? `Publicly reachable: ${exposedNames.join(', ')} (contents were not stored).`
      : 'Checked /.env, /.git/HEAD and /wp-config.php.bak — none publicly exposed.',
    'Exposed environment or source-control files can leak database passwords, API keys and your full source code.',
    'Block these paths at the server/host, remove the files from the web root, and rotate every secret they contained.');
  const serverHeader = [headerValue(headers, 'server'), headerValue(headers, 'x-powered-by')].filter(Boolean).join(' · ');
  if (serverHeader) {
    const versioned = /\d+\.\d+/.test(serverHeader);
    addFinding(f, 'security', 'server-disclosure', 'Server version disclosure', versioned ? 'warn' : 'pass', 2,
      `Server headers disclose: ${serverHeader.slice(0, 90)}`,
      'Advertising exact server versions helps attackers match your site to known vulnerabilities.',
      'Hide or genericise Server and X-Powered-By headers.');
  }

  /* Testing & QA */
  addFinding(f, 'qa', 'status', 'Page loads successfully', response.status >= 200 && response.status < 300 ? 'pass' : 'fail', 8,
    `HTTP ${response.status}${ctx.redirects.length ? ` after ${ctx.redirects.length} redirect(s)` : ''}.`,
    'The homepage must return a successful status for visitors and search engines.',
    'Fix the server error or redirect chain so the page returns HTTP 200.');
  if (linkResults.length) {
    const broken = linkResults.filter((l) => l.broken);
    const temporary = linkResults.filter((l) => l.temporary);
    const ratio = broken.length / linkResults.length;
    addFinding(f, 'qa', 'broken-links', 'Broken links',
      broken.length === 0 ? 'pass' : ratio <= 0.15 ? 'warn' : 'fail', 8,
      `Checked ${linkResults.length} link(s); ${broken.length} broken${broken.length ? `: ${broken.slice(0, 4).map((b) => b.url).join(', ')}` : ''}${temporary.length ? `; ${temporary.length} temporarily unavailable (host waking up, not counted as broken)` : ''}.`,
      'Broken links are the most visible sign a website was never properly tested.',
      'Fix or remove every link returning 404/500, then re-run this audit.');
  }
  addFinding(f, 'qa', 'viewport', 'Mobile viewport', page.hasViewport ? 'pass' : 'fail', 5,
    page.hasViewport ? `Viewport: ${page.meta.viewport.slice(0, 80)}` : 'No viewport meta tag found.',
    'Without a viewport tag, phones render the desktop layout tiny and unusable.',
    'Add: <meta name="viewport" content="width=device-width, initial-scale=1">');
  if (page.forms.length) {
    const insecureForms = page.forms.filter((form) => form.action && form.action.startsWith('http://'));
    const passwordGet = page.forms.filter((form) => form.hasPassword && form.method === 'get');
    const bad = insecureForms.length + passwordGet.length;
    addFinding(f, 'qa', 'form-safety', 'Form safety', bad ? 'fail' : 'pass', 7,
      `${page.forms.length} form(s) found; ${insecureForms.length} submit over HTTP, ${passwordGet.length} send a password via GET.`,
      'Forms submitting over HTTP or putting passwords in the URL expose user data in transit, logs and browser history.',
      'Submit every form over HTTPS with method="post" for anything sensitive.');
  }
  const duplicateIds = page.ids.filter((id, i) => page.ids.indexOf(id) !== i);
  addFinding(f, 'qa', 'duplicate-ids', 'Duplicate element IDs', duplicateIds.length ? 'warn' : 'pass', 3,
    duplicateIds.length ? `Duplicate id(s): ${[...new Set(duplicateIds)].slice(0, 5).join(', ')}` : 'No duplicate element IDs found.',
    'Duplicate IDs break labels, anchors and JavaScript that targets elements by ID.',
    'Give every element a unique id.');
  const emptyLinks = page.links.filter((l) => l.href && !l.text && !l.ariaLabel);
  addFinding(f, 'qa', 'empty-links', 'Links with visible purpose', emptyLinks.length ? 'warn' : 'pass', 3,
    emptyLinks.length ? `${emptyLinks.length} link(s) have no text or aria-label.` : 'Every link has text or an aria-label.',
    'Links without text confuse visitors, screen readers and search engines.',
    'Add descriptive link text or an aria-label to icon-only links.');

  /* Performance */
  const seconds = response.responseTimeMs / 1000;
  addFinding(f, 'performance', 'response-time', 'Server response time',
    seconds <= 1 ? 'pass' : seconds <= 2.5 ? 'warn' : 'fail', 6,
    `Homepage responded in ${seconds.toFixed(2)}s.`,
    'Slow first responses make the whole site feel broken, especially on mobile networks.',
    'Cache pages, use a CDN, and check slow database or API calls on the homepage.');
  const kb = Math.round(response.bytes / 1024);
  addFinding(f, 'performance', 'html-size', 'HTML page size', kb <= 150 ? 'pass' : kb <= 400 ? 'warn' : 'fail', 4,
    `HTML document is ${kb} KB${response.truncated ? ' (truncated at audit limit)' : ''}.`,
    'Oversized HTML delays first paint on every visit.',
    'Remove unused markup/inline data and move large scripts and styles to cached files.');
  const encoding = headerValue(headers, 'content-encoding');
  addFinding(f, 'performance', 'compression', 'Compression', encoding ? 'pass' : 'warn', 4,
    encoding ? `Content-Encoding: ${encoding}` : 'No gzip/brotli compression detected.',
    'Compression typically cuts transfer size by 60–80%.',
    'Enable gzip or brotli on your server/host.');
  const cache = headerValue(headers, 'cache-control');
  addFinding(f, 'performance', 'caching', 'Cache headers', cache ? 'pass' : 'warn', 3,
    cache ? `Cache-Control: ${cache.slice(0, 90)}` : 'No Cache-Control header on the homepage.',
    'Cache headers let browsers and CDNs reuse resources instead of downloading them again.',
    'Set Cache-Control for static assets (long-lived) and HTML (short or revalidate).');
  const blocking = page.scripts.filter((s) => s.src && s.inHead && !s.defer && !s.async);
  addFinding(f, 'performance', 'render-blocking', 'Render-blocking scripts', blocking.length ? 'warn' : 'pass', 4,
    blocking.length ? `${blocking.length} script(s) in <head> without defer/async.` : 'No render-blocking scripts in <head>.',
    'Blocking scripts pause page rendering until they download and run.',
    'Add defer to scripts that do not need to run before first paint.');
  addFinding(f, 'performance', 'resource-count', 'Resource count',
    page.resourceUrls.length <= 40 ? 'pass' : page.resourceUrls.length <= 80 ? 'warn' : 'fail', 3,
    `${page.resourceUrls.length} script/style/image resource(s) referenced.`,
    'Every extra resource is another request that can slow or break the page.',
    'Bundle, lazy-load below-the-fold images, and remove unused libraries.');

  /* Accessibility */
  addFinding(f, 'accessibility', 'lang', 'Page language', page.lang ? 'pass' : 'fail', 4,
    page.lang ? `<html lang="${page.lang}">` : 'No lang attribute on <html>.',
    'Screen readers need the page language to pronounce content correctly.',
    'Add lang="en" (or your content language) to the <html> tag.');
  addFinding(f, 'accessibility', 'h1', 'Main heading structure', page.h1Count === 1 ? 'pass' : 'warn', 4,
    `${page.h1Count} <h1> heading(s) found.`,
    'One clear H1 helps visitors, screen readers and search engines understand the page.',
    'Use exactly one H1 for the page’s main heading.');
  if (page.images.length) {
    const missingAlt = page.images.filter((i) => i.alt === null);
    addFinding(f, 'accessibility', 'img-alt', 'Image alt text', missingAlt.length ? 'warn' : 'pass', 5,
      `${page.images.length} image(s); ${missingAlt.length} missing alt attributes.`,
      'Alt text describes images to screen-reader users and when images fail to load.',
      'Add meaningful alt text, or alt="" for purely decorative images.');
  }
  const allInputs = page.forms.flatMap((form) => form.inputs)
    .filter((i) => !['hidden', 'submit', 'button', 'reset'].includes(i.type));
  if (allInputs.length) {
    const unlabelled = allInputs.filter((i) => !i.ariaLabel && !(i.id && page.labelFors.has(i.id)));
    addFinding(f, 'accessibility', 'form-labels', 'Form labels', unlabelled.length ? 'warn' : 'pass', 5,
      `${allInputs.length} field(s); ${unlabelled.length} without a label or aria-label (placeholder alone does not count).`,
      'Unlabelled fields are hard to use with screen readers and voice control.',
      'Connect every field to a <label for="..."> or add an aria-label.');
  }

  /* Trust & SEO */
  const titleLen = page.title.length;
  addFinding(f, 'trust', 'title', 'Page title', titleLen >= 10 && titleLen <= 70 ? 'pass' : titleLen ? 'warn' : 'fail', 5,
    page.title ? `"${page.title.slice(0, 80)}" (${titleLen} characters)` : 'No <title> found.',
    'The title is the headline in search results and browser tabs.',
    'Write a unique 10–70 character title describing the page.');
  const description = page.meta.description || '';
  addFinding(f, 'trust', 'meta-description', 'Meta description',
    description.length >= 50 && description.length <= 170 ? 'pass' : description ? 'warn' : 'fail', 5,
    description ? `${description.length} characters.` : 'No meta description found.',
    'The meta description is your free advertisement in search results.',
    'Add a 50–170 character meta description with a clear reason to click.');
  const og = ['og:title', 'og:description', 'og:image'].filter((k) => page.meta[k]);
  addFinding(f, 'trust', 'social-preview', 'Social share preview', og.length === 3 ? 'pass' : og.length ? 'warn' : 'fail', 4,
    og.length ? `Present: ${og.join(', ')}.` : 'No Open Graph tags found.',
    'Without Open Graph tags, shared links on WhatsApp/LinkedIn look blank and untrustworthy.',
    'Add og:title, og:description and a 1200×630 og:image.');
  addFinding(f, 'trust', 'favicon', 'Favicon', page.favicon ? 'pass' : 'warn', 2,
    page.favicon ? 'Favicon declared.' : 'No favicon declared.',
    'A favicon makes tabs, bookmarks and search results look finished and credible.',
    'Add a favicon link in <head>.');
  addFinding(f, 'trust', 'canonical', 'Canonical URL', page.canonical ? 'pass' : 'warn', 3,
    page.canonical ? `Canonical: ${page.canonical.slice(0, 90)}` : 'No canonical link found.',
    'A canonical URL prevents duplicate-content confusion in search engines.',
    'Add <link rel="canonical" href="https://your-site/page">.');
  const linkText = page.links.map((l) => `${l.text} ${l.href || ''}`.toLowerCase()).join(' | ');
  const hasPrivacy = /privacy/.test(linkText);
  const hasContact = /contact|mailto:|tel:/.test(linkText);
  const hasTerms = /terms|refund|return policy/.test(linkText);
  const trustPages = [hasPrivacy, hasContact, hasTerms].filter(Boolean).length;
  addFinding(f, 'trust', 'trust-pages', 'Contact & policy pages',
    trustPages === 3 ? 'pass' : trustPages >= 1 ? 'warn' : 'fail', 6,
    `Privacy: ${hasPrivacy ? 'yes' : 'no'} · Contact: ${hasContact ? 'yes' : 'no'} · Terms/refund: ${hasTerms ? 'yes' : 'no'}.`,
    'Visitors check for contact details and policies before trusting a business with money or data.',
    'Link a contact page/email, privacy policy and terms from the footer.');
  addFinding(f, 'trust', 'robots-sitemap', 'robots.txt & sitemap',
    robots && sitemap ? 'pass' : robots || sitemap ? 'warn' : 'fail', 3,
    `robots.txt: ${robots ? 'found' : 'missing'} · sitemap.xml: ${sitemap ? 'found' : 'missing'}.`,
    'These files help search engines crawl the site correctly and completely.',
    'Publish /robots.txt and /sitemap.xml, and reference the sitemap in robots.txt.');

  return f;
}

/* Rendered-page findings: what a real browser experienced, not just what
   the server delivered. Only added when Chromium actually ran, so a host
   without a browser never penalises the audited site. */
function buildBrowserFindings(browser) {
  const f = [];
  if (!browser || !browser.available) return f;

  const errors = [...browser.pageErrors, ...browser.consoleErrors];
  addFinding(f, 'qa', 'js-errors', 'JavaScript errors (rendered page)',
    errors.length === 0 ? 'pass' : errors.length <= 2 ? 'warn' : 'fail', 6,
    errors.length ? `${errors.length} error(s) in a real browser. First: ${errors[0]}` : 'No console or page errors while the page loaded and ran.',
    'JavaScript errors break buttons, menus, logins and checkout flows for real visitors, often silently.',
    'Open the browser console on the live page, fix the first error, then re-test the flow it belongs to.');

  addFinding(f, 'qa', 'rendered-content', 'Page renders visible content',
    browser.visibleTextLength >= 200 ? 'pass' : browser.visibleTextLength >= 40 ? 'warn' : 'fail', 6,
    `${browser.visibleTextLength} characters of visible text after JavaScript ran${browser.title ? `; rendered title "${browser.title.slice(0, 60)}"` : ''}.`,
    'A page that renders blank or near-blank usually means the JavaScript app crashed before painting anything.',
    'Check for JS errors and failed script/API requests; add a loading and error state so users never see a blank page.');

  const failed = browser.failedRequests;
  addFinding(f, 'qa', 'failed-requests', 'Failed network requests (rendered page)',
    failed.length === 0 ? 'pass' : failed.length <= 3 ? 'warn' : 'fail', 5,
    failed.length
      ? `${failed.length} request(s) failed. First: ${failed[0].status || failed[0].error || 'error'} ${failed[0].type} ${failed[0].url}`
      : 'Every script, style, image and API request succeeded in the browser.',
    'Failed requests mean broken images, missing styles, dead APIs or features that silently do nothing.',
    'Fix or remove each failing URL; check API base URLs and CORS settings for cross-origin calls.');

  if (browser.buttons.visible > 0) {
    const covered = browser.buttons.covered;
    addFinding(f, 'qa', 'buttons-usable', 'Buttons visible and clickable',
      covered.length === 0 ? 'pass' : covered.length === 1 ? 'warn' : 'fail', 4,
      `${browser.buttons.visible} visible button(s), ${browser.buttons.disabled} disabled`
        + (covered.length ? `; covered by another element: ${covered.join(', ')}` : '; none covered by overlays.'),
      'A button hidden under an overlay or banner cannot be clicked, even though it exists in the code.',
      'Fix z-index/overlay positioning so every button receives its own clicks, and test on mobile widths.');
  }

  addFinding(f, 'qa', 'mobile-overflow', 'Mobile layout (no sideways scroll)',
    browser.mobileOverflowPx === 0 ? 'pass' : browser.mobileOverflowPx <= 20 ? 'warn' : 'fail', 5,
    browser.mobileOverflowPx
      ? `At a 390px phone width the page is ${browser.mobileOverflowPx}px wider than the screen.`
      : 'At a 390px phone width the page fits without horizontal scrolling.',
    'Sideways scrolling on phones is the most visible sign of an untested responsive layout.',
    'Find the element wider than the viewport (fixed widths, tables, images) and make it fluid with max-width: 100%.');

  if (browser.interactiveTotal > 0) {
    const ratio = browser.smallTapTargets / browser.interactiveTotal;
    addFinding(f, 'accessibility', 'tap-targets', 'Tap target size',
      browser.smallTapTargets === 0 ? 'pass' : ratio <= 0.25 ? 'warn' : 'fail', 3,
      `${browser.smallTapTargets} of ${browser.interactiveTotal} visible links/buttons/fields are smaller than 24px.`,
      'Tiny tap targets are hard to hit on touch screens and fail WCAG target-size guidance.',
      'Give interactive elements at least 24px (ideally 44px) of height/width including padding.');
  }

  const loadMs = browser.loadMs ?? browser.domContentLoadedMs ?? browser.elapsedMs;
  addFinding(f, 'performance', 'rendered-load', 'Rendered load time (real browser)',
    loadMs < 3000 ? 'pass' : loadMs < 6000 ? 'warn' : 'fail', 4,
    `Page finished loading in about ${(loadMs / 1000).toFixed(1)}s in headless Chromium.`,
    'Visitors judge speed by when the page is usable, not by server response alone.',
    'Trim JavaScript bundles, lazy-load below-the-fold media, and cache static assets.');

  if (browser.loginForm) {
    const form = browser.loginForm;
    const insecure = form.action.startsWith('http://') || form.method === 'get';
    const goodAutocomplete = /current-password|new-password/.test(form.autocomplete);
    addFinding(f, 'security', 'login-form', 'Login form handling (rendered page)',
      insecure ? 'fail' : goodAutocomplete ? 'pass' : 'warn', 5,
      `Password field found; form method ${form.method || 'get'}${form.action ? ` to ${form.action.slice(0, 80)}` : ''}; autocomplete ${form.autocomplete || 'not set'}.`,
      'Login forms must submit over HTTPS with POST, and autocomplete hints let password managers work safely.',
      'Submit credentials only via HTTPS POST and set autocomplete="current-password" (or "new-password" on signup).');
  }

  if (Array.isArray(browser.axe)) {
    const serious = browser.axe.filter((v) => ['critical', 'serious'].includes(v.impact));
    const minor = browser.axe.filter((v) => !['critical', 'serious'].includes(v.impact));
    addFinding(f, 'accessibility', 'axe-wcag', 'WCAG accessibility (axe-core)',
      serious.length ? 'fail' : minor.length ? 'warn' : 'pass', 6,
      browser.axe.length
        ? `${browser.axe.length} rule violation(s): ${browser.axe.slice(0, 4).map((v) => `${v.help} (${v.impact}, ${v.nodes} element(s))`).join('; ')}`
        : 'axe-core found no WCAG 2.1 A/AA violations on the rendered page.',
      'Accessibility violations lock out keyboard and screen-reader users and can create legal risk.',
      'Fix critical/serious axe violations first: contrast, labels, ARIA roles and focus order.');
  }

  if (browser.vitals && browser.vitals.lcpMs !== null) {
    const { lcpMs, cls, fcpMs } = browser.vitals;
    addFinding(f, 'performance', 'web-vitals', 'Core Web Vitals (LCP / CLS)',
      lcpMs < 2500 && (cls === null || cls < 0.1) ? 'pass'
        : lcpMs < 4000 && (cls === null || cls < 0.25) ? 'warn' : 'fail', 5,
      `Largest Contentful Paint ${(lcpMs / 1000).toFixed(1)}s, Cumulative Layout Shift ${cls ?? 'n/a'}`
        + (fcpMs ? `, First Contentful Paint ${(fcpMs / 1000).toFixed(1)}s.` : '.'),
      'Google ranks and users judge pages by LCP (speed) and CLS (layout jumping while loading).',
      'Optimise the hero image/text block for LCP and reserve space for images/ads to stop layout shift.');
  }

  if (browser.tokenInStorage) {
    addFinding(f, 'security', 'token-storage', 'Auth token in localStorage',
      'warn', 4,
      'A token-like value is stored in localStorage, readable by any JavaScript on the page.',
      'If any script is compromised (XSS), tokens in localStorage can be stolen; httpOnly cookies cannot be read by scripts.',
      'Store session tokens in httpOnly, Secure, SameSite cookies instead of localStorage.');
  }

  if (browser.loginFlow && browser.loginFlow.attempted) {
    addFinding(f, 'qa', 'login-flow', 'Login flow end-to-end (test account)',
      browser.loginFlow.success ? 'pass' : 'fail', 8,
      browser.loginFlow.detail,
      'A broken login is the fastest way to lose every returning customer, and it often breaks silently after deploys.',
      'Reproduce the sign-in manually, check the auth API response and session cookie, then re-run this audit.');
  }

  return f;
}

/* Findings from the multi-page crawl, API probe and concurrency probe. */
function buildDeepFindings({ crawl, apiProbe, concurrency }) {
  const f = [];

  if (crawl && crawl.pages.length) {
    const broken = crawl.pages.filter((p) => p.status >= 400 || p.error);
    addFinding(f, 'qa', 'crawl-pages', `Multi-page crawl (${crawl.pages.length} pages)`,
      broken.length === 0 ? 'pass' : broken.length === 1 ? 'warn' : 'fail', 6,
      broken.length
        ? `Broken internal page(s): ${broken.slice(0, 4).map((p) => `${p.status || 'error'} ${p.url}`).join('; ')}`
        : `All ${crawl.pages.length} crawled internal pages loaded successfully.`,
      'Visitors land on inner pages from search and shared links; one broken page breaks trust for the whole site.',
      'Fix or redirect every broken internal URL, then re-crawl.');
    const noTitle = crawl.pages.filter((p) => !p.error && p.status < 400 && !p.title);
    const titles = crawl.pages.map((p) => p.title).filter(Boolean);
    const duplicateTitles = titles.length - new Set(titles).size;
    addFinding(f, 'trust', 'crawl-titles', 'Page titles across the site',
      noTitle.length === 0 && duplicateTitles === 0 ? 'pass' : 'warn', 3,
      `${noTitle.length} page(s) without a title; ${duplicateTitles} duplicate title(s) across ${crawl.pages.length} pages.`,
      'Missing or duplicate titles hurt search ranking and make shared links look unfinished.',
      'Give every page a unique, descriptive title.');
  }

  if (apiProbe && apiProbe.endpoints.length) {
    const open = apiProbe.endpoints.filter((e) => e.status === 200);
    const protectedCount = apiProbe.endpoints.filter((e) => [401, 403].includes(e.status)).length;
    const wideCors = apiProbe.endpoints.filter((e) => e.cors === '*');
    addFinding(f, 'security', 'api-surface', 'API endpoints seen by the browser',
      wideCors.length ? 'warn' : 'pass', 4,
      `${apiProbe.endpoints.length} API call(s) observed; ${protectedCount} correctly require auth (401/403), `
        + `${open.length} answer without login`
        + (wideCors.length ? `; ${wideCors.length} allow any origin (CORS *)` : '')
        + `. First: ${apiProbe.endpoints[0].method} ${apiProbe.endpoints[0].url} -> ${apiProbe.endpoints[0].status}`,
      'APIs that answer private data without auth, or accept calls from any website, are a common breach path.',
      'Require authentication on private endpoints and restrict CORS to your own domains.');
  }

  if (concurrency) {
    addFinding(f, 'performance', 'concurrency', 'Light concurrency probe (10 parallel visitors)',
      concurrency.errors === 0 && concurrency.p95Ms < 3000 ? 'pass'
        : concurrency.errors <= 2 && concurrency.p95Ms < 6000 ? 'warn' : 'fail', 4,
      `10 simultaneous requests: ${concurrency.errors} error(s), median ${concurrency.medianMs}ms, slowest-typical (p95) ${concurrency.p95Ms}ms.`,
      'Sites that fall over with a handful of simultaneous visitors will fail exactly when marketing works.',
      'Add caching/CDN for static pages and check database connection limits under parallel load.');
  }

  return f;
}

function scoreFindings(findings) {
  const categories = Object.keys(CATEGORY_WEIGHTS).map((key) => {
    const items = findings.filter((x) => x.category === key);
    const max = items.reduce((sum, x) => sum + x.weight, 0);
    const earned = items.reduce((sum, x) => sum + x.points, 0);
    const score = max ? Math.round((earned / max) * 100) : null;
    return {
      key, label: CATEGORY_LABELS[key], weight: CATEGORY_WEIGHTS[key],
      score, checks: items.length,
      passed: items.filter((x) => x.status === 'pass').length,
      warnings: items.filter((x) => x.status === 'warn').length,
      failed: items.filter((x) => x.status === 'fail').length,
    };
  });
  const testedWeight = categories.filter((c) => c.score !== null).reduce((s, c) => s + c.weight, 0);
  let score = testedWeight
    ? Math.round(categories.filter((c) => c.score !== null)
      .reduce((s, c) => s + (c.score / 100) * c.weight, 0) / testedWeight * 100)
    : 0;
  const caps = [];
  if (findings.some((x) => x.id === 'exposed-files' && x.status === 'fail')) {
    if (score > 49) caps.push('Score capped at 49: sensitive files are publicly exposed.');
    score = Math.min(score, 49);
  }
  if (findings.some((x) => x.id === 'form-safety' && x.status === 'fail')) {
    if (score > 59) caps.push('Score capped at 59: a form exposes user data.');
    score = Math.min(score, 59);
  }
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
  return { score, grade, categories, caps };
}

const SCORING_BASIS = {
  weights: CATEGORY_WEIGHTS,
  points: { pass: 'full points', warn: 'half points', fail: '0 points' },
  method: 'Each check has a weight inside its category. A category score is '
    + 'points earned divided by points available in that category. The Trust '
    + 'Score is the weighted average of the five category scores '
    + '(Security 35, Testing & QA 25, Performance 15, Accessibility 10, Trust & SEO 15). '
    + 'Checks that do not apply to a page (for example, cookie flags when no '
    + 'cookies are set) are excluded instead of counted as failures. '
    + 'Rendered-page checks run the site in headless Chromium (JavaScript '
    + 'errors, failed requests, blank renders, covered buttons, mobile '
    + 'overflow, tap targets, login-form handling); if the browser cannot '
    + 'run on the host, those checks are excluded and the report says so.',
  caps: [
    'Exposed sensitive files (.env, .git, config backups) cap the score at 49.',
    'A form that exposes user data (HTTP submit or password via GET) caps the score at 59.',
  ],
  grades: [
    { grade: 'A', min: 90 }, { grade: 'B', min: 80 }, { grade: 'C', min: 65 },
    { grade: 'D', min: 50 }, { grade: 'F', min: 0 },
  ],
};

function improvementAreas(categories) {
  return categories
    .filter((c) => c.score !== null)
    .map((c) => ({
      key: c.key,
      label: c.label,
      score: c.score,
      weight: c.weight,
      failed: c.failed,
      warnings: c.warnings,
      passed: c.passed,
      // How many Trust Score points this area is currently costing.
      recoverablePoints: Math.round(c.weight * (100 - c.score)) / 100,
      priority: c.score < 50 ? 'Urgent improvement required'
        : c.score < 70 ? 'Needs improvement'
        : c.score < 85 ? 'Good, small fixes left'
        : 'Strong',
    }))
    .sort((a, b) => b.recoverablePoints - a.recoverablePoints);
}

function securityPlan(findings) {
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return findings
    .filter((x) => x.category === 'security' && x.status !== 'pass')
    .sort((a, b) => (order[a.severity] - order[b.severity]) || b.weight - a.weight)
    .map((x) => ({
      id: x.id, title: x.title, status: x.status, severity: x.severity,
      evidence: x.evidence, why: x.explanation, fix: x.fix,
    }));
}

function builtInSummary(report) {
  const { score, grade, findings } = report;
  const failed = findings.filter((x) => x.status === 'fail');
  const warnings = findings.filter((x) => x.status === 'warn');
  const verdict = score >= 90 ? 'Excellent — this site looks properly tested and secured.'
    : score >= 80 ? 'Good foundation, with a few fixes needed before it is fully trustworthy.'
    : score >= 65 ? 'Usable, but visible testing and security gaps would worry a careful customer.'
    : score >= 50 ? 'Risky — important security or quality problems need fixing before launch.'
    : 'Not trustworthy yet — fix the critical issues before asking users for data or money.';
  const topFixes = [...failed, ...warnings]
    .sort((a, b) => b.weight - a.weight)
    .slice(0, 5)
    .map((x) => ({ id: x.id, title: x.title, category: x.categoryLabel, severity: x.severity, fix: x.fix }));
  const positives = findings.filter((x) => x.status === 'pass')
    .sort((a, b) => b.weight - a.weight).slice(0, 4).map((x) => x.title);
  const text = `${verdict} Trust Score ${score}/100 (Grade ${grade}) from ${findings.length} checks: `
    + `${findings.filter((x) => x.status === 'pass').length} passed, ${warnings.length} warnings, ${failed.length} failed.`
    + (topFixes.length ? ` Fix first: ${topFixes.slice(0, 3).map((x) => x.title).join(', ')}.` : ' No fixes required.');
  return { source: 'built-in', verdict, text, topFixes, positives };
}

async function geminiSummary(report, apiKey, model) {
  const compact = report.findings.map((x) => `${x.categoryLabel}: ${x.title} = ${x.status}`).join('\n');
  const prompt = `You are a website trust auditor. Based only on these check results for ${report.finalUrl}, `
    + `write a plain-English summary in at most 110 words for a non-technical business owner. `
    + `Trust Score: ${report.score}/100. Mention the biggest risk and the first fix. Do not invent checks.\n\n${compact}`;
  const res = await fetch(
    `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
      body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] }),
      signal: AbortSignal.timeout(10_000),
    }
  );
  if (!res.ok) throw new Error(`Gemini returned ${res.status}`);
  const data = await res.json();
  const text = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('').trim();
  if (!text) throw new Error('Gemini returned no text');
  return text;
}

/* ---------------- Audit orchestration ---------------- */

const EXPOSED_CHECKS = [
  { path: '/.env', signature: (body) => !/<(!doctype|html)/i.test(body) && /(^|\n)\s*[A-Z][A-Z0-9_]{2,}\s*=/.test(body) },
  { path: '/.git/HEAD', signature: (body) => /^ref:\s+refs\//.test(body.trim()) },
  { path: '/wp-config.php.bak', signature: (body) => /DB_PASSWORD|define\s*\(/.test(body) },
];

async function checkExposedFiles(finalUrl, options) {
  const origin = new URL(finalUrl).origin;
  return mapPool(EXPOSED_CHECKS, 3, async (check) => {
    try {
      const res = await fetchWithRedirects(new URL(check.path, origin), {
        ...options, method: 'GET', maxBytes: 4096, timeoutMs: 5000,
      });
      // Signature match required: SPA hosts return index.html with HTTP 200
      // for every path, and that must not be reported as an exposure.
      // The body is inspected in memory only and never returned or stored.
      return { path: check.path, exposed: res.status === 200 && check.signature(res.text) };
    } catch {
      return { path: check.path, exposed: false };
    }
  });
}

async function checkLinks(page, finalUrl, options) {
  const origin = new URL(finalUrl).origin;
  const seen = new Set();
  const candidates = [];
  for (const link of page.links) {
    if (!link.resolved || !/^https?:\/\//i.test(link.resolved)) continue;
    const clean = link.resolved.split('#')[0];
    if (!clean || clean === finalUrl.split('#')[0] || seen.has(clean)) continue;
    seen.add(clean);
    candidates.push(clean);
  }
  candidates.sort((a, b) => Number(!a.startsWith(origin)) - Number(!b.startsWith(origin)));
  const selected = candidates.slice(0, 12);
  return mapPool(selected, 4, async (url) => {
    try {
      let res = await fetchWithRedirects(new URL(url), {
        ...options, method: 'HEAD', maxBytes: 1024, timeoutMs: 5000,
      });
      if ([403, 405, 501].includes(res.status)) {
        res = await fetchWithRedirects(new URL(url), {
          ...options, method: 'GET', maxBytes: 1024, timeoutMs: 5000,
        });
      }
      // A sleeping free-tier host answers 502/503/504 with a loading page
      // while it wakes. That is a temporary host state, not a broken link:
      // confirm with a GET, give it a few chances to wake, and never count
      // a still-waking link as broken.
      if ([502, 503, 504].includes(res.status)) {
        for (let attempt = 0; attempt < 3 && [502, 503, 504].includes(res.status); attempt += 1) {
          res = await fetchWithRedirects(new URL(url), {
            ...options, method: 'GET', maxBytes: 4096, timeoutMs: 8000,
          });
          if (![502, 503, 504].includes(res.status)) break;
          if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, options.linkWakeDelayMs ?? 6000));
        }
        if ([502, 503, 504].includes(res.status)) {
          return { url, status: res.status, broken: false, temporary: true, note: 'temporarily unavailable (host waking up)' };
        }
      }
      const broken = res.status === 404 || res.status === 410 || res.status >= 500;
      return { url, status: res.status, broken };
    } catch (err) {
      if (err.code === 'SSRF_BLOCKED') return { url, status: 0, broken: false, note: 'private address skipped' };
      if (err.code === 'AUDIT_TIMEOUT') return { url, status: 0, broken: false, note: 'timed out' };
      return { url, status: 0, broken: true, note: 'unreachable' };
    }
  });
}

async function checkTextFile(finalUrl, path, signature, options) {
  try {
    const res = await fetchWithRedirects(new URL(path, new URL(finalUrl).origin), {
      ...options, method: 'GET', maxBytes: 8192, timeoutMs: 5000,
    });
    return res.status === 200 && signature(res.text);
  } catch {
    return false;
  }
}

function unreachableReport(requestedUrl, reason, tlsInvalid = false) {
  const findings = [];
  if (tlsInvalid) {
    addFinding(findings, 'security', 'tls-invalid', 'Valid TLS certificate', 'fail', 10,
      'The browser-grade TLS check failed: the certificate is invalid, expired, or for another domain.',
      'Visitors see a full-page security warning and most will leave immediately.',
      'Install a valid certificate for this exact domain and enable auto-renewal.');
  }
  addFinding(findings, 'qa', 'availability', 'Website reachable', 'fail', 10,
    reason,
    'A website that cannot be reached cannot earn trust, sales or search ranking.',
    'Check DNS, hosting and server errors, then run the audit again.');
  const scored = scoreFindings(findings);
  const report = {
    requestedUrl, finalUrl: requestedUrl, scannedAt: new Date().toISOString(),
    reachable: false, status: 0, responseTimeMs: null, redirects: [],
    title: '', ...scored, findings,
    scoringBasis: SCORING_BASIS,
    improvementAreas: improvementAreas(scored.categories),
    securityPlan: securityPlan(findings),
    disclaimer: 'Only scan websites you own or have permission to test. This is a public-surface audit, not a penetration test.',
  };
  report.summary = builtInSummary(report);
  return report;
}

const TLS_ERROR_CODES = new Set([
  'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_UNTRUSTED', 'INVALID_CA',
]);

function isWakingPage(response) {
  if (![502, 503, 504].includes(response.status)) return false;
  const text = (response.text || '').slice(0, 4000);
  return /application loading|service.*waking|spinning up|please wait.*loading/i.test(text);
}

async function crawlSite(page, finalUrl, options) {
  const origin = new URL(finalUrl).origin;
  const seen = new Set([finalUrl.split('#')[0]]);
  const queue = [];
  for (const link of page.links) {
    if (!link.resolved || !link.resolved.startsWith(origin)) continue;
    const clean = link.resolved.split('#')[0];
    if (seen.has(clean) || /\.(png|jpe?g|svg|gif|webp|css|js|ico|pdf|zip|xml|txt)(\?|$)/i.test(clean)) continue;
    seen.add(clean);
    queue.push(clean);
    if (queue.length >= 8) break;
  }
  const pages = await mapPool(queue, 4, async (url) => {
    try {
      const res = await fetchWithRedirects(new URL(url), {
        ...options, method: 'GET', maxBytes: 300_000, timeoutMs: 7000,
      });
      const parsed = parsePage(res.text, res.finalUrl);
      return { url, status: res.status, title: parsed.title || '', responseTimeMs: res.responseTimeMs };
    } catch (err) {
      return { url, status: 0, title: '', error: err.code || 'network error' };
    }
  });
  return { pages, urls: queue };
}

async function concurrencyProbe(finalUrl, options) {
  const times = [];
  let errors = 0;
  await Promise.all(Array.from({ length: 10 }, async () => {
    const started = Date.now();
    try {
      const res = await fetchWithRedirects(new URL(finalUrl), {
        ...options, method: 'GET', maxBytes: 65_536, timeoutMs: 10_000,
      });
      if (res.status >= 500) errors += 1;
      times.push(Date.now() - started);
    } catch {
      errors += 1;
      times.push(Date.now() - started);
    }
  }));
  times.sort((a, b) => a - b);
  return {
    errors,
    medianMs: times[Math.floor(times.length / 2)],
    p95Ms: times[Math.min(times.length - 1, Math.floor(times.length * 0.95))],
  };
}

async function auditSite(input, options = {}) {
  const url = normalizeUrl(input);
  const requestOptions = {
    allowPrivateTargets: Boolean(options.allowPrivateTargets),
    timeoutMs: options.timeoutMs || 9000,
    maxBytes: 2_000_000,
    linkWakeDelayMs: options.linkWakeDelayMs,
  };
  let response;
  try {
    response = await fetchWithRedirects(url, requestOptions);
    // Free-tier hosts (Render and similar) answer with a 503 "application
    // loading" page while a sleeping service wakes up. Scoring that page
    // would punish the site for the host's loading screen, so wait and
    // retry until the real page answers or the wake budget runs out.
    const wakeRetries = options.wakeRetries ?? 5;
    const wakeDelayMs = options.wakeDelayMs ?? 8000;
    for (let attempt = 0; attempt < wakeRetries && isWakingPage(response); attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, wakeDelayMs));
      response = await fetchWithRedirects(url, requestOptions);
    }
    if (isWakingPage(response)) {
      return unreachableReport(
        url.toString(),
        'The site is still waking up on its host (HTTP 503 loading page). Run the audit again in a minute for a fair score.'
      );
    }
  } catch (err) {
    if (err instanceof AuditError) throw err;
    if (TLS_ERROR_CODES.has(err.code) || /certificate/i.test(err.message || '')) {
      return unreachableReport(url.toString(), 'TLS certificate validation failed.', true);
    }
    return unreachableReport(url.toString(), `Could not reach the site (${err.code || 'network error'}).`);
  }

  const finalUrl = response.finalUrl;
  const page = parsePage(response.text, finalUrl);
  const crawl = await crawlSite(page, finalUrl, requestOptions)
    .catch(() => ({ pages: [], urls: [] }));
  const [linkResults, exposed, robots, sitemap, browser] = await Promise.all([
    checkLinks(page, finalUrl, requestOptions),
    checkExposedFiles(finalUrl, requestOptions),
    checkTextFile(finalUrl, '/robots.txt', (t) => /user-agent|sitemap/i.test(t), requestOptions),
    checkTextFile(finalUrl, '/sitemap.xml', (t) => /<urlset|<sitemapindex/i.test(t), requestOptions),
    runBrowserChecks(finalUrl, {
      allowPrivateTargets: requestOptions.allowPrivateTargets,
      browser: options.browser,
      isPrivateIp,
      crawlUrls: crawl.urls,
      testCredentials: options.testCredentials,
    }),
  ]);
  // Run alone, after the browser and link checks, so the probe measures
  // the site under parallel visitors — not our own audit traffic.
  const concurrency = await concurrencyProbe(finalUrl, requestOptions).catch(() => null);
  const apiProbe = browser.available
    ? { endpoints: (browser.apiRequests || []).filter(
        (e, i, all) => all.findIndex((x) => x.url === e.url && x.method === e.method) === i).slice(0, 10) }
    : { endpoints: [] };

  const findings = [
    ...buildFindings({
      page, response, finalUrl, linkResults, exposed, robots, sitemap,
      redirects: response.redirects,
    }),
    ...buildBrowserFindings(browser),
    ...buildDeepFindings({ crawl, apiProbe, concurrency }),
  ];
  const scored = scoreFindings(findings);
  const report = {
    requestedUrl: url.toString(),
    finalUrl,
    scannedAt: new Date().toISOString(),
    reachable: true,
    status: response.status,
    responseTimeMs: response.responseTimeMs,
    redirects: response.redirects,
    title: page.title,
    ...scored,
    findings,
    scoringBasis: SCORING_BASIS,
    improvementAreas: improvementAreas(scored.categories),
    securityPlan: securityPlan(findings),
    linkResults,
    browserChecks: browser.available
      ? { available: true, elapsedMs: browser.elapsedMs, consoleErrors: browser.consoleErrors,
          pageErrors: browser.pageErrors, failedRequests: browser.failedRequests,
          mobileOverflowPx: browser.mobileOverflowPx, buttons: browser.buttons,
          visibleTextLength: browser.visibleTextLength, loginForm: browser.loginForm }
      : { available: false, reason: browser.reason },
    screenshot: browser.available ? browser.screenshot : null,
    crawl: crawl.pages,
    apiEndpoints: apiProbe.endpoints,
    concurrency,
    axeViolations: browser.available ? browser.axe : null,
    vitals: browser.available ? browser.vitals : null,
    loginFlow: browser.available ? browser.loginFlow : null,
    disclaimer: 'Only scan websites you own or have permission to test. This is a public-surface audit, not a penetration test.',
  };
  report.summary = builtInSummary(report);

  const apiKey = options.geminiApiKey ?? process.env.GEMINI_API_KEY;
  if (apiKey && options.ai !== false) {
    try {
      const model = options.geminiModel || process.env.GEMINI_MODEL || 'gemini-2.5-flash';
      const text = await geminiSummary(report, apiKey, model);
      report.summary = { ...report.summary, source: 'gemini', text };
    } catch {
      // The built-in summary is already complete; AI is an enhancement,
      // never a single point of failure.
      report.summary = { ...report.summary, source: 'built-in' };
    }
  }
  return report;
}

module.exports = {
  auditSite,
  buildBrowserFindings,
  buildDeepFindings,
  isWakingPage,
  decodeBody,
  normalizeUrl,
  isPrivateIp,
  parsePage,
  buildFindings,
  scoreFindings,
  builtInSummary,
  AuditError,
  CATEGORY_WEIGHTS,
  SCORING_BASIS,
  improvementAreas,
  securityPlan,
};
