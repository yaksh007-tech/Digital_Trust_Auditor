'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { auditSite, AuditError } = require('./lib/audit');

const PUBLIC_DIR = path.join(__dirname, 'public');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; " +
    "style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; " +
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > 16_384) {
        reject(new AuditError('Request body is too large.', 'BODY_TOO_LARGE', 413));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        reject(new AuditError('Request body must be valid JSON.', 'INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

/* Simple in-memory rate limit: enough for a free-tier MVP, and the
   auditor must never become a tool for hammering someone else's site. */
const RATE_LIMIT = 10;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const MAX_CONCURRENT_AUDITS = 3;
const hits = new Map();
let activeAudits = 0;

function rateLimited(ip) {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (recent.length >= RATE_LIMIT) {
    hits.set(ip, recent);
    return true;
  }
  recent.push(now);
  hits.set(ip, recent);
  if (hits.size > 5000) hits.clear();
  return false;
}

function createServer(options = {}) {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');

      if (url.pathname === '/health') {
        return sendJson(res, 200, { ok: true, service: 'digital-trust-auditor' });
      }

      if (url.pathname === '/api/audit') {
        if (req.method !== 'POST') return sendJson(res, 405, { error: 'Use POST.' });
        const ip = req.socket.remoteAddress || 'unknown';
        if (rateLimited(ip)) {
          return sendJson(res, 429, { error: 'Too many audits. Please wait a few minutes and try again.' });
        }
        if (activeAudits >= MAX_CONCURRENT_AUDITS) {
          return sendJson(res, 503, { error: 'The auditor is busy with other scans. Try again in a moment.' });
        }
        const body = await readJsonBody(req);
        activeAudits += 1;
        try {
          // Optional test-account credentials for the E2E login check.
          // Held only in memory for this audit; never stored or logged.
          const testCredentials = body.testUsername
            ? {
              username: String(body.testUsername).slice(0, 200),
              password: String(body.testPassword || '').slice(0, 200),
            }
            : undefined;
          const report = await auditSite(body.url, {
            allowPrivateTargets:
              options.allowPrivateTargets ?? process.env.ALLOW_PRIVATE_TARGETS === '1',
            testCredentials,
          });
          return sendJson(res, 200, report);
        } finally {
          activeAudits -= 1;
        }
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') {
        return sendJson(res, 405, { error: 'Method not allowed.' });
      }
      const relative = url.pathname === '/' ? 'index.html' : url.pathname.replace(/^\/+/, '');
      const filePath = path.join(PUBLIC_DIR, relative);
      if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        return sendJson(res, 404, { error: 'Not found.' });
      }
      const data = fs.readFileSync(filePath);
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream',
        'Cache-Control': relative === 'index.html' ? 'no-cache' : 'public, max-age=300',
        'Content-Length': data.length,
      });
      return res.end(req.method === 'HEAD' ? undefined : data);
    } catch (err) {
      if (err instanceof AuditError) return sendJson(res, err.status, { error: err.message, code: err.code });
      console.error(err);
      return sendJson(res, 500, { error: 'Something went wrong while auditing. Please try again.' });
    }
  });
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  createServer().listen(port, () => {
    console.log(`Digital Trust Auditor running on http://localhost:${port}`);
  });
}

module.exports = { createServer };
