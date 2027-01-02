# Digital Trust Auditor

**Everyone builds websites. Nobody tests them properly.**

Digital Trust Auditor checks a public website for the security, testing,
performance, accessibility and trust problems that customers notice — then
explains the fixes in plain English.

Built by **Yaksh Barot** (Ahmedabad) — B.Sc. AI & ML, St. Xavier's College.

## What it does

Paste a URL and get a **Trust Score out of 100** with five category scores:

| Category | Weight | Checks |
| --- | ---: | --- |
| Security | 35 | HTTPS, TLS certificate expiry, HSTS, CSP, clickjacking, MIME sniffing, referrer/permissions policies, cookie flags, mixed content, exposed `/.env`, `/.git/HEAD`, `/wp-config.php.bak`, server version disclosure, login-form handling, auth tokens in localStorage, API endpoints observed by the browser (auth/CORS) |
| Testing & QA | 25 | HTTP status, broken links (up to 12), mobile viewport, unsafe forms, duplicate IDs, empty links, **plus rendered-page checks in headless Chromium: JavaScript errors, blank renders, failed network requests, covered buttons, mobile horizontal overflow, multi-page crawl (up to 8 inner pages), optional end-to-end login test with a test account** |
| Performance | 15 | Response time, HTML size, compression, cache headers, render-blocking scripts, resource count, rendered load time, Core Web Vitals (LCP/CLS), light 10-visitor concurrency probe |
| Accessibility | 10 | Page language, H1 structure, image alt text, form labels, tap target size, axe-core WCAG 2.1 A/AA rules on the rendered page |
| Trust & SEO | 15 | Title, meta description, Open Graph preview, favicon, canonical URL, contact/privacy/terms pages, robots.txt, sitemap.xml |

Every failed or warning check includes **evidence, why it matters, and the
exact fix**. Reports can be printed/saved as PDF, copied as a summary, or
downloaded as JSON.

Score caps keep the verdict honest: a site exposing sensitive files cannot
score above **49**, and a site whose form exposes user data cannot score
above **59**, no matter how good everything else looks.

### Scoring basis & improvement plan

Every report explains itself:

- **Basis:** each check has a weight inside its category; passed = full
  points, warning = half, failed = 0. A category score is points earned ÷
  points available. The Trust Score is the weighted average of the five
  categories, so security fixes move the score most. Checks that do not
  apply to a page are excluded, not failed.
- **Where improvement is required most:** areas ranked by how many Trust
  Score points they are costing, with urgent/needs-improvement labels and
  the points recoverable by fixing each area.
- **Security improvement plan:** every security weakness in fix order
  (critical → low), each with evidence, why it matters, and the exact fix.

## The AI part

Real checks run first — the AI never invents findings. Then:

- **With `GEMINI_API_KEY` set:** Gemini writes the owner-friendly summary
  from the check results.
- **Without it:** a built-in summary generator produces the same structure
  for free. The auditor never depends on a paid API to work.

## Run it

Zero dependencies. Node.js 20+ only.

```bash
npm start
# open http://localhost:3000
```

On Windows, double-click `START.bat`.

Optional AI summary:

```bash
GEMINI_API_KEY=your_key npm start
```

## Test it

```bash
npm test
```

Tests cover URL validation, private-IP detection, HTML parsing, a full audit
against a local fixture site (including an exposed `.env` whose secret value
must never appear in the report), SSRF blocking, and the HTTP server.

## API

```http
POST /api/audit
Content-Type: application/json

{ "url": "example.com" }
```

Returns the full report JSON: score, grade, category scores, findings with
evidence and fixes, prioritised fix list, and summary.

`GET /health` returns service status.

## Security design

An auditor must not become an attack tool:

- Only `http`/`https` URLs; embedded credentials are rejected.
- **SSRF protection:** hostnames resolving to private, loopback, link-local
  or cloud-metadata addresses are refused, and the validated IP is pinned
  into the socket so DNS rebinding cannot swap it mid-request. Redirects
  are re-validated at every hop.
- Exposed-file checks require a content signature (SPA hosts that return
  `index.html` for every path are not false-flagged), inspect at most 4 KB
  in memory, and never return or store file contents.
- Rate limit: 10 audits per IP per 10 minutes, max 3 concurrent audits.
- The app itself ships with CSP, HSTS, `nosniff`, frame denial, referrer
  and permissions policies.
- Report rendering uses `textContent` throughout, so a malicious audited
  page cannot inject script into the report.

> Only scan websites you own or have permission to test. This is a
> public-surface audit, not a penetration test.

## Honest limitations (MVP)

- Audits one page (the URL given) plus up to 12 of its links.
- Sleeping free-tier sites are detected (host "application loading" pages)
  and retried for up to ~40 seconds, so they are scored on their real page,
  not the host's loading screen. If the site never wakes, the report says
  so instead of inventing a score.
- Rendered-page checks load the URL in headless Chromium (Playwright) and
  run its JavaScript, with a screenshot in the report. By default the
  browser never clicks or submits anything. If the site owner supplies a
  **test account**, the auditor signs in with it, verifies the login flow
  end to end, and signs back out; credentials are held only in memory for
  that audit and never stored or logged. Payments are inspected, not
  exercised. Visual regression and score delta vs the previous audit are
  computed in the visitor's own browser (localStorage baseline).
  If Chromium cannot run on the host, those checks are excluded from the
  score and the report says so (`BROWSER_CHECKS=0` disables them).
- Static HTML parsing is dependency-free and best-effort, not a full DOM.

## Roadmap

1. **v2 — Deeper QA:** ✅ Playwright rendering, screenshot, console errors,
   failed requests, mobile overflow, multi-page crawl, axe-core WCAG,
   Core Web Vitals, API surface, concurrency probe, E2E login test,
   visual regression. Next: Lighthouse, deeper crawl.
2. **v3 — Repo audit:** connect GitHub, scan for committed secrets and
   vulnerable dependencies.
3. **v4 — Monitoring:** scheduled re-audits, score-drop alerts on
   WhatsApp/email, client-ready PDF reports for freelancers and agencies.

## Deploy

A `render.yaml` blueprint is included for Render's free tier. Set
`GEMINI_API_KEY` in the Render dashboard if you want AI-written summaries.
Never set `ALLOW_PRIVATE_TARGETS` in production.
