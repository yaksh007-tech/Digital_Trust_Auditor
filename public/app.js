'use strict';

const $ = (selector) => document.querySelector(selector);
let currentReport = null;
let progressTimer = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function setProgress(step) {
  const steps = [
    'Connecting to the website…',
    'Checking HTTPS, certificate and security headers…',
    'Testing links, forms and mobile readiness…',
    'Loading the page in a real browser (JavaScript, errors, screenshot)…',
    'Crawling inner pages, checking APIs and accessibility (axe-core)…',
    'Scoring trust signals and writing your fix plan… (sleeping free-tier sites can take a minute to wake)',
  ];
  $('#progress').hidden = false;
  $('#progress-text').textContent = steps[Math.min(step, steps.length - 1)];
  $('#progress-fill').style.width = `${Math.min(12 + step * 20, 92)}%`;
}

function stopProgress() {
  clearInterval(progressTimer);
  $('#progress-fill').style.width = '100%';
  setTimeout(() => { $('#progress').hidden = true; }, 350);
}

function showError(message) {
  const box = $('#form-error');
  box.textContent = message;
  box.hidden = !message;
}

async function runAudit(url) {
  showError('');
  const button = $('#audit-button');
  button.disabled = true;
  button.textContent = 'Auditing…';
  let step = 0;
  setProgress(step);
  progressTimer = setInterval(() => { step += 1; setProgress(step); }, 1600);
  try {
    const res = await fetch('/api/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url,
        testUsername: $('#test-username').value.trim() || undefined,
        testPassword: $('#test-password').value || undefined,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'The audit could not be completed.');
    renderReport(data, false);
    saveHistory(data);
  } catch (err) {
    showError(err.message || 'The audit could not be completed. Check the URL and try again.');
  } finally {
    stopProgress();
    button.disabled = false;
    button.textContent = 'Run audit →';
  }
}

function renderReport(report, isSample) {
  currentReport = report;
  const section = $('#report');
  section.hidden = false;
  $('#sample-banner').hidden = !isSample;
  $('#audited-url').textContent = report.finalUrl
    + (report.title ? ` — ${report.title}` : '')
    + (report.scannedAt ? ` · ${new Date(report.scannedAt).toLocaleString()}` : '');
  $('#verdict').textContent = report.summary.verdict;
  $('#ai-summary').textContent = report.summary.text;
  $('#summary-source').textContent = report.summary.source === 'gemini'
    ? 'Summary written by Gemini from the real check results below.'
    : 'Summary generated from the real check results below. Add a Gemini API key for AI-written summaries.';
  $('#grade-letter').textContent = report.grade;
  $('#score-caps').textContent = (report.caps || []).join(' ');
  $('#disclaimer').textContent = report.disclaimer || '';

  const shot = $('#rendered-shot');
  const browserNote = $('#browser-note');
  if (report.screenshot) {
    $('#rendered-img').src = report.screenshot;
    $('#rendered-caption').textContent =
      'As rendered in headless Chromium — JavaScript ran, exactly what a visitor sees. '
      + 'Rendered-page checks below cover JS errors, failed requests, covered buttons, mobile overflow and login-form handling.';
    shot.hidden = false;
    browserNote.hidden = true;
    compareWithPreviousAudit(report);
  } else {
    shot.hidden = true;
    browserNote.hidden = !(report.browserChecks && !report.browserChecks.available);
    if (!browserNote.hidden) browserNote.textContent = report.browserChecks.reason;
  }

  const scoreNode = $('#score-number');
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduced) {
    scoreNode.textContent = report.score;
  } else {
    const started = performance.now();
    const tick = (now) => {
      const progress = Math.min((now - started) / 900, 1);
      scoreNode.textContent = Math.round(report.score * progress);
      if (progress < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(() => { $('#score-fill').style.width = `${report.score}%`; });

  const categories = $('#categories');
  categories.replaceChildren();
  for (const cat of report.categories) {
    const card = el('article', 'category');
    card.append(el('h3', '', cat.label));
    card.append(el('p', 'cat-score', cat.score === null ? '—' : String(cat.score)));
    const track = el('div', 'cat-track');
    const fill = el('span');
    fill.style.width = `${cat.score || 0}%`;
    track.append(fill);
    card.append(track);
    card.append(el('p', '', cat.score === null
      ? 'Not tested'
      : `${cat.passed} passed · ${cat.warnings} warnings · ${cat.failed} failed`));
    categories.append(card);
  }

  const areas = report.improvementAreas || report.categories
    .filter((c) => c.score !== null)
    .map((c) => ({
      label: c.label, score: c.score, weight: c.weight,
      failed: c.failed, warnings: c.warnings, passed: c.passed,
      recoverablePoints: Math.round(c.weight * (100 - c.score)) / 100,
      priority: c.score < 50 ? 'Urgent improvement required'
        : c.score < 70 ? 'Needs improvement'
        : c.score < 85 ? 'Good, small fixes left' : 'Strong',
    }))
    .sort((a, b) => b.recoverablePoints - a.recoverablePoints);
  const areasList = $('#improvement-areas');
  areasList.replaceChildren();
  for (const area of areas) {
    const item = el('li');
    const name = el('span', 'area-name', area.label);
    const priority = el('span',
      `priority${area.priority.startsWith('Urgent') ? ' urgent' : ''}`, area.priority);
    name.append(priority);
    item.append(name);
    item.append(el('span', 'area-score', `${area.score}/100`));
    item.append(el('p', 'area-meta',
      `${area.failed} failed · ${area.warnings} warnings · ${area.passed} passed. `
      + (area.recoverablePoints > 0
        ? `Fixing this area can add up to ~${area.recoverablePoints} points to the Trust Score.`
        : 'This area is not costing any points.')));
    areasList.append(item);
  }

  const plan = report.securityPlan || report.findings
    .filter((x) => x.category === 'security' && x.status !== 'pass')
    .map((x) => ({
      title: x.title, severity: x.severity, evidence: x.evidence,
      why: x.explanation, fix: x.fix,
    }));
  const planList = $('#security-plan');
  planList.replaceChildren();
  $('#security-empty').hidden = plan.length > 0;
  for (const step of plan) {
    const item = el('li');
    item.append(el('span', `sev ${step.severity}`, step.severity));
    item.append(document.createTextNode(step.title));
    if (step.evidence) item.append(el('p', '', step.evidence));
    item.append(el('p', '', step.why));
    item.append(el('p', 'fix', `Fix: ${step.fix}`));
    planList.append(item);
  }

  const passed = report.findings.filter((x) => x.status === 'pass').length;
  const warned = report.findings.filter((x) => x.status === 'warn').length;
  const failed = report.findings.filter((x) => x.status === 'fail').length;
  $('#scoring-dynamic').textContent =
    `This report ran ${report.findings.length} checks: ${passed} passed (full points), `
    + `${warned} warnings (half points), ${failed} failed (0 points).`
    + (areas.length && areas[0].recoverablePoints > 0
      ? ` The biggest improvement area is ${areas[0].label} (${areas[0].score}/100), `
        + `costing ~${areas[0].recoverablePoints} Trust Score points.`
      : '');

  const fixList = $('#fix-list');
  fixList.replaceChildren();
  $('#fix-empty').hidden = report.summary.topFixes.length > 0;
  for (const fix of report.summary.topFixes) {
    const item = el('li');
    const sev = el('span', `sev ${fix.severity}`, fix.severity);
    item.append(sev, document.createTextNode(`${fix.title} (${fix.category})`));
    item.append(el('p', '', fix.fix));
    fixList.append(item);
  }

  renderFindings('all');
  document.querySelectorAll('.filters button').forEach((b) =>
    b.classList.toggle('active', b.dataset.filter === 'all'));
  section.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'start' });
}

function renderFindings(filter) {
  const wrap = $('#findings');
  wrap.replaceChildren();
  const icons = { pass: '✓', warn: '!', fail: '×' };
  const labels = { pass: 'Passed', warn: 'Warning', fail: 'Failed' };
  const order = { fail: 0, warn: 1, pass: 2 };
  const items = currentReport.findings
    .filter((f) => filter === 'all' || f.status === filter)
    .slice()
    .sort((a, b) => order[a.status] - order[b.status] || b.weight - a.weight);
  if (!items.length) {
    wrap.append(el('p', '', 'No checks in this group.'));
    return;
  }
  for (const finding of items) {
    const details = el('details', 'finding');
    if (finding.status === 'fail') details.open = true;
    const summary = el('summary');
    summary.append(el('span', `badge ${finding.status}`, icons[finding.status]));
    summary.append(el('span', 'finding-title', finding.title));
    summary.append(el('span', 'finding-cat', finding.categoryLabel));
    summary.append(el('span', 'finding-status', labels[finding.status]));
    details.append(summary);
    const body = el('div', 'finding-body');
    if (finding.evidence) body.append(el('p', 'evidence', finding.evidence));
    body.append(el('p', '', finding.explanation));
    if (finding.status !== 'pass') body.append(el('p', 'fix', `Fix: ${finding.fix}`));
    details.append(body);
    wrap.append(details);
  }
}

function saveHistory(report) {
  try {
    const key = 'trust-auditor-history';
    const history = JSON.parse(localStorage.getItem(key) || '[]')
      .filter((h) => h.url !== report.finalUrl);
    history.unshift({ url: report.finalUrl, score: report.score, at: report.scannedAt });
    localStorage.setItem(key, JSON.stringify(history.slice(0, 5)));
    renderHistory();
  } catch { /* history is a convenience, never a blocker */ }
}

function renderHistory() {
  try {
    const history = JSON.parse(localStorage.getItem('trust-auditor-history') || '[]');
    if (!history.length) return;
    $('#history').hidden = false;
    const list = $('#history-list');
    list.replaceChildren();
    for (const item of history) {
      const li = el('li');
      const button = el('button', '', `${item.score}/100 · ${item.url.replace(/^https?:\/\//, '')}`);
      button.type = 'button';
      button.addEventListener('click', () => {
        $('#url-input').value = item.url;
        runAudit(item.url);
      });
      li.append(button);
      list.append(li);
    }
  } catch { /* ignore */ }
}

function sampleReport() {
  const finding = (category, categoryLabel, title, status, severity, weight, evidence, explanation, fix) => ({
    id: title.toLowerCase().replace(/[^a-z]+/g, '-'), category, categoryLabel, title, status,
    severity, weight, points: status === 'pass' ? weight : status === 'warn' ? weight / 2 : 0,
    evidence, explanation, fix,
  });
  const findings = [
    finding('security', 'Security', 'HTTPS encryption', 'pass', 'info', 10, 'Final page is served over HTTPS.', 'HTTPS encrypts data between visitor and website.', ''),
    finding('security', 'Security', 'Content Security Policy', 'fail', 'high', 6, 'No Content-Security-Policy header found.', 'A CSP reduces the damage of cross-site scripting attacks.', "Start with: Content-Security-Policy: default-src 'self';"),
    finding('security', 'Security', 'Exposed sensitive files', 'pass', 'info', 10, 'Checked /.env, /.git/HEAD and /wp-config.php.bak — none publicly exposed.', 'Exposed files can leak passwords and API keys.', ''),
    finding('qa', 'Testing & QA', 'Broken links', 'warn', 'high', 8, 'Checked 12 link(s); 2 broken.', 'Broken links are the most visible sign a site was never tested.', 'Fix or remove every link returning 404/500.'),
    finding('qa', 'Testing & QA', 'Mobile viewport', 'pass', 'info', 5, 'Viewport: width=device-width, initial-scale=1', 'Phones need a viewport tag to render correctly.', ''),
    finding('performance', 'Performance', 'Server response time', 'warn', 'high', 6, 'Homepage responded in 1.84s.', 'Slow first responses make a site feel broken.', 'Cache pages and check slow database calls.'),
    finding('accessibility', 'Accessibility', 'Image alt text', 'warn', 'medium', 5, '14 image(s); 6 missing alt attributes.', 'Alt text describes images to screen-reader users.', 'Add meaningful alt text to every informative image.'),
    finding('trust', 'Trust & SEO', 'Social share preview', 'fail', 'medium', 4, 'No Open Graph tags found.', 'Shared links look blank without Open Graph tags.', 'Add og:title, og:description and a 1200×630 og:image.'),
    finding('trust', 'Trust & SEO', 'Contact & policy pages', 'pass', 'info', 6, 'Privacy: yes · Contact: yes · Terms/refund: yes.', 'Visitors check policies before trusting a business.', ''),
  ];
  return {
    requestedUrl: 'https://sample-business.example',
    finalUrl: 'https://sample-business.example',
    scannedAt: new Date().toISOString(),
    reachable: true, status: 200, responseTimeMs: 1840, redirects: [],
    title: 'Sample Business', score: 68, grade: 'C', caps: [],
    categories: [
      { key: 'security', label: 'Security', weight: 35, score: 74, checks: 3, passed: 2, warnings: 0, failed: 1 },
      { key: 'qa', label: 'Testing & QA', weight: 25, score: 69, checks: 2, passed: 1, warnings: 1, failed: 0 },
      { key: 'performance', label: 'Performance', weight: 15, score: 50, checks: 1, passed: 0, warnings: 1, failed: 0 },
      { key: 'accessibility', label: 'Accessibility', weight: 10, score: 50, checks: 1, passed: 0, warnings: 1, failed: 0 },
      { key: 'trust', label: 'Trust & SEO', weight: 15, score: 60, checks: 2, passed: 1, warnings: 0, failed: 1 },
    ],
    findings,
    summary: {
      source: 'built-in',
      verdict: 'Usable, but visible testing and security gaps would worry a careful customer.',
      text: 'Trust Score 68/100 (Grade C) from 9 sample checks: 4 passed, 3 warnings, 2 failed. Fix first: Content Security Policy, Broken links, Server response time.',
      topFixes: [
        { id: 'csp', title: 'Content Security Policy', category: 'Security', severity: 'high', fix: "Start with: Content-Security-Policy: default-src 'self';" },
        { id: 'links', title: 'Broken links', category: 'Testing & QA', severity: 'high', fix: 'Fix or remove every link returning 404/500.' },
        { id: 'speed', title: 'Server response time', category: 'Performance', severity: 'high', fix: 'Cache pages and check slow database calls.' },
      ],
      positives: ['HTTPS encryption', 'Exposed sensitive files'],
    },
    disclaimer: 'Sample data for demonstration. Only scan websites you own or have permission to test.',
  };
}

document.addEventListener('DOMContentLoaded', () => {
  renderHistory();
  $('#audit-form').addEventListener('submit', (event) => {
    event.preventDefault();
    const url = $('#url-input').value.trim();
    if (!url) { showError('Enter a website URL first — for example, yourwebsite.com'); return; }
    runAudit(url);
  });
  document.querySelectorAll('[data-fill]').forEach((button) => {
    button.addEventListener('click', () => {
      $('#url-input').value = button.dataset.fill;
      runAudit(button.dataset.fill);
    });
  });
  $('#sample-button').addEventListener('click', () => renderReport(sampleReport(), true));
  document.querySelectorAll('.filters button').forEach((button) => {
    button.addEventListener('click', () => {
      document.querySelectorAll('.filters button').forEach((b) => b.classList.toggle('active', b === button));
      renderFindings(button.dataset.filter);
    });
  });
  $('#print-button').addEventListener('click', () => {
    document.querySelectorAll('.finding').forEach((d) => { d.open = true; });
    window.print();
  });
  $('#copy-button').addEventListener('click', async (event) => {
    if (!currentReport) return;
    const weakest = (currentReport.improvementAreas || [])[0];
    const securitySteps = currentReport.securityPlan || [];
    const text = `Digital Trust Auditor — ${currentReport.finalUrl}\n`
      + `Trust Score: ${currentReport.score}/100 (Grade ${currentReport.grade})\n`
      + `${currentReport.summary.text}\n`
      + (weakest && weakest.recoverablePoints > 0
        ? `Biggest improvement area: ${weakest.label} (${weakest.score}/100, ~${weakest.recoverablePoints} points recoverable).\n`
        : '')
      + (securitySteps.length
        ? `Security improvement plan:\n${securitySteps.map((s, i) => `${i + 1}. [${s.severity}] ${s.title} — ${s.fix}`).join('\n')}\n`
        : 'Security: no weaknesses found.\n')
      + (currentReport.summary.topFixes.length
        ? `Fix first:\n${currentReport.summary.topFixes.map((f, i) => `${i + 1}. ${f.title} — ${f.fix}`).join('\n')}`
        : 'No fixes required.');
    try {
      await navigator.clipboard.writeText(text);
      event.target.textContent = 'Copied ✓';
      setTimeout(() => { event.target.textContent = 'Copy summary'; }, 1800);
    } catch {
      showError('Copy was blocked by the browser. Use Download JSON instead.');
    }
  });
  $('#json-button').addEventListener('click', () => {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'trust-audit-report.json';
    link.click();
    URL.revokeObjectURL(link.href);
  });

  if (window.gsap && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    window.gsap.from('h1 .line', {
      yPercent: 60, opacity: 0, duration: 0.9, stagger: 0.12, ease: 'power3.out',
    });
    window.gsap.from('.hero-grid > *', {
      y: 24, opacity: 0, duration: 0.8, stagger: 0.15, delay: 0.35, ease: 'power3.out',
    });
  }
});


/* Visual regression + score delta, stored only in this browser:
   each audit saves a small thumbnail and score per URL; the next audit
   of the same site reports how much the layout changed. */
function compareWithPreviousAudit(report) {
  const note = $('#visual-diff');
  note.hidden = true;
  if (!report.screenshot || !report.finalUrl) return;
  const key = `trust-auditor-baseline:${report.finalUrl}`;
  let previous = null;
  try { previous = JSON.parse(localStorage.getItem(key) || 'null'); } catch { previous = null; }

  const img = new Image();
  img.onload = () => {
    const canvas = document.createElement('canvas');
    canvas.width = 160; canvas.height = 100;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(img, 0, 0, 160, 100);
    const thumb = canvas.toDataURL('image/jpeg', 0.6);
    if (previous && previous.thumb) {
      const prevImg = new Image();
      prevImg.onload = () => {
        const prevCanvas = document.createElement('canvas');
        prevCanvas.width = 160; prevCanvas.height = 100;
        const prevCtx = prevCanvas.getContext('2d');
        prevCtx.drawImage(prevImg, 0, 0, 160, 100);
        const a = ctx.getImageData(0, 0, 160, 100).data;
        const b = prevCtx.getImageData(0, 0, 160, 100).data;
        let changed = 0;
        for (let i = 0; i < a.length; i += 4) {
          if (Math.abs(a[i] - b[i]) + Math.abs(a[i + 1] - b[i + 1]) + Math.abs(a[i + 2] - b[i + 2]) > 90) changed += 1;
        }
        const pct = Math.round((changed / (160 * 100)) * 1000) / 10;
        const delta = report.score - previous.score;
        note.textContent = `Visual regression vs your last audit of this site (${new Date(previous.at).toLocaleDateString()}): `
          + `${pct}% of the visible layout changed · Trust Score ${delta >= 0 ? '+' : ''}${delta} (${previous.score} → ${report.score}).`;
        note.hidden = false;
      };
      prevImg.src = previous.thumb;
    }
    try {
      localStorage.setItem(key, JSON.stringify({ thumb, score: report.score, at: report.scannedAt }));
    } catch { /* storage full: baseline is a bonus */ }
  };
  img.src = report.screenshot;
}
