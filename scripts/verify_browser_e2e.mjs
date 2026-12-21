#!/usr/bin/env node
/**
 * Real-browser headless Chromium E2E suite against compiled frontend/dist + FastAPI.
 * Covers:
 *   Flow A (live production app): theme toggle, HardwareModal Escape, operator-token session auth,
 *     >= 8 char review validation, live spec approval, and BLOCKED terminal handling when model offline.
 *   Flow B (deterministic E2E mock lifecycle): approved spec -> generation -> verification -> ProofReceipt
 *     display, plus mid-run job cancellation -> CANCELLED state, with 0 console/runtime errors.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
  });
}

function findBrowser() {
  const candidates = [
    process.env.VERISPEC_BROWSER_BIN,
    process.env.CHROME_BIN,
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) || null;
}

function findPython() {
  const wslEnvPy = process.env.HOME
    ? path.join(process.env.HOME, '.venvs', 'verispec', 'bin', 'python')
    : '';
  const candidates = [
    process.env.VERISPEC_PYTHON_BIN,
    path.join(ROOT, '.venv', 'Scripts', 'python.exe'),
    path.join(ROOT, '.venv', 'bin', 'python'),
    wslEnvPy,
    'python3',
    'python',
  ].filter(Boolean);
  return candidates.find((p) => (p === 'python' || p === 'python3') || fs.existsSync(p)) || 'python3';
}

async function waitForHttp(url, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return res;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.consoleErrors = [];
    this.exceptions = [];
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', reject, { once: true });
    });
    this.ws.addEventListener('message', (event) => {
      const msg = JSON.parse(String(event.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
        this.consoleErrors.push(JSON.stringify(msg.params.args));
      } else if (msg.method === 'Runtime.exceptionThrown') {
        this.exceptions.push(JSON.stringify(msg.params?.exceptionDetails || msg.params));
      }
    });
  }

  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res?.exceptionDetails) {
      throw new Error(`Browser eval failed: ${JSON.stringify(res.exceptionDetails)}`);
    }
    return res?.result?.value;
  }

  async waitFor(predicateJs, label, timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const ok = await this.eval(`Boolean(${predicateJs})`);
      if (ok) return true;
      await new Promise((r) => setTimeout(r, 120));
    }
    const diag = await this.eval(`(() => ({ text: (document.body?.innerText || '').slice(0, 900) }))()`);
    throw new Error(`Timed out waiting for browser condition: ${label}\nVisible UI snapshot:\n${diag?.text || ''}`);
  }

  close() {
    try { this.ws.close(); } catch {}
  }
}

async function waitExit(proc) {
  if (!proc || proc.killed) return;
  await new Promise((resolve) => {
    proc.once('exit', resolve);
    proc.kill();
    setTimeout(resolve, 600);
  });
}

async function configureTokenAndApproveSpec(cdp, operatorToken) {
  await cdp.eval(`(() => {
    if (!document.querySelector('[aria-label="Operator Token Configuration"] input')) {
      const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Operator Token'));
      if (btn) btn.click();
    }
  })()`);
  await cdp.waitFor(`Boolean(document.querySelector('[aria-label="Operator Token Configuration"] input'))`, 'Operator token popover');
  await cdp.eval(`(() => {
    const inp = document.querySelector('[aria-label="Operator Token Configuration"] input');
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(inp, ${JSON.stringify(operatorToken)});
    inp.dispatchEvent(new Event('input', { bubbles: true }));
    document.querySelector('[aria-label="Operator Token Configuration"] button.btn-primary').click();
  })()`);
  await cdp.waitFor(`Array.from(document.querySelectorAll('button')).some((b) => b.textContent.includes('Token Set'))`, 'Operator token active pill');

  await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Extract Spec').click()`);
  await cdp.waitFor(`Boolean(document.querySelector('[aria-label="Review Decision Note"]'))`, 'Spec extracted + review box visible');

  await cdp.eval(`(() => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    const rev = document.querySelector('[aria-label="Reviewer Name"]');
    const note = document.querySelector('[aria-label="Review Decision Note"]');
    setter.call(rev, 'Chrome E2E');
    rev.dispatchEvent(new Event('input', { bubbles: true }));
    setter.call(note, 'short7c');
    note.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  const sevenDisabled = await cdp.eval(`(() => {
    const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Approve & Lock Specification'));
    return Boolean(btn && btn.disabled && document.body.innerText.includes('needs 1 more character'));
  })()`);
  if (!sevenDisabled) throw new Error('Expected 7-char review note to keep Approve button disabled with character hint');

  await cdp.eval(`(() => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    const note = document.querySelector('[aria-label="Review Decision Note"]');
    setter.call(note, 'Verified spec contract in Chromium E2E.');
    note.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  await cdp.waitFor(`(() => {
    const btn = Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Approve & Lock Specification'));
    return Boolean(btn && !btn.disabled);
  })()`, '8+ char review note enables approval button');

  await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Approve & Lock Specification')).click()`);
  await cdp.waitFor(`Array.from(document.querySelectorAll('.pill')).some((p) => p.textContent.trim() === 'VALIDATED')`, 'Live backend returned VALIDATED spec');
}

async function runWithBrowser(browserBin, tmpDir, subName, targetUrl, runFn) {
  const cdpPort = await findFreePort();
  const chromeProfile = path.join(tmpDir, `profile-${subName}`);
  const chrome = spawn(
    browserBin,
    [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${chromeProfile}`,
      '--window-size=1440,900',
      'about:blank',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );
  let cdp = null;
  try {
    const targetsRes = await waitForHttp(`http://127.0.0.1:${cdpPort}/json/list`, 15000);
    const targets = await targetsRes.json();
    const pageTarget = targets.find((t) => t.type === 'page') || targets[0];
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error('Could not obtain Chrome DevTools WebSocket URL');
    }
    cdp = new CdpClient(pageTarget.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Page.navigate', { url: targetUrl });
    await cdp.waitFor(`document.body && document.body.innerText.includes('Extract Spec')`, 'initial workbench mount');
    await runFn(cdp);
    if (cdp.consoleErrors.length || cdp.exceptions.length) {
      throw new Error(`Browser reported errors: console=${JSON.stringify(cdp.consoleErrors)} exceptions=${JSON.stringify(cdp.exceptions)}`);
    }
  } finally {
    cdp?.close();
    await waitExit(chrome);
  }
}

async function main() {
  const browserBin = findBrowser();
  if (!browserBin) {
    console.error('No headless Chrome/Chromium/Edge binary found for browser E2E test.');
    process.exit(2);
  }
  const distIndex = path.join(ROOT, 'frontend', 'dist', 'index.html');
  if (!fs.existsSync(distIndex)) {
    throw new Error(`Built frontend bundle missing at ${distIndex}. Run 'npm run build' first.`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'verispec-e2e-'));
  const pythonBin = findPython();
  const operatorToken = 'e2e-browser-secret-99';

  // Flow A: Live production verispec.api:app with no model loaded -> BLOCKED terminal handling + UI controls
  const portA = await findFreePort();
  const backendA = spawn(
    pythonBin,
    ['-m', 'uvicorn', 'verispec.api:app', '--host', '127.0.0.1', '--port', String(portA), '--log-level', 'warning'],
    {
      cwd: ROOT,
      env: {
        ...process.env,
        PYTHON_DOTENV_DISABLED: '1',
        VERISPEC_DB_PATH: path.join(tmpDir, 'e2e-a.sqlite3'),
        VERISPEC_OPERATOR_TOKEN: operatorToken,
        VERISPEC_REQUIRE_OPERATOR_TOKEN: '1',
        VERISPEC_MODEL_PATH: '',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  const backendAStderr = [];
  backendA.stderr.on('data', (chunk) => {
    backendAStderr.push(chunk.toString());
    if (backendAStderr.length > 40) backendAStderr.shift();
  });
  try {
    await waitForHttp(`http://127.0.0.1:${portA}/api/v1/health`, 20000);
    // Confirm global operator auth enforces 403 on all sensitive routes before browser session sets token
    const unauthJobs = await fetch(`http://127.0.0.1:${portA}/api/v1/jobs`);
    if (unauthJobs.status !== 403) {
      throw new Error(`Expected unauthenticated GET /api/v1/jobs to return 403, got ${unauthJobs.status}`);
    }
    const unauthReceipts = await fetch(`http://127.0.0.1:${portA}/api/v1/receipts`);
    if (unauthReceipts.status !== 403) {
      throw new Error(`Expected unauthenticated GET /api/v1/receipts to return 403, got ${unauthReceipts.status}`);
    }
    const unauthEvidence = await fetch(`http://127.0.0.1:${portA}/api/v1/oracletrust/evidence`);
    if (unauthEvidence.status !== 403) {
      throw new Error(`Expected unauthenticated GET /api/v1/oracletrust/evidence to return 403, got ${unauthEvidence.status}`);
    }
    await runWithBrowser(browserBin, tmpDir, 'flowA', `http://127.0.0.1:${portA}/`, async (cdp) => {
      const initialTheme = await cdp.eval(`document.documentElement.getAttribute('data-theme')`);
      if (initialTheme !== 'dark') throw new Error(`Expected initial dark theme, got ${initialTheme}`);
      await cdp.eval(`document.querySelector('[aria-label="Toggle color theme"]').click()`);
      await cdp.waitFor(`document.documentElement.getAttribute('data-theme') === 'light'`, 'light theme toggle');
      await cdp.eval(`document.querySelector('[aria-label="Toggle color theme"]').click()`);
      await cdp.waitFor(`document.documentElement.getAttribute('data-theme') === 'dark'`, 'dark theme restore');

      await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Hardware').click()`);
      await cdp.waitFor(`Boolean(document.querySelector('[role="dialog"]'))`, 'Hardware modal visible');
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
      await cdp.waitFor(`!document.querySelector('[role="dialog"]')`, 'Hardware modal closed via Escape');

      await configureTokenAndApproveSpec(cdp, operatorToken);

      await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Generate & Verify')).click()`);
      await cdp.waitFor(`document.body.innerText.includes('BLOCKED')`, 'BLOCKED terminal handling when model is offline', 25000);
    });
  } catch (err) {
    if (backendAStderr.length) console.error('Backend A stderr tail:\n' + backendAStderr.join(''));
    throw err;
  } finally {
    await waitExit(backendA);
  }

  // Flow B: Full generation -> verification -> ProofReceipt AND mid-run cancellation -> CANCELLED
  const portB = await findFreePort();
  const backendB = spawn(
    pythonBin,
    [path.join(ROOT, 'scripts', 'e2e_mock_server.py')],
    {
      cwd: ROOT,
      env: {
        ...process.env,
        PYTHON_DOTENV_DISABLED: '1',
        VERISPEC_DB_PATH: path.join(tmpDir, 'e2e-b.sqlite3'),
        VERISPEC_E2E_PORT: String(portB),
        VERISPEC_OPERATOR_TOKEN: operatorToken,
        VERISPEC_REQUIRE_OPERATOR_TOKEN: '1',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  const backendBStderr = [];
  backendB.stderr.on('data', (chunk) => {
    backendBStderr.push(chunk.toString());
    if (backendBStderr.length > 40) backendBStderr.shift();
  });
  try {
    await waitForHttp(`http://127.0.0.1:${portB}/api/v1/health`, 20000);
    await runWithBrowser(browserBin, tmpDir, 'flowB', `http://127.0.0.1:${portB}/`, async (cdp) => {
      await configureTokenAndApproveSpec(cdp, operatorToken);

      await cdp.eval(`Array.from(document.querySelectorAll('button.tab-btn')).find((b) => b.textContent.includes('Repairs')).click()`);
      await cdp.waitFor(`Boolean(document.querySelector('textarea[aria-label="Unit test cases JSON"]'))`, 'Repairs tab Unit test cases textarea');
      await cdp.eval(`(() => {
        const area = document.querySelector('textarea[aria-label="Unit test cases JSON"]');
        const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set;
        setter.call(area, JSON.stringify([
          { case_id: 'in_range', arguments: [5, 0, 10], expected: 5 },
          { case_id: 'below_lo', arguments: [-3, 0, 10], expected: 0 },
          { case_id: 'above_hi', arguments: [20, 0, 10], expected: 10 },
        ], null, 2));
        area.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await cdp.eval(`Array.from(document.querySelectorAll('button.tab-btn')).find((b) => b.textContent.includes('Editor')).click()`);
      await cdp.waitFor(`Boolean(document.querySelector('textarea, pre, .cpp-editor'))`, 'Editor tab restored');

      await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Generate & Verify')).click()`);
      await cdp.waitFor(
        `document.body.innerText.includes('VERIFIED_WITHIN_DECLARED_SCOPE') && document.body.innerText.includes('E2E-GENERATED-CLAMP') && !Array.from(document.querySelectorAll('button')).some((b) => b.textContent.includes('Cancel Job'))`,
        'Terminal VERIFIED_WITHIN_DECLARED_SCOPE ProofReceipt + generated C++17 source rendered',
        60000,
      );
      await cdp.waitFor(
        `!document.body.innerText.includes('Model missing')`,
        'loaded e2e_mock_server model status rendered',
        15000,
      );
      const flowBReceipt = await cdp.eval(`(async () => {
        const res = await fetch('/api/v1/receipts?limit=1', {
          headers: { 'X-VeriSpec-Operator-Token': ${JSON.stringify(operatorToken)} },
        });
        if (!res.ok) throw new Error('Flow B receipt fetch failed: HTTP ' + res.status);
        const body = await res.json();
        return body.receipts?.[0] || null;
      })()`);
      const hex64 = /^[0-9a-f]{64}$/;
      if (!flowBReceipt || flowBReceipt.status !== 'VERIFIED_WITHIN_DECLARED_SCOPE') {
        throw new Error('Flow B receipt expected VERIFIED_WITHIN_DECLARED_SCOPE, got: ' + JSON.stringify(flowBReceipt));
      }
      if (!hex64.test(flowBReceipt.specification_hash || '') || !hex64.test(flowBReceipt.final_code_hash || '')) {
        throw new Error('Flow B receipt missing 64-hex hashes: ' + JSON.stringify(flowBReceipt));
      }
      if (flowBReceipt.check_records?.unit?.status !== 'PASS' || flowBReceipt.check_records?.boundary?.status !== 'PASS') {
        throw new Error('Flow B expected unit + boundary PASS checks: ' + JSON.stringify(flowBReceipt.check_records));
      }
      if (flowBReceipt.check_records?.unit?.source_sha256 !== flowBReceipt.final_code_hash) {
        throw new Error('Flow B unit check source_sha256 mismatch with final_code_hash');
      }

      // Verify ProofReceipt tab displays structured receipt metadata cleanly
      await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('ProofReceipt')).click()`);
      await cdp.waitFor(
        `document.body.innerText.includes('ProofReceipt ·') && document.body.innerText.includes('Checks executed')`,
        'ProofReceipt panel active',
        8000,
      );

      // Flow C: Defective initial candidate -> Bounded Self-Repair -> Full Post-Repair Re-Verification -> VERIFIED_WITHIN_DECLARED_SCOPE
      await cdp.eval(`(() => {
        const ta = document.querySelector('section[aria-label="Task and Specification Controls"] textarea');
        const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set;
        setter.call(ta, 'defective_repair_task: force initial buggy candidate -> bounded repair -> post-repair re-verification');
        ta.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Generate & Verify')).click()`);
      await cdp.waitFor(
        `document.body.innerText.includes('E2E-REPAIRED-CLAMP') && document.body.innerText.includes('VERIFIED_WITHIN_DECLARED_SCOPE') && !Array.from(document.querySelectorAll('button')).some((b) => b.textContent.includes('Cancel Job'))`,
        'Flow C repaired candidate & verified ProofReceipt rendered',
        90000,
      );
      const flowCReceipt = await cdp.eval(`(async () => {
        const res = await fetch('/api/v1/receipts?limit=1', {
          headers: { 'X-VeriSpec-Operator-Token': ${JSON.stringify(operatorToken)} },
        });
        if (!res.ok) throw new Error('Flow C receipt fetch failed: HTTP ' + res.status);
        const body = await res.json();
        return body.receipts?.[0] || null;
      })()`);
      if (!flowCReceipt || flowCReceipt.status !== 'VERIFIED_WITHIN_DECLARED_SCOPE') {
        throw new Error('Flow C receipt expected VERIFIED_WITHIN_DECLARED_SCOPE, got: ' + JSON.stringify(flowCReceipt));
      }
      if (!hex64.test(flowCReceipt.initial_code_hash || '') || !hex64.test(flowCReceipt.final_code_hash || '') || flowCReceipt.initial_code_hash === flowCReceipt.final_code_hash) {
        throw new Error('Flow C expected repair to update code hash cleanly: ' + JSON.stringify({ init: flowCReceipt.initial_code_hash, fin: flowCReceipt.final_code_hash }));
      }
      if (flowCReceipt.check_records?.unit?.status !== 'PASS' || flowCReceipt.check_records?.unit?.source_sha256 !== flowCReceipt.final_code_hash || flowCReceipt.check_records?.boundary?.source_sha256 !== flowCReceipt.final_code_hash) {
        throw new Error('Flow C post-repair re-verification checks not bound to final_code_hash');
      }
      const receiptTail = await cdp.eval(`(async () => {
        const res = await fetch('/api/v1/receipts?limit=1', {
          headers: { 'X-VeriSpec-Operator-Token': ${JSON.stringify(operatorToken)} },
        });
        if (!res.ok) throw new Error('Receipt tail fetch failed: HTTP ' + res.status);
        return await res.json();
      })()`);
      if (!receiptTail?.receipts?.length) throw new Error('Expected persisted Flow C receipt');

      // Slow task mid-run cancellation flow -> CANCELLED
      await cdp.eval(`(() => {
        const ta = document.querySelector('section[aria-label="Task and Specification Controls"] textarea');
        const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set;
        setter.call(ta, 'slow_cancel_task: keep waiting cleanly so Cancel Job can interrupt mid-run');
        ta.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Generate & Verify')).click()`);
      await cdp.waitFor(
        `Array.from(document.querySelectorAll('button')).some((b) => b.textContent.includes('Cancel Job'))`,
        'Cancel Job button visible mid-run',
        10000,
      );
      await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Cancel Job')).click()`);
      await cdp.waitFor(`document.body.innerText.includes('CANCELLED')`, 'CANCELLED terminal state rendered', 15000);
    });
  } catch (err) {
    if (backendBStderr.length) {
      console.error('Backend B stderr tail:\n' + backendBStderr.join(''));
    }
    throw err;
  } finally {
    await waitExit(backendB);
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 120 });
    } catch {
      // Best-effort cleanup on Windows handles
    }
  }

  console.log(JSON.stringify({
    status: 'PASSED',
    browser: path.basename(browserBin),
    checks: [
      'dist_bundle_render',
      'theme_toggle_dark_light_dark',
      'hardware_modal_escape_close',
      'runtime_operator_token_session_auth',
      'review_note_8_char_guard_real_dom',
      'live_fastapi_spec_extract_and_validate',
      'offline_model_blocked_terminal_ui',
      'job_generation_verified_within_declared_scope_hashes',
      'defective_candidate_bounded_repair_reverified_hashes',
      'mid_run_cancel_job_terminal_cancelled',
      'zero_console_errors',
    ],
  }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
