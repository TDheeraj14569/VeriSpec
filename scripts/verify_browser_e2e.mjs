#!/usr/bin/env node
/**
 * Real-browser headless Chromium E2E test against live FastAPI + built frontend/dist.
 * Uses Node's built-in WebSocket + Chromium DevTools Protocol (no extra npm packages).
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
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) || null;
}

function findPython() {
  const candidates = [
    process.env.VERISPEC_PYTHON_BIN,
    path.join(ROOT, '.venv', 'Scripts', 'python.exe'),
    path.join(ROOT, '.venv', 'bin', 'python'),
    'python',
  ].filter(Boolean);
  return candidates.find((p) => p === 'python' || fs.existsSync(p)) || 'python';
}

async function waitForHttp(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return res;
    } catch {
      // retry until ready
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

  async waitFor(predicateJs, label, timeoutMs = 10000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const ok = await this.eval(`Boolean(${predicateJs})`);
      if (ok) return true;
      await new Promise((r) => setTimeout(r, 120));
    }
    throw new Error(`Timed out waiting for browser condition: ${label}`);
  }

  close() {
    try { this.ws.close(); } catch {}
  }
}

async function main() {
  const browserBin = findBrowser();
  if (!browserBin) {
    console.error('No headless Chrome/Edge binary found for browser E2E test.');
    process.exit(2);
  }
  const distIndex = path.join(ROOT, 'frontend', 'dist', 'index.html');
  if (!fs.existsSync(distIndex)) {
    throw new Error(`Built frontend bundle missing at ${distIndex}. Run 'npm run build' first.`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'verispec-e2e-'));
  const dbPath = path.join(tmpDir, 'e2e.sqlite3');
  const chromeProfile = path.join(tmpDir, 'chrome-profile');
  const apiPort = await findFreePort();
  const cdpPort = await findFreePort();
  const pythonBin = findPython();
  const operatorToken = 'e2e-browser-secret-99';

  const backend = spawn(
    pythonBin,
    ['-m', 'uvicorn', 'verispec.api:app', '--host', '127.0.0.1', '--port', String(apiPort), '--log-level', 'warning'],
    {
      cwd: ROOT,
      env: {
        ...process.env,
        PYTHON_DOTENV_DISABLED: '1',
        VERISPEC_DB_PATH: dbPath,
        VERISPEC_OPERATOR_TOKEN: operatorToken,
        VERISPEC_REQUIRE_OPERATOR_TOKEN: '1',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );

  let chrome = null;
  let cdp = null;
  try {
    await waitForHttp(`http://127.0.0.1:${apiPort}/api/v1/health`, 20000);

    chrome = spawn(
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

    const targetsRes = await waitForHttp(`http://127.0.0.1:${cdpPort}/json/list`, 15000);
    const targets = await targetsRes.json();
    const pageTarget = targets.find((t) => t.type === 'page') || targets[0];
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error('Could not obtain Chrome DevTools WebSocket URL');
    }

    cdp = new CdpClient(pageTarget.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${apiPort}/` });

    await cdp.waitFor(`document.body && document.body.innerText.includes('Extract Spec')`, 'initial workbench mount');

    // 1. Theme toggle check (dark -> light -> dark)
    const initialTheme = await cdp.eval(`document.documentElement.getAttribute('data-theme')`);
    if (initialTheme !== 'dark') throw new Error(`Expected initial dark theme, got ${initialTheme}`);
    await cdp.eval(`document.querySelector('[aria-label="Toggle color theme"]').click()`);
    await cdp.waitFor(`document.documentElement.getAttribute('data-theme') === 'light'`, 'light theme toggle');
    await cdp.eval(`document.querySelector('[aria-label="Toggle color theme"]').click()`);
    await cdp.waitFor(`document.documentElement.getAttribute('data-theme') === 'dark'`, 'dark theme restore');

    // 2. Hardware modal opens and closes cleanly on Escape
    await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Hardware').click()`);
    await cdp.waitFor(`Boolean(document.querySelector('[role="dialog"]'))`, 'Hardware modal visible');
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await cdp.waitFor(`!document.querySelector('[role="dialog"]')`, 'Hardware modal closed via Escape');

    // 3. Configure runtime X-VeriSpec-Operator-Token in UI popover
    await cdp.eval(`Array.from(document.querySelectorAll('button')).find((b) => b.textContent.includes('Operator Token')).click()`);
    await cdp.waitFor(`Boolean(document.querySelector('[aria-label="Operator Token Configuration"] input'))`, 'Operator token popover');
    await cdp.eval(`(() => {
      const inp = document.querySelector('[aria-label="Operator Token Configuration"] input');
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      setter.call(inp, ${JSON.stringify(operatorToken)});
      inp.dispatchEvent(new Event('input', { bubbles: true }));
      const saveBtn = document.querySelector('[aria-label="Operator Token Configuration"] button.btn-primary');
      saveBtn.click();
    })()`);
    await cdp.waitFor(`Array.from(document.querySelectorAll('button')).some((b) => b.textContent.includes('Token Set'))`, 'Operator token active pill');

    // 4. Extract Spec -> validate 7-char vs 8-char review note -> approve against live backend with operator token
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

    if (cdp.consoleErrors.length || cdp.exceptions.length) {
      throw new Error(`Browser reported errors: console=${JSON.stringify(cdp.consoleErrors)} exceptions=${JSON.stringify(cdp.exceptions)}`);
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
        'zero_console_errors',
      ],
    }));
  } finally {
    cdp?.close();
    const waitExit = (proc) => proc && !proc.killed
      ? new Promise((resolve) => {
          proc.once('exit', resolve);
          proc.kill();
          setTimeout(resolve, 500);
        })
      : Promise.resolve();
    await Promise.all([waitExit(chrome), waitExit(backend)]);
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 120 });
    } catch {
      // Best-effort temp cleanup on Windows file locks.
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
