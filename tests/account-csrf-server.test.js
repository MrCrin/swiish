const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { spawn } = require('node:child_process');
const sqlite3 = require('sqlite3');

const projectRoot = path.resolve(__dirname, '..');

async function availablePort() {
  const listener = net.createServer();
  await new Promise((resolve, reject) => listener.once('error', reject).listen(0, '127.0.0.1', resolve));
  const { port } = listener.address();
  await new Promise((resolve, reject) => listener.close((err) => err ? reject(err) : resolve()));
  return port;
}

function waitForServer(child, port) {
  return new Promise((resolve, reject) => {
    let output = '';
    const timeout = setTimeout(() => reject(new Error(`Server did not start:\n${output}`)), 30000);
    const collect = (chunk) => {
      output += chunk;
      if (output.includes(`Server running on port ${port}`)) {
        clearTimeout(timeout);
        resolve();
      }
    };
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);
    child.once('error', (err) => { clearTimeout(timeout); reject(err); });
    child.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Server exited before ready (${code}):\n${output}`));
    });
  });
}

function readVerificationToken(databasePath) {
  const db = new sqlite3.Database(databasePath, sqlite3.OPEN_READONLY);
  return new Promise((resolve, reject) => {
    db.get('SELECT token FROM email_verification_tokens LIMIT 1', (err, row) => {
      db.close((closeErr) => {
        if (err || closeErr) reject(err || closeErr);
        else resolve(row?.token);
      });
    });
  });
}

test('account endpoints require a matching CSRF header and cookie; verification link remains a GET', { timeout: 45000 }, async (t) => {
  // Run the real server and migrations in a throwaway directory, never against user data.
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'swiish-account-csrf-'));
  let child;
  t.after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) {
      const exited = new Promise((resolve) => child.once('exit', resolve));
      child.kill('SIGTERM');
      const forceKill = setTimeout(() => child.kill('SIGKILL'), 3000);
      await exited;
      clearTimeout(forceKill);
    }
    fs.rmSync(sandbox, { recursive: true, force: true });
  });

  for (const file of ['server.js', 'matrix-url.js', 'short-code.js', 'email-validation.js', 'database.json']) {
    fs.copyFileSync(path.join(projectRoot, file), path.join(sandbox, file));
  }
  fs.cpSync(path.join(projectRoot, 'migrations'), path.join(sandbox, 'migrations'), { recursive: true });
  fs.symlinkSync(path.join(projectRoot, 'node_modules'), path.join(sandbox, 'node_modules'), process.platform === 'win32' ? 'junction' : 'dir');

  const port = await availablePort();
  child = spawn(process.execPath, ['server.js'], {
    cwd: sandbox,
    env: {
      ...process.env,
      PORT: String(port),
      JWT_SECRET: 'account-csrf-test-only-secret',
      NODE_ENV: 'development',
      DEMO_MODE: 'false',
      TRUST_PROXY: 'false',
      SMTP_HOST: '',
      SMTP_USER: '',
      SMTP_PASSWORD: '',
      APP_URL: `http://127.0.0.1:${port}`
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  await waitForServer(child, port);
  const base = `http://127.0.0.1:${port}`;

  const csrfResponse = await fetch(`${base}/api/csrf-token`);
  assert.equal(csrfResponse.status, 200);
  const { csrfToken } = await csrfResponse.json();
  assert.ok(typeof csrfToken === 'string' && csrfToken.length > 0);
  const csrfCookie = csrfResponse.headers.get('set-cookie').split(';')[0];
  assert.match(csrfCookie, /^_csrf=/);

  const setup = await fetch(`${base}/api/setup/initialize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken, Cookie: csrfCookie },
    body: JSON.stringify({ organisationName: 'CSRF Test', adminEmail: 'user@example.com', adminPassword: 'old-password' })
  });
  assert.equal(setup.status, 200, await setup.text());
  const authCookie = setup.headers.get('set-cookie').split(';')[0];
  assert.match(authCookie, /^authToken=/);

  const post = (endpoint, token, cookie = `${authCookie}; ${csrfCookie}`) => fetch(`${base}${endpoint}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookie,
      ...(token === undefined ? {} : { 'X-CSRF-Token': token })
    },
    body: JSON.stringify(endpoint.endsWith('change-password')
      ? { currentPassword: 'old-password', newPassword: 'new-password' }
      : {})
  });

  for (const endpoint of ['/api/auth/send-verification', '/api/auth/change-password']) {
    assert.equal((await post(endpoint)).status, 403, `${endpoint} must reject a missing token`);
    assert.equal((await post(endpoint, 'invalid-token')).status, 403, `${endpoint} must reject a bad token`);
    assert.equal((await post(endpoint, csrfToken, authCookie)).status, 403, `${endpoint} must require the matching CSRF cookie`);
    const response = await post(endpoint, csrfToken);
    assert.equal(response.status, 200, await response.text());
  }

  const verificationToken = await readVerificationToken(path.join(sandbox, 'data', 'cards.db'));
  assert.match(verificationToken, /^[a-f0-9]{64}$/);
  const verification = await fetch(`${base}/api/auth/verify-email/${verificationToken}`);
  assert.equal(verification.status, 200, await verification.text());
});
