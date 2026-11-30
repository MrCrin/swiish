import React from 'react';
import { createRoot } from 'react-dom/client';
import { act as domAct } from 'react-dom/test-utils';
import { MemoryRouter } from 'react-router-dom';
import App from './App';

// React 18.2 exposes act through react-dom; 18.3 also exports it from React.
const act = React.act || domAct;
const TOKEN = 'valid-csrf-token';

const jsonResponse = (data, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => data
});

const deferred = () => {
  let resolve;
  const promise = new Promise((res) => { resolve = res; });
  return { promise, resolve };
};

// Model CSRF rejection as well as the account endpoints' normal responses.
const mockApi = (tokenResponses) => {
  const remainingTokens = [...tokenResponses];
  return jest.fn((url, options = {}) => {
    if (url === '/api/csrf-token') {
      if (!remainingTokens.length) return Promise.reject(new Error('Unexpected CSRF request'));
      const response = remainingTokens.shift();
      return response instanceof Error ? Promise.reject(response) : Promise.resolve(response);
    }
    if (url === '/api/demo/status') return Promise.resolve(jsonResponse({ demoMode: false }));
    if (url === '/api/setup/status') return Promise.resolve(jsonResponse({ setupComplete: true, userCount: 1 }));
    if (url === '/api/auth/me') {
      return Promise.resolve(jsonResponse({ id: 1, role: 'owner', email: 'user@example.com', emailVerified: false }));
    }
    if (url === '/api/admin/cards') return Promise.resolve(jsonResponse([]));
    if (url === '/api/admin/settings') return Promise.resolve(jsonResponse({}));
    if (url === 'https://api.github.com/repos/MrCrin/swiish/releases/latest') {
      return Promise.resolve(jsonResponse({ tag_name: 'v0.8.1' }));
    }
    if (url === '/api/auth/send-verification' || url === '/api/auth/change-password') {
      if (options.method !== 'POST' || options.credentials !== 'include' || options.headers?.['X-CSRF-Token'] !== TOKEN) {
        return Promise.resolve(jsonResponse({ error: 'Invalid CSRF token' }, 403));
      }
      return Promise.resolve(jsonResponse({
        message: url.endsWith('send-verification') ? 'Verification email sent' : 'Password changed successfully'
      }));
    }
    if (url === '/api/auth/verify-email/link-token') {
      return Promise.resolve(jsonResponse({ message: 'Email verified successfully' }));
    }
    return Promise.reject(new Error(`Unexpected request: ${url}`));
  });
};

let container;
let root;
let originalFetch;
let originalMatchMedia;
let originalActEnvironment;

beforeEach(() => {
  originalFetch = global.fetch;
  originalMatchMedia = window.matchMedia;
  originalActEnvironment = global.IS_REACT_ACT_ENVIRONMENT;
  global.IS_REACT_ACT_ENVIRONMENT = true;
  window.matchMedia = () => ({
    matches: false,
    addEventListener: () => {},
    removeEventListener: () => {}
  });
  window.localStorage.clear();
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
  global.fetch = originalFetch;
  window.matchMedia = originalMatchMedia;
  global.IS_REACT_ACT_ENVIRONMENT = originalActEnvironment;
  window.history.replaceState({}, '', '/');
  jest.restoreAllMocks();
});

const renderAt = async (path) => {
  window.history.replaceState({}, '', path);
  await act(async () => {
    root.render(
      <React.StrictMode>
        <MemoryRouter initialEntries={[path]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
          <App />
        </MemoryRouter>
      </React.StrictMode>
    );
  });
};

const button = (label) => {
  const result = [...container.querySelectorAll('button')].find((element) => element.textContent.trim() === label);
  expect(result).toBeDefined();
  return result;
};

const tokenCalls = () => global.fetch.mock.calls.filter(([url]) => url === '/api/csrf-token');
const postCalls = () => global.fetch.mock.calls.filter(([, options]) => options?.method === 'POST');

const fillPasswords = async () => {
  const values = {
    'Current password': 'old-password',
    'New password (min 8 characters)': 'new-password',
    'Confirm new password': 'new-password'
  };
  await act(async () => {
    Object.entries(values).forEach(([placeholder, value]) => {
      const input = container.querySelector(`input[placeholder="${placeholder}"]`);
      expect(input).not.toBeNull();
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(input, value);
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
  });
};

const submitPasswordForm = () => {
  container.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
};

test('account actions wait for a single CSRF request, then post with its token and credentials', async () => {
  const token = deferred();
  global.fetch = mockApi([token.promise]);
  await renderAt('/account');

  // The account details can arrive while the CSRF request is still pending.
  expect(container.textContent).toContain('user@example.com');
  expect(container.textContent).toContain('Loading security token');
  expect(tokenCalls()).toHaveLength(1); // Route and session checks share the request, even in StrictMode.
  expect(tokenCalls()[0][1]).toEqual({ credentials: 'include' });
  expect(button('Resend Verification Email').disabled).toBe(true);
  expect(button('Change Password').disabled).toBe(true);

  await fillPasswords();
  await act(async () => {
    button('Resend Verification Email').click();
    // A submit event can be dispatched independently of the disabled button.
    submitPasswordForm();
  });
  expect(postCalls()).toHaveLength(0);

  await act(async () => {
    token.resolve(jsonResponse({ csrfToken: TOKEN }));
    await token.promise;
  });
  expect(button('Resend Verification Email').disabled).toBe(false);
  expect(button('Change Password').disabled).toBe(false);
  expect(container.textContent).not.toContain('Loading security token');

  await act(async () => button('Resend Verification Email').click());
  expect(container.textContent).toContain('Verification email sent');
  await act(async () => submitPasswordForm());
  expect(container.textContent).toContain('Password changed successfully');

  const resend = postCalls().find(([url]) => url === '/api/auth/send-verification');
  const change = postCalls().find(([url]) => url === '/api/auth/change-password');
  expect(postCalls()).toHaveLength(2);
  for (const [, options] of [resend, change]) {
    expect(options.credentials).toBe('include');
    expect(options.headers['X-CSRF-Token']).toBe(TOKEN);
  }
  expect(JSON.parse(change[1].body)).toEqual({ currentPassword: 'old-password', newPassword: 'new-password' });
  expect(container.querySelector('input[placeholder="Current password"]').value).toBe('');
});

test.each([
  ['network error', new Error('Network unavailable')],
  ['HTTP error', jsonResponse({}, 503)],
  ['missing token', jsonResponse({})],
  ['blank token', jsonResponse({ csrfToken: '  ' })],
  ['non-string token', jsonResponse({ csrfToken: 42 })],
  ['invalid JSON', { ok: true, status: 200, json: async () => { throw new Error('Invalid JSON'); } }]
])('account token %s shows an error and retry recovers', async (_failure, failedResponse) => {
  jest.spyOn(console, 'error').mockImplementation(() => {});
  const retry = deferred();
  global.fetch = mockApi([failedResponse, retry.promise]);
  await renderAt('/account');

  expect(tokenCalls()).toHaveLength(1);
  expect(container.querySelector('[role="alert"]').textContent).toContain('Unable to load the security token');
  expect(button('Resend Verification Email').disabled).toBe(true);
  expect(button('Change Password').disabled).toBe(true);

  await fillPasswords();
  await act(async () => submitPasswordForm());
  expect(postCalls()).toHaveLength(0);

  await act(async () => button('Retry loading security token').click());
  expect(tokenCalls()).toHaveLength(2);
  expect(container.textContent).toContain('Loading security token');
  expect(button('Resend Verification Email').disabled).toBe(true);
  expect(button('Change Password').disabled).toBe(true);

  await act(async () => {
    retry.resolve(jsonResponse({ csrfToken: TOKEN }));
    await retry.promise;
  });
  expect(container.querySelector('[role="alert"]')).toBeNull();
  expect(button('Resend Verification Email').disabled).toBe(false);
  expect(button('Change Password').disabled).toBe(false);
  await act(async () => button('Resend Verification Email').click());
  expect(postCalls()).toHaveLength(1);
  expect(postCalls()[0][1].headers['X-CSRF-Token']).toBe(TOKEN);
  expect(container.textContent).toContain('Verification email sent');
});

test('a failed account refresh blocks use of an earlier token until retry succeeds', async () => {
  jest.spyOn(console, 'error').mockImplementation(() => {});
  const initialToken = deferred();
  const retry = deferred();
  global.fetch = mockApi([
    initialToken.promise,
    jsonResponse({}, 503),
    retry.promise
  ]);
  await renderAt('/people');
  await act(async () => {
    initialToken.resolve(jsonResponse({ csrfToken: 'earlier-token' }));
    await initialToken.promise;
  });
  expect(button('Account')).toBeDefined();
  expect(tokenCalls()).toHaveLength(1);

  await act(async () => button('Account').click());
  expect(container.querySelector('[role="alert"]').textContent).toContain('Unable to load the security token');
  expect(button('Resend Verification Email').disabled).toBe(true);
  expect(button('Change Password').disabled).toBe(true);
  expect(postCalls()).toHaveLength(0);

  await act(async () => button('Retry loading security token').click());
  await act(async () => {
    retry.resolve(jsonResponse({ csrfToken: TOKEN }));
    await retry.promise;
  });
  await act(async () => button('Resend Verification Email').click());
  expect(postCalls()).toHaveLength(1);
  expect(postCalls()[0][1].headers['X-CSRF-Token']).toBe(TOKEN);
});

test('verification links still issue a GET without fetching a CSRF token', async () => {
  global.fetch = mockApi([]);
  await renderAt('/verify-email/link-token');

  const verifyCalls = global.fetch.mock.calls.filter(([url]) => url === '/api/auth/verify-email/link-token');
  expect(verifyCalls.length).toBeGreaterThan(0);
  for (const [, options] of verifyCalls) {
    expect(options.method).toBeUndefined();
    expect(options.credentials).toBe('include');
    expect(options.headers['X-CSRF-Token']).toBeUndefined();
  }
  expect(tokenCalls()).toHaveLength(0);
  expect(container.textContent).toContain('Email Verified');
});
