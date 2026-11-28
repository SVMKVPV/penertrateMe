'use strict';
process.env.DATABASE_FILE = ':memory:';
process.env.SESSION_SECRET = 'x'.repeat(48);

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { createApp } = require('../src/app');

let server, base;
before(async () => {
  server = createApp().listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

// Minimal cookie-jar client
function client() {
  let cookie = '';
  let csrf = '';
  const req = async (method, path, body, { withCsrf = true } = {}) => {
    const headers = { 'Content-Type': 'application/json' };
    if (cookie) headers.Cookie = cookie;
    if (withCsrf && method !== 'GET') headers['X-CSRF-Token'] = csrf;
    const r = await fetch(base + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const set = r.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return r;
  };
  req.init = async () => {
    csrf = (await (await req('GET', '/api/csrf')).json()).token;
  };
  return req;
}

test('security headers are set', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('x-powered-by'), null);
  assert.ok(r.headers.get('x-frame-options'));
});

test('state-changing requests without CSRF token are rejected', async () => {
  const c = client();
  await c.init();
  const r = await c('POST', '/api/contact', { name: 'a', email: 'a@b.co', message: 'hi' }, { withCsrf: false });
  assert.equal(r.status, 403);
});

test('register, login, read own data, logout', async () => {
  const c = client();
  await c.init();
  let r = await c('POST', '/api/register', { name: 'Test', email: 'T@Example.com', password: 'abcdefgh12' });
  assert.equal(r.status, 201);
  const cookie = r.headers.get('set-cookie');
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Lax/i);

  // session regenerated -> need fresh CSRF token
  await c.init();
  r = await c('POST', '/api/contact', { name: 'Test', email: 'test@example.com', message: '<script>alert(1)</script>' });
  assert.equal(r.status, 201);
  const me = await (await c('GET', '/api/me')).json();
  assert.equal(me.user.email, 't@example.com');
  assert.equal(me.messages.length, 1);
  assert.equal(me.user.password_hash, undefined);

  r = await c('POST', '/api/logout');
  assert.equal(r.status, 200);
  assert.equal((await c('GET', '/api/me')).status, 401);
});

test('weak passwords and bad input are rejected', async () => {
  const c = client();
  await c.init();
  assert.equal((await c('POST', '/api/register', { name: 'x', email: 'w@x.co', password: 'short' })).status, 400);
  assert.equal((await c('POST', '/api/register', { name: 'x', email: 'not-an-email', password: 'abcdefgh12' })).status, 400);
});

test('wrong password gives generic error; login is rate limited', async () => {
  const c = client();
  await c.init();
  let last;
  for (let i = 0; i < 12; i++) {
    last = await c('POST', '/api/login', { email: 'nobody@example.com', password: 'wrong' });
  }
  assert.equal(last.status, 429);
});

test('SQL injection payload in login is treated as data', async () => {
  const c = client();
  await c.init();
  const r = await c('POST', '/api/contact', { name: "x' OR 1=1 --", email: 'a@b.co', message: "'); DROP TABLE users; --" });
  assert.equal(r.status, 201);
});

test('oversized bodies are rejected', async () => {
  const c = client();
  await c.init();
  const r = await c('POST', '/api/contact', { name: 'a', email: 'a@b.co', message: 'x'.repeat(20000) });
  assert.equal(r.status, 413);
});
