'use strict';
// Shared client logic. No innerHTML with user data anywhere: all dynamic text
// goes through textContent so stored/reflected XSS can't execute.
(function () {
  let csrf = null;
  async function getCsrf() {
    if (csrf) return csrf;
    const r = await fetch('/api/csrf', { credentials: 'same-origin' });
    csrf = (await r.json()).token;
    return csrf;
  }

  async function api(method, url, body) {
    const headers = { 'Content-Type': 'application/json' };
    if (method !== 'GET') headers['X-CSRF-Token'] = await getCsrf();
    const r = await fetch(url, {
      method,
      headers,
      credentials: 'same-origin',
      body: body ? JSON.stringify(body) : undefined,
    });
    let data = {};
    try { data = await r.json(); } catch (_) { /* non-JSON */ }
    if (!r.ok) throw new Error(data.error || 'Request failed');
    return data;
  }

  function setStatus(el, msg, kind) {
    el.textContent = msg;
    el.className = 'status ' + (kind || '');
  }

  function bindForm(id, url, onDone) {
    const form = document.getElementById(id);
    if (!form) return;
    const status = form.querySelector('.status');
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = form.querySelector('button[type=submit]');
      btn.disabled = true;
      setStatus(status, 'Working…');
      try {
        const body = Object.fromEntries(new FormData(form).entries());
        await api('POST', url, body);
        onDone(form, status);
      } catch (err) {
        setStatus(status, err.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });
  }

  // Contact form
  bindForm('contact-form', '/api/contact', (form, status) => {
    form.reset();
    setStatus(status, 'Thanks — your message has been received.', 'ok');
  });
  // Auth forms
  bindForm('register-form', '/api/register', () => location.assign('/account'));
  bindForm('login-form', '/api/login', () => location.assign('/account'));

  // Nav: show account/logout when signed in
  async function refreshNav() {
    const nav = document.querySelector('nav');
    if (!nav) return;
    try {
      const { user, messages } = await api('GET', '/api/me');
      nav.querySelectorAll('[data-guest]').forEach((a) => (a.hidden = true));
      nav.querySelectorAll('[data-user]').forEach((a) => (a.hidden = false));
      const acct = document.getElementById('account');
      if (acct) renderAccount(acct, user, messages);
    } catch (_) {
      if (document.getElementById('account')) location.assign('/login');
    }
  }

  function renderAccount(root, user, messages) {
    root.querySelector('[data-name]').textContent = user.name;
    root.querySelector('[data-email]').textContent = user.email;
    const list = root.querySelector('ul.messages');
    list.replaceChildren();
    if (!messages.length) {
      const li = document.createElement('li');
      li.textContent = 'No messages yet. Send one from the contact form while signed in.';
      list.append(li);
    }
    for (const m of messages) {
      const li = document.createElement('li');
      li.textContent = m.body;
      const t = document.createElement('time');
      t.textContent = m.created_at + ' UTC';
      li.append(t);
      list.append(li);
    }
  }

  const logout = document.getElementById('logout');
  if (logout) {
    logout.addEventListener('click', async (e) => {
      e.preventDefault();
      await api('POST', '/api/logout');
      location.assign('/');
    });
  }

  const year = document.getElementById('year');
  if (year) year.textContent = String(new Date().getFullYear());

  refreshNav();
})();
