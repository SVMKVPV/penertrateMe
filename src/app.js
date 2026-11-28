'use strict';
const path = require('node:path');
const crypto = require('node:crypto');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const { z } = require('zod');
const db = require('./db');

const isProd = process.env.NODE_ENV === 'production';

function createApp() {
  const secret = process.env.SESSION_SECRET;
  if (!secret || secret.length < 32) {
    if (isProd) throw new Error('SESSION_SECRET must be set (32+ chars) in production');
    console.warn('[warn] SESSION_SECRET not set; using a random per-process secret (dev only).');
  }

  const app = express();
  app.disable('x-powered-by');
  if (process.env.TRUST_PROXY) app.set('trust proxy', 1); // behind Netlify/Render/NGINX etc.

  // ---- Security headers (CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy...) ----
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: true,
        directives: {
          'default-src': ["'self'"],
          'script-src': ["'self'"],
          'style-src': ["'self'"],
          'img-src': ["'self'", 'data:'],
          'connect-src': ["'self'"],
          'form-action': ["'self'"],
          'frame-ancestors': ["'none'"],
          'object-src': ["'none'"],
          'base-uri': ["'self'"],
        },
      },
      hsts: isProd ? { maxAge: 31536000, includeSubDomains: true } : false,
    })
  );
  app.use((req, res, next) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  // ---- Body parsing with size limits ----
  app.use(express.json({ limit: '10kb' }));

  // ---- Sessions: httpOnly, SameSite, Secure in prod ----
  app.use(
    session({
      name: 'bo.sid',
      secret: secret || crypto.randomBytes(48).toString('hex'),
      resave: false,
      saveUninitialized: false,
      cookie: { httpOnly: true, sameSite: 'lax', secure: isProd, maxAge: 1000 * 60 * 60 * 2 },
    })
  );

  // ---- Rate limiting ----
  app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false }));
  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: { error: 'Too many attempts. Try again later.' },
  });

  // ---- CSRF: synchronizer token stored in the session, sent in a header ----
  app.get('/api/csrf', (req, res) => {
    if (!req.session.csrf) req.session.csrf = crypto.randomBytes(32).toString('hex');
    res.json({ token: req.session.csrf });
  });
  app.use('/api/', (req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const sent = req.get('x-csrf-token') || '';
    const expected = req.session.csrf || '';
    const ok =
      sent.length === expected.length &&
      expected.length > 0 &&
      crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(expected));
    if (!ok) return res.status(403).json({ error: 'Invalid CSRF token' });
    next();
  });

  // ---- Input validation schemas ----
  const email = z.string().trim().toLowerCase().email().max(254);
  const registerSchema = z.object({
    name: z.string().trim().min(1).max(80),
    email,
    password: z
      .string()
      .min(10, 'Password must be at least 10 characters')
      .max(128)
      .regex(/[A-Za-z]/, 'Password needs a letter')
      .regex(/[0-9]/, 'Password needs a number'),
  });
  const loginSchema = z.object({ email, password: z.string().min(1).max(128) });
  const contactSchema = z.object({
    name: z.string().trim().min(1).max(80),
    email,
    message: z.string().trim().min(1).max(2000),
  });
  const validate = (schema) => (req, res, next) => {
    const r = schema.safeParse(req.body);
    if (!r.success) return res.status(400).json({ error: r.error.issues[0]?.message || 'Invalid input' });
    req.valid = r.data;
    next();
  };
  const requireAuth = (req, res, next) =>
    req.session.userId ? next() : res.status(401).json({ error: 'Not signed in' });

  // Equalise timing for unknown emails so attackers can't enumerate accounts.
  const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', 12);

  // ---- Routes ----
  app.post('/api/register', authLimiter, validate(registerSchema), async (req, res, next) => {
    try {
      const { name, email, password } = req.valid;
      if (db.findUserByEmail(email)) return res.status(409).json({ error: 'Could not create account' });
      const hash = await bcrypt.hash(password, 12);
      const { lastInsertRowid } = db.createUser(email, name, hash);
      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session.userId = Number(lastInsertRowid);
        res.status(201).json({ ok: true });
      });
    } catch (e) {
      next(e);
    }
  });

  app.post('/api/login', authLimiter, validate(loginSchema), async (req, res, next) => {
    try {
      const { email, password } = req.valid;
      const user = db.findUserByEmail(email);
      const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);
      if (!user || !ok) return res.status(401).json({ error: 'Invalid email or password' });
      // Regenerate the session ID on login (session fixation defence).
      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session.userId = user.id;
        res.json({ ok: true });
      });
    } catch (e) {
      next(e);
    }
  });

  app.post('/api/logout', (req, res) => {
    req.session.destroy(() => {
      res.clearCookie('bo.sid');
      res.json({ ok: true });
    });
  });

  app.get('/api/me', requireAuth, (req, res) => {
    const user = db.findUserById(req.session.userId);
    if (!user) return res.status(401).json({ error: 'Not signed in' });
    res.json({ user, messages: db.messagesForUser(user.id) });
  });

  app.post('/api/contact', validate(contactSchema), (req, res) => {
    const { name, email, message } = req.valid;
    db.addMessage(req.session.userId || null, name, email, message);
    res.status(201).json({ ok: true });
  });

  // ---- Static frontend ----
  app.use(express.static(path.join(__dirname, '..', 'public'), { extensions: ['html'], index: 'index.html' }));

  // ---- 404 + generic error handler (no stack traces leak to clients) ----
  app.use('/api/', (req, res) => res.status(404).json({ error: 'Not found' }));
  app.use((req, res) => res.status(404).sendFile(path.join(__dirname, '..', 'public', '404.html')));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    console.error(err);
    const status = err.type === 'entity.too.large' ? 413 : err.status === 400 ? 400 : 500;
    res.status(status).json({ error: status === 500 ? 'Something went wrong' : 'Bad request' });
  });

  return app;
}

module.exports = { createApp };
