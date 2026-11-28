# penertrateMe — BLVCK OAK powered website

A small marketing site + account system, **powered by BLVCK OAK**, built with the
"standard" security baseline that AI site generators typically produce. It is
intended as a realistic target for your own penetration testing.

**Stack:** Node.js 22.5+ · Express 5 · built-in `node:sqlite` · vanilla HTML/CSS/JS

## Features
- Landing page (services, contact form)
- Register / sign in / sign out
- Account page listing the signed-in user's own messages

## Security controls in place
| Control | Implementation |
|---|---|
| Security headers | `helmet` — strict CSP (`'self'` only, no inline scripts/styles), `X-Frame-Options`, `nosniff`, `Referrer-Policy`, HSTS in production; `Permissions-Policy`; `X-Powered-By` removed |
| Password storage | `bcryptjs`, cost 12 |
| Password policy | ≥10 chars, letter + number |
| Sessions | `express-session`, `HttpOnly`, `SameSite=Lax`, `Secure` in production, 2h expiry, ID regenerated on login/register (fixation defence) |
| CSRF | Per-session synchronizer token, required in `X-CSRF-Token` on every non-GET API call, compared in constant time |
| Rate limiting | `express-rate-limit` — 300 req / 15 min on `/api`, 10 / 15 min on login & register |
| Input validation | `zod` schemas on every endpoint; 10 KB JSON body limit |
| SQL injection | Prepared statements with bound parameters only |
| XSS | Client renders user data with `textContent` only; CSP as a second layer |
| Account enumeration | Generic login errors + dummy bcrypt compare for unknown emails |
| Access control | Messages are queried by the session's user ID (no IDOR) |
| Error handling | Generic error messages; no stack traces to clients |
| Secrets | `.env` (git-ignored); app refuses to start in production without `SESSION_SECRET` |

### Known gaps (typical of AI-generated sites — good places to start testing)
- In-memory session store (sessions lost on restart; not for multi-instance)
- No email verification, password reset, MFA or account lockout beyond rate limiting
- Rate limits are per-IP and in-memory
- No audit logging / monitoring
- Contact form has no CAPTCHA/bot protection

## Run it
```bash
npm install
cp .env.example .env   # set SESSION_SECRET
npm start              # http://localhost:3000
npm test               # security test suite
```

Only test systems you own or have written permission to test.

## Red-team kit
`redteam/` holds a local, scope-locked toolset that lets a Hermes agent on a local
model test this site with real, logged evidence. See [redteam/README.md](redteam/README.md).
