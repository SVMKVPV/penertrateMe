'use strict';
// SQLite via Node's built-in driver. Every query uses prepared statements
// with bound parameters, never string concatenation (SQL injection defence).
const path = require('node:path');
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');

const dbFile = process.env.DATABASE_FILE || path.join(__dirname, '..', 'data', 'app.db');
if (dbFile !== ':memory:') fs.mkdirSync(path.dirname(dbFile), { recursive: true });

const db = new DatabaseSync(dbFile);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    name       TEXT NOT NULL,
    email      TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

module.exports = {
  createUser: (email, name, hash) =>
    db.prepare('INSERT INTO users (email, name, password_hash) VALUES (?, ?, ?)').run(email, name, hash),
  findUserByEmail: (email) =>
    db.prepare('SELECT id, email, name, password_hash FROM users WHERE email = ?').get(email),
  findUserById: (id) =>
    db.prepare('SELECT id, email, name, created_at FROM users WHERE id = ?').get(id),
  addMessage: (userId, name, email, body) =>
    db.prepare('INSERT INTO messages (user_id, name, email, body) VALUES (?, ?, ?, ?)').run(userId, name, email, body),
  // Scoped to the owner: a user can only ever read their own messages (no IDOR).
  messagesForUser: (userId) =>
    db.prepare('SELECT id, body, created_at FROM messages WHERE user_id = ? ORDER BY id DESC LIMIT 50').all(userId),
};
