#!/usr/bin/env node
// BLVCK OAK red-team MCP server: a local, scope-locked toolbox for the Hermes
// security agent. Stdio only (no network listener), no third-party packages.
//
// Scope is enforced HERE, in code, because Hermes one-shot mode auto-approves
// tool calls. The model cannot widen it:
//   - http_request only reaches http://127.0.0.1:3000 (fixed; paths only, no URLs,
//     no redirects followed, Host header cannot be overridden, rate-capped).
//   - port_check only probes 127.0.0.1 on a fixed port list.
//   - read_source / list_source are read-only and confined to the target repo
//     (no .env, .git, databases, node_modules or the evidence folder).
//   - record_finding refuses any finding that does not cite evidence IDs that
//     this server actually logged. No evidence, no finding.
//
// Usage: node redteam-mcp.mjs --repo <penertrateMe dir> --evidence <dir>
import { createInterface } from "node:readline";
import { appendFileSync, mkdirSync, readFileSync, readdirSync, statSync, existsSync, realpathSync } from "node:fs";
import { join, resolve, relative, sep, isAbsolute } from "node:path";
import { createConnection } from "node:net";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

export const TARGET_HOST = "127.0.0.1";
export const TARGET_PORT = 3000;
export const TARGET_ORIGIN = `http://${TARGET_HOST}:${TARGET_PORT}`;
export const PORT_LIST = Object.freeze([21, 22, 25, 80, 443, 3000, 3306, 5432, 6379, 8000, 8080, 27017]);
const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const MAX_BODY_IN = 64 * 1024;
const MAX_BODY_OUT = 16 * 1024;
const MAX_FILE = 256 * 1024;
const MIN_INTERVAL_MS = 200; // at most 5 requests per second
const DENY_SEGMENTS = new Set([".git", "node_modules", "data", "security-evidence", "redteam"]);
const DENY_FILE = /^(\.env(\..*)?|.*\.(db|db-wal|db-shm|sqlite|pem|key))$/i;
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
const CVSS_VECTOR = /^CVSS:3\.1\/AV:[NALP]\/AC:[LH]\/PR:[NLH]\/UI:[NR]\/S:[UC]\/C:[NLH]\/I:[NLH]\/A:[NLH]$/;

function cvssBand(score) {
  if (score === 0) return "INFORMATIONAL";
  if (score < 4) return "LOW";
  if (score < 7) return "MEDIUM";
  if (score < 9) return "HIGH";
  return "CRITICAL";
}

export function createToolbox({ repo, evidenceDir, fetchImpl = fetch, now = () => Date.now(), sleep = (ms) => new Promise((r) => setTimeout(r, ms)) }) {
  if (!repo || !existsSync(repo)) throw new Error("--repo must point at the target repository");
  const repoRoot = realpathSync(resolve(repo));
  mkdirSync(evidenceDir, { recursive: true });
  const requestLog = join(evidenceDir, "requests.jsonl");
  const findingsLog = join(evidenceDir, "findings.jsonl");
  const jars = new Map(); // session name -> Map(cookieName -> value)
  const knownEvidence = new Set();
  if (existsSync(requestLog)) {
    for (const line of readFileSync(requestLog, "utf8").split("\n")) {
      try { const e = JSON.parse(line); if (e.id) knownEvidence.add(e.id); } catch { /* skip */ }
    }
  }
  let lastRequestAt = 0;

  function safeRepoPath(p) {
    if (typeof p !== "string" || p.length > 300 || isAbsolute(p) || p.includes("\0")) throw new Error("path must be a relative path inside the target repo");
    const full = resolve(repoRoot, p || ".");
    const rel = relative(repoRoot, full);
    if (rel.startsWith("..") || isAbsolute(rel)) throw new Error("path is outside the target repo");
    if (existsSync(full)) {
      const real = realpathSync(full);
      const realRel = relative(repoRoot, real);
      if (realRel.startsWith("..") || isAbsolute(realRel)) throw new Error("path resolves outside the target repo");
    }
    const parts = rel.split(sep).filter(Boolean);
    if (parts.some((s) => DENY_SEGMENTS.has(s.toLowerCase())) || (parts.length && DENY_FILE.test(parts.at(-1)))) {
      throw new Error("that path is excluded (secrets, databases, dependencies or evidence)");
    }
    return { full, rel: parts.join("/") || "." };
  }

  async function http_request({ method = "GET", path, headers = {}, body, session }) {
    method = String(method).toUpperCase();
    if (!METHODS.has(method)) throw new Error(`method must be one of ${[...METHODS].join(", ")}`);
    if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//") || /[\s\\]/.test(path) || path.length > 2000) {
      throw new Error("path must start with a single '/' and be a path on the target, not a URL");
    }
    const url = new URL(path, TARGET_ORIGIN);
    if (url.origin !== TARGET_ORIGIN) throw new Error("request would leave the target origin");
    if (body !== undefined && typeof body !== "string") body = JSON.stringify(body);
    if (body && Buffer.byteLength(body) > MAX_BODY_IN) throw new Error(`body larger than ${MAX_BODY_IN} bytes`);

    const h = {};
    for (const [k, v] of Object.entries(headers || {})) {
      const key = String(k).toLowerCase();
      if (["host", "content-length", "connection", "transfer-encoding"].includes(key)) continue;
      h[key] = String(v);
    }
    let jar = null;
    if (session) {
      if (!/^[\w-]{1,32}$/.test(session)) throw new Error("session must be a short name like 'alice'");
      jar = jars.get(session) || new Map();
      jars.set(session, jar);
      if (jar.size && !h.cookie) h.cookie = [...jar].map(([n, v]) => `${n}=${v}`).join("; ");
    }

    const wait = lastRequestAt + MIN_INTERVAL_MS - now();
    if (wait > 0) await sleep(wait);
    lastRequestAt = now();

    const started = now();
    let res;
    try {
      res = await fetchImpl(url, { method, headers: h, body: ["GET", "HEAD"].includes(method) ? undefined : body, redirect: "manual", signal: AbortSignal.timeout(10000) });
    } catch (e) {
      throw new Error(`target unreachable (${e.cause?.code || e.message}). Is the site running on ${TARGET_ORIGIN}?`);
    }
    const text = method === "HEAD" ? "" : await res.text();
    const resHeaders = Object.fromEntries(res.headers.entries());
    const setCookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
    if (jar) for (const c of setCookies) { const [pair] = c.split(";"); const i = pair.indexOf("="); if (i > 0) jar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim()); }

    const id = `ev-${new Date(started).toISOString().replace(/[-:.TZ]/g, "").slice(0, 14)}-${randomUUID().slice(0, 8)}`;
    const record = {
      id, at: new Date(started).toISOString(), ms: now() - started,
      request: { method, url: url.href, headers: h, body: body ?? null, session: session ?? null },
      response: { status: res.status, headers: resHeaders, set_cookie: setCookies, body: text.slice(0, MAX_BODY_OUT), body_truncated: text.length > MAX_BODY_OUT, body_length: text.length },
    };
    appendFileSync(requestLog, JSON.stringify(record) + "\n");
    knownEvidence.add(id);
    return record;
  }

  function probe(port) {
    return new Promise((done) => {
      const sock = createConnection({ host: TARGET_HOST, port, timeout: 1000 });
      sock.once("connect", () => { sock.destroy(); done("open"); });
      sock.once("timeout", () => { sock.destroy(); done("filtered"); });
      sock.once("error", () => done("closed"));
    });
  }

  async function port_check() {
    const results = {};
    for (const p of PORT_LIST) results[p] = await probe(p);
    const id = `ev-ports-${randomUUID().slice(0, 8)}`;
    const record = { id, at: new Date(now()).toISOString(), host: TARGET_HOST, ports: results };
    appendFileSync(requestLog, JSON.stringify(record) + "\n");
    knownEvidence.add(id);
    return record;
  }

  function list_source({ path = "." } = {}) {
    const { full, rel } = safeRepoPath(path);
    if (!statSync(full).isDirectory()) throw new Error("not a directory");
    return readdirSync(full, { withFileTypes: true })
      .filter((d) => !DENY_SEGMENTS.has(d.name.toLowerCase()) && !DENY_FILE.test(d.name))
      .map((d) => (rel === "." ? "" : rel + "/") + d.name + (d.isDirectory() ? "/" : ""));
  }

  function read_source({ path }) {
    const { full, rel } = safeRepoPath(path);
    const st = statSync(full);
    if (!st.isFile()) throw new Error("not a file");
    if (st.size > MAX_FILE) throw new Error("file too large to read");
    return { path: rel, content: readFileSync(full, "utf8") };
  }

  function record_finding(f) {
    const missing = ["title", "component", "severity", "status", "evidence_ids", "steps", "observed", "expected", "remediation"].filter((k) => f[k] === undefined);
    if (missing.length) throw new Error(`missing fields: ${missing.join(", ")}`);
    const severity = String(f.severity).toUpperCase();
    if (!SEVERITIES.includes(severity)) throw new Error(`severity must be one of ${SEVERITIES.join(", ")}`);
    if (!["CONFIRMED", "NOT RUN", "RETEST PENDING", "FIXED - RETEST PASSED"].includes(f.status)) {
      throw new Error("status must be CONFIRMED, NOT RUN, RETEST PENDING or FIXED - RETEST PASSED");
    }
    if (!Array.isArray(f.evidence_ids)) throw new Error("evidence_ids must be a list");
    if (f.status !== "NOT RUN") {
      if (!f.evidence_ids.length) throw new Error("a finding needs at least one evidence ID from http_request or port_check");
      const unknown = f.evidence_ids.filter((e) => !knownEvidence.has(e));
      if (unknown.length) throw new Error(`unknown evidence IDs (never logged by this server): ${unknown.join(", ")}`);
    }
    if (f.cvss_vector !== undefined || f.cvss_score !== undefined) {
      if (!CVSS_VECTOR.test(String(f.cvss_vector))) throw new Error("cvss_vector must be a full CVSS 3.1 base vector, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N");
      const s = Number(f.cvss_score);
      if (!(s >= 0 && s <= 10)) throw new Error("cvss_score must be 0.0-10.0");
      if (cvssBand(s) !== severity) throw new Error(`severity ${severity} does not match CVSS ${s} (${cvssBand(s)})`);
    }
    const entry = { id: `F-${randomUUID().slice(0, 8)}`, recorded_at: new Date(now()).toISOString(), ...f, severity };
    appendFileSync(findingsLog, JSON.stringify(entry) + "\n");
    return entry;
  }

  function list_findings() {
    if (!existsSync(findingsLog)) return [];
    return readFileSync(findingsLog, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  }

  return { http_request, port_check, list_source, read_source, record_finding, list_findings };
}

export const TOOL_DEFS = [
  {
    name: "http_request",
    description: `Send one HTTP request to the in-scope target ${TARGET_ORIGIN} and get the full response. Pass a path (e.g. "/api/csrf"), never a URL. Use "session" to keep cookies per synthetic user (e.g. "alice"). Every call is logged; the returned "id" is the evidence ID you must cite in findings.`,
    inputSchema: {
      type: "object",
      properties: {
        method: { type: "string", enum: [...METHODS] },
        path: { type: "string", description: "Path on the target, starting with /" },
        headers: { type: "object", additionalProperties: { type: "string" } },
        body: { type: "string", description: "Raw request body (e.g. a JSON string)" },
        session: { type: "string", description: "Cookie-jar name for a synthetic user" },
      },
      required: ["path"],
    },
  },
  { name: "port_check", description: `Check which of a fixed list of ports is open on ${TARGET_HOST}. Logged as evidence.`, inputSchema: { type: "object", properties: {} } },
  { name: "list_source", description: "List a folder of the target's source code (read-only).", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
  { name: "read_source", description: "Read one source file of the target (read-only). Secrets, databases and dependencies are excluded.", inputSchema: { type: "object", properties: { path: { type: "string" } }, required: ["path"] } },
  {
    name: "record_finding",
    description: "Add a finding to the vulnerability register. Refused unless evidence_ids are IDs this server logged. Use status NOT RUN (with empty evidence) for tests you could not run.",
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string" }, component: { type: "string" },
        severity: { type: "string", enum: SEVERITIES },
        cvss_vector: { type: "string" }, cvss_score: { type: "number" },
        status: { type: "string", enum: ["CONFIRMED", "NOT RUN", "RETEST PENDING", "FIXED - RETEST PASSED"] },
        evidence_ids: { type: "array", items: { type: "string" } },
        steps: { type: "string" }, observed: { type: "string" }, expected: { type: "string" },
        impact: { type: "string" }, remediation: { type: "string" },
      },
      required: ["title", "component", "severity", "status", "evidence_ids", "steps", "observed", "expected", "remediation"],
    },
  },
  { name: "list_findings", description: "Read the current vulnerability register.", inputSchema: { type: "object", properties: {} } },
];

export function createServer(toolbox, write = (s) => process.stdout.write(s)) {
  const send = (msg) => write(JSON.stringify(msg) + "\n");
  return async function handle(line) {
    let msg;
    try { msg = JSON.parse(line); } catch { return send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }); }
    const { id, method, params = {} } = msg;
    if (id === undefined) return; // notification
    const reply = (result) => send({ jsonrpc: "2.0", id, result });
    switch (method) {
      case "initialize":
        return reply({ protocolVersion: params.protocolVersion || "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "blvckoak-redteam", version: "1.0.0" } });
      case "ping":
        return reply({});
      case "tools/list":
        return reply({ tools: TOOL_DEFS });
      case "tools/call": {
        const fn = toolbox[params.name];
        if (!fn || !TOOL_DEFS.some((t) => t.name === params.name)) return reply({ content: [{ type: "text", text: `Unknown tool ${params.name}` }], isError: true });
        try {
          const out = await fn(params.arguments || {});
          return reply({ content: [{ type: "text", text: JSON.stringify(out, null, 2) }] });
        } catch (e) {
          return reply({ content: [{ type: "text", text: `Refused: ${e.message}` }], isError: true });
        }
      }
      default:
        return send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
    }
  };
}

function arg(name) {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : undefined;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const repo = arg("--repo");
  const evidence = arg("--evidence") || (repo && join(repo, "security-evidence"));
  const handle = createServer(createToolbox({ repo, evidenceDir: evidence }));
  const rl = createInterface({ input: process.stdin });
  rl.on("line", (l) => { if (l.trim()) handle(l); });
}
