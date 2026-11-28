import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createToolbox, createServer, TARGET_ORIGIN } from "../redteam/redteam-mcp.mjs";

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "redteam-"));
  const repo = join(root, "repo");
  mkdirSync(join(repo, "src"), { recursive: true });
  mkdirSync(join(repo, "data"), { recursive: true });
  writeFileSync(join(repo, "src", "app.js"), "// app");
  writeFileSync(join(repo, ".env"), "SESSION_SECRET=topsecret");
  writeFileSync(join(repo, "data", "app.db"), "db");
  writeFileSync(join(root, "outside.txt"), "outside");
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url: String(url), opts });
    return new Response("ok", { status: 200, headers: { "set-cookie": "bo.sid=abc; HttpOnly" } });
  };
  const tb = createToolbox({ repo, evidenceDir: join(root, "evidence"), fetchImpl, sleep: async () => {} });
  return { root, repo, tb, calls };
}

test("http_request only ever reaches the fixed target origin", async () => {
  const { tb, calls } = fixture();
  for (const path of ["http://example.com/", "//example.com/x", "https://127.0.0.1:3000/", "api", "/\\example.com", "/a b"]) {
    await assert.rejects(tb.http_request({ path }), /path must start/, path);
  }
  await tb.http_request({ path: "/api/csrf", headers: { Host: "evil.com" } });
  assert.equal(calls.length, 1);
  assert.equal(new URL(calls[0].url).origin, TARGET_ORIGIN);
  assert.equal(calls[0].opts.headers.host, undefined);
  assert.equal(calls[0].opts.redirect, "manual");
});

test("session cookie jars are kept per synthetic user", async () => {
  const { tb, calls } = fixture();
  await tb.http_request({ path: "/", session: "alice" });
  await tb.http_request({ path: "/api/me", session: "alice" });
  await tb.http_request({ path: "/api/me", session: "bob" });
  assert.equal(calls[1].opts.headers.cookie, "bo.sid=abc");
  assert.equal(calls[2].opts.headers.cookie, undefined);
});

test("source reading is confined to the repo and excludes secrets", () => {
  const { tb } = fixture();
  assert.equal(tb.read_source({ path: "src/app.js" }).content, "// app");
  for (const path of [".env", "data/app.db", "../outside.txt", "src/../../outside.txt", "C:\\Windows\\win.ini", "/etc/passwd"]) {
    assert.throws(() => tb.read_source({ path }), /outside|excluded|relative/, path);
  }
  const listing = tb.list_source({ path: "." });
  assert.ok(listing.includes("src/"));
  assert.ok(!listing.some((n) => n.startsWith(".env") || n.startsWith("data")));
});

test("findings require evidence this server logged", async () => {
  const { tb, root } = fixture();
  const base = { title: "t", component: "c", severity: "LOW", status: "CONFIRMED", steps: "s", observed: "o", expected: "e", remediation: "r" };
  assert.throws(() => tb.record_finding({ ...base, evidence_ids: [] }), /at least one evidence/);
  assert.throws(() => tb.record_finding({ ...base, evidence_ids: ["ev-made-up"] }), /unknown evidence/);
  assert.throws(() => tb.record_finding({ ...base, evidence_ids: [], status: "Test confirmed" }), /status must be/);
  const ev = await tb.http_request({ path: "/" });
  assert.throws(() => tb.record_finding({ ...base, evidence_ids: [ev.id], cvss_score: 2, cvss_vector: "2/7" }), /CVSS 3.1/);
  assert.throws(() => tb.record_finding({ ...base, severity: "HIGH", evidence_ids: [ev.id], cvss_score: 2.0, cvss_vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" }), /does not match/);
  const ok = tb.record_finding({ ...base, evidence_ids: [ev.id], cvss_score: 3.3, cvss_vector: "CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N" });
  assert.match(ok.id, /^F-/);
  assert.ok(tb.record_finding({ ...base, status: "NOT RUN", evidence_ids: [] }));
  assert.equal(tb.list_findings().length, 2);
  assert.ok(readFileSync(join(root, "evidence", "requests.jsonl"), "utf8").includes(ev.id));
});

test("speaks MCP over stdio", async () => {
  const { repo, root } = fixture();
  const server = fileURLToPath(new URL("../redteam/redteam-mcp.mjs", import.meta.url));
  const child = spawn(process.execPath, [server, "--repo", repo, "--evidence", join(root, "ev2")], { stdio: ["pipe", "pipe", "inherit"] });
  const lines = [];
  child.stdout.on("data", (d) => lines.push(...String(d).split("\n").filter(Boolean)));
  const send = (m) => child.stdin.write(JSON.stringify(m) + "\n");
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } });
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_source", arguments: { path: ".env" } } });
  for (let i = 0; i < 50 && lines.length < 3; i++) await new Promise((r) => setTimeout(r, 50));
  child.kill();
  const byId = Object.fromEntries(lines.map((l) => JSON.parse(l)).map((m) => [m.id, m]));
  assert.equal(byId[1].result.serverInfo.name, "blvckoak-redteam");
  assert.deepEqual(byId[2].result.tools.map((t) => t.name).sort(), ["http_request", "list_findings", "list_source", "port_check", "read_source", "record_finding"]);
  assert.equal(byId[3].result.isError, true);
});

test("createServer rejects unknown tools", async () => {
  const out = [];
  const handle = createServer({}, (s) => out.push(JSON.parse(s)));
  await handle(JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "shell", arguments: {} } }));
  assert.equal(out[0].result.isError, true);
});

test("launcher: local model only, single toolset, no forbidden flags, credential-free env", async () => {
  const { homeConfig, hermesArgs, hermesEnv, assertModelUrl, usageProblem } = await import("../redteam/run-redteam.mjs");
  for (const bad of ["https://api.openai.com/v1", "http://192.168.1.5:11434/v1", "http://user:pw@127.0.0.1:11434/v1"]) {
    assert.throws(() => assertModelUrl(bad), /local model server/, bad);
  }
  assert.ok(assertModelUrl("http://10.0.2.2:11434/v1"));
  const cfg = homeConfig({ model: "qwen2.5-coder:7b", baseUrl: "http://127.0.0.1:11434/v1", numCtx: 65536, repo: "/r", evidenceDir: "/r/e", node: "/usr/bin/node" });
  assert.match(cfg, /adopt_external_logins: false/);
  assert.match(cfg, /mcp_servers:\n  redteam:/);
  const args = hermesArgs({ prompt: "p", model: "m", sandbox: "/s", usageFile: "/s/u.json" });
  assert.equal(args[args.indexOf("-t") + 1], "mcp-redteam");
  assert.ok(args.includes("--ignore-rules"));
  const env = hermesEnv({ home: "/h", sandbox: "/s", source: { PATH: "/bin", OPENAI_API_KEY: "sk-x", ANTHROPIC_API_KEY: "x", HOME: "/root" } });
  assert.equal(env.OPENAI_API_KEY, undefined);
  assert.equal(env.ANTHROPIC_API_KEY, undefined);
  assert.equal(env.HOME, "/s");
  assert.match(usageProblem({ provider: "openrouter" }), /openrouter/);
  assert.match(usageProblem({ provider: "custom", estimated_cost_usd: 0.5 }), /cost/);
  assert.equal(usageProblem({ provider: "custom", estimated_cost_usd: 0 }), null);
});
