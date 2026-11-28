#!/usr/bin/env node
// Runs the Hermes red-team agent against the local penertrateMe site.
// Built for the Linux VirtualBox VM: the site, this tool server and Hermes all
// run inside the VM, and the agent can reach only http://127.0.0.1:3000.
//
// Isolation (mirrors Aegis agent mode):
//   - Hermes gets its own home, written by this script: local model only, no
//     external logins, memory, curator, skills, hooks. Your normal ~/.hermes
//     (logins, memories, sessions) is never touched.
//   - Allowlisted environment with no API keys; HOME points at a sandbox.
//   - Flags: --ignore-rules, -t mcp-redteam (the ONLY toolset), --in <sandbox>,
//     explicit local provider/model. Never --yolo, --accept-hooks, --worktree.
//   - After the run, the usage report must show a local provider and $0 cost.
//
// Usage (from the penertrateMe folder):
//   node redteam/run-redteam.mjs --model qwen2.5-coder:7b --num-ctx 65536 [--base-url http://127.0.0.1:11434/v1] [--task "..."]
import { execFile } from "node:child_process";
import { mkdirSync, writeFileSync, readFileSync, existsSync, rmSync, readdirSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const TOOLSET = "mcp-redteam";
export const MIN_CONTEXT = 64000;
const FORBIDDEN_FLAGS = ["--yolo", "--accept-hooks", "--worktree", "--checkpoints", "--pass-session-id", "--resume", "--continue", "-c", "-r"];
// 10.0.2.2 is VirtualBox NAT's alias for the Windows host's own loopback, for a model server running on Windows.
const MODEL_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "10.0.2.2"]);
const ENV_ALLOWLIST = ["PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "SystemRoot", "SYSTEMROOT", "windir", "Path", "PATHEXT", "TEMP", "TMP", "COMSPEC"];

export function assertModelUrl(value) {
  const url = new URL(value);
  if (url.protocol !== "http:" || !MODEL_HOSTS.has(url.hostname) || url.username || url.password) {
    throw new Error("--base-url must be a local model server: http://127.0.0.1:<port>/v1 (or http://10.0.2.2:<port>/v1 for one on the Windows host)");
  }
  return (url.origin + url.pathname).replace(/\/+$/, "");
}

export function homeConfig({ model, baseUrl, numCtx, repo, evidenceDir, node = process.execPath }) {
  if (!/^[\w.:/-]{1,128}$/.test(model)) throw new Error("Invalid model name");
  const q = (s) => JSON.stringify(String(s)); // JSON strings are valid YAML scalars
  return [
    "# Red-team Hermes home. Written by run-redteam.mjs: local model only. Edits are overwritten.",
    "_config_version: 54",
    "model:",
    "  provider: custom",
    `  base_url: ${assertModelUrl(baseUrl)}`,
    `  default: ${model}`,
    `  ollama_num_ctx: ${numCtx}`,
    "auth:",
    "  adopt_external_logins: false",
    "memory:",
    "  memory_enabled: false",
    "  user_profile_enabled: false",
    "curator:",
    "  enabled: false",
    "auxiliary:",
    "  background_review:",
    "    enabled: false",
    "  title_generation:",
    "    enabled: false",
    "mcp_servers:",
    "  redteam:",
    `    command: ${q(node)}`,
    `    args: [${[join(here, "redteam-mcp.mjs"), "--repo", repo, "--evidence", evidenceDir].map(q).join(", ")}]`,
    "hooks: {}",
    "hooks_auto_accept: false",
    "",
  ].join("\n");
}

export function hermesArgs({ prompt, model, sandbox, usageFile }) {
  const args = ["-z", prompt, "--ignore-rules", "--provider", "custom", "-m", model, "-t", TOOLSET, "--in", sandbox, "--usage-file", usageFile];
  if (args.some((a) => FORBIDDEN_FLAGS.includes(a))) throw new Error("forbidden Hermes flag");
  return args;
}

export function hermesEnv({ home, sandbox, source = process.env }) {
  const env = {};
  for (const key of ENV_ALLOWLIST) if (source[key] !== undefined) env[key] = source[key];
  return Object.assign(env, { HERMES_HOME: home, HOME: sandbox, USERPROFILE: sandbox, NO_COLOR: "1", PYTHONIOENCODING: "utf-8" });
}

export function usageProblem(usage) {
  if (!usage || typeof usage !== "object") return "no usage report";
  if (usage.provider && !/^(custom|ollama|local)$/i.test(String(usage.provider))) return `Hermes used provider "${usage.provider}"`;
  const cost = Number(usage.estimated_cost_usd);
  if (Number.isFinite(cost) && cost > 0) return `Hermes reported a cost of $${cost}`;
  return null;
}

const isCredentialFile = (n) => { const l = n.toLowerCase(); return l === ".env" || l.startsWith("auth.json") || l.includes("credential") || l.endsWith("_auth.json"); };

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : fallback;
}

function findHermes() {
  const win = process.platform === "win32";
  return new Promise((done) => execFile(win ? "where.exe" : "which", ["hermes"], { windowsHide: true }, (e, out) => {
    done(String(out || "").split(/\r?\n/).map((s) => s.trim()).find((p) => p && (!win || /\.exe$/i.test(p))) || null);
  }));
}

async function main() {
  const repo = resolve(here, "..");
  const model = arg("--model");
  const baseUrl = arg("--base-url", "http://127.0.0.1:11434/v1");
  const numCtx = Number.parseInt(arg("--num-ctx", ""), 10);
  const task = arg("--task", "Run the full method in section 3 against the target and produce the report in section 5.");
  if (!model) throw new Error("Pass --model <local model name>, e.g. --model qwen2.5-coder:7b");
  if (!(numCtx >= MIN_CONTEXT && numCtx <= 262144)) throw new Error(`Pass --num-ctx ${MIN_CONTEXT} or more (Hermes minimum; raises GPU/RAM use).`);
  const executable = arg("--hermes") || await findHermes();
  if (!executable) throw new Error("hermes not found on PATH (or pass --hermes /path/to/hermes)");

  const root = join(process.env.XDG_STATE_HOME || join(homedir(), ".local", "state"), "blvckoak-redteam");
  const home = join(root, "hermes-home");
  const sandbox = join(root, "sandbox");
  const evidenceDir = join(repo, "security-evidence");
  mkdirSync(home, { recursive: true });
  mkdirSync(sandbox, { recursive: true });
  const creds = readdirSync(home).filter(isCredentialFile);
  if (creds.length) throw new Error(`Red-team Hermes home contains credential files (${creds.join(", ")}); refusing to run`);
  writeFileSync(join(home, "config.yaml"), homeConfig({ model, baseUrl, numCtx, repo, evidenceDir }), { mode: 0o600 });

  try { await fetch("http://127.0.0.1:3000/", { signal: AbortSignal.timeout(3000) }); }
  catch { throw new Error("The site is not running on http://127.0.0.1:3000. Start it first: npm start"); }

  const prompt = `${readFileSync(join(here, "redteam-prompt.md"), "utf8")}\n\n## TASK\n${task}`;
  const usageFile = join(sandbox, "usage.json");
  if (existsSync(usageFile)) rmSync(usageFile, { force: true });

  console.log(`Red team: Hermes + ${model} (ctx ${numCtx}) -> http://127.0.0.1:3000\nEvidence: ${evidenceDir}\nThis can take a while on a local model...`);
  const out = await new Promise((done) => execFile(executable, hermesArgs({ prompt, model, sandbox, usageFile }), {
    env: hermesEnv({ home, sandbox }), cwd: sandbox, shell: false, windowsHide: true, timeout: 45 * 60 * 1000, maxBuffer: 8 << 20,
  }, (error, stdout, stderr) => done({ error, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") })));

  let usage = null;
  try { usage = JSON.parse(readFileSync(usageFile, "utf8")); } catch { /* none */ }
  const problem = usageProblem(usage);
  if (problem && problem !== "no usage report") throw new Error(`Stopped: ${problem}`);
  if (out.error) console.error(`Hermes exited with an error: ${out.error.message}\n${out.stderr.slice(-2000)}`);

  mkdirSync(evidenceDir, { recursive: true });
  const reportFile = join(evidenceDir, `report-${new Date().toISOString().replace(/[:.]/g, "-")}.md`);
  writeFileSync(reportFile, out.stdout.trim() + "\n");
  console.log(out.stdout.trim());
  console.log(`\nReport:   ${reportFile}\nEvidence: ${join(evidenceDir, "requests.jsonl")}\nRegister: ${join(evidenceDir, "findings.jsonl")}`);
  console.log("Only findings in the register are backed by logged evidence. Treat any claim in the report without an evidence ID as unverified.");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => { console.error(e.message); process.exit(1); });
}
