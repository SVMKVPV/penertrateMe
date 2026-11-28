# Red-team kit (Hermes, local, scope-locked)

Lets a Hermes agent on a local model actually test this site, instead of
guessing. Everything runs inside your Linux VirtualBox VM: the site, the tool
server and Hermes. Nothing leaves the VM.

## What the agent can do (and nothing else)
| Tool | Limit (enforced in code) |
|---|---|
| `http_request` | Only `http://127.0.0.1:3000`. Paths only, no URLs, no redirects, Host can't be changed, max 5 req/s. Every call is logged with an evidence ID |
| `port_check` | Only `127.0.0.1`, fixed port list |
| `list_source` / `read_source` | Read-only, this repo only. No `.env`, databases, `.git`, `node_modules`, evidence or this kit |
| `record_finding` | Refused unless it cites evidence IDs the server really logged, a valid CVSS 3.1 vector, and a severity that matches the score |
| `list_findings` | Reads the register |

No shell, no file writes, no web, no other hosts. Hermes runs with only this
toolset (`-t mcp-redteam`), its own isolated home (no logins, memory, skills or
hooks), no API keys in its environment, and a check that the run used a local
model at $0.

## Set up in the VM (once)
```bash
# Node.js 22.5+ (for node:sqlite). Check: node -v
git clone https://github.com/SVMKVPV/penertrateMe.git
cd penertrateMe
npm install
cp .env.example .env
sed -i "s/^SESSION_SECRET=.*/SESSION_SECRET=$(node -e "console.log(require('crypto').randomBytes(48).toString('hex'))")/" .env
npm test
```

## Run
Terminal 1 — the site:
```bash
npm start            # http://127.0.0.1:3000
```
Terminal 2 — the agent:
```bash
node redteam/run-redteam.mjs --model qwen2.5-coder:7b --num-ctx 65536
```
- `--model` — a model your local server has (`ollama list`).
- `--num-ctx` — Hermes needs at least 64000. Bigger uses more RAM/VRAM.
- `--base-url` — default `http://127.0.0.1:11434/v1` (Ollama in the VM). If
  Ollama runs on the Windows host instead, use `http://10.0.2.2:11434/v1`
  (VirtualBox NAT's address for the host).
- `--task "..."` — narrow the run, e.g. `--task "Test only CSRF and record findings."`

## Results
In `security-evidence/` (git-ignored):
- `requests.jsonl` — every request and response, with evidence IDs.
- `findings.jsonl` — the register. Only these are evidence-backed.
- `report-*.md` — the agent's written report. Any claim without an evidence ID is unverified.

To start fresh, delete `security-evidence/` and restart the site (resets rate limits).

## Expectations
Small local models (3B–7B) are weak at multi-step tool use. Expect partial
coverage and some NOT RUN items; the kit's job is to make sure what it *does*
report is real. Compare against `npm test`, which checks the same controls.
