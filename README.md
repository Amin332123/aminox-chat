# ✳ AMINOX Chat + 🧰 Tools

A Claude-style chat interface for my own LLM — **Qwen3-4B-Instruct-2507 (Q4_0)** running with
**llama.cpp** on an Oracle Cloud ARM VM, behind a per-user API-key gateway — **plus 36 local tools**
so AMINOX can actually *do things on my Ubuntu laptop*: time, calculator, security check,
open/close ports, processes, files, services, and more.

- Streaming answers, Markdown, code blocks, conversation history, temperature, tok/s badge
- 🧰 **Tools drawer** + status pill (online/offline) — click an example to run it
- Ask in plain words: *"security check"*, *"is port 8080 open?"*, *"close port 3000"*,
  *"what tools do you have?"*
- Tool cards in chat: running spinner → result → expandable raw JSON
- ⚠️ Dangerous actions always ask for confirmation first
- Pure HTML + CSS + JS + one stdlib-only Python file — no build step, no pip installs

## Architecture

The browser alone cannot touch your machine — so there are two connections:

```
                        ┌─ HTTPS + Bearer API key ─► Cloudflare Tunnel ─► gateway ─► llama-server
Browser (this app) ─────┤                                                            Qwen3-4B (brain)
                        └─ http://127.0.0.1:8765 + token ─► tools_server.py (hands, your laptop)
```

- **Brain:** your LLM on the VM. It also receives the tool catalog in its system prompt, so if
  you ask *"what tools do you have?"* it knows — and it is instructed never to invent tool results.
- **Hands:** `tools_server.py` on your laptop. Fixed allowlist of tools, no arbitrary shell.

## Run it (one command)

```bash
git pull
python3 tools_server.py        # or: ./start-aminox.sh
```

Then open **<http://127.0.0.1:8765>**. That's it — the tool server serves the UI itself and
injects its token into the page automatically. The pill in the top bar should say
**Tools ● online**.

> Old flow still works: `python3 -m http.server 8000` + open <http://localhost:8000>, but then
> you must also run `tools_server.py` and paste the token it prints into
> **Settings → Tool token**. Time / calculator / password / hash / UUID / converter also work
> in-browser as a fallback when the tool server is offline.

First time, set your LLM API URL + key in **Settings** (bottom-left) → **Test connection** → **Save**.
Stored only in your browser's localStorage.

## Tools (36)

### Everyday
| Tool | Try saying |
|---|---|
| Time & date | `What time is it?` |
| Calculator (safe, no code execution) | `Calculate 23*17 + sqrt(144)` or just `23*17` |
| Unit converter | `Convert 10 km to miles` · `Convert 100 celsius to fahrenheit` |
| Text stats | `Count words in: hello world` |
| Password generator | `Generate a password` |
| Password strength (never saved/logged) | `Check password strength: ••••` |
| Hash text | `Hash hello with sha256` |
| Encode / decode | `Base64 encode hello` |
| UUID generator | `Generate a UUID` |
| Weather (Open-Meteo, no key) | `Weather in Marrakech` |
| Save a note ⚠️ | `Note: buy a new SSD` → `~/Documents/AMINOX-notes.md` |
| Search notes | `Search my notes for SSD` |

### Machine
| Tool | Try saying |
|---|---|
| System info | `System info` |
| Disk usage | `Disk space` |
| Top processes | `Top processes` |
| Find process | `Find process chrome` |
| Kill process ⚠️ | `Kill process 1234` |
| Battery | `Battery info` |
| Find files (under ~, secrets folders skipped) | `Find file report.pdf` |
| Git status | `Git status ~/projects/aminox-chat` |
| Service status | `Is ssh service running?` |
| Start/stop/restart service ⚠️ | `Restart ssh service` |
| Open app ⚠️ | `Open terminal` (files / code / browser / calculator too) |
| Lock screen ⚠️ | `Lock my screen` |

### Network & security
| Tool | Try saying |
|---|---|
| Network info | `Network info` · `My IP` |
| Ping | `Ping google.com` |
| Check website (status, redirects, TLS expiry) | `Check website https://example.com` |
| DNS lookup | `DNS lookup example.com` |
| Open ports (exposed ⚠️ vs local-only ✅) | `Show open ports` |
| Check a port | `Is port 8080 open?` |
| Common ports scan | `Check common ports` |
| Firewall status | `Firewall status` |
| Open port (firewall) ⚠️ | `Open port 3000` |
| Close port (firewall) ⚠️ | `Close port 3000` |
| Security check (score /100 + fixes) | `Security check` |
| Check updates | `Check for updates` |

⚠️ = confirmation modal first, enforced by the server too (not just the UI).

## Open port vs close port — read this once

- **A port is "open"** when a program is *listening* on it. `Show open ports` lists them:
  `0.0.0.0` / `[::]` = **exposed** to your network ⚠️ · `127.0.0.1` = **local-only** ✅ (safe).
- **`Open port 3000`** = `sudo ufw allow 3000/tcp` — the *firewall* lets network traffic in.
  It does **not** start any program. If something listens there, your network can now reach it.
- **`Close port 3000`** = `sudo ufw deny 3000/tcp` — the firewall blocks network access.
  The program may **still be listening locally**. To stop it completely, kill the process
  (`Kill process PID`) or stop its service.
- Firewall commands need sudo. AMINOX **never asks for your sudo password**: it tries
  passwordless sudo (`sudo -n`), and if that fails it gives you the exact command to run
  yourself in a terminal.

## Security model

- Tool server binds **127.0.0.1 only** — nothing on your network can reach it.
- **Per-install token** in `~/.aminox-tools-token` (chmod 600), required on every API call.
  Injected into the page only when the tool server serves it; CORS only allows
  `localhost:8000` / `127.0.0.1:8000`; Host header is validated (DNS-rebinding guard).
- **No arbitrary shell, ever.** Fixed tool allowlist, subprocess with argument lists
  (never `shell=True`), every argument validated (port range, hostname, paths must be
  under `$HOME`, service-name regex…). The calculator is an AST evaluator — injection
  attempts like `__import__('os')` fail safely.
- **Confirmations** for state-changing tools are enforced server-side (`confirm:true` required).
- **Audit log** at `~/.aminox-tools.log` (tool + args, passwords redacted).
- Passwords you strength-check are redacted in chat history and never sent to the LLM;
  generated passwords are shown only in the tool card, never stored in history.
- `config.js` is deliberately **not served** by the tool server (it may contain your API key).
  Use the Settings UI instead.
- LLM side unchanged: `llama-server` binds `127.0.0.1` on the VM, gateway checks hashed API
  keys, rate-limits, caps `max_tokens`. Never commit or share your API key; if it leaks,
  revoke and recreate it.

## Configuration

Settings UI (easiest) or `config.js`:

```bash
cp config.example.js config.js   # gitignored — your key never gets committed
```

| Setting | Example |
|---|---|
| API base URL | `https://your-tunnel.trycloudflare.com/v1` |
| API key | `sk-amine-…` (generated on the VM) |
| Model | `qwen3-4b-fast` |
| Tool server URL | `http://127.0.0.1:8765` |
| Tool token | auto-filled via the tool server; paste only for the port-8000 flow |

## Server side (Oracle VM)

```bash
~/start-llm.sh                                   # llama-server + gateway (tmux)
~/llm-gateway/cloudflared tunnel --url http://127.0.0.1:8081
cd ~/llm-gateway && python3 manage_keys.py list  # create / list / revoke API keys
```
