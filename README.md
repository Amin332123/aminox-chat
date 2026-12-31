# ✳ AMINOX Chat

A Claude-style chat interface for my own LLM: **Qwen3-4B-Instruct-2507 (Q4_0)** running with
**llama.cpp** on an Oracle Cloud ARM VM (4 OCPU / 25 GB), behind a per-user API-key gateway
with rate limiting, exposed over HTTPS via Cloudflare Tunnel.

- Streaming answers, Markdown rendering, code blocks
- Conversation history saved in the browser (sidebar, delete, new chat)
- Temperature slider, live tok/s badge, copy button, stop button
- Settings UI for API URL / API key / model / system prompt
- Pure HTML + CSS + JS — no build step, no dependencies

## Architecture

```
Browser (this app)
   │  HTTPS + Bearer API key
   ▼
Cloudflare Tunnel ──► API gateway (keys, rate limit) ──► llama-server 127.0.0.1:8080
                                                              Qwen3-4B Q4_0 · ~14 tok/s
```

## Run it locally

```bash
git clone https://github.com/Amin332123/aminox-chat.git
cd aminox-chat
python3 -m http.server 8000
```

Then open <http://localhost:8000>.

## Configuration

Two ways, pick one:

**Option A — Settings UI (easiest):** open the app, click **Settings** (bottom-left),
paste your API base URL and API key, click **Test connection**, then **Save**.
Stored only in your browser's localStorage.

**Option B — config.js:**

```bash
cp config.example.js config.js
# edit config.js: set apiUrl and apiKey
```

`config.js` is gitignored, so your key is never committed.

| Setting | Example |
|---|---|
| API base URL | `https://your-tunnel.trycloudflare.com/v1` |
| API key | `sk-amine-…` (generated on the VM, see below) |
| Model | `qwen3-4b-fast` |

## Server side (Oracle VM)

```bash
# model server (tmux session "llm") + gateway (tmux session "gateway")
~/start-llm.sh

# public HTTPS tunnel
~/llm-gateway/cloudflared tunnel --url http://127.0.0.1:8081

# manage API keys
cd ~/llm-gateway
python3 manage_keys.py create friend1 20   # new key, 20 req/min
python3 manage_keys.py list
python3 manage_keys.py revoke friend1
```

## Security notes

- `llama-server` binds `127.0.0.1` only — never exposed directly.
- The gateway checks hashed API keys, rate-limits per key, caps `max_tokens`,
  and allows one generation at a time (4 CPU cores).
- Never commit or share your API key in chat/screenshots. If it leaks, revoke and recreate it.
