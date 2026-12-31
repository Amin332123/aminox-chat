// AMINOX chat — talks to your llama.cpp gateway (OpenAI-compatible API)
const $ = (id) => document.getElementById(id);

const DEFAULTS = {
  apiUrl: "https://seen-todd-dimensions-texts.trycloudflare.com/v1",
  apiKey: "",
  model: "qwen3-4b-fast",
  toolServerUrl: "http://127.0.0.1:8765",
  toolToken: "",
  systemPrompt:
    "You are AMINOX, a helpful AI assistant. Answer clearly and concisely, in simple words. " +
    "Be accurate: if you don't know something, say you don't know instead of inventing. " +
    "For code questions, give working code first, then a short explanation. " +
    "Use bullet points when listing things. Answer in the same language as the user.",
};

// config.js (optional, gitignored) can override defaults; Settings UI overrides both.
let config = { ...DEFAULTS, ...(window.AMINOX_CONFIG || {}) };
try {
  const saved = JSON.parse(localStorage.getItem("aminox-config") || "null");
  if (saved) config = { ...config, ...saved };
} catch (e) { /* ignore */ }

let chats = [];
try { chats = JSON.parse(localStorage.getItem("aminox-chats") || "[]"); } catch (e) { chats = []; }
let activeId = null;
let aborter = null;

function saveChats() { localStorage.setItem("aminox-chats", JSON.stringify(chats)); }
function activeChat() { return chats.find((c) => c.id === activeId); }

function newChat() {
  const chat = { id: Date.now().toString(), title: "New chat", messages: [] };
  chats.unshift(chat);
  activeId = chat.id;
  saveChats(); renderSidebar(); renderMessages();
  $("input").focus();
}

function renderSidebar() {
  const list = $("chatList");
  list.innerHTML = "";
  const q = ($("searchInput")?.value || "").toLowerCase();
  const visible = chats.filter((c) => !q || c.title.toLowerCase().includes(q) ||
    c.messages.some((m) => m.content.toLowerCase().includes(q)));
  if (!visible.length) {
    list.innerHTML = '<div class="chat-empty">No chats yet.<br>Start a new conversation ✳</div>';
  }
  for (const chat of visible) {
    const item = document.createElement("div");
    item.className = "chat-item" + (chat.id === activeId ? " active" : "");
    const title = document.createElement("span");
    title.className = "title"; title.textContent = chat.title;
    const del = document.createElement("button");
    del.className = "del"; del.textContent = "🗑"; del.title = "Delete chat";
    del.onclick = (e) => {
      e.stopPropagation();
      chats = chats.filter((c) => c.id !== chat.id);
      if (activeId === chat.id) activeId = chats[0]?.id || null;
      saveChats(); renderSidebar(); renderMessages();
    };
    item.append(title, del);
    item.onclick = () => { activeId = chat.id; renderSidebar(); renderMessages(); };
    list.appendChild(item);
  }
}

// Tiny safe Markdown renderer (escape first, then format)
function md(text) {
  let html = text
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  html = html.replace(/```(\w*)\n([\s\S]*?)(```|$)/g, (_, lang, code) =>
    `<pre><code>${code}</code></pre>`);
  html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
  html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/(?<!\*)\*([^*\n]+)\*(?!\*)/g, "<em>$1</em>");
  html = html.replace(/^### (.*)$/gm, "<h3>$1</h3>");
  html = html.replace(/^## (.*)$/gm, "<h2>$1</h2>");
  html = html.replace(/^# (.*)$/gm, "<h1>$1</h1>");
  html = html.replace(/^> (.*)$/gm, "<blockquote>$1</blockquote>");
  html = html.replace(/^---$/gm, "<hr>");
  html = html.replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  // tables: | a | b | rows
  html = html.replace(/((?:^\|.*\|\n?)+)/gm, (block) => {
    const rows = block.trim().split("\n").filter(r => !/^\|[\s:|-]+\|$/.test(r.trim()));
    if (rows.length < 2) return block;
    const cells = r => r.trim().replace(/^\||\|$/g, "").split("|").map(c => c.trim());
    const head = cells(rows[0]).map(c => `<th>${c}</th>`).join("");
    const body = rows.slice(1).map(r => "<tr>" + cells(r).map(c => `<td>${c}</td>`).join("") + "</tr>").join("");
    return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
  });
  html = html.replace(/^[-•] (.*)$/gm, "<li>$1</li>");
  html = html.replace(/(<li>[\s\S]*?<\/li>)/g, "<ul>$1</ul>");
  html = html.replace(/<\/ul>\s*<ul>/g, "");
  html = html.split(/\n{2,}/).map((block) =>
    /^<(pre|ul|h\d)/.test(block.trim()) ? block : `<p>${block.replace(/\n/g, "<br>")}</p>`
  ).join("");
  return html;
}

function bubbleEl(role, content) {
  const wrap = document.createElement("div");
  wrap.className = "msg " + role;
  if (role === "user") {
    const b = document.createElement("div");
    b.className = "bubble"; b.textContent = content;
    wrap.appendChild(b);
  } else {
    const who = document.createElement("div");
    who.className = "who"; who.textContent = "✳";
    const b = document.createElement("div");
    b.className = "bubble"; b.innerHTML = md(content);
    wrap.append(who, b);
  }
  return wrap;
}

function renderMessages() {
  const chat = activeChat();
  const box = $("messages");
  box.innerHTML = "";
  const has = chat && chat.messages.length > 0;
  $("welcome").style.display = has ? "none" : "block";
  if (!has) return;
  for (const m of chat.messages) box.appendChild(bubbleEl(m.role, m.content));
  addCodeCopyButtons(box);
  scrollDown();
}

function addCodeCopyButtons(root) {
  root.querySelectorAll("pre").forEach((pre) => {
    if (pre.querySelector(".code-copy")) return;
    const btn = document.createElement("button");
    btn.className = "code-copy"; btn.textContent = "Copy";
    btn.onclick = () => {
      navigator.clipboard.writeText(pre.querySelector("code").innerText);
      btn.textContent = "Copied ✓";
      setTimeout(() => btn.textContent = "Copy", 1500);
    };
    pre.appendChild(btn);
  });
}

function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  setTimeout(() => t.classList.add("hidden"), 2400);
}

function scrollDown() {
  const s = $("chatScroll");
  s.scrollTop = s.scrollHeight;
}

// ---------- tools (tools.js + tools_server.py) ----------
function escHtml(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

async function handleTool(route, text) {
  const T = window.AMINOX_TOOLS;
  if (!activeChat()) newChat();
  const chat = activeChat();
  // displayText is what gets stored/shown (passwords are redacted there).
  const displayText = route.displayText || text;
  chat.messages.push({ role: "user", content: displayText });
  if (chat.title === "New chat") chat.title = displayText.slice(0, 42);
  saveChats(); renderSidebar(); renderMessages();

  const pushAssistant = (markdown) => {
    chat.messages.push({ role: "assistant", content: markdown });
    saveChats();
    const el = bubbleEl("assistant", markdown);
    $("messages").appendChild(el);
    addCodeCopyButtons(el);
    scrollDown();
  };

  if (route.type === "list") {
    await T.refresh();
    pushAssistant(T.listToolsMarkdown());
    return;
  }

  // Tool card (live UI only; the formatted result below is what history keeps)
  const safeArgs = { ...(route.args || {}) };
  if (safeArgs.password) safeArgs.password = "••••";
  const cardWrap = document.createElement("div");
  cardWrap.className = "msg assistant";
  cardWrap.innerHTML = `<div class="who tool-who">🧰</div>
    <div class="bubble"><div class="tool-card">
      <div class="tool-card-head">
        <span class="tool-spinner"></span>
        <strong>${escHtml(route.title)}</strong>
        <code>${escHtml(route.tool)}</code>
        ${route.danger === "confirm" ? '<span class="danger-badge">⚠️ confirm</span>' : ""}
      </div>
      <div class="tool-card-args">${escHtml(JSON.stringify(safeArgs))}</div>
      <div class="tool-card-status">Running…</div>
      <details class="tool-card-raw hidden"><summary>Raw result (JSON)</summary><pre><code></code></pre></details>
    </div></div>`;
  $("messages").appendChild(cardWrap);
  scrollDown();
  const statusEl = cardWrap.querySelector(".tool-card-status");
  const spinner = cardWrap.querySelector(".tool-spinner");

  if (route.danger === "confirm") {
    statusEl.textContent = "Waiting for your confirmation…";
    const approved = await T.confirmAction(route);
    if (!approved) {
      spinner.remove();
      statusEl.textContent = "🚫 Cancelled — nothing was changed.";
      pushAssistant("🚫 Cancelled — nothing was changed on your machine.");
      return;
    }
    route.confirmed = true;
    statusEl.textContent = "Running…";
  }

  const result = await T.execute(route);
  spinner.remove();
  statusEl.textContent = (result.ok ? "✅ " : "⚠️ ") +
    String(result.summary || "").split("\n")[0].slice(0, 220) +
    (result.source === "browser" ? " (ran in browser)" : "");
  const raw = cardWrap.querySelector(".tool-card-raw");
  raw.classList.remove("hidden");
  raw.querySelector("code").textContent = JSON.stringify(result, null, 2);
  pushAssistant(T.formatResult(route, result));
}

async function send(text) {
  const route = window.AMINOX_TOOLS ? window.AMINOX_TOOLS.route(text) : null;
  if (route) return handleTool(route, text);
  if (!activeChat()) newChat();
  const chat = activeChat();
  chat.messages.push({ role: "user", content: text });
  if (chat.title === "New chat") chat.title = text.slice(0, 42);
  saveChats(); renderSidebar(); renderMessages();

  if (!config.apiKey) {
    showError("No API key set. Open Settings (bottom-left) and paste your API key.");
    return;
  }

  const wrap = bubbleEl("assistant", "");
  const bubble = wrap.querySelector(".bubble");
  bubble.innerHTML = '<div class="thinking"><span></span><span></span><span></span></div>';
  $("messages").appendChild(wrap);
  scrollDown();

  $("sendBtn").classList.add("hidden");
  $("stopBtn").classList.remove("hidden");
  aborter = new AbortController();

  const start = performance.now();
  let answer = "", tokens = 0;
  try {
    const res = await fetch(config.apiUrl.replace(/\/$/, "") + "/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + config.apiKey,
      },
      body: JSON.stringify({
        model: config.model,
        messages: [{ role: "system", content: config.systemPrompt +
          (window.AMINOX_TOOLS ? window.AMINOX_TOOLS.systemPromptAppendix() : "") },
          ...chat.messages],
        temperature: parseFloat($("tempRange").value),
        max_tokens: 1024,
        stream: true,
      }),
      signal: aborter.signal,
    });
    if (!res.ok) {
      const err = await res.text();
      throw new Error(`HTTP ${res.status} — ${err.slice(0, 200)}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop();
      for (const line of lines) {
        if (!line.startsWith("data:")) continue;
        const data = line.slice(5).trim();
        if (data === "[DONE]") continue;
        try {
          const delta = JSON.parse(data).choices?.[0]?.delta?.content || "";
          if (delta) {
            answer += delta; tokens++;
            bubble.innerHTML = md(answer);
            bubble.classList.add("cursor-blink");
            scrollDown();
          }
        } catch (e) { /* partial chunk */ }
      }
    }
  } catch (e) {
    if (e.name !== "AbortError") {
      bubble.classList.remove("cursor-blink");
      bubble.innerHTML = `<div class="error-box">❌ ${e.message}<br>Check Settings: API URL + key, and that the VM gateway/tunnel is running.</div>`;
      finishSend();
      return;
    }
  }

  bubble.classList.remove("cursor-blink");
  const secs = (performance.now() - start) / 1000;
  if (tokens > 0) $("speedBadge").textContent = `⚡ ${(tokens / secs).toFixed(1)} tok/s`;
  const actions = document.createElement("div");
  actions.className = "actions";
  const copy = document.createElement("button");
  copy.textContent = "Copy";
  copy.onclick = () => { navigator.clipboard.writeText(answer); copy.textContent = "Copied ✓"; toast("Answer copied"); };
  const regen = document.createElement("button");
  regen.textContent = "↻ Regenerate";
  regen.onclick = () => {
    const lastUser = [...chat.messages].reverse().find((m) => m.role === "user");
    if (!lastUser) return;
    chat.messages = chat.messages.slice(0, chat.messages.lastIndexOf(lastUser));
    saveChats(); renderMessages();
    send(lastUser.content);
  };
  actions.append(copy, regen);
  addCodeCopyButtons(bubble);
  bubble.appendChild(actions);

  chat.messages.push({ role: "assistant", content: answer });
  saveChats();
  finishSend();
}

function finishSend() {
  $("sendBtn").classList.remove("hidden");
  $("stopBtn").classList.add("hidden");
  aborter = null;
  $("input").focus();
}

function showError(msg) {
  const wrap = document.createElement("div");
  wrap.className = "msg assistant";
  wrap.innerHTML = `<div class="who">✳</div><div class="bubble"><div class="error-box">⚠️ ${msg}</div></div>`;
  $("messages").appendChild(wrap);
  $("welcome").style.display = "none";
  scrollDown();
}

async function checkConnection() {
  const el = $("connStatus");
  try {
    const base = config.apiUrl.replace(/\/v1\/?$/, "");
    const res = await fetch(base + "/health", { signal: AbortSignal.timeout(8000) });
    if (res.ok) { el.textContent = "● connected to your VM"; el.className = "user-plan ok"; return; }
    throw new Error();
  } catch (e) {
    el.textContent = "● not connected — check Settings";
    el.className = "user-plan bad";
  }
}

// ---------- events ----------
$("sendBtn").onclick = () => {
  const text = $("input").value.trim();
  if (!text) return;
  $("input").value = ""; autoGrow(); $("sendBtn").disabled = true; $("charCount").textContent = "";
  send(text);
};
$("stopBtn").onclick = () => aborter && aborter.abort();
$("input").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("sendBtn").click(); }
});
function autoGrow() {
  const t = $("input");
  t.style.height = "auto";
  t.style.height = Math.min(t.scrollHeight, 200) + "px";
}
$("input").addEventListener("input", () => {
  autoGrow();
  const len = $("input").value.trim().length;
  $("sendBtn").disabled = len === 0;
  $("charCount").textContent = len > 0 ? len + " chars" : "";
});
$("newChatBtn").onclick = newChat;
$("collapseBtn").onclick = () => $("sidebar").classList.toggle("collapsed");
$("menuBtn").onclick = () => $("sidebar").classList.toggle("collapsed");
document.querySelectorAll(".suggestion").forEach((b) =>
  b.onclick = () => send(b.dataset.q));
$("tempRange").oninput = (e) => $("tempVal").textContent = e.target.value;
$("modelPicker").onclick = () => openSettings();

$("searchInput").addEventListener("input", renderSidebar);
$("attachBtn").onclick = () => toast("Attachments coming soon ✳");
$("shareBtn").onclick = async () => {
  const chat = activeChat();
  const text = chat && chat.messages.length
    ? chat.messages.map((m) => (m.role === "user" ? "You: " : "AMINOX: ") + m.content).join("\n\n")
    : location.href;
  await navigator.clipboard.writeText(text);
  toast("Conversation copied to clipboard");
};
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); newChat(); }
  if (e.key === "Escape") {
    if (aborter) aborter.abort();
    $("settingsModal").classList.add("hidden");
  }
});

// ---------- settings ----------
function openSettings() {
  $("cfgUrl").value = config.apiUrl;
  $("cfgKey").value = config.apiKey;
  $("cfgModel").value = config.model;
  $("cfgSystem").value = config.systemPrompt;
  $("cfgToolUrl").value = config.toolServerUrl || "http://127.0.0.1:8765";
  $("cfgToolToken").value = config.toolToken || "";
  $("settingsMsg").textContent = "";
  $("settingsModal").classList.remove("hidden");
}
$("settingsBtn").onclick = openSettings;
$("closeSettings").onclick = () => $("settingsModal").classList.add("hidden");
$("settingsModal").addEventListener("click", (e) => {
  if (e.target.id === "settingsModal") $("settingsModal").classList.add("hidden");
});
$("saveSettingsBtn").onclick = () => {
  config = {
    apiUrl: $("cfgUrl").value.trim(),
    apiKey: $("cfgKey").value.trim(),
    model: $("cfgModel").value.trim() || "qwen3-4b-fast",
    systemPrompt: $("cfgSystem").value.trim(),
    toolServerUrl: $("cfgToolUrl").value.trim() || "http://127.0.0.1:8765",
    toolToken: $("cfgToolToken").value.trim(),
  };
  localStorage.setItem("aminox-config", JSON.stringify(config));
  $("modelName").textContent = config.model;
  $("settingsMsg").textContent = "✅ Saved.";
  checkConnection();
  if (window.AMINOX_TOOLS) window.AMINOX_TOOLS.refresh();
};
$("testConnBtn").onclick = async () => {
  $("settingsMsg").textContent = "Testing…";
  try {
    const res = await fetch($("cfgUrl").value.trim().replace(/\/$/, "") + "/models", {
      headers: { "Authorization": "Bearer " + $("cfgKey").value.trim() },
      signal: AbortSignal.timeout(10000),
    });
    $("settingsMsg").textContent = res.ok
      ? "✅ Connection OK — API key accepted."
      : `❌ HTTP ${res.status} — check URL and API key.`;
  } catch (e) {
    $("settingsMsg").textContent = "❌ Cannot reach the API. Is the tunnel/gateway running?";
  }
};

// ---------- init ----------
const hour = new Date().getHours();
$("greeting").textContent =
  (hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening") + ", Mohamad";
$("modelName").textContent = config.model;
if (chats.length) activeId = chats[0].id;
renderSidebar();
renderMessages();
if (window.AMINOX_TOOLS)
  window.AMINOX_TOOLS.init({ send, getConfig: () => config, toast });
checkConnection();
if (!config.apiKey) setTimeout(openSettings, 600);
