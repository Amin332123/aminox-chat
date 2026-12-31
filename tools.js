// AMINOX tools — catalog, intent router, local fallbacks, drawer + confirm UI.
// Loaded before app.js. The heavy lifting (touching your machine) is done by
// tools_server.py on 127.0.0.1:8765; a few safe tools also work in-browser.
(function () {
  "use strict";

  // Fallback catalog (mirrors tools_server.py) so the panel and
  // "what tools do you have?" work even when the tool server is offline.
  const FALLBACK = [
    ["get_time","Time & date","Everyday","Current date, time and timezone","What time is it?","safe"],
    ["calculator","Calculator","Everyday","Safe math: + - * / % ** sqrt() pi","Calculate 23*17 + sqrt(144)","safe"],
    ["unit_convert","Unit converter","Everyday","Length, mass, temperature, data, time","Convert 10 km to miles","safe"],
    ["text_stats","Text stats","Everyday","Words, characters, reading time","Count words in: hello world","safe"],
    ["generate_password","Password generator","Everyday","Strong random password","Generate a password","safe"],
    ["password_strength","Password strength","Everyday","Entropy + feedback. Never saved/logged","Check password strength: ••••","safe"],
    ["hash_text","Hash text","Everyday","SHA-256 / SHA-512 / MD5","Hash hello with sha256","safe"],
    ["encode_decode","Encode / decode","Everyday","Base64, URL, hex","Base64 encode hello","safe"],
    ["uuid_generate","UUID generator","Everyday","Random UUID v4","Generate a UUID","safe"],
    ["weather","Weather","Everyday","Live weather via Open-Meteo (no key)","Weather in Marrakech","safe"],
    ["create_note","Save a note","Everyday","Append to ~/Documents/AMINOX-notes.md","Note: buy a new SSD","confirm"],
    ["search_notes","Search notes","Everyday","Search your AMINOX notes","Search my notes for SSD","safe"],
    ["system_info","System info","Machine","OS, CPU, RAM, disk, uptime, battery","System info","safe"],
    ["disk_usage","Disk usage","Machine","Partitions + biggest home folders","Disk space","safe"],
    ["top_processes","Top processes","Machine","Heaviest processes by CPU","Top processes","safe"],
    ["find_process","Find process","Machine","Find processes by name","Find process chrome","safe"],
    ["kill_process","Kill process","Machine","Stop a process by PID (SIGTERM)","Kill process 1234","confirm"],
    ["battery_info","Battery","Machine","Battery % and charging state","Battery info","safe"],
    ["find_files","Find files","Machine","Search file names under your home","Find file report.pdf","safe"],
    ["git_status","Git status","Machine","Branch, changes, last commit","Git status ~/projects/aminox-chat","safe"],
    ["service_status","Service status","Machine","Is a systemd service running?","Is ssh service running?","safe"],
    ["service_control","Start/stop service","Machine","Start, stop or restart a service","Restart ssh service","confirm"],
    ["open_app","Open app","Machine","Files, terminal, VS Code, browser, calculator","Open terminal","confirm"],
    ["lock_screen","Lock screen","Machine","Lock your Ubuntu session","Lock my screen","confirm"],
    ["network_info","Network info","Network & security","Local/public IP, gateway, DNS","Network info","safe"],
    ["ping_host","Ping","Network & security","Ping a host (latency + loss)","Ping google.com","safe"],
    ["check_website","Check website","Network & security","HTTP status, redirects, TLS expiry","Check website https://example.com","safe"],
    ["dns_lookup","DNS lookup","Network & security","A / AAAA / MX / TXT / NS / CNAME","DNS lookup example.com","safe"],
    ["list_open_ports","Open ports","Network & security","Listening ports: exposed vs local-only","Show open ports","safe"],
    ["check_port","Check a port","Network & security","Is this port open? Exposed or local?","Is port 8080 open?","safe"],
    ["check_common_ports","Common ports scan","Network & security","SSH, HTTP, DBs, dev servers…","Check common ports","safe"],
    ["firewall_status","Firewall status","Network & security","Is ufw active?","Firewall status","safe"],
    ["open_port","Open port (firewall)","Network & security","ufw allow — exposes the service ⚠️","Open port 3000","confirm"],
    ["close_port","Close port (firewall)","Network & security","ufw deny — blocks network access","Close port 3000","confirm"],
    ["security_check","Security check","Network & security","Score /100 + findings + fixes","Security check","safe"],
    ["check_updates","Check updates","Network & security","Pending apt updates","Check for updates","safe"],
  ].map(([name, title, category, description, example, danger]) =>
    ({ name, title, category, description, example, danger }));

  let catalog = FALLBACK;
  let catalogFromServer = false;
  let online = null; // null = unknown yet
  let bridge = null; // { send(text), getConfig(), toast(msg) }
  let confirmResolve = null;

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const meta = (name) => catalog.find((t) => t.name === name) ||
    FALLBACK.find((t) => t.name === name) || { name, title: name, danger: "safe" };

  function toolUrl() {
    const cfg = bridge ? bridge.getConfig() : {};
    return (cfg.toolServerUrl || "http://127.0.0.1:8765").replace(/\/$/, "");
  }
  function toolToken() {
    // Injected token (page served by tools_server.py) always wins: it is fresh.
    if (window.AMINOX_TOOL_TOKEN) return window.AMINOX_TOOL_TOKEN;
    const cfg = bridge ? bridge.getConfig() : {};
    return cfg.toolToken || "";
  }

  // ---------------------------------------------------------- intent router
  function route(rawText) {
    const text = String(rawText || "").trim();
    const t = text.toLowerCase();
    const R = (tool, args, extra) => Object.assign(
      { tool, args: args || {}, title: meta(tool).title, danger: meta(tool).danger }, extra || {});
    let m;

    if (/^(what tools|list( your)? tools|show( your)? tools|what can you do|your tools|tools list|help with tools)\b/.test(t)
        || /\bwhat tools (do you have|can you use)\b/.test(t))
      return { type: "list" };

    // password strength first (contains a secret — redact in stored message)
    if ((m = text.match(/check (?:my )?password strength[:\s]+(.+)$/i))
        || (m = text.match(/password strength[:\s]+(.+)$/i))
        || (m = text.match(/is (?:my )?password (.+?) (?:strong|weak|safe)\??$/i)))
      return R("password_strength", { password: m[1].trim() },
               { displayText: "Check password strength: ••••" });
    if (/generate (?:a )?(?:strong )?password/.test(t)) {
      const len = t.match(/(\d{1,2})\s*(?:chars?|characters)/);
      return R("generate_password", { length: len ? +len[1] : 16, symbols: true });
    }

    if ((m = t.match(/\bopen port (\d{1,5})(?:\/(tcp|udp))?\b/)))
      return R("open_port", { port: +m[1], protocol: m[2] || "tcp" });
    if ((m = t.match(/\bclose port (\d{1,5})(?:\/(tcp|udp))?\b/)))
      return R("close_port", { port: +m[1], protocol: m[2] || "tcp" });
    if (/\b(show|list|what|check)? ?(all )?(open|listening) ports\b/.test(t) || t === "open ports")
      return R("list_open_ports");
    if (/\bcommon ports\b/.test(t)) return R("check_common_ports");
    if ((m = t.match(/\b(?:is )?port (\d{1,5})(?:\/(tcp|udp))? (?:open|listening|closed)\b/))
        || (m = t.match(/\bcheck port (\d{1,5})(?:\/(tcp|udp))?\b/)))
      return R("check_port", { port: +m[1], protocol: m[2] || "tcp" });
    if (/\bfirewall (?:status|check)\b|\bis (?:the )?firewall (?:on|active|enabled)\b/.test(t)) return R("firewall_status");
    if (/\bsecurity check\b|\bcheck (?:my )?security\b|\bhow secure\b/.test(t))
      return R("security_check");
    if (/\bcheck (?:for )?updates\b|\bpending updates\b/.test(t)) return R("check_updates");

    if ((m = t.match(/\b(start|stop|restart) (?:the )?([a-z0-9@_.\-]+) service\b/))
        || (m = t.match(/\bservice (start|stop|restart) ([a-z0-9@_.\-]+)\b/)))
      return R("service_control", { action: m[1], service: m[2] });
    if ((m = t.match(/\bis ([a-z0-9@_.\-]+) service (?:running|active|up)\b/))
        || (m = t.match(/\bservice status ([a-z0-9@_.\-]+)\b/)))
      return R("service_status", { service: m[1] });
    if ((m = t.match(/\bkill (?:process )?(\d{2,7})\b/)))
      return R("kill_process", { pid: +m[1] });
    if (/\btop processes\b|\bheaviest processes\b|\bwhat(?:'s| is) using (?:my )?(?:cpu|ram|memory)\b/.test(t))
      return R("top_processes", { count: 10 });
    if ((m = t.match(/\bfind process ([a-z0-9_.\-]+)\b/)) || (m = t.match(/\bis ([a-z0-9_.\-]+) running\b/)))
      return R("find_process", { query: m[1] });
    if (/\bsystem info\b|\bspecs?\b.*\b(?:machine|laptop|pc)\b|\bmy (?:machine|laptop) info\b/.test(t))
      return R("system_info");
    if (/\bdisk (?:space|usage)\b|\bhow much (?:disk|free space)\b/.test(t))
      return R("disk_usage");
    if (/\bbattery (?:info|status|level|percentage)\b|\bmy battery\b|\bbattery %/.test(t) || t === "battery") return R("battery_info");
    if (/\bnetwork info\b|\bmy ip\b|\bpublic ip\b|\blocal ip\b/.test(t)) return R("network_info");
    if ((m = t.match(/\bfind (?:file|files) (.+)$/)) || (m = t.match(/\bwhere is (?:my )?file (.+)$/)))
      return R("find_files", { query: m[1].replace(/[?.]$/, "").trim() });
    if ((m = text.match(/\bgit status\s+(\S+)\s*$/i)))
      return R("git_status", { path: m[1] });
    if (/\block (?:my )?(?:screen|machine|laptop)\b/.test(t)) return R("lock_screen");
    if ((m = t.match(/^(?:please )?open (files|terminal|code|vs ?code|browser|calculator)\b/)))
      return R("open_app", { app: m[1].replace(/\s/g, "") === "vscode" ? "code" : m[1] });

    if ((m = t.match(/\bping ([a-z0-9\-]+\.[a-z0-9.\-]+)\b/))) return R("ping_host", { host: m[1] });
    if ((m = text.match(/\bcheck website\s+(\S+)\s*$/i)) || (m = text.match(/\bis (https?:\/\/\S+) (?:up|down|online)\b/i)))
      return R("check_website", { url: m[1] });
    if ((m = t.match(/\bdns lookup (?:(a|aaaa|mx|txt|ns|cname) )?([a-z0-9.\-]+)\b/)))
      return R("dns_lookup", { host: m[2], type: (m[1] || "a").toUpperCase() });

    if ((m = text.match(/^(?:note|save note|remember)[:\s]+(.+)$/i)) && !/\bsearch\b/.test(t))
      return R("create_note", { text: m[1].trim() });
    if ((m = t.match(/\bsearch (?:my )?notes?(?: for)? (.+)$/)) || /\bshow (?:my )?notes\b/.test(t))
      return R("search_notes", { query: m ? m[1].replace(/[?.]$/, "").trim() : "" });

    if ((m = text.match(/\bweather in ([a-zA-ZÀ-ÿ\s.'-]+)\??$/i)))
      return R("weather", { city: m[1].trim() });
    if ((m = t.match(/\bconvert (-?[\d.]+)\s*([a-z]+) to ([a-z]+)\b/)))
      return R("unit_convert", { value: parseFloat(m[1]), from: m[2], to: m[3] });
    if ((m = text.match(/^hash[:\s]+(.+?)(?: with (sha256|sha512|md5|sha1))?\s*$/i)))
      return R("hash_text", { text: m[1].trim(), algorithm: (m[2] || "sha256").toLowerCase() });
    if ((m = text.match(/^(base64|url|hex) (encode|decode)[:\s]+(.+)$/i)))
      return R("encode_decode", { mode: `${m[1].toLowerCase()}_${m[2].toLowerCase()}`, text: m[3].trim() });
    if (/\bgenerate (?:a )?uuid\b/.test(t)) return R("uuid_generate", { count: 1 });
    if ((m = text.match(/\bcount words in[:\s]+(.+)$/i)) || (m = text.match(/\btext stats[:\s]+(.+)$/i)))
      return R("text_stats", { text: m[1] });

    if (/\bwhat time is it\b|\bcurrent time\b|\bwhat(?:'s| is) the (?:time|date)\b|\bwhat day is it\b|\btoday'?s date\b/.test(t))
      return R("get_time");

    // Calculator: explicit ask, or a pure math expression. Never hijack chat
    // like "what is Python" — the expression must contain a digit + operator.
    const mathOnly = /^[\d\s+\-*/().,%^]+$/.test(text) && /\d/.test(text) && /[+\-*/%^]/.test(text);
    const mathAsk = text.match(/^(?:calculate|compute|calc)[:\s]+(.+)$/i)
      || text.match(/^what(?:'s| is) ([\d\s+\-*/().,%^]+)\??$/i)
      || text.match(/^what(?:'s| is) ((?:sqrt|abs|round|floor|ceil)\([\d\s+\-*/().,%^]+\)(?:\s*[+\-*/%^]\s*[\d\s+\-*/().,%^]+)?)\??$/i);
    if (mathAsk) return R("calculator", { expression: mathAsk[1].trim() });
    if (mathOnly && text.replace(/\s/g, "").length >= 3)
      return R("calculator", { expression: text });
    return null;
  }

  function confirmText(r) {
    const a = r.args || {};
    switch (r.tool) {
      case "open_port": return `Open port ${a.port}/${a.protocol || "tcp"} in the firewall (ufw allow)?\n\n⚠️ If a service listens there, your network will be able to reach it.`;
      case "close_port": return `Close port ${a.port}/${a.protocol || "tcp"} in the firewall (ufw deny)?\n\nThis blocks network access. The program may still listen locally — killing it is a separate action.`;
      case "kill_process": return `Kill process ${a.pid} (SIGTERM)? Unsaved work in that program may be lost.`;
      case "service_control": return `${a.action[0].toUpperCase() + a.action.slice(1)} the "${a.service}" service?`;
      case "open_app": return `Open ${a.app} on your laptop?`;
      case "lock_screen": return "Lock your screen now?";
      case "create_note": return `Save this note to ~/Documents/AMINOX-notes.md?\n\n“${String(a.text || "").slice(0, 200)}”`;
      default: return `Run "${r.title}"?`;
    }
  }

  // ---------------------------------------------------------- local fallbacks
  function calcLocal(expr) {
    const s = String(expr).replace(/\^/g, "**").replace(/,/g, ".");
    if (!/^[\d\s+\-*/().%a-z]+$/.test(s)) throw new Error("bad expression");
    let i = 0;
    const peek = () => s[i];
    const eat = (c) => { if (s[i] === c) { i++; return true; } return false; };
    function parseExpr() {
      let v = parseTerm();
      for (;;) { if (eat("+")) v += parseTerm(); else if (eat("-")) v -= parseTerm(); else return v; }
    }
    function parseTerm() {
      let v = parseFactor();
      for (;;) {
        if (eat("*")) { if (eat("*")) v = Math.pow(v, parseFactor()); else v *= parseFactor(); }
        else if (eat("/")) v /= parseFactor();
        else if (eat("%")) v %= parseFactor();
        else return v;
      }
    }
    function parseFactor() {
      while (s[i] === " ") i++;
      if (eat("-")) return -parseFactor();
      if (eat("+")) return parseFactor();
      if (eat("(")) { const v = parseExpr(); if (!eat(")")) throw new Error("missing )"); return v; }
      const fn = s.slice(i).match(/^(sqrt|abs|round|floor|ceil)\(/);
      if (fn) {
        i += fn[0].length;
        const v = parseExpr();
        if (!eat(")")) throw new Error("missing )");
        return { sqrt: Math.sqrt, abs: Math.abs, round: Math.round, floor: Math.floor, ceil: Math.ceil }[fn[1]](v);
      }
      if (s.startsWith("pi", i)) { i += 2; return Math.PI; }
      const num = s.slice(i).match(/^\d*\.?\d+/);
      if (!num) throw new Error("bad number");
      i += num[0].length;
      return parseFloat(num[0]);
    }
    const v = parseExpr();
    while (s[i] === " ") i++;
    if (i < s.length || !isFinite(v)) throw new Error("bad expression");
    return Math.round(v * 1e10) / 1e10;
  }

  const UNITS = {
    length: { m: 1, km: 1000, cm: 0.01, mm: 0.001, mile: 1609.344, miles: 1609.344, yard: 0.9144, yards: 0.9144, foot: 0.3048, feet: 0.3048, ft: 0.3048, inch: 0.0254, inches: 0.0254 },
    mass: { kg: 1, g: 0.001, tonne: 1000, pound: 0.45359237, pounds: 0.45359237, lb: 0.45359237, ounce: 0.0283495, oz: 0.0283495 },
    data: { b: 1, byte: 1, bytes: 1, kb: 1e3, mb: 1e6, gb: 1e9, tb: 1e12 },
    time: { s: 1, second: 1, seconds: 1, min: 60, minute: 60, minutes: 60, h: 3600, hour: 3600, hours: 3600, day: 86400, days: 86400 },
  };

  async function localFallback(r) {
    const a = r.args || {};
    const done = (summary, data) => ({ ok: true, tool: r.tool, summary, data: data || {}, source: "browser" });
    switch (r.tool) {
      case "get_time": {
        const now = new Date();
        return done(now.toLocaleString(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }),
          { local: now.toISOString(), timezone: Intl.DateTimeFormat().resolvedOptions().timeZone });
      }
      case "calculator": {
        const v = calcLocal(a.expression);
        return done(`${a.expression} = ${v}`, { expression: a.expression, result: v });
      }
      case "unit_convert": {
        const src = String(a.from).toLowerCase(), dst = String(a.to).toLowerCase();
        const temp = ["c", "celsius", "f", "fahrenheit", "k", "kelvin"];
        let result;
        if (temp.includes(src) && temp.includes(dst)) {
          const c = src.startsWith("c") ? a.value : src.startsWith("f") ? (a.value - 32) * 5 / 9 : a.value - 273.15;
          result = dst.startsWith("c") ? c : dst.startsWith("f") ? c * 9 / 5 + 32 : c + 273.15;
        } else {
          const cat = Object.values(UNITS).find((u) => src in u && dst in u);
          if (!cat) return { ok: false, tool: r.tool, summary: `Unknown conversion ${src} → ${dst}.`, data: {}, source: "browser" };
          result = a.value * cat[src] / cat[dst];
        }
        result = Math.round(result * 1e6) / 1e6;
        return done(`${a.value} ${src} = ${result} ${dst}`, { value: a.value, from: src, to: dst, result });
      }
      case "generate_password": {
        const len = Math.max(8, Math.min(64, a.length || 16));
        const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";
        const buf = new Uint32Array(len);
        crypto.getRandomValues(buf);
        const pw = [...buf].map((n) => chars[n % chars.length]).join("");
        return done(`Generated a ${len}-character password (shown in the tool card — copy it now, it is not saved in chat history).`,
          { password: pw, length: len });
      }
      case "password_strength": {
        const pw = String(a.password || "");
        const pool = (/[a-z]/.test(pw) ? 26 : 0) + (/[A-Z]/.test(pw) ? 26 : 0) +
          (/\d/.test(pw) ? 10 : 0) + (/[^A-Za-z0-9]/.test(pw) ? 32 : 0);
        let entropy = pool ? Math.round(pw.length * Math.log2(pool) * 10) / 10 : 0;
        const feedback = [];
        if (pw.length < 12) feedback.push("Use at least 12 characters (16+ is better).");
        if (!/[A-Z]/.test(pw)) feedback.push("Add uppercase letters.");
        if (!/\d/.test(pw)) feedback.push("Add digits.");
        if (!/[^A-Za-z0-9]/.test(pw)) feedback.push("Add symbols like ! @ # $.");
        if (/(.)\1{2,}/.test(pw) || pw.includes("1234")) { feedback.push("Avoid repeats and sequences."); entropy = Math.min(entropy, 28); }
        const score = entropy < 28 ? 0 : entropy < 36 ? 1 : entropy < 60 ? 2 : entropy < 80 ? 3 : 4;
        const label = ["very weak", "weak", "okay", "strong", "excellent"][score];
        if (!feedback.length) feedback.push("Looks good. Use a unique password per site + a password manager.");
        return done(`Password strength: ${label} (${score}/4, ~${entropy} bits of entropy). It was not saved or logged.`,
          { score, label, entropy_bits: entropy, length: pw.length, feedback });
      }
      case "hash_text": {
        const algo = { sha256: "SHA-256", sha512: "SHA-512", sha1: "SHA-1" }[a.algorithm || "sha256"];
        if (!algo) return { ok: false, tool: r.tool, summary: "md5 needs the tool server; sha256 works in-browser.", data: {}, source: "browser" };
        const digest = await crypto.subtle.digest(algo, new TextEncoder().encode(String(a.text || "")));
        const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
        return done(`${a.algorithm || "sha256"}: ${hex}`, { algorithm: a.algorithm || "sha256", hash: hex });
      }
      case "uuid_generate":
        const id = crypto.randomUUID();
        return done(id, { uuids: [id] });
      default:
        return null;
    }
  }
  const FALLBACK_TOOLS = new Set(["get_time", "calculator", "unit_convert",
    "generate_password", "password_strength", "hash_text", "uuid_generate"]);

  // ---------------------------------------------------------- execution
  async function execute(r) {
    try {
      const res = await fetch(toolUrl() + "/execute", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Aminox-Token": toolToken() },
        body: JSON.stringify({ tool: r.tool, args: r.args || {}, confirm: !!r.confirmed }),
        signal: AbortSignal.timeout ? AbortSignal.timeout(30000) : undefined,
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 401)
        return { ok: false, tool: r.tool, data: {},
          summary: "Tool server rejected the token. Open the app via http://127.0.0.1:8765 (token auto-filled), or paste the token printed by tools_server.py into Settings → Tool token." };
      if (data && data.tool) { setOnline(true); return data; }
      return { ok: false, tool: r.tool, summary: data.error || `Tool server error (HTTP ${res.status})`, data: {} };
    } catch (e) {
      setOnline(false);
      if (FALLBACK_TOOLS.has(r.tool)) {
        try {
          const local = await localFallback(r);
          if (local) return local;
        } catch (err) {
          return { ok: false, tool: r.tool, summary: `Could not run that: ${err.message}`, data: {}, source: "browser" };
        }
      }
      return { ok: false, tool: r.tool, offline: true, data: {},
        summary: "Tool server is offline, so I can't touch your machine yet.\n\n" +
          "Start it in a terminal (in your aminox-chat folder):\n\n```bash\npython3 tools_server.py\n```\n\n" +
          "Then open **http://127.0.0.1:8765** and ask again. " +
          "(If you serve the UI on port 8000 instead, paste the token printed by the server into Settings → Tool token.)" };
    }
  }

  // ---------------------------------------------------------- formatting
  function formatResult(r, result) {
    const d = result.data || {};
    const src = result.source === "browser" ? "\n\n*(ran in your browser — tool server offline)*" : "";
    if (!result.ok) {
      let out = `⚠️ ${result.summary}`;
      if (d.command && !result.summary.includes(d.command))
        out += `\n\n\`\`\`bash\n${d.command}\n\`\`\``;
      return out + src;
    }
    switch (r.tool) {
      case "security_check": {
        const icon = { good: "✅", warn: "⚠️", bad: "❌", info: "ℹ️" };
        const lines = (d.findings || []).map((f) => `- ${icon[f.level] || "•"} ${f.text}`);
        return `## 🛡️ ${result.summary}\n\n${lines.join("\n")}${src}`;
      }
      case "list_open_ports": {
        const row = (e) => `| ${e.port}/${String(e.protocol).slice(0, 3)} | ${e.address} | ${e.process ? `${e.process.name} (pid ${e.process.pid})` : "?"} |`;
        let out = `## 🔌 ${result.summary}`;
        if ((d.exposed || []).length)
          out += `\n\n**⚠️ Exposed to your network**\n\n| Port | Address | Process |\n|---|---|---|\n${d.exposed.map(row).join("\n")}`;
        if ((d.local_only || []).length)
          out += `\n\n**✅ Local-only (127.0.0.1)**\n\n| Port | Address | Process |\n|---|---|---|\n${d.local_only.map(row).join("\n")}`;
        return out + `\n\n*${d.note || ""}*` + src;
      }
      case "check_common_ports": {
        const rows = (d.ports || []).map((p) =>
          `| ${p.port} | ${p.service} | ${p.open ? (p.exposed ? "⚠️ open + exposed" : "open (local)") : "closed"} |`);
        return `## 🔌 ${result.summary}\n\n| Port | Service | State |\n|---|---|---|\n${rows.join("\n")}${src}`;
      }
      case "top_processes":
      case "find_process": {
        const rows = (d.processes || []).map((p) =>
          `| ${p.pid} | ${p.name} | ${p.cpu_pct}% | ${p.mem_pct}% | ${p.ram} |`);
        return `## ⚙️ ${result.summary}\n\n| PID | Process | CPU | MEM | RAM |\n|---|---|---|---|---|\n${rows.join("\n") || "| - | none | - | - | - |"}${src}`;
      }
      case "find_files": {
        const rows = (d.files || []).map((f) => `- \`${f.path}\` · ${f.size} · ${f.modified}`);
        return `## 📁 ${result.summary}\n\n${rows.join("\n") || "Nothing found."}${src}`;
      }
      case "search_notes":
        return `## 📝 ${result.summary}\n\n${(d.matches || []).map((n) => `- ${n}`).join("\n") || "No notes yet. Say: **note: your text**"}${src}`;
      case "git_status":
        return `## 🌿 ${result.summary}\n\n${(d.changes || []).length
          ? "Changed files:\n\n```\n" + d.changes.join("\n") + "\n```"
          : "Working tree clean ✅"}${src}`;
      case "password_strength":
        return `## 🔐 ${result.summary}\n\n${(d.feedback || []).map((f) => `- ${f}`).join("\n")}${src}`;
      case "generate_password":
        // Password itself stays in the tool card only — never in chat history,
        // so it is never sent to the LLM on later messages.
        return `## 🔐 ${result.summary}${src}`;
      case "system_info": {
        const bat = d.battery ? `\n- **Battery:** ${d.battery.percent}% (${d.battery.status})` : "";
        return `## 💻 ${result.summary}\n\n- **OS:** ${d.os} · kernel ${d.kernel}\n- **CPU:** ${d.cpu || "?"} (${d.cpu_cores} cores, load ${(d.load_avg || []).join(", ")})\n- **RAM:** ${d.ram_used} / ${d.ram_total} (${d.ram_used_pct}%)\n- **Disk:** ${d.disk_used_pct}% used, ${d.disk_free} free\n- **Uptime:** ${d.uptime_hours}h${bat}${src}`;
      }
      case "disk_usage":
        return `## 💾 ${result.summary}\n\n${(d.big_folders || []).length
          ? "Big folders:\n\n```\n" + d.big_folders.join("\n") + "\n```" : ""}${src}`;
      default:
        return `${result.summary}${src}`;
    }
  }

  function listToolsMarkdown() {
    const groups = {};
    for (const t of catalog) (groups[t.category] = groups[t.category] || []).push(t);
    const status = online === true
      ? "🟢 **Tool server online** — machine tools are live."
      : online === false
        ? "🔴 **Tool server offline** — start it with `python3 tools_server.py`, then open http://127.0.0.1:8765. Time, calculator, password, hash, UUID and converter still work in-browser."
        : "⚪ Checking tool server…";
    let out = `## 🧰 My tools (${catalog.length})\n\n${status}\n\nJust ask in plain words — I run the tool on your laptop and show the real result. Tools marked ⚠️ ask for confirmation first.`;
    for (const [cat, tools] of Object.entries(groups)) {
      out += `\n\n### ${cat}\n`;
      out += tools.map((t) =>
        `- **${t.title}**${t.danger === "confirm" ? " ⚠️" : ""} — ${t.description}. Try: *“${t.example}”*`).join("\n");
    }
    return out;
  }

  function systemPromptAppendix() {
    const lines = catalog.map((t) => `- ${t.name}: ${t.description} (example: "${t.example}")`).join("\n");
    return "\n\nTOOLS: You are connected to a local tool server on the user's Ubuntu laptop with these tools:\n"
      + lines
      + "\nRules: the app runs a tool automatically when the user asks in plain words (e.g. \"security check\", \"is port 8080 open\", \"close port 3000\"). "
      + "NEVER claim you executed a tool or invent machine results (ports, processes, files, time) unless a tool result is already in this conversation. "
      + "If the user wants a machine action, suggest the exact phrasing above so the tool triggers. "
      + "Dangerous actions (open/close port, kill process, services, lock screen) always ask the user to confirm first.";
  }

  // ---------------------------------------------------------- UI: pill, drawer, modal
  function setOnline(v) {
    if (online === v) { updatePill(); return; }
    online = v;
    updatePill();
  }
  function updatePill() {
    const pill = $("toolsPill");
    if (pill) {
      pill.textContent = online === true ? "Tools ● online"
        : online === false ? "Tools ● offline" : "Tools ● …";
      pill.className = "tools-pill " + (online === true ? "on" : online === false ? "off" : "");
    }
    const ds = $("drawerStatus");
    if (ds) ds.textContent = online === true
      ? "🟢 Tool server online — click an example to run it."
      : online === false
        ? "🔴 Tool server offline. Run: python3 tools_server.py → open http://127.0.0.1:8765"
        : "⚪ Checking tool server…";
  }

  async function poll() {
    try {
      const res = await fetch(toolUrl() + "/health",
        { signal: AbortSignal.timeout ? AbortSignal.timeout(2500) : undefined });
      const data = await res.json().catch(() => ({}));
      setOnline(!!(res.ok && data.ok));
      if (online && !catalogFromServer && toolToken()) {
        const r2 = await fetch(toolUrl() + "/tools",
          { headers: { "X-Aminox-Token": toolToken() } });
        const d2 = await r2.json().catch(() => ({}));
        if (r2.ok && Array.isArray(d2.tools) && d2.tools.length) {
          catalog = d2.tools;
          catalogFromServer = true;
          renderDrawer();
        }
      }
    } catch (e) {
      setOnline(false);
    }
  }

  function renderDrawer() {
    const box = $("toolsList");
    if (!box) return;
    const q = ($("toolSearch")?.value || "").toLowerCase();
    const groups = {};
    for (const t of catalog) {
      if (q && !(t.title + " " + t.description + " " + t.example).toLowerCase().includes(q)) continue;
      (groups[t.category] = groups[t.category] || []).push(t);
    }
    box.innerHTML = Object.entries(groups).map(([cat, tools]) =>
      `<div class="drawer-cat">${esc(cat)}</div>` + tools.map((t) => `
        <button class="tool-item" data-example="${esc(t.example)}" title="Try: ${esc(t.example)}">
          <span class="tool-item-top"><strong>${esc(t.title)}</strong>
          ${t.danger === "confirm" ? '<span class="danger-badge">⚠️ confirm</span>' : ""}</span>
          <span class="tool-item-desc">${esc(t.description)}</span>
          <span class="tool-item-ex">“${esc(t.example)}”</span>
        </button>`).join("")
    ).join("") || '<div class="drawer-empty">No tool matches your search.</div>';
    box.querySelectorAll(".tool-item").forEach((el) => {
      el.onclick = () => {
        closeDrawer();
        if (bridge) bridge.send(el.dataset.example);
      };
    });
    updatePill();
  }

  function openDrawer() {
    $("toolsDrawer")?.classList.remove("hidden");
    $("drawerBackdrop")?.classList.remove("hidden");
    renderDrawer();
    poll();
  }
  function closeDrawer() {
    $("toolsDrawer")?.classList.add("hidden");
    $("drawerBackdrop")?.classList.add("hidden");
  }

  function confirmAction(r) {
    return new Promise((resolve) => {
      confirmResolve = resolve;
      $("confirmTitle").textContent = `⚠️ ${r.title}`;
      $("confirmText").textContent = confirmText(r);
      $("confirmModal").classList.remove("hidden");
    });
  }
  function settleConfirm(v) {
    $("confirmModal")?.classList.add("hidden");
    if (confirmResolve) { confirmResolve(v); confirmResolve = null; }
  }

  function init(b) {
    bridge = b;
    $("toolsBtn")?.addEventListener("click", openDrawer);
    $("closeTools")?.addEventListener("click", closeDrawer);
    $("drawerBackdrop")?.addEventListener("click", closeDrawer);
    $("toolSearch")?.addEventListener("input", renderDrawer);
    $("confirmYes")?.addEventListener("click", () => settleConfirm(true));
    $("confirmNo")?.addEventListener("click", () => settleConfirm(false));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { closeDrawer(); settleConfirm(false); }
    });
    renderDrawer();
    poll();
    setInterval(poll, 15000);
  }

  window.AMINOX_TOOLS = {
    init, route, execute, formatResult, listToolsMarkdown, systemPromptAppendix,
    confirmAction, confirmText, meta,
    isOnline: () => online,
    catalog: () => catalog,
    refresh: poll,
  };
})();
