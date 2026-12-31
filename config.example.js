// Optional configuration. Copy this file to config.js and edit,
// OR just use the Settings button inside the app (saved in your browser).
// config.js is gitignored — your API key never gets committed.
window.AMINOX_CONFIG = {
  apiUrl: "https://seen-todd-dimensions-texts.trycloudflare.com/v1",
  apiKey: "sk-amine-PASTE-YOUR-KEY-HERE",
  model: "qwen3-4b-fast",
  // Local tools (tools_server.py on your laptop). Token is auto-filled
  // when you open http://127.0.0.1:8765 — leave empty here.
  toolServerUrl: "http://127.0.0.1:8765",
  toolToken: "",
  systemPrompt:
    "You are AMINOX, a helpful AI assistant. Answer clearly and concisely, in simple words. " +
    "Be accurate: if you don't know something, say you don't know instead of inventing. " +
    "Answer in the same language as the user.",
};
