#!/usr/bin/env python3
"""
AMINOX local tool server — gives the AMINOX web UI hands on YOUR machine.

    python3 tools_server.py          # then open http://127.0.0.1:8765

Security model (read this):
- Binds 127.0.0.1 ONLY. Nothing on your network can reach it.
- Every /tools and /execute request needs a per-install token
  (~/.aminox-tools-token, chmod 600). When this server serves the UI it
  injects the token into the page, so it just works for you.
- Host header must be localhost/127.0.0.1 (blocks DNS-rebinding attacks).
- NO arbitrary shell. Fixed allowlist of tools, subprocess with argument
  lists only (never shell=True), every argument validated.
- Dangerous / state-changing tools require confirm:true (enforced here,
  not just in the UI) and the UI shows a confirmation modal first.
- It NEVER asks for your sudo password. If a command needs sudo and
  passwordless sudo is not set up, it returns the exact command for you
  to run yourself in a terminal.
- Executions are audit-logged to ~/.aminox-tools.log (passwords redacted).
- config.js is deliberately NOT served (it may contain your API key and a
  malicious website could otherwise read it via a <script> tag). Use the
  Settings UI instead — it stores config in your browser only.

Stdlib only. No pip installs. Python 3.9+.
"""
import argparse
import ast
import base64
import hashlib
import json
import math
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import ssl
import string
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOME = Path.home()
ROOT = Path(__file__).resolve().parent
TOKEN_FILE = HOME / ".aminox-tools-token"
LOG_FILE = HOME / ".aminox-tools.log"
NOTES_FILE = HOME / "Documents" / "AMINOX-notes.md"
VERSION = "1.0.0"
ALLOWED_ORIGINS = {"http://localhost:8000", "http://127.0.0.1:8000"}
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/tools.js": ("tools.js", "text/javascript; charset=utf-8"),
    "/config.example.js": ("config.example.js", "text/javascript; charset=utf-8"),
}


def get_token():
    env = os.environ.get("AMINOX_TOOLS_TOKEN")
    if env:
        return env
    try:
        tok = TOKEN_FILE.read_text().strip()
        if len(tok) >= 24:
            return tok
    except OSError:
        pass
    tok = secrets.token_urlsafe(32)
    TOKEN_FILE.write_text(tok + "\n")
    try:
        TOKEN_FILE.chmod(0o600)
    except OSError:
        pass
    return tok


TOKEN = get_token()


# ---------------------------------------------------------------- helpers
def ok(tool, summary, data=None):
    return {"ok": True, "tool": tool, "summary": summary, "data": data or {}}


def fail(tool, summary, data=None):
    return {"ok": False, "tool": tool, "summary": summary, "data": data or {}}


def run(cmd, timeout=10):
    """Run a fixed command (arg list, never a shell). Returns (rc, out, err)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "")[:20000], (p.stderr or "")[:4000]
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: command not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"timed out after {timeout}s"


def audit(tool, args, result_ok):
    safe = {}
    for k, v in (args or {}).items():
        if k.lower() in ("password", "token", "api_key", "apikey"):
            safe[k] = "••••"
        elif isinstance(v, str):
            safe[k] = v[:80]
        else:
            safe[k] = v
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "ts": datetime.now(timezone.utc).isoformat(),
                "tool": tool, "args": safe, "ok": result_ok,
            }) + "\n")
    except OSError:
        pass


def valid_port(v):
    try:
        p = int(v)
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None


def valid_proto(v):
    p = str(v or "tcp").lower()
    return p if p in ("tcp", "udp") else None


HOST_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
                     r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")


def valid_host(v):
    h = str(v or "").strip().rstrip(".")
    if not h or h.startswith("-") or not HOST_RE.match(h):
        return None
    return h


def path_under_home(v):
    raw = str(v or "~").strip()
    p = Path(os.path.expandvars(os.path.expanduser(raw))).resolve()
    try:
        p.relative_to(HOME.resolve())
    except ValueError:
        return None
    return p


def human_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} PB"


# ---------------------------------------------------------------- everyday
def t_get_time(args):
    now = datetime.now().astimezone()
    utc = datetime.now(timezone.utc)
    return ok("get_time",
              now.strftime("%A %d %B %Y · %H:%M:%S") + f" ({now.tzname()})",
              {"local": now.isoformat(), "utc": utc.isoformat(),
               "timezone": str(now.tzinfo), "tz_name": now.tzname(),
               "unix": int(now.timestamp()),
               "date": now.strftime("%Y-%m-%d"), "time": now.strftime("%H:%M:%S"),
               "weekday": now.strftime("%A")})


_CALC_FUNCS = {"sqrt": math.sqrt, "abs": abs, "round": round,
               "min": min, "max": max, "floor": math.floor, "ceil": math.ceil}
_CALC_NAMES = {"pi": math.pi, "e": math.e}
_CALC_OPS = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b,
             ast.Mult: lambda a, b: a * b, ast.Div: lambda a, b: a / b,
             ast.FloorDiv: lambda a, b: a // b, ast.Mod: lambda a, b: a % b,
             ast.Pow: lambda a, b: a ** b}


def _calc_node(node):
    if isinstance(node, ast.Expression):
        return _calc_node(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.Name) and node.id in _CALC_NAMES:
        return _CALC_NAMES[node.id]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        v = _calc_node(node.operand)
        return v if isinstance(node.op, ast.UAdd) else -v
    if isinstance(node, ast.BinOp) and type(node.op) in _CALC_OPS:
        a, b = _calc_node(node.left), _calc_node(node.right)
        if isinstance(node.op, ast.Pow) and (abs(b) > 1000 or abs(a) > 1e6):
            raise ValueError("power too large")
        return _CALC_OPS[type(node.op)](a, b)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id in _CALC_FUNCS and not node.keywords:
        return _CALC_FUNCS[node.func.id](*[_calc_node(a) for a in node.args])
    raise ValueError("not allowed in calculator")


def t_calculator(args):
    expr = str(args.get("expression", "")).strip().replace("^", "**").replace(",", ".")
    if not expr or len(expr) > 200:
        return fail("calculator", "Give me a short math expression, e.g. 23*17")
    try:
        tree = ast.parse(expr, mode="eval")
        if len(list(ast.walk(tree))) > 100:
            raise ValueError("expression too complex")
        result = _calc_node(tree)
    except ZeroDivisionError:
        return fail("calculator", "Division by zero.")
    except Exception:
        return fail("calculator", f"I can't calculate that safely: {expr[:60]}")
    if isinstance(result, float) and result.is_integer() and abs(result) < 1e15:
        result = int(result)
    return ok("calculator", f"{expr} = {result}",
              {"expression": expr, "result": result})


_UNITS = {
    "length": {"m": 1, "km": 1000, "cm": 0.01, "mm": 0.001, "mile": 1609.344,
               "miles": 1609.344, "yard": 0.9144, "yards": 0.9144,
               "foot": 0.3048, "feet": 0.3048, "ft": 0.3048,
               "inch": 0.0254, "inches": 0.0254},
    "mass": {"kg": 1, "g": 0.001, "mg": 1e-6, "tonne": 1000, "t": 1000,
             "pound": 0.45359237, "pounds": 0.45359237, "lb": 0.45359237,
             "ounce": 0.0283495, "oz": 0.0283495},
    "data": {"b": 1, "byte": 1, "bytes": 1, "kb": 1000, "mb": 1e6, "gb": 1e9,
             "tb": 1e12, "kib": 1024, "mib": 1024**2, "gib": 1024**3, "tib": 1024**4},
    "time": {"s": 1, "second": 1, "seconds": 1, "min": 60, "minute": 60,
             "minutes": 60, "h": 3600, "hour": 3600, "hours": 3600,
             "day": 86400, "days": 86400, "week": 604800, "weeks": 604800},
}
_TEMP = {"c", "celsius", "f", "fahrenheit", "k", "kelvin"}


def _to_celsius(v, u):
    return v if u in ("c", "celsius") else (v - 32) * 5 / 9 if u in ("f", "fahrenheit") else v - 273.15


def _from_celsius(v, u):
    return v if u in ("c", "celsius") else v * 9 / 5 + 32 if u in ("f", "fahrenheit") else v + 273.15


def t_unit_convert(args):
    try:
        value = float(args.get("value"))
    except (TypeError, ValueError):
        return fail("unit_convert", "I need a number, e.g. convert 10 km to miles")
    src = str(args.get("from", "")).lower().strip()
    dst = str(args.get("to", "")).lower().strip()
    if src in _TEMP and dst in _TEMP:
        result = _from_celsius(_to_celsius(value, src), dst)
    else:
        cat = next((c for c, u in _UNITS.items() if src in u and dst in u), None)
        if not cat:
            return fail("unit_convert",
                        f"Unknown conversion {src} → {dst}. Try km/miles, kg/pounds, "
                        "celsius/fahrenheit, gb/mb, hours/minutes.")
        result = value * _UNITS[cat][src] / _UNITS[cat][dst]
    shown = round(result, 6)
    return ok("unit_convert", f"{value:g} {src} = {shown:g} {dst}",
              {"value": value, "from": src, "to": dst, "result": shown})


def t_text_stats(args):
    text = str(args.get("text", ""))[:20000]
    words = len(text.split())
    return ok("text_stats",
              f"{words} words · {len(text)} characters · {text.count(chr(10)) + 1 if text else 0} lines",
              {"characters": len(text), "words": words,
               "sentences": len(re.findall(r"[.!?]+", text)),
               "lines": text.count("\n") + 1 if text else 0,
               "reading_minutes": round(words / 200, 1)})


def t_generate_password(args):
    try:
        length = max(8, min(64, int(args.get("length", 16))))
    except (TypeError, ValueError):
        length = 16
    alphabet = string.ascii_letters + string.digits
    if args.get("symbols", True):
        alphabet += "!@#$%^&*()-_=+"
    # guarantee one of each class
    pw = [secrets.choice(string.ascii_lowercase), secrets.choice(string.ascii_uppercase),
          secrets.choice(string.digits)]
    if args.get("symbols", True):
        pw.append(secrets.choice("!@#$%^&*()-_=+"))
    pw += [secrets.choice(alphabet) for _ in range(length - len(pw))]
    secrets.SystemRandom().shuffle(pw)
    password = "".join(pw)
    return ok("generate_password",
              f"Generated a {length}-character password (shown in the tool card — copy it now, it is not saved in chat history).",
              {"password": password, "length": length})


_COMMON_PW = {"password", "123456", "12345678", "qwerty", "admin", "letmein",
              "welcome", "monkey", "dragon", "football", "iloveyou", "abc123"}


def t_password_strength(args):
    pw = str(args.get("password", ""))
    if not pw:
        return fail("password_strength", "No password given.")
    pool = (26 if re.search(r"[a-z]", pw) else 0) + (26 if re.search(r"[A-Z]", pw) else 0) \
        + (10 if re.search(r"\d", pw) else 0) + (32 if re.search(r"[^A-Za-z0-9]", pw) else 0)
    entropy = round(len(pw) * math.log2(pool), 1) if pool else 0
    feedback = []
    if len(pw) < 12:
        feedback.append("Use at least 12 characters (16+ is better).")
    if not re.search(r"[A-Z]", pw):
        feedback.append("Add uppercase letters.")
    if not re.search(r"\d", pw):
        feedback.append("Add digits.")
    if not re.search(r"[^A-Za-z0-9]", pw):
        feedback.append("Add symbols like ! @ # $.")
    if pw.lower() in _COMMON_PW or re.search(r"(.)\1{2,}", pw) or "1234" in pw or "abcd" in pw.lower():
        feedback.append("Avoid common words, repeats and sequences (1234, abcd).")
        entropy = min(entropy, 28)
    score = 0 if entropy < 28 else 1 if entropy < 36 else 2 if entropy < 60 else 3 if entropy < 80 else 4
    label = ["very weak", "weak", "okay", "strong", "excellent"][score]
    if not feedback:
        feedback.append("Looks good. Use a unique password per site + a password manager.")
    return ok("password_strength",
              f"Password strength: {label} ({score}/4, ~{entropy} bits of entropy). It was not saved or logged.",
              {"score": score, "label": label, "entropy_bits": entropy,
               "length": len(pw), "feedback": feedback})


def t_hash_text(args):
    text = str(args.get("text", ""))[:10000]
    algo = str(args.get("algorithm", "sha256")).lower()
    if algo not in ("sha256", "sha512", "md5", "sha1"):
        return fail("hash_text", "Use sha256, sha512, sha1 or md5.")
    digest = hashlib.new(algo, text.encode()).hexdigest()
    warn = " ⚠️ md5/sha1 are broken for security — use sha256." if algo in ("md5", "sha1") else ""
    return ok("hash_text", f"{algo}: {digest}{warn}",
              {"algorithm": algo, "hash": digest, "warning": warn.strip() or None})


def t_encode_decode(args):
    text = str(args.get("text", ""))[:10000]
    mode = str(args.get("mode", "base64_encode")).lower()
    try:
        if mode == "base64_encode":
            out = base64.b64encode(text.encode()).decode()
        elif mode == "base64_decode":
            out = base64.b64decode(text, validate=True).decode()
        elif mode == "url_encode":
            out = urllib.parse.quote(text)
        elif mode == "url_decode":
            out = urllib.parse.unquote(text)
        elif mode == "hex_encode":
            out = text.encode().hex()
        elif mode == "hex_decode":
            out = bytes.fromhex(text.replace(" ", "")).decode()
        else:
            return fail("encode_decode", "Modes: base64/url/hex encode or decode.")
    except Exception:
        return fail("encode_decode", f"Could not {mode.replace('_', ' ')} that input.")
    return ok("encode_decode", out[:300], {"mode": mode, "result": out[:5000]})


def t_uuid_generate(args):
    try:
        count = max(1, min(10, int(args.get("count", 1))))
    except (TypeError, ValueError):
        count = 1
    ids = [str(uuid.uuid4()) for _ in range(count)]
    return ok("uuid_generate", ids[0] if count == 1 else f"{count} UUIDs generated",
              {"uuids": ids})


def _http_json(url, timeout=6):
    req = urllib.request.Request(url, headers={"User-Agent": "AMINOX-tools/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def t_weather(args):
    city = str(args.get("city", "")).strip()[:80]
    if not city or not re.match(r"^[\w\s.'-]+$", city, re.UNICODE):
        return fail("weather", "Which city? e.g. weather in Marrakech")
    # Open-Meteo uses some spellings users rarely type (Marrakech -> Marrakesh)
    aliases = {"marrakech": "Marrakesh", "fes": "Fez", "fès": "Fez",
               "tanger": "Tangier", "tetouan": "Tetouan", "meknes": "Meknes",
               "kenitra": "Kenitra", "el jadida": "El Jadida"}
    lookup = aliases.get(city.lower(), city)
    try:
        geo = _http_json("https://geocoding-api.open-meteo.com/v1/search?count=1&name="
                         + urllib.parse.quote(lookup))
        if not geo.get("results"):
            return fail("weather", f"City not found: {city}")
        place = geo["results"][0]
        wx = _http_json(
            "https://api.open-meteo.com/v1/forecast?current=temperature_2m,"
            "relative_humidity_2m,wind_speed_10m,weather_code"
            f"&latitude={place['latitude']}&longitude={place['longitude']}")
        cur = wx["current"]
    except Exception:
        return fail("weather", "Weather service unreachable (offline?). Try again later.")
    codes = {0: "clear sky", 1: "mostly clear", 2: "partly cloudy", 3: "overcast",
             45: "fog", 48: "fog", 51: "light drizzle", 61: "rain", 63: "rain",
             65: "heavy rain", 71: "snow", 80: "rain showers", 95: "thunderstorm"}
    desc = codes.get(cur.get("weather_code"), "unknown conditions")
    name = f"{place['name']}, {place.get('country', '')}".strip(", ")
    return ok("weather",
              f"{name}: {cur['temperature_2m']}°C, {desc}, humidity "
              f"{cur['relative_humidity_2m']}%, wind {cur['wind_speed_10m']} km/h",
              {"place": name, "temperature_c": cur["temperature_2m"], "conditions": desc,
               "humidity_pct": cur["relative_humidity_2m"], "wind_kmh": cur["wind_speed_10m"]})


def t_create_note(args):
    text = str(args.get("text", "")).strip()[:4000]
    if not text:
        return fail("create_note", "Note is empty.")
    NOTES_FILE.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    with open(NOTES_FILE, "a", encoding="utf-8") as f:
        f.write(f"\n- [{stamp}] {text}\n")
    return ok("create_note", f"Saved to {NOTES_FILE}",
              {"file": str(NOTES_FILE), "note": text})


def t_search_notes(args):
    query = str(args.get("query", "")).strip().lower()[:120]
    if not NOTES_FILE.exists():
        return ok("search_notes", "No notes yet. Say: note: your text", {"matches": []})
    lines = NOTES_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
    matches = [ln.strip() for ln in lines if ln.strip() and (not query or query in ln.lower())]
    return ok("search_notes", f"{len(matches)} note(s) found",
              {"file": str(NOTES_FILE), "matches": matches[-20:]})


# ---------------------------------------------------------------- machine
def _meminfo():
    info = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, _, v = line.partition(":")
            info[k] = int(v.split()[0]) * 1024
    except Exception:
        pass
    return info


def _battery():
    base = Path("/sys/class/power_supply")
    try:
        for bat in sorted(base.glob("BAT*")):
            cap = (bat / "capacity").read_text().strip()
            status = (bat / "status").read_text().strip()
            return {"percent": int(cap), "status": status}
    except Exception:
        pass
    return None


def t_system_info(args):
    mem = _meminfo()
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    disk = shutil.disk_usage("/")
    try:
        uptime_s = float(Path("/proc/uptime").read_text().split()[0])
    except Exception:
        uptime_s = 0
    cpu_model = ""
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except Exception:
        pass
    distro = ""
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                distro = line.split("=", 1)[1].strip().strip('"')
    except Exception:
        pass
    data = {
        "os": distro or platform.system(), "kernel": platform.release(),
        "hostname": socket.gethostname(), "cpu": cpu_model,
        "cpu_cores": os.cpu_count(),
        "load_avg": [round(x, 2) for x in os.getloadavg()] if hasattr(os, "getloadavg") else [],
        "ram_total": human_bytes(total), "ram_used": human_bytes(total - avail),
        "ram_used_pct": round((total - avail) * 100 / total) if total else None,
        "disk_total": human_bytes(disk.total), "disk_free": human_bytes(disk.free),
        "disk_used_pct": round(disk.used * 100 / disk.total),
        "uptime_hours": round(uptime_s / 3600, 1), "battery": _battery(),
    }
    return ok("system_info",
              f"{data['os']} · {data['cpu_cores']} cores · RAM {data['ram_used']}/{data['ram_total']} "
              f"({data['ram_used_pct']}%) · disk {data['disk_used_pct']}% used · up {data['uptime_hours']}h",
              data)


def t_disk_usage(args):
    rows = []
    for mount in ("/", str(HOME)):
        try:
            d = shutil.disk_usage(mount)
        except OSError:
            continue
        rows.append({"mount": mount, "total": human_bytes(d.total),
                     "used": human_bytes(d.used), "free": human_bytes(d.free),
                     "used_pct": round(d.used * 100 / d.total)})
    rows = list({r["mount"]: r for r in rows}.values())
    # biggest folders in home (bounded, best-effort)
    du_targets = [str(HOME / d) for d in
                  ("Documents", "Downloads", "Pictures", "Videos", "projects", ".cache")
                  if (HOME / d).exists()]
    rc, out, _ = run(["du", "-sh"] + du_targets, timeout=20) if du_targets else (0, "", "")
    big = [ln.replace(str(HOME), "~") for ln in out.splitlines() if ln.strip()][:8]
    summary = " · ".join(f"{r['mount']} {r['used_pct']}% used, {r['free']} free" for r in rows)
    return ok("disk_usage", summary, {"partitions": rows, "big_folders": big})


def _processes():
    rc, out, err = run(["ps", "-eo", "pid,comm,%cpu,%mem,rss", "--sort=-%cpu"], timeout=10)
    rows = []
    for line in out.splitlines()[1:]:
        parts = line.split(None, 4)
        if len(parts) == 5:
            rows.append({"pid": int(parts[0]), "name": parts[1],
                         "cpu_pct": float(parts[2]), "mem_pct": float(parts[3]),
                         "ram": human_bytes(int(parts[4]) * 1024)})
    return rows


def t_top_processes(args):
    try:
        n = max(1, min(25, int(args.get("count", 10))))
    except (TypeError, ValueError):
        n = 10
    rows = _processes()[:n]
    top = rows[0] if rows else {}
    return ok("top_processes",
              f"Top CPU: {top.get('name')} (pid {top.get('pid')}, {top.get('cpu_pct')}%)" if rows else "No processes listed",
              {"processes": rows})


def t_find_process(args):
    query = str(args.get("query", "")).strip().lower()[:60]
    if not query:
        return fail("find_process", "Which process? e.g. find process chrome")
    rows = [p for p in _processes() if query in p["name"].lower()][:20]
    return ok("find_process", f"{len(rows)} process(es) matching '{query}'",
              {"processes": rows})


def t_kill_process(args):
    try:
        pid = int(args.get("pid"))
    except (TypeError, ValueError):
        return fail("kill_process", "Give me a numeric PID, e.g. kill process 1234")
    if pid <= 1 or pid == os.getpid() or pid == os.getppid():
        return fail("kill_process", f"Refusing to kill pid {pid} (system / AMINOX itself).")
    sig = str(args.get("signal", "TERM")).upper()
    if sig not in ("TERM", "KILL"):
        return fail("kill_process", "Signal must be TERM or KILL.")
    try:
        os.kill(pid, signal.SIGTERM if sig == "TERM" else signal.SIGKILL)
    except ProcessLookupError:
        return fail("kill_process", f"No process with pid {pid}.")
    except PermissionError:
        return fail("kill_process",
                    f"Not allowed to kill pid {pid} (owned by another user/root). "
                    f"Run it yourself if you are sure: sudo kill {pid}",
                    {"command": f"sudo kill {pid}"})
    return ok("kill_process", f"Sent SIG{sig} to pid {pid}.", {"pid": pid, "signal": sig})


def t_battery_info(args):
    bat = _battery()
    if not bat:
        return ok("battery_info", "No battery detected (desktop, VM, or unsupported).", {})
    return ok("battery_info", f"Battery {bat['percent']}% · {bat['status']}", bat)


_SKIP_DIRS = {".ssh", ".gnupg", ".cache", "node_modules", ".git", ".mozilla",
              ".config", "__pycache__", ".venv", "venv"}


def t_find_files(args):
    query = str(args.get("query", "")).strip().lower()[:80]
    if len(query) < 2:
        return fail("find_files", "Search term too short. e.g. find file report.pdf")
    matches, scanned = [], 0
    for dirpath, dirnames, filenames in os.walk(HOME):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        scanned += len(filenames)
        if scanned > 60000:
            break
        for name in filenames:
            if query in name.lower():
                p = Path(dirpath) / name
                try:
                    st = p.stat()
                except OSError:
                    continue
                matches.append({"path": str(p).replace(str(HOME), "~"),
                                "size": human_bytes(st.st_size),
                                "modified": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")})
                if len(matches) >= 30:
                    break
        if len(matches) >= 30:
            break
    matches.sort(key=lambda m: m["modified"], reverse=True)
    return ok("find_files", f"{len(matches)} file(s) matching '{query}' (newest first)",
              {"files": matches})


def t_git_status(args):
    p = path_under_home(args.get("path", "~"))
    if p is None:
        return fail("git_status", "Path must be inside your home folder.")
    if not p.exists():
        return fail("git_status", f"Folder not found: {p}")
    rc, out, err = run(["git", "-C", str(p), "rev-parse", "--abbrev-ref", "HEAD"], timeout=10)
    if rc != 0:
        return fail("git_status", f"Not a git repository: {p}")
    branch = out.strip()
    _, status, _ = run(["git", "-C", str(p), "status", "--porcelain"], timeout=10)
    _, last, _ = run(["git", "-C", str(p), "log", "-1", "--pretty=%h %s (%cr)"], timeout=10)
    changes = [ln for ln in status.splitlines() if ln.strip()][:50]
    return ok("git_status",
              f"{p.name} · branch {branch} · {len(changes)} changed file(s) · last: {last.strip()}",
              {"path": str(p), "branch": branch, "changes": changes,
               "last_commit": last.strip()})


_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@_.\-]{0,63}$")


def _service_args(args):
    name = str(args.get("service", "")).strip()
    scope = str(args.get("scope", "system")).lower()
    if not _SERVICE_RE.match(name) or name.startswith("-"):
        return None, None
    if scope not in ("system", "user"):
        scope = "system"
    return name, scope


def t_service_status(args):
    name, scope = _service_args(args)
    if not name:
        return fail("service_status", "Invalid service name. e.g. is ssh service running")
    cmd = ["systemctl"] + (["--user"] if scope == "user" else []) + ["is-active", name]
    rc, out, err = run(cmd, timeout=10)
    state = out.strip() or err.strip() or "unknown"
    _, enabled, _ = run(["systemctl"] + (["--user"] if scope == "user" else [])
                        + ["is-enabled", name], timeout=10)
    return ok("service_status", f"Service {name} ({scope}): {state}",
              {"service": name, "scope": scope, "state": state,
               "enabled": enabled.strip()})


def t_service_control(args):
    name, scope = _service_args(args)
    action = str(args.get("action", "")).lower()
    if not name:
        return fail("service_control", "Invalid service name.")
    if action not in ("start", "stop", "restart"):
        return fail("service_control", "Action must be start, stop or restart.")
    if scope == "user":
        rc, out, err = run(["systemctl", "--user", action, name], timeout=30)
        if rc == 0:
            return ok("service_control", f"{action}ed user service {name}.",
                      {"service": name, "action": action, "scope": scope})
        return fail("service_control", f"Could not {action} {name}: {(err or out).strip()[:200]}")
    rc, out, err = run(["sudo", "-n", "systemctl", action, name], timeout=30)
    if rc == 0:
        return ok("service_control", f"{action}ed service {name}.",
                  {"service": name, "action": action, "scope": scope})
    cmd = f"sudo systemctl {action} {name}"
    return fail("service_control",
                f"Needs your sudo password — I never ask for it. Run this in a terminal: {cmd}",
                {"needs_sudo": True, "command": cmd})


_APPS = {
    "files": (["nautilus", "xdg-open"], str(HOME)),
    "terminal": (["gnome-terminal", "konsole", "xfce4-terminal", "x-terminal-emulator"], None),
    "code": (["code"], None),
    "vscode": (["code"], None),
    "browser": (["firefox", "google-chrome", "chromium", "xdg-open"], "https://example.com"),
    "calculator": (["gnome-calculator", "kcalc"], None),
}


def t_open_app(args):
    app = str(args.get("app", "")).lower().strip()
    if app not in _APPS:
        return fail("open_app", "I can open: files, terminal, code, browser, calculator.")
    candidates, arg = _APPS[app]
    binary = next((c for c in candidates if shutil.which(c)), None)
    if not binary:
        return fail("open_app", f"No {app} app found on this machine.")
    cmd = [binary] + ([arg] if arg and not (binary == "xdg-open" and app == "browser" and False) else [])
    if app == "files" and binary == "xdg-open":
        cmd = [binary, str(HOME)]
    try:
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except OSError as e:
        return fail("open_app", f"Could not open {app}: {e}")
    return ok("open_app", f"Opened {app} ({binary}).", {"app": app, "binary": binary})


def t_lock_screen(args):
    for cmd in (["loginctl", "lock-session"], ["xdg-screensaver", "lock"],
                ["gnome-screensaver-command", "-l"]):
        if shutil.which(cmd[0]):
            rc, _, err = run(cmd, timeout=10)
            if rc == 0:
                return ok("lock_screen", "Screen locked. 🔒", {"command": " ".join(cmd)})
    return fail("lock_screen", "Could not lock the screen on this desktop.")


# ---------------------------------------------------------------- network & security
def t_network_info(args):
    ips = []
    rc, out, _ = run(["hostname", "-I"], timeout=5)
    if rc == 0:
        ips = out.split()
    if not ips:
        try:
            ips = sorted({i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None)})
        except OSError:
            ips = []
    _, route, _ = run(["ip", "route", "show", "default"], timeout=5)
    m = re.search(r"default via (\S+)", route)
    gateway = m.group(1) if m else None
    dns = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            if line.startswith("nameserver"):
                dns.append(line.split()[1])
    except OSError:
        pass
    public = None
    try:
        req = urllib.request.Request("https://api.ipify.org",
                                     headers={"User-Agent": "AMINOX-tools/1.0"})
        with urllib.request.urlopen(req, timeout=4) as r:
            public = r.read().decode().strip()
    except Exception:
        pass
    return ok("network_info",
              f"{socket.gethostname()} · local IP {', '.join(ips) or 'none'} · "
              f"gateway {gateway or '?'} · public IP {public or 'unknown (offline?)'}",
              {"hostname": socket.gethostname(), "local_ips": ips,
               "gateway": gateway, "dns": dns, "public_ip": public})


def t_ping_host(args):
    host = valid_host(args.get("host"))
    if not host:
        return fail("ping_host", "Invalid host. e.g. ping google.com")
    rc, out, err = run(["ping", "-c", "4", "-W", "2", host], timeout=15)
    loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
    avg = re.search(r"= [\d.]+/([\d.]+)/", out)
    if rc != 0 and not loss:
        # ICMP may be blocked / not permitted: fall back to a TCP connect test
        for port in (443, 80):
            start = time.time()
            try:
                with socket.create_connection((host, port), timeout=3):
                    ms = round((time.time() - start) * 1000, 1)
                return ok("ping_host",
                          f"{host}: reachable via TCP:{port} in {ms} ms "
                          "(ICMP ping unavailable on this system)",
                          {"host": host, "reachable": True, "method": f"tcp:{port}",
                           "avg_ms": ms, "packet_loss_pct": None})
            except OSError:
                continue
        return fail("ping_host", f"{host} unreachable. {(err or out).strip()[:160]}",
                    {"host": host, "reachable": False})
    return ok("ping_host",
              f"{host}: reachable · avg {avg.group(1) if avg else '?'} ms · "
              f"loss {loss.group(1) if loss else '?'}%",
              {"host": host, "reachable": True,
               "avg_ms": float(avg.group(1)) if avg else None,
               "packet_loss_pct": float(loss.group(1)) if loss else None})


def t_check_website(args):
    url = str(args.get("url", "")).strip()[:500]
    if not re.match(r"^https?://", url):
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not valid_host(parsed.hostname or "") \
            and parsed.hostname not in ("localhost",):
        return fail("check_website", "Invalid URL. e.g. check website https://example.com")
    redirects = []

    class Redirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirects.append({"status": code, "to": newurl})
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    start = time.time()
    try:
        opener = urllib.request.build_opener(Redirects)
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "AMINOX-tools/1.0"})
        with opener.open(req, timeout=10) as r:
            status, final = r.status, r.geturl()
    except urllib.error.HTTPError as e:
        status, final = e.code, url
    except Exception as e:
        return fail("check_website", f"{url} unreachable: {str(e)[:160]}",
                    {"url": url, "reachable": False})
    ms = round((time.time() - start) * 1000)
    tls = None
    if parsed.scheme == "https":
        try:
            cert = ssl.get_server_certificate((parsed.hostname, parsed.port or 443), timeout=6)
            # parse notAfter without cryptography lib: use ssl decode via temp file
            import tempfile
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                tf.write(cert)
                path = tf.name
            try:
                info = ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - stdlib, read-only
                exp = datetime.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z")
                exp = exp.replace(tzinfo=timezone.utc)
                tls = {"expires": exp.strftime("%Y-%m-%d"),
                       "days_left": (exp - datetime.now(timezone.utc)).days}
            finally:
                os.unlink(path)
        except Exception:
            tls = {"error": "could not read certificate"}
    summary = f"{url} → HTTP {status} in {ms} ms"
    if redirects:
        summary += f" · {len(redirects)} redirect(s)"
    if tls and "days_left" in tls:
        summary += f" · TLS expires in {tls['days_left']} days"
    return ok("check_website", summary,
              {"url": url, "status": status, "final_url": final, "ms": ms,
               "redirects": redirects, "tls": tls})


def t_dns_lookup(args):
    host = valid_host(args.get("host"))
    rtype = str(args.get("type", "A")).upper()
    if not host:
        return fail("dns_lookup", "Invalid host. e.g. dns lookup example.com")
    if rtype not in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
        return fail("dns_lookup", "Record type must be A, AAAA, MX, TXT, NS or CNAME.")
    records = []
    if rtype in ("A", "AAAA"):
        try:
            fam = socket.AF_INET if rtype == "A" else socket.AF_INET6
            records = sorted({i[4][0] for i in socket.getaddrinfo(host, None, fam)})
        except OSError:
            records = []
    elif shutil.which("dig"):
        rc, out, _ = run(["dig", "+short", rtype, host], timeout=10)
        records = [ln.strip() for ln in out.splitlines() if ln.strip()][:20]
    else:
        return fail("dns_lookup", f"{rtype} lookup needs `dig` (install dnsutils). A/AAAA work without it.")
    return ok("dns_lookup",
              f"{host} {rtype}: {', '.join(records) if records else 'no records'}",
              {"host": host, "type": rtype, "records": records})


def _listening_sockets():
    rc, out, err = run(["ss", "-tulnp"], timeout=10)
    if rc != 0:
        rc, out, err = run(["ss", "-tuln"], timeout=10)
    entries = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, state, local = parts[0], parts[1], parts[4]
        m = re.match(r"^(.*):(\d+)$", local)
        if not m:
            continue
        addr, port = m.group(1).strip("[]"), int(m.group(2))
        proc = None
        pm = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if pm:
            proc = {"name": pm.group(1), "pid": int(pm.group(2))}
        exposed = addr in ("0.0.0.0", "::", "*")
        entries.append({"protocol": proto, "state": state, "address": addr,
                        "port": port, "exposed": exposed, "process": proc})
    return entries


def t_list_open_ports(args):
    entries = _listening_sockets()
    exposed = [e for e in entries if e["exposed"]]
    local = [e for e in entries if not e["exposed"]]
    return ok("list_open_ports",
              f"{len(entries)} listening socket(s): {len(exposed)} exposed to the network ⚠️, "
              f"{len(local)} local-only ✅",
              {"exposed": exposed[:60], "local_only": local[:60],
               "note": "0.0.0.0/[::] = reachable from your network. 127.0.0.1 = only this machine."})


def t_check_port(args):
    port = valid_port(args.get("port"))
    proto = valid_proto(args.get("protocol", "tcp"))
    if not port or not proto:
        return fail("check_port", "Give a valid port 1-65535, e.g. is port 8080 open")
    hits = [e for e in _listening_sockets()
            if e["port"] == port and e["protocol"].startswith(proto)]
    connectable = None
    if proto == "tcp":
        s = socket.socket()
        s.settimeout(0.6)
        connectable = s.connect_ex(("127.0.0.1", port)) == 0
        s.close()
    if hits:
        h = hits[0]
        where = "EXPOSED to the network ⚠️" if h["exposed"] else "local-only ✅"
        proc = f" by {h['process']['name']} (pid {h['process']['pid']})" if h["process"] else ""
        summary = f"Port {port}/{proto} is OPEN (listening{proc}), {where}."
    else:
        summary = f"Port {port}/{proto} is closed (nothing listening)."
    return ok("check_port", summary,
              {"port": port, "protocol": proto, "listening": bool(hits),
               "entries": hits, "connectable_localhost": connectable})


_COMMON_PORTS = [(22, "SSH"), (80, "HTTP"), (443, "HTTPS"), (3000, "dev server"),
                 (3306, "MySQL"), (5432, "PostgreSQL"), (6379, "Redis"),
                 (8000, "dev server"), (8080, "dev/LLM server"), (8765, "AMINOX tools"),
                 (11434, "Ollama"), (27017, "MongoDB")]


def t_check_common_ports(args):
    listening = {(e["port"], e["protocol"][:3]): e for e in _listening_sockets()}
    rows = []
    for port, label in _COMMON_PORTS:
        e = listening.get((port, "tcp"))
        rows.append({"port": port, "service": label, "open": bool(e),
                     "exposed": bool(e and e["exposed"]),
                     "process": e["process"] if e else None})
    open_rows = [r for r in rows if r["open"]]
    return ok("check_common_ports",
              "Open common ports: " + (", ".join(
                  f"{r['port']} {r['service']}{' ⚠️exposed' if r['exposed'] else ''}"
                  for r in open_rows) or "none"),
              {"ports": rows})


def _ufw_status():
    if not shutil.which("ufw"):
        return None, "ufw is not installed (sudo apt install ufw)."
    rc, out, err = run(["ufw", "status"], timeout=10)
    if rc == 0 and "Status:" in out:
        return out.strip(), None
    rc, out, err = run(["sudo", "-n", "ufw", "status"], timeout=10)
    if rc == 0 and "Status:" in out:
        return out.strip(), None
    return None, "needs_root"


def t_firewall_status(args):
    status, err = _ufw_status()
    if status:
        active = "Status: active" in status
        return ok("firewall_status",
                  f"Firewall (ufw): {'ACTIVE ✅' if active else 'INACTIVE ⚠️'}",
                  {"active": active, "raw": status[:2000]})
    if err == "needs_root":
        return fail("firewall_status",
                    "Checking ufw needs root. Run: sudo ufw status",
                    {"needs_sudo": True, "command": "sudo ufw status"})
    return fail("firewall_status", err)


def _ufw_port(args, action):
    tool = "open_port" if action == "allow" else "close_port"
    port = valid_port(args.get("port"))
    proto = valid_proto(args.get("protocol", "tcp"))
    if not port or not proto:
        return fail(tool, "Give a valid port 1-65535, e.g. close port 3000")
    if not shutil.which("ufw"):
        return fail(tool, "ufw is not installed. Install: sudo apt install ufw",
                    {"command": "sudo apt install ufw"})
    cmd = ["sudo", "-n", "ufw", action, f"{port}/{proto}"]
    rc, out, err = run(cmd, timeout=20)
    human = f"sudo ufw {action} {port}/{proto}"
    if rc == 0:
        if action == "allow":
            summary = (f"Firewall now allows {port}/{proto}. ⚠️ If a service listens there, "
                       "your network can reach it. Opening the firewall does not start a service.")
        else:
            summary = (f"Firewall now blocks {port}/{proto}. Note: this blocks network access; "
                       "the program may still be listening locally. To stop it completely, "
                       "kill the process or stop its service.")
        return ok(tool, summary, {"port": port, "protocol": proto, "command": human,
                                  "output": (out or err).strip()[:500]})
    return fail(tool,
                f"Needs your sudo password — I never ask for it. Run in a terminal: {human}",
                {"needs_sudo": True, "command": human, "port": port, "protocol": proto})


def t_open_port(args):
    return _ufw_port(args, "allow")


def t_close_port(args):
    return _ufw_port(args, "deny")


def _pending_updates():
    helper = Path("/usr/lib/update-notifier/apt-check")
    if helper.exists():
        rc, out, err = run([str(helper)], timeout=20)
        text = (out + err).strip()
        m = re.match(r"(\d+);(\d+)", text)
        if m:
            return {"total": int(m.group(1)), "security": int(m.group(2))}
    rc, out, err = run(["apt", "list", "--upgradable"], timeout=25)
    if rc == 0:
        lines = [ln for ln in out.splitlines() if "/" in ln and "Listing" not in ln]
        return {"total": len(lines), "security": None}
    return None


def t_check_updates(args):
    upd = _pending_updates()
    if upd is None:
        return fail("check_updates", "Could not check updates (apt unavailable or timed out).")
    sec = f", {upd['security']} security" if upd.get("security") is not None else ""
    return ok("check_updates",
              f"{upd['total']} package update(s) pending{sec}. Update with: sudo apt update && sudo apt upgrade",
              {**upd, "command": "sudo apt update && sudo apt upgrade"})


def t_security_check(args):
    score, findings = 100, []

    def add(level, text, deduct=0):
        nonlocal score
        score -= deduct
        findings.append({"level": level, "text": text})

    status, err = _ufw_status()
    if status and "Status: active" in status:
        add("good", "Firewall (ufw) is active.")
    elif status:
        add("bad", "Firewall (ufw) is INACTIVE. Enable: sudo ufw enable", 20)
    elif err == "needs_root":
        add("warn", "Firewall status unknown (needs root): sudo ufw status", 5)
    else:
        add("warn", "ufw not installed. Install: sudo apt install ufw", 10)

    entries = _listening_sockets()
    exposed = [e for e in entries if e["exposed"]]
    if exposed:
        ports = ", ".join(sorted({f"{e['port']}/{e['protocol'][:3]}" for e in exposed})[:12])
        add("warn", f"{len(exposed)} socket(s) exposed to the network: {ports}. "
                    "Close what you don't need (close port N).",
            min(25, 5 * len({e['port'] for e in exposed})))
    else:
        add("good", "No listening ports exposed to the network.")
    ssh = [e for e in entries if e["port"] == 22]
    if ssh and any(e["exposed"] for e in ssh):
        add("warn", "SSH (22) is listening and exposed. Use key-only login + fail2ban, "
                    "or close it if unused.", 15)
    elif ssh:
        add("good", "SSH is local-only.")
    else:
        add("good", "SSH server is not listening.")

    upd = _pending_updates()
    if upd is None:
        add("warn", "Could not check pending updates.", 3)
    elif upd["total"] > 0:
        add("warn", f"{upd['total']} package update(s) pending. "
                    "Run: sudo apt update && sudo apt upgrade", 10)
    else:
        add("good", "System is up to date.")

    disk = shutil.disk_usage("/")
    pct = round(disk.used * 100 / disk.total)
    if pct >= 90:
        add("bad", f"Disk {pct}% full — clean up soon.", 15)
    elif pct >= 80:
        add("warn", f"Disk {pct}% full.", 5)
    else:
        add("good", f"Disk usage healthy ({pct}%).")

    try:
        mode = HOME.stat().st_mode
        if mode & 0o022:
            add("bad", "Home folder is writable by group/others. Fix: chmod 750 ~", 10)
        else:
            add("good", "Home folder permissions look safe.")
    except OSError:
        pass

    if shutil.which("fail2ban-client"):
        add("good", "fail2ban is installed.")
    else:
        add("info", "fail2ban not installed (optional; useful if SSH is exposed).", 3)

    add("good", "AMINOX tool server binds 127.0.0.1 only + token + confirmations.")
    score = max(0, score)
    label = "excellent" if score >= 90 else "good" if score >= 75 else \
        "needs attention" if score >= 50 else "risky"
    return ok("security_check", f"Security score: {score}/100 ({label})",
              {"score": score, "label": label, "findings": findings})


# ---------------------------------------------------------------- registry
# name, title, category, description, example prompt, danger, function
_TOOL_DEFS = [
    ("get_time", "Time & date", "Everyday", "Current date, time and timezone", "What time is it?", "safe", t_get_time),
    ("calculator", "Calculator", "Everyday", "Safe math: + - * / % ** sqrt() pi", "Calculate 23*17 + sqrt(144)", "safe", t_calculator),
    ("unit_convert", "Unit converter", "Everyday", "Length, mass, temperature, data, time", "Convert 10 km to miles", "safe", t_unit_convert),
    ("text_stats", "Text stats", "Everyday", "Words, characters, reading time", "Count words in: hello world", "safe", t_text_stats),
    ("generate_password", "Password generator", "Everyday", "Strong random password (secrets module)", "Generate a password", "safe", t_generate_password),
    ("password_strength", "Password strength", "Everyday", "Entropy + feedback. Never saved/logged", "Check password strength: ••••", "safe", t_password_strength),
    ("hash_text", "Hash text", "Everyday", "SHA-256 / SHA-512 / MD5", "Hash hello with sha256", "safe", t_hash_text),
    ("encode_decode", "Encode / decode", "Everyday", "Base64, URL, hex", "Base64 encode hello", "safe", t_encode_decode),
    ("uuid_generate", "UUID generator", "Everyday", "Random UUID v4", "Generate a UUID", "safe", t_uuid_generate),
    ("weather", "Weather", "Everyday", "Live weather via Open-Meteo (no key)", "Weather in Marrakech", "safe", t_weather),
    ("create_note", "Save a note", "Everyday", "Append to ~/Documents/AMINOX-notes.md", "Note: buy a new SSD", "confirm", t_create_note),
    ("search_notes", "Search notes", "Everyday", "Search your AMINOX notes", "Search my notes for SSD", "safe", t_search_notes),
    ("system_info", "System info", "Machine", "OS, CPU, RAM, disk, uptime, battery", "System info", "safe", t_system_info),
    ("disk_usage", "Disk usage", "Machine", "Partitions + biggest home folders", "Disk space", "safe", t_disk_usage),
    ("top_processes", "Top processes", "Machine", "Heaviest processes by CPU", "Top processes", "safe", t_top_processes),
    ("find_process", "Find process", "Machine", "Find processes by name", "Find process chrome", "safe", t_find_process),
    ("kill_process", "Kill process", "Machine", "Stop a process by PID (SIGTERM)", "Kill process 1234", "confirm", t_kill_process),
    ("battery_info", "Battery", "Machine", "Battery % and charging state", "Battery info", "safe", t_battery_info),
    ("find_files", "Find files", "Machine", "Search file names under your home", "Find file report.pdf", "safe", t_find_files),
    ("git_status", "Git status", "Machine", "Branch, changes, last commit", "Git status ~/projects/aminox-chat", "safe", t_git_status),
    ("service_status", "Service status", "Machine", "Is a systemd service running?", "Is ssh service running?", "safe", t_service_status),
    ("service_control", "Start/stop service", "Machine", "Start, stop or restart a service", "Restart ssh service", "confirm", t_service_control),
    ("open_app", "Open app", "Machine", "Files, terminal, VS Code, browser, calculator", "Open terminal", "confirm", t_open_app),
    ("lock_screen", "Lock screen", "Machine", "Lock your Ubuntu session", "Lock my screen", "confirm", t_lock_screen),
    ("network_info", "Network info", "Network & security", "Local/public IP, gateway, DNS", "Network info", "safe", t_network_info),
    ("ping_host", "Ping", "Network & security", "Ping a host (latency + loss)", "Ping google.com", "safe", t_ping_host),
    ("check_website", "Check website", "Network & security", "HTTP status, redirects, TLS expiry", "Check website https://example.com", "safe", t_check_website),
    ("dns_lookup", "DNS lookup", "Network & security", "A / AAAA / MX / TXT / NS / CNAME", "DNS lookup example.com", "safe", t_dns_lookup),
    ("list_open_ports", "Open ports", "Network & security", "Listening ports: exposed vs local-only", "Show open ports", "safe", t_list_open_ports),
    ("check_port", "Check a port", "Network & security", "Is this port open? Exposed or local?", "Is port 8080 open?", "safe", t_check_port),
    ("check_common_ports", "Common ports scan", "Network & security", "SSH, HTTP, DBs, dev servers…", "Check common ports", "safe", t_check_common_ports),
    ("firewall_status", "Firewall status", "Network & security", "Is ufw active?", "Firewall status", "safe", t_firewall_status),
    ("open_port", "Open port (firewall)", "Network & security", "ufw allow — exposes the service ⚠️", "Open port 3000", "confirm", t_open_port),
    ("close_port", "Close port (firewall)", "Network & security", "ufw deny — blocks network access", "Close port 3000", "confirm", t_close_port),
    ("security_check", "Security check", "Network & security", "Score /100 + findings + fixes", "Security check", "safe", t_security_check),
    ("check_updates", "Check updates", "Network & security", "Pending apt updates", "Check for updates", "safe", t_check_updates),
]

TOOLS = {name: {"name": name, "title": title, "category": cat,
                "description": desc, "example": example, "danger": danger,
                "func": func}
         for name, title, cat, desc, example, danger, func in _TOOL_DEFS}


def public_catalog():
    return [{k: v for k, v in t.items() if k != "func"} for t in TOOLS.values()]


# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "AMINOX-tools/" + VERSION

    def log_message(self, fmt, *args):  # quiet; audit log covers executions
        pass

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        hostname = host.rsplit(":", 1)[0].strip("[]") if host else ""
        return hostname in ("localhost", "127.0.0.1", "::1")

    def _cors(self):
        origin = self.headers.get("Origin")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Aminox-Token")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Vary", "Origin")

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        given = self.headers.get("X-Aminox-Token") or ""
        return secrets.compare_digest(given, TOKEN)

    def do_OPTIONS(self):
        if not self._host_ok():
            return self._send_json(403, {"ok": False, "error": "bad host"})
        self.send_response(204)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if not self._host_ok():
            return self._send_json(403, {"ok": False, "error": "bad host"})
        path = urllib.parse.urlparse(self.path).path
        if path == "/health":
            return self._send_json(200, {"ok": True, "service": "aminox-tools",
                                         "version": VERSION, "tools": len(TOOLS)})
        if path == "/tools":
            if not self._authed():
                return self._send_json(401, {"ok": False, "error": "missing or wrong token"})
            return self._send_json(200, {"ok": True, "tools": public_catalog()})
        if path in STATIC_FILES:
            fname, ctype = STATIC_FILES[path]
            fpath = ROOT / fname
            if not fpath.exists():
                return self._send_json(404, {"ok": False, "error": f"{fname} not found"})
            body = fpath.read_bytes()
            if fname == "index.html":
                inject = (f"<script>window.AMINOX_TOOL_TOKEN={json.dumps(TOKEN)};</script>"
                          .encode())
                body = body.replace(b"</head>", inject + b"</head>", 1)
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        return self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            return self._send_json(403, {"ok": False, "error": "bad host"})
        path = urllib.parse.urlparse(self.path).path
        if path != "/execute":
            return self._send_json(404, {"ok": False, "error": "not found"})
        if not self._authed():
            return self._send_json(401, {"ok": False, "error": "missing or wrong token"})
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 65536)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._send_json(400, {"ok": False, "error": "invalid JSON"})
        name = payload.get("tool")
        args = payload.get("args") or {}
        if name not in TOOLS or not isinstance(args, dict):
            return self._send_json(400, {"ok": False, "error": "unknown tool"})
        tool = TOOLS[name]
        if tool["danger"] == "confirm" and payload.get("confirm") is not True:
            audit(name, args, False)
            return self._send_json(409, {
                "ok": False, "tool": name, "needs_confirmation": True,
                "summary": f"'{tool['title']}' changes your machine and needs confirmation.",
                "data": {}})
        try:
            result = tool["func"](args)
        except Exception as e:  # a tool bug must never crash the server
            result = fail(name, f"Tool error: {str(e)[:200]}")
        # bound response size
        if len(json.dumps(result)) > 60000:
            result = fail(name, "Result too large — try a narrower request.")
        audit(name, args, bool(result.get("ok")))
        return self._send_json(200, result)


def main():
    ap = argparse.ArgumentParser(description="AMINOX local tool server (127.0.0.1 only)")
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("AMINOX_TOOLS_PORT")
                                or os.environ.get("PORT") or 8765))
    ns = ap.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", ns.port), Handler)
    print(f"✳ AMINOX tools server v{VERSION} — {len(TOOLS)} tools")
    print(f"  Open:  http://127.0.0.1:{ns.port}")
    print(f"  Token: {TOKEN}")
    print(f"         (stored in {TOKEN_FILE}, chmod 600 — the UI gets it automatically")
    print("          when opened from the URL above. Only paste it in Settings if you")
    print("          serve the UI separately, e.g. python3 -m http.server 8000)")
    print("  Bound to 127.0.0.1 only. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
