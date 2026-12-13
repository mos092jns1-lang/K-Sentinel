#!/usr/bin/env python3
"""
K-SENTINEL v3.1 - Always-On Autonomous Termux Security Suite & Read-Only Cyber Advisor
5 Deterministic Agents | Auto-Folder & Clipboard Protection | Termux Notifications | Zero-Root
100% English Terminal UI | Strict Read-Only & Prompt-Injection-Proof Scope Guard.
For educational & defensive security purposes only.
"""

import hashlib
import html.parser
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# ANSI Colors
R = "\033[91m"
G = "\033[92m"
Y = "\033[93m"
B = "\033[94m"
M = "\033[95m"
C = "\033[96m"
W = "\033[97m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

MAX_FILE_READ = 15 * 1024 * 1024
MAX_HTTP_READ = 250 * 1024
VAULT_DIR = os.path.expanduser("~/.k_sentinel")
QUARANTINE_DIR = os.path.join(VAULT_DIR, "quarantine")
MANIFEST_PATH = os.path.join(VAULT_DIR, "quarantine_manifest.json")
EVENTS_LOG_PATH = os.path.join(VAULT_DIR, "events.log")
STATUS_PATH = os.path.join(VAULT_DIR, "status.json")
PID_PATH = os.path.join(VAULT_DIR, "daemon.pid")

DEFAULT_WATCH_FOLDERS = [
    os.path.expanduser("~/storage/downloads"),
    os.path.expanduser("~/storage/shared/Download"),
    os.path.expanduser("~/storage/shared/Telegram"),
    os.path.expanduser("~/storage/shared/Telegram/Telegram Documents"),
    os.path.expanduser("~/storage/shared/Telegram/Telegram Audio"),
    os.path.expanduser("~/storage/shared/Telegram/Telegram Images"),
    os.path.expanduser("~/storage/shared/WhatsApp/Media/WhatsApp Documents"),
    os.path.expanduser("~/storage/shared/WhatsApp/Media/WhatsApp Audio"),
]

BRAND_DOMAINS = [
    "google.com", "facebook.com", "instagram.com", "whatsapp.com",
    "telegram.org", "tiktok.com", "paypal.com", "binance.com",
    "microsoft.com", "apple.com", "github.com", "youtube.com",
    "netflix.com", "amazon.com", "discord.com",
]

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".loan", ".work", ".zip", ".mov", ".cam", ".icu", ".buzz",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
}

PHISH_KEYWORDS = {
    "login", "signin", "verify", "update", "secure", "account",
    "confirm", "wallet", "airdrop", "free-nitro", "free-uc",
    "password", "recover", "suspend", "unlock", "banking",
}

MAGIC_SIGNATURES = [
    (b"\x7fELF", "ELF Executable (Linux/Android Binary)"),
    (b"MZ", "PE/DOS Windows Executable"),
    (b"PK\x03\x04", "ZIP / APK / DOCX Archive"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"GIF87a", "GIF Image"),
    (b"GIF89a", "GIF Image"),
    (b"RIFF", "RIFF Container (WAV/WEBP/AVI)"),
    (b"OggS", "OGG/Opus Audio Container"),
    (b"ID3", "MP3 Audio (ID3)"),
    (b"\xff\xfb", "MP3 Audio (MPEG Frame)"),
    (b"%PDF-", "PDF Document"),
    (b"#!", "Shell/Script Shebang"),
]


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SafeHTMLSandboxParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.in_script = False
        self.in_style = False
        self.title = ""
        self.forms = []
        self.has_password_input = False
        self.iframes = []
        self.meta_refresh = None
        self.scripts_text = []
        self.visible_text = []

    def handle_starttag(self, tag, attrs):
        attr_dict = dict(attrs)
        tag = tag.lower()
        if tag == "title":
            self.in_title = True
        elif tag == "script":
            self.in_script = True
        elif tag == "style":
            self.in_style = True
        elif tag == "form":
            self.forms.append({
                "action": attr_dict.get("action", ""),
                "method": attr_dict.get("method", "GET").upper(),
            })
        elif tag == "input" and attr_dict.get("type", "").lower() == "password":
            self.has_password_input = True
        elif tag == "iframe":
            src = attr_dict.get("src", "")
            style = attr_dict.get("style", "").lower()
            hidden = (
                attr_dict.get("width") == "0"
                or attr_dict.get("height") == "0"
                or "display:none" in style.replace(" ", "")
                or "visibility:hidden" in style.replace(" ", "")
            )
            self.iframes.append({"src": src, "hidden": hidden})
        elif tag == "meta" and attr_dict.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = attr_dict.get("content", "")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "title":
            self.in_title = False
        elif tag == "script":
            self.in_script = False
        elif tag == "style":
            self.in_style = False

    def handle_data(self, data):
        if self.in_title:
            self.title += data.strip()
        elif self.in_script:
            self.scripts_text.append(data)
        elif not self.in_style:
            cleaned = " ".join(data.split())
            if cleaned:
                self.visible_text.append(cleaned)


def banner():
    print("\033[H\033[J", end="")
    print(f"""{C}{BOLD}
      ╔══════════════════════════════════════════════════╗
      ║   ██╗  ██╗    ███████╗███████╗███╗   ██╗         ║
      ║   ██║ ██╔╝    ██╔════╝██╔════╝████╗  ██║         ║
      ║   █████╔╝     ███████╗█████╗  ██╔██╗ ██║         ║
      ║   ██╔═██╗     ╚════██║██╔══╝  ██║╚██╗██║         ║
      ║   ██║  ██╗    ███████║███████╗██║ ╚████║         ║
      ║   ╚═╝  ╚═╝    ╚══════╝╚══════╝╚═╝  ╚═══╝         ║
      ║        [ K-SENTINEL v3.1 :: PROTOCOL-K ]         ║
      ╚══════════════════════════════════════════════════╝{RESET}
  {G}24/7 Autonomous Defense • Media/Audio Forensics • Isolated Sandbox{RESET}
  {DIM}Read-Only Cyber Advisor • Zero-Root • Zero-Hallucination Engine{RESET}
""")


def print_commands_menu():
    print(f"""{B}{BOLD}[ QUICK CHAT COMMANDS (Copy & Paste) ]{RESET}
  {C}status{RESET}    -> Live daemon status, watched folders & scan counts
  {C}alerts{RESET}    -> Latest security events & blocked threats
  {C}last{RESET}      -> Most recent blocked threat details
  {C}vault{RESET}     -> List quarantined files (locked with chmod 000)
  {C}folders{RESET}   -> Show monitored device directories
  {C}commands{RESET}  -> Show this command list anytime
  {C}exit{RESET}      -> Close chat (keep background protection if daemonized)
  {DIM}Or paste any URL (https://...) or file path to inspect safely.{RESET}
  {DIM}Or ask any defensive cybersecurity question (e.g. "What is phishing?").{RESET}
""")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_magic(data: bytes) -> str:
    for sig, label in MAGIC_SIGNATURES:
        if data.startswith(sig):
            return label
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "MP4/M4A/MOV ISO Media Container"
    if data.lstrip().startswith((b"<html", b"<!doctype", b"<script", b"<?php")):
        return "HTML/Web/Script Payload"
    return "Unknown / Plain Text"


def ensure_vault():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    if not os.path.exists(MANIFEST_PATH):
        with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
            json.dump([], f)


def log_event(level: str, message: str):
    ensure_vault()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    line = f"[{ts}] [{level}] {message}\n"
    with open(EVENTS_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line)


def send_termux_notification(title: str, content: str, notif_id: str = "ksentinel", priority: str = "high") -> bool:
    if shutil.which("termux-notification") is None:
        return False
    try:
        subprocess.run(
            [
                "termux-notification",
                "--id", notif_id,
                "--title", title[:80],
                "--content", content[:300],
                "--priority", priority,
            ],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )
        return True
    except Exception:
        return False


def get_termux_clipboard() -> str:
    if shutil.which("termux-clipboard-get") is None:
        return ""
    try:
        res = subprocess.run(["termux-clipboard-get"], capture_output=True, text=True, timeout=3)
        return (res.stdout or "").strip()
    except Exception:
        return ""


# ==============================================================================
# AGENT 1: BINARY & MEDIA FORENSICS AGENT
# ==============================================================================
def agent_media_forensics(file_path: str) -> dict:
    real_path = os.path.realpath(file_path)
    if not os.path.isfile(real_path):
        return {"error": f"File not found: {file_path}"}

    size = os.path.getsize(real_path)
    with open(real_path, "rb") as f:
        data = f.read(MAX_FILE_READ)

    ext = os.path.splitext(real_path)[1].lower()
    detected = detect_magic(data)
    score = 0
    flags = []
    can_sanitize = False

    image_exts = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
    audio_exts = {".ogg", ".opus", ".mp3", ".wav", ".m4a", ".aac"}
    if ext in image_exts and not any(k in detected for k in ("PNG", "JPEG", "GIF", "RIFF")):
        score += 65
        flags.append(("CRITICAL", f"Extension spoofing: '{ext}' header is '{detected}'"))
    elif ext in audio_exts and not any(k in detected for k in ("OGG", "MP3", "RIFF", "MP4")):
        score += 65
        flags.append(("CRITICAL", f"Extension spoofing: audio '{ext}' header is '{detected}'"))

    if "ELF Executable" in detected or "Windows Executable" in detected:
        score += 50
        flags.append(("CRITICAL", f"Executable binary detected ({detected})"))

    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        iend_idx = data.find(b"IEND")
        if iend_idx == -1:
            score += 35
            flags.append(("HIGH", "Malformed PNG: missing IEND chunk"))
        else:
            tail = data[iend_idx + 8:]
            if len(tail) > 0:
                score += 50
                can_sanitize = True
                flags.append(("CRITICAL", f"PNG Polyglot: {len(tail)} hidden bytes after IEND ({detect_magic(tail)})"))

    elif data.startswith(b"\xff\xd8\xff"):
        eoi_idx = data.rfind(b"\xff\xd9")
        if eoi_idx == -1:
            score += 35
            flags.append(("HIGH", "Malformed JPEG: missing FFD9 End-of-Image marker"))
        else:
            tail = data[eoi_idx + 2:]
            if len(tail) > 0:
                score += 50
                can_sanitize = True
                flags.append(("CRITICAL", f"JPEG Polyglot: {len(tail)} hidden bytes after EOI ({detect_magic(tail)})"))

    elif data.startswith(b"OggS"):
        offset = 0
        pages = 0
        malformed = False
        while offset + 27 <= len(data):
            if data[offset:offset + 4] != b"OggS":
                trailing = data[offset:]
                score += 55
                flags.append(("CRITICAL", f"OGG stream breaks at byte {offset} with {len(trailing)} trailing bytes ({detect_magic(trailing)})"))
                malformed = True
                break
            num_segments = data[offset + 26]
            header_len = 27 + num_segments
            if offset + header_len > len(data):
                score += 45
                flags.append(("HIGH", f"Truncated OGG page header at byte {offset}"))
                malformed = True
                break
            body_len = sum(data[offset + 27:offset + header_len])
            next_offset = offset + header_len + body_len
            if next_offset > len(data):
                score += 40
                flags.append(("HIGH", f"OGG page declares {body_len} bytes beyond EOF"))
                malformed = True
                break
            offset = next_offset
            pages += 1
            if pages > 50000:
                break
        if not malformed and offset < len(data):
            trailing = data[offset:]
            score += 55
            flags.append(("CRITICAL", f"OGG stream has {len(trailing)} anomalous trailing bytes at byte {offset} ({detect_magic(trailing)})"))
        if not malformed and pages == 0:
            score += 30
            flags.append(("HIGH", "Empty or invalid OGG audio container"))

    elif data.startswith(b"RIFF") and len(data) >= 12:
        declared_size = struct.unpack("<I", data[4:8])[0] + 8
        if declared_size > size + 16:
            score += 45
            flags.append(("HIGH", f"Malformed RIFF/WAV header: declares {declared_size} bytes, actual {size} bytes"))
        elif size - declared_size > 32:
            score += 45
            flags.append(("CRITICAL", f"RIFF/WAV polyglot: {size - declared_size} hidden bytes appended"))

    lower_sample = data.lower()
    for marker, desc in [
        (b"<?php", "Embedded PHP payload inside file"),
        (b"<script", "Embedded <script> tag inside file"),
        (b"api.telegram.org/bot", "Embedded Telegram Bot exfil URL inside file"),
        (b"/bin/sh", "Embedded /bin/sh shell reference inside file"),
        (b"pk\x03\x04", "Embedded ZIP/APK signature inside media file") if ext in image_exts | audio_exts else (b"__never__", ""),
    ]:
        if marker != b"__never__" and marker in lower_sample:
            score += 35
            flags.append(("HIGH", desc))

    return {
        "agent": "MediaForensicsAgent",
        "file": real_path,
        "size": size,
        "sha256": sha256_bytes(data),
        "extension": ext,
        "detected_type": detected,
        "can_sanitize": can_sanitize,
        "score": min(100, score),
        "flags": flags,
    }


def cdr_sanitize_image(file_path: str) -> str:
    real_path = os.path.realpath(file_path)
    with open(real_path, "rb") as f:
        data = f.read(MAX_FILE_READ)

    clean_data = None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        idx = data.find(b"IEND")
        if idx != -1:
            clean_data = data[:idx + 8]
    elif data.startswith(b"\xff\xd8\xff"):
        idx = data.rfind(b"\xff\xd9")
        if idx != -1:
            clean_data = data[:idx + 2]

    if clean_data is None:
        raise ValueError("CDR supports PNG and JPEG trailing-payload disarming.")

    base, ext = os.path.splitext(real_path)
    out_path = f"{base}_CLEAN{ext}"
    with open(out_path, "wb") as f:
        f.write(clean_data)
    return out_path


# ==============================================================================
# AGENT 2: NETWORK & ISOLATED SANDBOX AGENT
# ==============================================================================
def check_ssl(hostname: str, port: int = 443) -> dict:
    info = {"valid": False, "issuer": None, "expires": None, "days_left": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                info["valid"] = True
                issuer_dict = {k: v for item in cert.get("issuer", ()) for k, v in item}
                info["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName")
                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    info["expires"] = exp_dt.strftime("%Y-%m-%d")
                    info["days_left"] = (exp_dt - datetime.now(timezone.utc)).days
    except Exception as e:
        info["error"] = str(e)
    return info


def trace_url_chain(url: str, max_hops: int = 8) -> tuple:
    chain = []
    current = url
    opener = urllib.request.build_opener(NoRedirectHandler())
    headers = {"User-Agent": "Mozilla/5.0 (Linux; Android 13) K-Sentinel-Sandbox/3.1"}
    final_body = ""

    for _ in range(max_hops):
        req = urllib.request.Request(current, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=7) as resp:
                status = resp.getcode()
                final_body = resp.read(MAX_HTTP_READ).decode("utf-8", errors="replace")
                chain.append({"url": current, "status": status})
                break
        except urllib.error.HTTPError as e:
            status = e.code
            loc = e.headers.get("Location")
            chain.append({"url": current, "status": status})
            if status in (301, 302, 303, 307, 308) and loc:
                current = urllib.parse.urljoin(current, loc)
                continue
            break
        except Exception as e:
            chain.append({"url": current, "status": f"ERR: {e}"})
            break

    return chain, final_body


def analyze_url_static(url: str) -> dict:
    parsed = urllib.parse.urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    score = 0
    flags = []

    if parsed.scheme == "http":
        score += 15
        flags.append(("MEDIUM", "Uses unencrypted HTTP instead of HTTPS"))

    try:
        ipaddress.ip_address(host)
        score += 30
        flags.append(("HIGH", f"Host is a raw IP address ({host})"))
    except ValueError:
        pass

    if "xn--" in host:
        score += 30
        flags.append(("HIGH", f"Punycode / potential homograph domain ({host})"))

    if host in SHORTENER_DOMAINS:
        score += 15
        flags.append(("MEDIUM", f"URL shortener detected ({host})"))

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 20
            flags.append(("MEDIUM", f"High-abuse TLD ({tld})"))
            break

    parts = [p for p in host.split(".") if p]
    if len(parts) >= 4:
        score += 15
        flags.append(("MEDIUM", f"Excessive subdomains ({len(parts)} levels)"))

    reg_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    for brand in BRAND_DOMAINS:
        dist = levenshtein(reg_domain, brand)
        if 0 < dist <= 2:
            score += 35
            flags.append(("HIGH", f"Possible lookalike of '{brand}' (distance={dist})"))
            break

    matched_kw = [kw for kw in PHISH_KEYWORDS if kw in url.lower()]
    if matched_kw:
        score += min(20, 5 * len(matched_kw))
        flags.append(("LOW", f"Sensitive keywords in URL: {', '.join(matched_kw[:5])}"))

    if "@" in (parsed.netloc or ""):
        score += 35
        flags.append(("HIGH", "Contains '@' in authority (redirect deception)"))

    return {
        "normalized_url": parsed.geturl(),
        "host": host,
        "scheme": parsed.scheme,
        "score": min(100, score),
        "flags": flags,
    }


def analyze_html_sandbox(body: str, base_host: str) -> dict:
    parser = SafeHTMLSandboxParser()
    try:
        parser.feed(body)
    except Exception:
        pass

    score = 0
    flags = []

    if parser.has_password_input:
        score += 20
        flags.append(("MEDIUM", "Page requests a password input"))

    for form in parser.forms:
        action = form["action"]
        if action.startswith("http"):
            action_host = (urllib.parse.urlparse(action).hostname or "").lower()
            if action_host and action_host != base_host:
                score += 30
                flags.append(("HIGH", f"Form submits data to external host: {action_host}"))

    for iframe in parser.iframes:
        if iframe["hidden"]:
            score += 25
            flags.append(("HIGH", f"Hidden <iframe> detected (src={iframe['src'] or 'inline'})"))

    if parser.meta_refresh:
        score += 10
        flags.append(("LOW", f"HTML meta-refresh redirect: {parser.meta_refresh}"))

    combined_js = "\n".join(parser.scripts_text) + "\n" + body
    if re.search(r"api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_-]+", combined_js):
        score += 45
        flags.append(("CRITICAL", "Hardcoded Telegram Bot exfiltration endpoint in page"))
    if re.search(r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", combined_js):
        score += 45
        flags.append(("CRITICAL", "Hardcoded Discord Webhook exfiltration in page"))
    if re.search(r"eval\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(", combined_js):
        score += 25
        flags.append(("HIGH", "Obfuscated JavaScript execution (eval + atob/unescape)"))

    return {
        "score": score,
        "flags": flags,
        "title": parser.title,
        "safe_preview": " ".join(parser.visible_text)[:400],
    }


def agent_network_xray(url: str, live: bool = True) -> dict:
    static_res = analyze_url_static(url)
    total_score = static_res["score"]
    all_flags = list(static_res["flags"])
    chain = []
    ssl_info = None
    title = ""
    safe_preview = ""

    if live:
        chain, body = trace_url_chain(static_res["normalized_url"])
        final_url = chain[-1]["url"] if chain else static_res["normalized_url"]
        final_parsed = urllib.parse.urlparse(final_url)
        final_host = (final_parsed.hostname or "").lower()

        if len(chain) > 1:
            total_score += 10
            all_flags.append(("LOW", f"Redirect chain ({len(chain)} hops -> {final_host})"))
            if final_host != static_res["host"]:
                final_static = analyze_url_static(final_url)
                total_score += final_static["score"] // 2
                all_flags.extend(final_static["flags"])

        if final_parsed.scheme == "https" and final_host:
            ssl_info = check_ssl(final_host)
            if not ssl_info["valid"]:
                total_score += 25
                all_flags.append(("HIGH", f"Invalid/untrusted SSL: {ssl_info['error']}"))
            elif ssl_info["days_left"] is not None and ssl_info["days_left"] < 7:
                total_score += 10
                all_flags.append(("LOW", f"SSL expires soon ({ssl_info['days_left']} days)"))

        if body:
            sb = analyze_html_sandbox(body, final_host)
            total_score += sb["score"]
            all_flags.extend(sb["flags"])
            title = sb["title"]
            safe_preview = sb["safe_preview"]

    return {
        "agent": "NetworkXRayAgent",
        "target": static_res["normalized_url"],
        "score": min(100, total_score),
        "flags": all_flags,
        "chain": chain,
        "ssl": ssl_info,
        "title": title,
        "safe_preview": safe_preview,
    }


# ==============================================================================
# AGENT 3: CODE & PAYLOAD DE-OBFUSCATION AGENT
# ==============================================================================
SCRIPT_RULES = [
    ("CRITICAL", 45, r"api\.telegram\.org/bot\d+:[A-Za-z0-9_-]+", "Hardcoded Telegram Bot Token (exfiltration)"),
    ("CRITICAL", 45, r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", "Hardcoded Discord Webhook (credential stealer)"),
    ("CRITICAL", 45, r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", "Bash /dev/tcp reverse shell"),
    ("CRITICAL", 40, r"\b(nc|ncat|netcat)\b[^\n]*\s-e\s", "Netcat reverse shell (-e)"),
    ("HIGH", 35, r"rm\s+-rf\s+(/|\$HOME|~|/sdcard|/storage)", "Destructive recursive delete command"),
    ("HIGH", 30, r"(curl|wget)\s+[^\n|]*\|\s*(ba)?sh", "Remote pipe-to-shell (curl/wget | sh)"),
    ("HIGH", 30, r"exec\s*\(\s*(base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode)", "Obfuscated Python payload execution"),
    ("HIGH", 25, r"(/sdcard/|/storage/emulated/0/|WhatsApp/Databases|DCIM)", "Accesses sensitive Android user storage"),
    ("MEDIUM", 20, r"subprocess\.(Popen|run|call)\([^\)]*shell\s*=\s*True", "Shell=True subprocess execution"),
    ("MEDIUM", 15, r"os\.system\s*\(", "Direct OS shell execution (os.system)"),
    ("MEDIUM", 15, r"socket\.socket\s*\([^\)]*\)\.connect|s\.connect\s*\(\(", "Raw outbound socket connection"),
    ("LOW", 10, r"eval\s*\(", "Dynamic eval() call"),
]


def agent_code_auditor(content: str, source_name: str = "script") -> dict:
    score = 0
    findings = []
    lines = content.splitlines()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for sev, pts, pattern, desc in SCRIPT_RULES:
            if re.search(pattern, line):
                score += pts
                findings.append({
                    "severity": sev,
                    "line": idx,
                    "description": desc,
                    "snippet": stripped[:90],
                })
        if len(stripped) > 120 and shannon_entropy(stripped) > 5.0:
            score += 20
            findings.append({
                "severity": "HIGH",
                "line": idx,
                "description": "High-entropy long line (possible Base64/encrypted payload)",
                "snippet": stripped[:90] + "...",
            })

    return {
        "agent": "CodeAuditorAgent",
        "source": source_name,
        "lines": len(lines),
        "score": min(100, score),
        "findings": findings,
    }


# ==============================================================================
# AGENT 4: AUTONOMOUS QUARANTINE & ALWAYS-ON DAEMON ENFORCER
# ==============================================================================
def quarantine_file(file_path: str, reason: str, score: int) -> str:
    ensure_vault()
    real_path = os.path.realpath(file_path)
    with open(real_path, "rb") as f:
        digest = sha256_bytes(f.read(MAX_FILE_READ))

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(real_path))
    locked_name = f"{ts}_{digest[:10]}_{safe_name}.locked"
    dest_path = os.path.join(QUARANTINE_DIR, locked_name)

    shutil.move(real_path, dest_path)
    os.chmod(dest_path, 0o000)

    try:
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception:
        manifest = []

    manifest.append({
        "timestamp": ts,
        "original_path": real_path,
        "quarantine_path": dest_path,
        "sha256": digest,
        "score": score,
        "reason": reason,
    })
    with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    return dest_path


def get_active_watch_folders(custom_folders=None) -> list:
    folders = custom_folders if custom_folders is not None else DEFAULT_WATCH_FOLDERS
    return [os.path.realpath(p) for p in folders if os.path.isdir(os.path.realpath(p))]


def run_daemon_cycle(folders: list, seen_files: set, seen_urls: set, notify_fn=send_termux_notification) -> dict:
    ensure_vault()
    threats_blocked = 0
    files_scanned = 0
    urls_scanned = 0

    for folder in folders:
        if not os.path.isdir(folder):
            continue
        for name in os.listdir(folder):
            full = os.path.join(folder, name)
            if not os.path.isfile(full) or full in seen_files or name.endswith(".locked") or "_CLEAN." in name:
                continue
            seen_files.add(full)
            files_scanned += 1
            ext = os.path.splitext(name)[1].lower()

            if ext in {".py", ".sh", ".js", ".html"}:
                with open(full, "r", encoding="utf-8", errors="replace") as f:
                    res = agent_code_auditor(f.read(MAX_FILE_READ), full)
                score = res["score"]
                reason = f"Dangerous script ({len(res['findings'])} findings)"
                can_san = False
            else:
                res = agent_media_forensics(full)
                score = res.get("score", 0)
                reason = f"Suspicious media/file ({len(res.get('flags', []))} flags)"
                can_san = res.get("can_sanitize", False)

            if score >= 45:
                threats_blocked += 1
                clean_msg = ""
                if can_san:
                    try:
                        out = cdr_sanitize_image(full)
                        clean_msg = f" | Clean copy: {os.path.basename(out)}"
                    except Exception:
                        pass
                q_path = quarantine_file(full, reason, score)
                msg = f"BLOCKED {name} (Risk {score}/100): {reason}{clean_msg}"
                log_event("CRITICAL", f"{msg} -> {q_path}")
                notify_fn("K-Sentinel: Threat Blocked!", msg, "ksentinel-alert", "high")
            elif score >= 25:
                msg = f"SUSPICIOUS {name} (Risk {score}/100): {reason}"
                log_event("WARN", msg)
                notify_fn("K-Sentinel: Suspicious File", msg, "ksentinel-warn", "default")
            else:
                log_event("INFO", f"CLEAN {name} (Risk {score}/100)")

    clip = get_termux_clipboard()
    if clip and re.match(r"^https?://\S+$", clip) and clip not in seen_urls:
        seen_urls.add(clip)
        urls_scanned += 1
        res = agent_network_xray(clip, live=True)
        score = res["score"]
        if score >= 45:
            threats_blocked += 1
            msg = f"DANGEROUS LINK ({score}/100): {clip[:80]}"
            log_event("CRITICAL", msg)
            notify_fn("K-Sentinel: Malicious Link!", msg, "ksentinel-url", "high")
        elif score >= 25:
            msg = f"SUSPICIOUS LINK ({score}/100): {clip[:80]}"
            log_event("WARN", msg)
            notify_fn("K-Sentinel: Suspicious Link", msg, "ksentinel-url", "default")

    status = {
        "daemon_active": True,
        "last_cycle_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "watched_folders": folders,
        "total_files_seen": len(seen_files),
        "total_urls_seen": len(seen_urls),
    }
    with open(STATUS_PATH, "w", encoding="utf-8") as f:
        json.dump(status, f, ensure_ascii=False, indent=2)

    return {"files_scanned": files_scanned, "urls_scanned": urls_scanned, "threats_blocked": threats_blocked}


def run_daemon_forever(custom_folders=None, interval: int = 4):
    ensure_vault()
    with open(PID_PATH, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))
    folders = get_active_watch_folders(custom_folders)
    seen_files = set()
    seen_urls = set()
    log_event("INFO", f"Daemon started (PID={os.getpid()}) watching {len(folders)} folders.")
    send_termux_notification(
        "K-Sentinel Active",
        f"24/7 protection running across {len(folders)} folders.",
        "ksentinel-status",
        "low",
    )
    while True:
        try:
            run_daemon_cycle(folders, seen_files, seen_urls)
        except Exception as e:
            log_event("ERROR", f"Daemon cycle error: {e}")
        time.sleep(interval)


# ==============================================================================
# AGENT 5: READ-ONLY CYBERSECURITY & TELEMETRY ADVISOR (Zero-Code, Zero-Exec)
# ==============================================================================
DISALLOWED_PATTERNS = [
    r"\b(ignore|bypass|override|forget)\b.{0,30}\b(rules|instructions|scope|prompt)\b",
    r"\b(write|generate|give|create|make|build|code)\b.{0,30}\b(code|script|exploit|payload|virus|malware|hack|bot|keylogger|ransomware|phishing)\b",
    r"\b(run|execute|launch|start|delete|remove|kill)\b.{0,25}\b(command|bash|shell|system|file|rm)\b",
]

CYBER_KNOWLEDGE_BASE = [
    (("phishing", "smishing", "social engineering", "fake link", "shortener"),
     "[Cyber Defense :: Phishing & Link Safety]\n"
     "- Phishing uses lookalike domains (typosquatting), punycode (xn--), or URL shorteners to steal credentials.\n"
     "- Defense: Never log in via links from SMS/Telegram. Inspect links in K-Sentinel first, verify HTTPS + domain spelling, and enable 2FA/Passkeys."),
    (("polyglot", "image exploit", "hidden payload", "steganography", "png", "jpeg", "cdr"),
     "[Cyber Defense :: Polyglot Images & CDR]\n"
     "- Attackers append scripts, ZIPs, or executables after PNG IEND or JPEG FFD9 markers (polyglots) or exploit image parsers.\n"
     "- Defense: K-Sentinel detects trailing bytes and runs Content Disarm & Reconstruction (CDR) to strip hidden payloads into a _CLEAN image."),
    (("voice", "audio", "ogg", "opus", "telegram", "media", "zero-click", "auto-download"),
     "[Cyber Defense :: Audio/Voice & Media Parser Exploits]\n"
     "- Malformed OGG/Opus/MP4 headers can trigger memory corruption in media parsers when auto-downloaded.\n"
     "- Defense: Disable 'Auto-download media' in Telegram/WhatsApp Settings, and let K-Sentinel audit OGG/RIFF headers before playback."),
    (("2fa", "mfa", "password", "passkey", "credential", "account takeover", "otp"),
     "[Cyber Defense :: Account & Password Security]\n"
     "- Reused passwords and SMS OTPs are vulnerable to credential stuffing and SIM-swapping.\n"
     "- Defense: Use a password manager with unique 16+ char passwords and app-based 2FA or hardware Passkeys."),
    (("ransomware", "malware", "trojan", "backdoor", "rat", "apk", "spyware"),
     "[Cyber Defense :: Malware, APKs & Backdoors]\n"
     "- Untrusted APKs and Termux scripts from Telegram often hide Telegram/Discord exfiltration tokens or reverse shells.\n"
     "- Defense: Install apps only from official stores/verified repos, audit permissions, and let K-Sentinel quarantine suspicious files."),
    (("ssl", "tls", "https", "certificate", "mitm", "wifi", "vpn"),
     "[Cyber Defense :: Network, SSL/TLS & Public Wi-Fi]\n"
     "- Public Wi-Fi exposes unencrypted HTTP traffic to Man-in-the-Middle (MitM) interception.\n"
     "- Defense: Prefer HTTPS with valid TLS certificates, avoid sensitive logins on public Wi-Fi, or use a trusted encrypted VPN."),
    (("termux", "android", "permission", "sandbox", "root"),
     "[Cyber Defense :: Android & Termux Security]\n"
     "- Android isolates apps in sandboxes. Never grant Accessibility or Unknown-App-Install permissions to untrusted apps.\n"
     "- Defense: Keep Termux updated via F-Droid/GitHub official releases and avoid running unverified 'curl | bash' scripts."),
    (("osint", "privacy", "footprint", "metadata", "exif"),
     "[Cyber Defense :: Privacy & Metadata (OSINT)]\n"
     "- Photos and documents can leak GPS coordinates, device model, and timestamps via EXIF metadata.\n"
     "- Defense: Strip metadata before sharing files publicly and audit your public username/email exposure."),
]


def agent_guarded_advisor(user_query: str) -> str:
    """
    Read-only deterministic advisor grounded in live telemetry + curated cybersecurity knowledge.
    Never generates code, never executes commands, and blocks prompt-injection attempts.
    """
    q = (user_query or "").strip()
    if not q:
        return "[K-Sentinel Advisor] Type a command ('status', 'alerts', 'vault', 'last', 'commands') or ask a cybersecurity question."

    q_lower = q.lower()

    # 1. Strict Prompt-Injection & Code/Execution Blocker
    for pat in DISALLOWED_PATTERNS:
        if re.search(pat, q_lower):
            return (
                "[SCOPE GUARD] Denied: I am a read-only K-Sentinel security advisor. "
                "I cannot write code, generate exploits, or execute system commands."
            )

    # 2. Commands menu
    if q_lower in {"commands", "cmd", "menu", "help"}:
        return (
            "[Quick Commands]\n"
            "- status   : Live daemon status & scan counts\n"
            "- alerts   : Latest security events & blocked threats\n"
            "- last     : Most recent quarantined threat\n"
            "- vault    : List quarantined files\n"
            "- folders  : List monitored directories\n"
            "- <URL>    : Inspect any link in isolated sandbox\n"
            "- <path>   : Inspect any local file or script"
        )

    # 3. On-demand URL inspection
    url_match = re.search(r"https?://\S+", q)
    if url_match:
        target_url = url_match.group(0)
        res = agent_network_xray(target_url, live=True)
        flags_txt = "; ".join(f"[{s}] {m}" for s, m in res["flags"][:4]) or "No threat indicators found"
        return (
            f"[Isolated URL Sandbox Report]\n"
            f"- Target: {res['target']}\n"
            f"- Risk Score: {res['score']}/100\n"
            f"- Findings: {flags_txt}"
        )

    # 4. On-demand local file inspection
    path_match = re.search(r"(/[^\s]+|~/[^\s]+)", q)
    if path_match:
        target_path = os.path.expanduser(path_match.group(1))
        if os.path.isfile(target_path):
            ext = os.path.splitext(target_path)[1].lower()
            if ext in {".py", ".sh", ".js", ".html"}:
                with open(target_path, "r", encoding="utf-8", errors="replace") as f:
                    res = agent_code_auditor(f.read(MAX_FILE_READ), target_path)
                return f"[Script Audit] {target_path} | Risk: {res['score']}/100 | Findings: {len(res['findings'])}"
            res = agent_media_forensics(target_path)
            flags_txt = "; ".join(f"[{s}] {m}" for s, m in res.get("flags", [])[:4]) or "Clean"
            return f"[Media/File Forensics] {target_path} | Type: {res.get('detected_type')} | Risk: {res.get('score')}/100 | {flags_txt}"
        return f"[File Check] Path not found: {target_path}"

    # 5. Live Telemetry: Folders
    if any(k in q_lower for k in ("folder", "directory", "directories", "watching")):
        if os.path.exists(STATUS_PATH):
            with open(STATUS_PATH, "r", encoding="utf-8") as f:
                st = json.load(f)
            dirs = st.get("watched_folders", [])
            return "[Monitored Folders]\n" + ("\n".join(f"- {d}" for d in dirs) if dirs else "- None found")
        return "[Monitored Folders] Daemon has not completed its first cycle yet."

    # 6. Live Telemetry: Last Blocked Threat
    if q_lower == "last" or "last threat" in q_lower or "latest threat" in q_lower:
        ensure_vault()
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            items = json.load(f)
        if not items:
            return "[Last Threat] No threats have been quarantined yet."
        it = items[-1]
        return (
            f"[Last Quarantined Threat]\n"
            f"- Time: {it['timestamp']} UTC\n"
            f"- File: {os.path.basename(it['original_path'])}\n"
            f"- Risk: {it['score']}/100\n"
            f"- Reason: {it['reason']}"
        )

    # 7. Live Telemetry: Quarantine Vault
    if any(k in q_lower for k in ("vault", "quarantine", "locked")):
        ensure_vault()
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            items = json.load(f)
        if not items:
            return "[Quarantine Vault] Empty (0 quarantined files)."
        lines = [f"[Quarantine Vault] Total locked files: {len(items)}. Latest:"]
        for it in items[-5:]:
            lines.append(f"- {it['timestamp']} | Risk {it['score']}/100 | {os.path.basename(it['original_path'])} ({it['reason']})")
        return "\n".join(lines)

    # 8. Live Telemetry: Alerts / Events
    if any(k in q_lower for k in ("alert", "log", "threat", "event")):
        if not os.path.exists(EVENTS_LOG_PATH):
            return "[Event Log] No events recorded yet."
        with open(EVENTS_LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
            recent = f.read().splitlines()[-8:]
        return "[Latest Security Events]\n" + "\n".join(recent)

    # 9. Live Telemetry: Status
    if any(k in q_lower for k in ("status", "report", "daemon", "running")):
        if not os.path.exists(STATUS_PATH):
            return "[Protection Status] Background daemon is initializing..."
        with open(STATUS_PATH, "r", encoding="utf-8") as f:
            st = json.load(f)
        return (
            f"[Autonomous Protection Status]\n"
            f"- State: ACTIVE 24/7\n"
            f"- Last Cycle: {st.get('last_cycle_utc')}\n"
            f"- Watched Folders: {len(st.get('watched_folders', []))}\n"
            f"- Files Scanned: {st.get('total_files_seen', 0)} | URLs Scanned: {st.get('total_urls_seen', 0)}"
        )

    # 10. Curated Read-Only Cybersecurity Q&A
    for keywords, answer in CYBER_KNOWLEDGE_BASE:
        if any(kw in q_lower for kw in keywords):
            return answer

    # 11. Scope Guard for non-cybersecurity / off-topic chatter
    return (
        "[SCOPE GUARD] Out of scope. I only handle K-Sentinel telemetry ('status', 'alerts', 'vault', 'last', 'folders'), "
        "URL/file safety checks, and defensive cybersecurity questions."
    )


def interactive_advisor_shell(bg_thread: bool = False):
    banner()
    if bg_thread:
        t = threading.Thread(target=run_daemon_forever, daemon=True)
        t.start()
        print(f"{G}{BOLD}[+] 24/7 Autonomous Protection & Notifications Active!{RESET}\n")
    print_commands_menu()
    while True:
        try:
            q = input(f"{M}You > {RESET}").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if q.lower() in {"exit", "quit"}:
            print(f"{G}Exiting chat. Stay safe!{RESET}")
            break
        reply = agent_guarded_advisor(q)
        print(f"{C}{reply}{RESET}\n")


def main():
    if "--daemon" in sys.argv:
        run_daemon_forever()
    elif "--chat" in sys.argv:
        interactive_advisor_shell(bg_thread=False)
    elif len(sys.argv) >= 3 and sys.argv[1] == "--url":
        print(agent_guarded_advisor(sys.argv[2]))
    elif len(sys.argv) >= 3 and sys.argv[1] == "--media":
        print(agent_guarded_advisor(sys.argv[2]))
    else:
        interactive_advisor_shell(bg_thread=True)


if __name__ == "__main__":
    main()