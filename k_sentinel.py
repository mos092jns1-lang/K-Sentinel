#!/usr/bin/env python3
"""
K-SENTINEL v2.0 - Multi-Agent Termux Threat X-Ray, Media Forensics & Isolation Sandbox
Zero-dependency, zero-root, deterministic 4-agent defensive security suite.
Immune to prompt injection & hallucination (100% deterministic binary/network/AST engines).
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
import sys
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

MAX_FILE_READ = 15 * 1024 * 1024  # 15 MB bounded read (prevents DoS/memory exhaustion)
MAX_HTTP_READ = 250 * 1024        # 250 KB bounded HTTP read
VAULT_DIR = os.path.expanduser("~/.k_sentinel")
QUARANTINE_DIR = os.path.join(VAULT_DIR, "quarantine")
MANIFEST_PATH = os.path.join(VAULT_DIR, "quarantine_manifest.json")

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
    """Isolated cookie-less HTML parser: extracts safe text & threat signals without executing JS."""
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
  ██╗  ██╗    ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
  ██║ ██╔╝    ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
  █████╔╝     ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
  ██╔═██╗     ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
  ██║  ██╗    ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
  ╚═╝  ╚═╝    ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝{RESET}
  {DIM}v2.0 | 4-Agent Deterministic Defense • Media/Audio Forensics • Isolated Sandbox{RESET}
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


# ==============================================================================
# AGENT 1: BINARY & MEDIA FORENSICS AGENT (Images, Voice Notes, Audio, Files)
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

    # 1. Extension Spoofing / Masquerading Check
    image_exts = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
    audio_exts = {".ogg", ".opus", ".mp3", ".wav", ".m4a", ".aac"}
    if ext in image_exts and not any(k in detected for k in ("PNG", "JPEG", "GIF", "RIFF")):
        score += 65
        flags.append(("CRITICAL", f"Extension spoofing! File ends with '{ext}' but header is '{detected}'"))
    elif ext in audio_exts and not any(k in detected for k in ("OGG", "MP3", "RIFF", "MP4")):
        score += 65
        flags.append(("CRITICAL", f"Extension spoofing! Audio file '{ext}' is actually '{detected}'"))

    if "ELF Executable" in detected or "Windows Executable" in detected:
        score += 50
        flags.append(("CRITICAL", f"Dangerous executable binary detected ({detected})"))

    # 2. PNG Polyglot & Trailing Payload Check
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        iend_idx = data.find(b"IEND")
        if iend_idx == -1:
            score += 35
            flags.append(("HIGH", "Malformed PNG: missing IEND chunk (possible parser exploit)"))
        else:
            tail_start = iend_idx + 8  # 4 bytes 'IEND' + 4 bytes CRC
            tail = data[tail_start:]
            if len(tail) > 0:
                score += 50
                can_sanitize = True
                tail_type = detect_magic(tail)
                flags.append(("CRITICAL", f"PNG Polyglot detected! {len(tail)} hidden bytes after IEND ({tail_type})"))

    # 3. JPEG Polyglot & Embedded Script/Archive Check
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
                tail_type = detect_magic(tail)
                flags.append(("CRITICAL", f"JPEG Polyglot detected! {len(tail)} hidden bytes after EOI ({tail_type})"))

    # 4. OGG/Opus Voice Note & Audio Container Forensics (Telegram Voice Note Defense)
    elif data.startswith(b"OggS"):
        # Validate OGG page structure: capture_pattern(4), version(1), header_type(1), ..., page_segments at offset 26
        offset = 0
        pages = 0
        malformed = False
        while offset + 27 <= len(data):
            if data[offset:offset + 4] != b"OggS":
                trailing = data[offset:]
                score += 55
                flags.append(("CRITICAL", f"OGG stream breaks at byte {offset} with {len(trailing)} anomalous trailing bytes ({detect_magic(trailing)})"))
                malformed = True
                break
            num_segments = data[offset + 26]
            header_len = 27 + num_segments
            if offset + header_len > len(data):
                score += 45
                flags.append(("HIGH", f"Truncated OGG page header at byte {offset} (potential parser overflow trigger)"))
                malformed = True
                break
            body_len = sum(data[offset + 27:offset + header_len])
            next_offset = offset + header_len + body_len
            if next_offset > len(data):
                score += 40
                flags.append(("HIGH", f"OGG page declares {body_len} bytes beyond EOF (malformed length field)"))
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

    # 5. RIFF / WAV Container Integrity Check
    elif data.startswith(b"RIFF") and len(data) >= 12:
        declared_size = struct.unpack("<I", data[4:8])[0] + 8
        if declared_size > size + 16:
            score += 45
            flags.append(("HIGH", f"Malformed RIFF/WAV header: declares {declared_size} bytes, actual {size} bytes"))
        elif size - declared_size > 32:
            score += 45
            flags.append(("CRITICAL", f"RIFF/WAV polyglot: {size - declared_size} hidden bytes appended after container"))

    # 6. Embedded Payload Strings Inside Any Media File
    lower_sample = data.lower()
    for marker, desc in [
        (b"<?php", "Embedded PHP payload inside file"),
        (b"<script", "Embedded <script> tag inside file"),
        (b"api.telegram.org/bot", "Embedded Telegram Bot exfil URL inside file"),
        (b"/bin/sh", "Embedded /bin/sh shell reference inside file"),
        (b"pk\x03\x04", "Embedded ZIP/APK signature inside non-archive file") if ext in image_exts | audio_exts else (b"__never__", ""),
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
    """Content Disarm & Reconstruction (CDR): Strips polyglot trailing payloads after PNG IEND / JPEG EOI."""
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
        raise ValueError("CDR currently supports PNG and JPEG trailing-payload disarming.")

    base, ext = os.path.splitext(real_path)
    out_path = f"{base}_CLEAN{ext}"
    with open(out_path, "wb") as f:
        f.write(clean_data)
    return out_path


# ==============================================================================
# AGENT 2: NETWORK & PHISHING X-RAY AGENT (+ Isolated Safe Reader)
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
    headers = {"User-Agent": "Mozilla/5.0 (Linux; Android 13) K-Sentinel-Sandbox/2.0"}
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
        flags.append(("CRITICAL", "Hardcoded Telegram Bot exfiltration endpoint in page!"))
    if re.search(r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", combined_js):
        score += 45
        flags.append(("CRITICAL", "Hardcoded Discord Webhook exfiltration in page!"))
    if re.search(r"eval\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(", combined_js):
        score += 25
        flags.append(("HIGH", "Obfuscated JavaScript execution (eval + atob/unescape)"))

    safe_preview = " ".join(parser.visible_text)[:600]
    return {
        "score": score,
        "flags": flags,
        "title": parser.title,
        "safe_preview": safe_preview,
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
# AGENT 4: QUARANTINE & LIVE WATCHER ENFORCER AGENT
# ==============================================================================
def ensure_vault():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    if not os.path.exists(MANIFEST_PATH):
        with open(MANIFEST_PATH, "w", encoding="utf-8") as f:
            json.dump([], f)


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


def scan_folder_once(folder: str, seen: set, auto_quarantine: bool = True) -> list:
    events = []
    real_folder = os.path.realpath(folder)
    if not os.path.isdir(real_folder):
        return events

    for name in os.listdir(real_folder):
        full = os.path.join(real_folder, name)
        if not os.path.isfile(full) or full in seen:
            continue
        seen.add(full)
        ext = os.path.splitext(name)[1].lower()
        if ext in {".py", ".sh", ".js", ".html"}:
            with open(full, "r", encoding="utf-8", errors="replace") as f:
                res = agent_code_auditor(f.read(MAX_FILE_READ), full)
            score = res["score"]
            reason = f"Suspicious script ({len(res['findings'])} findings)"
        else:
            res = agent_media_forensics(full)
            score = res.get("score", 0)
            reason = f"Suspicious media/file ({len(res.get('flags', []))} flags)"

        if score >= 45 and auto_quarantine:
            q_path = quarantine_file(full, reason, score)
            events.append({"file": full, "score": score, "action": "QUARANTINED", "vault": q_path})
        else:
            events.append({"file": full, "score": score, "action": "CLEAN" if score < 25 else "FLAGGED"})
    return events


def watch_folder(folder: str, interval: int = 3):
    print(f"{C}{BOLD}[*] Live Folder Sentinel Active:{RESET} {folder}")
    print(f"{DIM}Press Ctrl+C to stop. Any malicious media/script >= 45 risk is auto-quarantined.{RESET}\n")
    seen = set()
    try:
        while True:
            events = scan_folder_once(folder, seen, auto_quarantine=True)
            for ev in events:
                if ev["action"] == "QUARANTINED":
                    print(f"{R}{BOLD}[BLOCKED & QUARANTINED]{RESET} {ev['file']} (Score: {ev['score']}/100) -> {ev['vault']}")
                elif ev["action"] == "FLAGGED":
                    print(f"{Y}[SUSPICIOUS]{RESET} {ev['file']} (Score: {ev['score']}/100)")
                else:
                    print(f"{G}[CLEAN]{RESET} {ev['file']} (Score: {ev['score']}/100)")
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n{Y}Watcher stopped.{RESET}")


def verdict_label(score: int) -> str:
    if score >= 60:
        return f"{R}{BOLD}HIGH RISK / BLOCKED ({score}/100){RESET}"
    if score >= 25:
        return f"{Y}{BOLD}SUSPICIOUS ({score}/100){RESET}"
    return f"{G}{BOLD}LOW RISK / CLEAN ({score}/100){RESET}"


def print_media_report(res: dict):
    if "error" in res:
        print(f"{R}[!] {res['error']}{RESET}")
        return
    print(f"\n{C}{BOLD}=== AGENT 1: MEDIA & FILE FORENSICS REPORT ==={RESET}")
    print(f"{W}File    :{RESET} {res['file']} ({res['size']} bytes)")
    print(f"{W}Detected:{RESET} {res['detected_type']} (ext: {res['extension'] or 'none'})")
    print(f"{W}SHA-256 :{RESET} {DIM}{res['sha256']}{RESET}")
    print(f"{W}Verdict :{RESET} {verdict_label(res['score'])}")
    print(f"\n{B}{BOLD}[Forensic Signals ({len(res['flags'])})]{RESET}")
    if not res["flags"]:
        print(f"  {G}Container structure & magic bytes look clean.{RESET}")
    else:
        for sev, msg in res["flags"]:
            col = R if sev in ("CRITICAL", "HIGH") else Y
            print(f"  {col}[{sev}]{RESET} {msg}")


def print_url_report(res: dict):
    print(f"\n{C}{BOLD}=== AGENT 2: ISOLATED URL SANDBOX REPORT ==={RESET}")
    print(f"{W}Target :{RESET} {res['target']}")
    if res.get("title"):
        print(f"{W}Title  :{RESET} {res['title'][:80]}")
    print(f"{W}Verdict:{RESET} {verdict_label(res['score'])}")
    if res["chain"]:
        print(f"\n{B}{BOLD}[Redirect Chain]{RESET}")
        for i, hop in enumerate(res["chain"], 1):
            print(f"  {i}. [{hop['status']}] {hop['url']}")
    if res["ssl"]:
        s = res["ssl"]
        print(f"\n{B}{BOLD}[SSL/TLS]{RESET} " + (f"{G}Valid{RESET} ({s['issuer']}, {s['days_left']}d left)" if s["valid"] else f"{R}Invalid:{RESET} {s['error']}"))
    print(f"\n{B}{BOLD}[Threat Signals ({len(res['flags'])})]{RESET}")
    for sev, msg in res["flags"]:
        col = R if sev in ("CRITICAL", "HIGH") else (Y if sev == "MEDIUM" else C)
        print(f"  {col}[{sev}]{RESET} {msg}")
    if not res["flags"]:
        print(f"  {G}No suspicious indicators detected.{RESET}")
    if res.get("safe_preview"):
        print(f"\n{B}{BOLD}[Isolated Cookie-less Text Preview (JS Disabled)]{RESET}")
        print(f"  {DIM}{res['safe_preview']}{RESET}")


def print_script_report(res: dict):
    print(f"\n{C}{BOLD}=== AGENT 3: CODE & BACKDOOR AUDIT REPORT ==={RESET}")
    print(f"{W}Source :{RESET} {res['source']} ({res['lines']} lines)")
    print(f"{W}Verdict:{RESET} {verdict_label(res['score'])}")
    print(f"\n{B}{BOLD}[Findings ({len(res['findings'])})]{RESET}")
    if not res["findings"]:
        print(f"  {G}No backdoor or obfuscation patterns detected.{RESET}")
    else:
        for f in res["findings"]:
            sev = f["severity"]
            col = R if sev in ("CRITICAL", "HIGH") else (Y if sev == "MEDIUM" else C)
            print(f"  {col}[{sev}]{RESET} Line {f['line']}: {f['description']}")
            print(f"      {DIM}{f['snippet']}{RESET}")


def interactive_menu():
    banner()
    while True:
        print(f"""
{M}{BOLD}[1]{RESET} Open/Inspect URL in Isolated Sandbox (Cookie-less, JS-Off, Redirect X-Ray)
{M}{BOLD}[2]{RESET} Forensics Scan Any Image / Voice Note / Audio / File (Polyglot & Exploit Check)
{M}{BOLD}[3]{RESET} Audit Local Script (.py / .sh) for Hidden Backdoors
{M}{BOLD}[4]{RESET} Live Folder Sentinel (Auto-Quarantine Threats in Downloads/Telegram Folder)
{M}{BOLD}[5]{RESET} View Quarantine Vault
{M}{BOLD}[0]{RESET} Exit
""")
        choice = input(f"{C}Select option > {RESET}").strip()
        if choice == "1":
            url = input(f"{W}Enter URL: {RESET}").strip()
            if url:
                res = agent_network_xray(url, live=True)
                print_url_report(res)
        elif choice == "2":
            path = input(f"{W}Enter file path (image/audio/voice/file): {RESET}").strip()
            res = agent_media_forensics(path)
            print_media_report(res)
            if res.get("can_sanitize"):
                if input(f"\n{Y}Disarm & reconstruct clean image (CDR)? (y/N): {RESET}").strip().lower() == "y":
                    out = cdr_sanitize_image(path)
                    print(f"{G}[+] Clean disarmed image saved:{RESET} {out}")
            if res.get("score", 0) >= 45:
                if input(f"{R}Move dangerous file to Quarantine Vault (chmod 000)? (y/N): {RESET}").strip().lower() == "y":
                    q = quarantine_file(path, "High-risk media/file", res["score"])
                    print(f"{G}[+] Quarantined:{RESET} {q}")
        elif choice == "3":
            path = input(f"{W}Enter script path: {RESET}").strip()
            if os.path.isfile(path):
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    res = agent_code_auditor(f.read(MAX_FILE_READ), path)
                print_script_report(res)
            else:
                print(f"{R}[!] File not found.{RESET}")
        elif choice == "4":
            default_dl = os.path.expanduser("~/storage/downloads")
            folder = input(f"{W}Folder to guard [{default_dl}]: {RESET}").strip() or default_dl
            watch_folder(folder)
        elif choice == "5":
            ensure_vault()
            with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
                items = json.load(f)
            print(f"\n{B}{BOLD}[Quarantine Vault ({len(items)} items)]{RESET}")
            for it in items[-10:]:
                print(f"  - {it['timestamp']} | Score {it['score']} | {it['original_path']} -> {it['quarantine_path']}")
        elif choice == "0":
            print(f"{G}Stay protected! Exiting K-Sentinel.{RESET}")
            break
        else:
            print(f"{Y}[!] Invalid option.{RESET}")


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--url":
        print_url_report(agent_network_xray(sys.argv[2], live=True))
    elif len(sys.argv) >= 3 and sys.argv[1] == "--media":
        print_media_report(agent_media_forensics(sys.argv[2]))
    elif len(sys.argv) >= 3 and sys.argv[1] == "--audit":
        with open(sys.argv[2], "r", encoding="utf-8", errors="replace") as f:
            print_script_report(agent_code_auditor(f.read(MAX_FILE_READ), sys.argv[2]))
    elif len(sys.argv) >= 3 and sys.argv[1] == "--watch":
        watch_folder(sys.argv[2])
    else:
        interactive_menu()


if __name__ == "__main__":
    main()
