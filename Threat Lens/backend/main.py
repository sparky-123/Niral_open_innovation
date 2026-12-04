"""
ThreatLens — FastAPI Backend
Real-Time AI & Heuristic Threat Intelligence API.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

# Load environment variables from backend/.env first, then fallback to cwd .env
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
load_dotenv()

try:
    from google import genai
    from google.genai import types as genai_types
except Exception:  # pragma: no cover - optional runtime guard
    genai = None
    genai_types = None

app = FastAPI(
    title="ThreatLens API",
    description="Real-Time AI & Heuristic Threat Intelligence — Phishing, Malware, .exe Virus, and Steganography Detection API",
    version="2.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_origin_regex=r"^chrome-extension://.*$",
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Constants & Threat Signatures
# ---------------------------------------------------------------------------
VT_API_BASE = "https://www.virustotal.com/api/v3"
GSB_API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VT_MAX_UPLOAD_BYTES = 32 * 1024 * 1024

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "buff.ly",
}
SUSPICIOUS_TLDS = (
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click",
    ".zip", ".mov", ".work", ".loan", ".support", ".online", ".icu", ".buzz",
)
SPOOF_BRANDS = (
    "paypa1", "g00gle", "amaz0n", "micros0ft", "app1e", "netf1ix",
    "sbi-kyc", "hdfc-verify", "icici-alert", "faceb00k", "instagrarn",
    "arnazon", "linkedln", "chase-verify", "wellsfarg0",
)
SUSPICIOUS_QUERY_PARAMS = {
    "login", "signin", "verify", "token", "redirect", "next", "url",
    "cmd", "exec", "password", "otp", "kyc", "session", "update", "auth",
}
DANGEROUS_EXTS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".scr", ".hta", ".msi", ".pif", ".apk", ".sh", ".cpl",
}
COMPRESSED_EXTS = {
    ".zip", ".gz", ".7z", ".rar", ".png", ".jpg", ".jpeg",
    ".webp", ".pdf", ".docx", ".xlsx", ".pptx", ".mp4", ".mp3", ".apk",
}
APK_DANGEROUS_PERMISSIONS = [
    ("BIND_ACCESSIBILITY_SERVICE", "high", 35, "Accessibility Service Abuse Risk"),
    ("READ_SMS", "high", 25, "SMS Read Access (OTP Interception)"),
    ("RECEIVE_SMS", "high", 25, "Incoming SMS Interception"),
    ("SYSTEM_ALERT_WINDOW", "medium", 20, "Screen Overlay / Tapjacking Permission"),
    ("REQUEST_INSTALL_PACKAGES", "high", 30, "Silent / Dropper App Install Permission"),
    ("READ_CONTACTS", "medium", 15, "Contacts Exfiltration Risk"),
    ("RECEIVE_BOOT_COMPLETED", "low", 8, "Auto-Start Persistence on Boot"),
    ("READ_CALL_LOG", "medium", 15, "Call Log Access"),
]


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------
class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)


class MessageScanRequest(BaseModel):
    sender: str = ""
    subject: str = ""
    body: str = ""
    raw_headers: str = ""


class GeminiMessageSchema(BaseModel):
    verdict: str
    risk_score: int
    indicators: list[dict[str, str]]
    advice: str


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------
def get_api_keys() -> dict[str, str]:
    """Read live API keys dynamically from environment."""
    return {
        "virustotal": os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
        "safe_browsing": os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip(),
        "gemini": os.getenv("GEMINI_API_KEY", "").strip(),
    }


def classify_score(score: int) -> tuple[str, str, int]:
    """Map numeric risk score (0-100) to (verdict, level, clamped_score)."""
    clamped = max(0, min(100, int(round(score))))
    if clamped >= 55:
        return "UNSAFE", "unsafe", clamped
    if clamped >= 25:
        return "SUSPICIOUS", "caution", clamped
    return "SAFE", "safe", clamped


def format_bytes(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB"]
    idx = min(int(math.log(num_bytes, 1024)), len(units) - 1)
    val = num_bytes / (1024 ** idx)
    return f"{val:.2f} {units[idx]}"


def compute_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte over up to the first 256 KB."""
    if not data:
        return 0.0
    sample = data[:262144]
    total = len(sample)
    counts = [0] * 256
    for b in sample:
        counts[b] += 1
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 2)


def bytes_to_hex(data: bytes, count: int = 12) -> str:
    return " ".join(f"{b:02X}" for b in data[:count])


def detect_magic_signature(data: bytes) -> str:
    """Identify binary file format from magic bytes."""
    if len(data) < 4:
        return "Unknown / Too Small"
    if data[:2] == b"MZ":
        return "Windows Executable (MZ / PE)"
    if data[:4] == b"\x7fELF":
        return "Linux ELF Executable"
    if data[:4] == b"%PDF":
        return "PDF Document (%PDF)"
    if data[:4] == b"PK\x03\x04":
        return "ZIP / APK / Office OpenXML Archive (PK)"
    if data[:4] == b"\x89PNG":
        return "PNG Image"
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG Image"
    if data[:4] == b"GIF8":
        return "GIF Image"
    if data[:4] == b"RIFF" and len(data) >= 12 and data[8:12] == b"WEBP":
        return "WebP Image"
    if data[:2] == b"BM":
        return "BMP Image"
    if data[:4] == b"\xd0\xcf\x11\xe0":
        return "Legacy MS Office Binary (OLE2)"

    head_text = data[:256].decode("utf-8", errors="ignore").lstrip()
    if re.match(r"^<svg[\s>]|^<\?xml", head_text, re.I) and "<svg" in data[:1024].decode("utf-8", errors="ignore").lower():
        return "XML / SVG Markup"
    if re.match(r"^<!doctype html|^<html", head_text, re.I):
        return "HTML Document"
    return "Plain Text / Raw Data"


def find_png_iend_end(data: bytes) -> int:
    """Return byte offset immediately after PNG IEND chunk, or -1 if invalid."""
    offset = 8
    n = len(data)
    while offset + 12 <= n:
        length = int.from_bytes(data[offset:offset + 4], "big")
        chunk_type = data[offset + 4:offset + 8]
        next_offset = offset + 12 + length
        if chunk_type == b"IEND":
            return next_offset
        if next_offset <= offset or next_offset > n:
            break
        offset = next_offset
    return -1


def find_jpeg_eoi_end(data: bytes) -> int:
    """Return byte offset immediately after the final JPEG EOI (FF D9) marker."""
    last_eoi = -1
    idx = 2
    while idx < len(data) - 1:
        pos = data.find(b"\xff\xd9", idx)
        if pos == -1:
            break
        last_eoi = pos + 2
        idx = pos + 2
    return last_eoi


def build_response(
    target: str,
    score: int,
    findings: list[dict[str, str]],
    tech_details: list[dict[str, str]],
    advice: str,
    engines_used: list[str],
    cloud_intel: dict[str, Any] | None = None,
) -> dict[str, Any]:
    verdict, level, clamped = classify_score(score)
    is_live = any(e != "local_static" for e in engines_used)
    return {
        "verdict": verdict,
        "level": level,
        "risk_score": clamped,
        "target": target,
        "engine_mode": "live_cloud" if is_live else "local_static",
        "engines_used": engines_used,
        "findings": findings,
        "tech_details": tech_details,
        "advice": advice,
        "cloud_intel": cloud_intel or {},
    }


# ---------------------------------------------------------------------------
# VirusTotal & Cloud Intelligence Helpers
# ---------------------------------------------------------------------------
async def query_virustotal_file(
    sha256: str,
    raw_bytes: bytes | None,
    filename: str,
    api_key: str,
) -> dict[str, Any] | None:
    """Look up SHA-256 on VirusTotal; upload (<=32 MB) on 404 and poll briefly."""
    headers = {"x-apikey": api_key}
    timeout = httpx.Timeout(20.0, connect=8.0)

    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(f"{VT_API_BASE}/files/{sha256}", headers=headers)
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            return {
                "source": "hash_lookup",
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
            }

        if resp.status_code == 404 and raw_bytes is not None and len(raw_bytes) <= VT_MAX_UPLOAD_BYTES:
            files = {"file": (filename or "sample.bin", raw_bytes)}
            up = await client.post(f"{VT_API_BASE}/files", headers=headers, files=files)
            if up.status_code in (200, 201):
                analysis_id = up.json().get("data", {}).get("id")
                if analysis_id:
                    for _ in range(3):
                        await asyncio.sleep(2.0)
                        aresp = await client.get(f"{VT_API_BASE}/analyses/{analysis_id}", headers=headers)
                        if aresp.status_code == 200:
                            attrs = aresp.json().get("data", {}).get("attributes", {})
                            if attrs.get("status") == "completed":
                                stats = attrs.get("stats", {})
                                return {
                                    "source": "uploaded_analysis",
                                    "malicious": int(stats.get("malicious", 0)),
                                    "suspicious": int(stats.get("suspicious", 0)),
                                    "harmless": int(stats.get("harmless", 0)),
                                    "undetected": int(stats.get("undetected", 0)),
                                }
                    return {"source": "uploaded_queued", "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}

        if resp.status_code == 404:
            return {"source": "not_found", "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}
        return {"source": f"http_{resp.status_code}", "error": resp.text[:200]}


async def query_google_safe_browsing(url: str, api_key: str) -> dict[str, Any] | None:
    payload = {
        "client": {"clientId": "threatlens-suite", "clientVersion": "2.1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    async with httpx.AsyncClient(timeout=12.0) as client:
        resp = await client.post(f"{GSB_API_URL}?key={api_key}", json=payload)
        if resp.status_code == 200:
            data = resp.json()
            matches = data.get("matches", [])
            return {"matches": matches}
        return {"error": f"HTTP {resp.status_code}"}


async def query_virustotal_url(url: str, api_key: str) -> dict[str, Any] | None:
    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    headers = {"x-apikey": api_key}
    async with httpx.AsyncClient(timeout=12.0) as client:
        resp = await client.get(f"{VT_API_BASE}/urls/{url_id}", headers=headers)
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            return {
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "harmless": int(stats.get("harmless", 0)),
                "undetected": int(stats.get("undetected", 0)),
            }
        return None


# ---------------------------------------------------------------------------
# Core Heuristic Analyzers
# ---------------------------------------------------------------------------
def analyze_url_heuristics(raw_url: str) -> tuple[int, list[dict[str, str]], dict[str, str]]:
    """Run local URL phishing & structural heuristics."""
    normalized = raw_url.strip()
    if not re.match(r"^https?://", normalized, re.I):
        normalized = f"https://{normalized}"

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    lower_url = raw_url.strip().lower()

    score = 0
    findings: list[dict[str, str]] = []

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 38
        findings.append({
            "severity": "high",
            "title": "Raw IP Address Host",
            "detail": f"URL connects directly to IP ({host}) instead of a registered domain.",
        })

    if lower_url.startswith("http://"):
        score += 18
        findings.append({
            "severity": "medium",
            "title": "Unencrypted HTTP Protocol",
            "detail": f"Link '{raw_url}' transmits traffic without TLS/HTTPS encryption.",
        })

    if "xn--" in host:
        score += 38
        findings.append({
            "severity": "high",
            "title": "Punycode / Homograph Domain",
            "detail": f"Domain '{host}' uses xn-- encoding to mimic legitimate brand characters.",
        })

    if "@" in raw_url:
        score += 32
        findings.append({
            "severity": "high",
            "title": "Credential Masking (@ in URL)",
            "detail": "URL contains '@', hiding the true destination host after the symbol.",
        })

    if any(host == s or host.endswith("." + s) for s in URL_SHORTENERS):
        score += 20
        findings.append({
            "severity": "medium",
            "title": "URL Shortener Detected",
            "detail": f"Shortened URL ({host}) obscures the final landing page.",
        })

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 22
        findings.append({
            "severity": "medium",
            "title": "High-Risk Domain TLD",
            "detail": f"Domain '{host}' uses a TLD heavily associated with phishing kits.",
        })

    if any(brand in host for brand in SPOOF_BRANDS):
        score += 42
        findings.append({
            "severity": "high",
            "title": "Typosquatted / Lookalike Brand",
            "detail": f"Domain '{host}' imitates a well-known brand via character substitution.",
        })

    if host.count(".") >= 3 and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 15
        findings.append({
            "severity": "medium",
            "title": "Excessive Subdomain Depth",
            "detail": f"Domain '{host}' chains multiple subdomains to mask the real root domain.",
        })

    if parsed.port and parsed.port not in (80, 443):
        score += 18
        findings.append({
            "severity": "medium",
            "title": "Non-Standard Port",
            "detail": f"URL specifies port {parsed.port}, uncommon for legitimate web portals.",
        })

    if parsed.query:
        query_lower = parsed.query.lower()
        matched_params = [p for p in SUSPICIOUS_QUERY_PARAMS if re.search(rf"(^|&){p}=", query_lower)]
        if matched_params:
            score += 12
            findings.append({
                "severity": "low",
                "title": "Sensitive Query Parameters",
                "detail": f"Query string includes parameters: {', '.join(matched_params)}.",
            })

    if len(raw_url) > 160:
        score += 10
        findings.append({
            "severity": "low",
            "title": "Unusually Long Obfuscated URL",
            "detail": f"URL length is {len(raw_url)} characters, which can hide redirect payloads.",
        })

    meta = {
        "normalized_url": normalized,
        "host": host or "(unparsed)",
        "scheme": parsed.scheme or "unknown",
        "path": parsed.path or "/",
    }
    return score, findings, meta


def analyze_email_headers(raw_headers: str) -> tuple[int, list[dict[str, str]], dict[str, str]]:
    """Inspect raw email headers for SPF/DKIM/DMARC failures and Reply-To spoofing."""
    score = 0
    findings: list[dict[str, str]] = []
    meta: dict[str, str] = {}

    if not raw_headers.strip():
        return score, findings, meta

    lower = raw_headers.lower()

    for auth_proto in ("spf", "dkim", "dmarc"):
        match = re.search(rf"{auth_proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", lower)
        if match:
            result = match.group(1)
            meta[auth_proto.upper()] = result.upper()
            if result in ("fail", "softfail", "permerror"):
                score += 28
                findings.append({
                    "severity": "high",
                    "title": f"{auth_proto.upper()} Authentication Failed ({result})",
                    "detail": f"Email header reports {auth_proto}={result}, indicating possible sender spoofing.",
                })
            elif result == "none":
                score += 12
                findings.append({
                    "severity": "medium",
                    "title": f"Missing {auth_proto.upper()} Record",
                    "detail": f"No valid {auth_proto.upper()} signature was verified for this message.",
                })

    from_match = re.search(r"^from:.*@([a-z0-9.-]+\.[a-z]{2,})", raw_headers, re.I | re.M)
    reply_match = re.search(r"^reply-to:.*@([a-z0-9.-]+\.[a-z]{2,})", raw_headers, re.I | re.M)
    return_match = re.search(r"^return-path:.*@([a-z0-9.-]+\.[a-z]{2,})", raw_headers, re.I | re.M)

    if from_match:
        from_dom = from_match.group(1).lower()
        meta["From Domain"] = from_dom
        if reply_match:
            reply_dom = reply_match.group(1).lower()
            meta["Reply-To Domain"] = reply_dom
            if reply_dom != from_dom and not reply_dom.endswith("." + from_dom):
                score += 28
                findings.append({
                    "severity": "high",
                    "title": "From vs. Reply-To Domain Mismatch",
                    "detail": f"Replies go to '{reply_dom}' instead of sender domain '{from_dom}'.",
                })
        if return_match:
            ret_dom = return_match.group(1).lower()
            meta["Return-Path Domain"] = ret_dom
            if ret_dom != from_dom and not ret_dom.endswith("." + from_dom):
                score += 15
                findings.append({
                    "severity": "medium",
                    "title": "Return-Path Domain Mismatch",
                    "detail": f"Envelope Return-Path ({ret_dom}) differs from From header ({from_dom}).",
                })

    return score, findings, meta


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
async def serve_dashboard():
    """Serve the ThreatLens web dashboard."""
    frontend_file = BASE_DIR.parent / "frontend" / "index.html"
    if frontend_file.exists():
        return FileResponse(frontend_file, media_type="text/html")
    return HTMLResponse("<h1>ThreatLens API is running</h1><p>Frontend not found.</p>")


@app.get("/api/health")
async def health_check() -> dict[str, Any]:
    """Report active configuration status of cloud threat-intelligence API keys."""
    keys = get_api_keys()
    active = {
        "virustotal": bool(keys["virustotal"]),
        "safe_browsing": bool(keys["safe_browsing"]),
        "gemini": bool(keys["gemini"]),
    }
    return {
        "status": "ok",
        "mode": "live_cloud" if any(active.values()) else "local_static",
        "keys": active,
    }


@app.post("/api/scan-file")
@app.post("/api/scan/file")
@app.post("/api/scan-apk")
@app.post("/api/scan/apk")
async def scan_file(file: UploadFile = File(...)) -> dict[str, Any]:
    """Static + VirusTotal analysis for .exe, scripts, documents, APKs, and archives."""
    raw_bytes = await file.read()
    filename = file.filename or "unnamed_file"
    lower_name = filename.lower()
    ext = f".{lower_name.rsplit('.', 1)[-1]}" if "." in lower_name else "(none)"

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    entropy = compute_entropy(raw_bytes)
    magic = detect_magic_signature(raw_bytes)

    score = 0
    findings: list[dict[str, str]] = []
    engines_used = ["local_static"]

    # 1. Unicode RLO spoofing
    if "\u202e" in filename or "\u202d" in filename:
        score += 55
        findings.append({
            "severity": "high",
            "title": "Unicode RLO Filename Spoofing",
            "detail": "Filename contains hidden Right-to-Left Override characters to disguise executables.",
        })

    # 2. Double extension check
    if re.search(r"\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\.(exe|bat|cmd|ps1|vbs|js|scr|hta|msi|apk)$", lower_name):
        score += 55
        findings.append({
            "severity": "high",
            "title": "Double Extension Masquerading",
            "detail": f"File '{filename}' hides an executable extension behind a document/image extension.",
        })

    # 3. Dangerous extension check
    if ext in DANGEROUS_EXTS:
        score += 45
        findings.append({
            "severity": "high",
            "title": "Executable / Script File Type",
            "detail": f"Extension '{ext}' can execute code or install packages directly on the host.",
        })

    # 4. Magic-byte vs extension mismatch
    if "Executable" in magic and ext not in {".exe", ".dll", ".scr", ".sys", ".elf", ".bin"}:
        score += 65
        findings.append({
            "severity": "high",
            "title": "Disguised Executable (Magic Mismatch)",
            "detail": f"File extension claims '{ext}' but binary header is '{magic}'.",
        })
    elif "PDF" in magic and ext != ".pdf":
        score += 20
        findings.append({
            "severity": "medium",
            "title": "Extension Mismatch",
            "detail": f"File extension is '{ext}' but binary header is PDF.",
        })

    # 5. Shannon entropy check
    if entropy > 7.2 and ext not in COMPRESSED_EXTS:
        score += 25
        findings.append({
            "severity": "medium",
            "title": "High Shannon Entropy (Packed/Obfuscated)",
            "detail": f"Entropy is {entropy} bits/byte, typical of encrypted or packed payloads.",
        })

    # 6. Embedded malicious patterns / PE API imports
    decoded_sample = raw_bytes[:1048576].decode("utf-8", errors="ignore")
    signatures = [
        (r"powershell(\.exe)?\s+(-enc|-encodedcommand|-w\s+hidden|iex|invoke-expression)", "Obfuscated PowerShell Payload", "high", 40),
        (r"WScript\.Shell|CreateObject\s*\(\s*[\"']Shell\.Application", "Windows Script Host Execution", "high", 35),
        (r"\b(AutoOpen|Document_Open|Workbook_Open)\b", "Auto-Execute Office Macro", "high", 35),
        (r"/(JavaScript|JS|Launch|OpenAction|AA)\b", "Active PDF Script / Auto-Launch Action", "high", 35),
        (r"<script[\s>]|eval\s*\(|document\.write\s*\(", "Embedded Script / Eval Execution", "medium", 25),
        (r"\b(cmd\.exe|/bin/sh|curl\s+http|wget\s+http)\b", "Shell Command / Downloader Reference", "medium", 25),
    ]
    for pattern, title, sev, pts in signatures:
        if re.search(pattern, decoded_sample, re.I if "JavaScript|JS" not in pattern else 0):
            score += pts
            findings.append({
                "severity": sev,
                "title": title,
                "detail": "Detected suspicious executable, macro, or script trigger inside file bytes.",
            })

    # PE suspicious API check
    if raw_bytes[:2] == b"MZ":
        pe_apis = [api for api in ("VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "SetWindowsHookEx", "IsDebuggerPresent") if api.encode() in raw_bytes[:2097152]]
        if len(pe_apis) >= 2:
            score += 30
            findings.append({
                "severity": "medium",
                "title": "Process Injection / Evasion APIs in PE Binary",
                "detail": f"PE imports reference sensitive Windows APIs: {', '.join(pe_apis)}.",
            })

    # APK manifest permission inspection (ASCII + even/odd-aligned UTF-16LE)
    if ext == ".apk" or (raw_bytes[:4] == b"PK\x03\x04" and b"AndroidManifest.xml" in raw_bytes[:262144]):
        utf16_even = raw_bytes[:2097152].decode("utf-16le", errors="ignore")
        utf16_odd = raw_bytes[1:2097152].decode("utf-16le", errors="ignore")
        combined_apk = decoded_sample + "\n" + utf16_even + "\n" + utf16_odd
        for perm, sev, pts, label in APK_DANGEROUS_PERMISSIONS:
            if perm in combined_apk:
                score += pts
                findings.append({
                    "severity": sev,
                    "title": f"APK Permission: {label}",
                    "detail": f"Android manifest/binary references dangerous permission '{perm}'.",
                })

    # 7. VirusTotal Lookup
    cloud_intel: dict[str, Any] = {}
    keys = get_api_keys()
    vt_summary = "Not configured (Local static mode)"
    if keys["virustotal"]:
        try:
            vt_res = await query_virustotal_file(sha256, raw_bytes, filename, keys["virustotal"])
            if vt_res and "malicious" in vt_res:
                engines_used.append("virustotal")
                cloud_intel["virustotal"] = vt_res
                mal = vt_res["malicious"]
                susp = vt_res["suspicious"]
                harm = vt_res["harmless"] + vt_res["undetected"]
                vt_summary = f"{mal} malicious, {susp} suspicious, {harm} clean ({vt_res['source']})"
                if mal > 0:
                    score = max(score + min(mal * 15, 70), 75)
                    findings.insert(0, {
                        "severity": "high",
                        "title": f"VirusTotal Detections: {mal} Security Vendors Flagged",
                        "detail": f"Multi-engine scan reported {mal} malicious and {susp} suspicious verdicts.",
                    })
                elif susp > 0:
                    score += 25
                    findings.append({
                        "severity": "medium",
                        "title": f"VirusTotal Suspicious Flags ({susp})",
                        "detail": "Some antivirus engines marked this file as suspicious.",
                    })
                elif vt_res["source"] == "hash_lookup":
                    findings.append({
                        "severity": "low",
                        "title": "VirusTotal Hash Clean",
                        "detail": f"0 engines flagged this SHA-256 ({harm} engines clean/undetected).",
                    })
            elif vt_res:
                cloud_intel["virustotal"] = vt_res
                vt_summary = vt_res.get("error", vt_res.get("source", "Unavailable"))
        except Exception as exc:
            vt_summary = f"Lookup error: {type(exc).__name__}"

    if not findings:
        findings.append({
            "severity": "low",
            "title": "No Malicious Signatures Detected",
            "detail": "File magic bytes match extension, entropy is normal, and no embedded scripts/macros were found.",
        })

    _, level, clamped = classify_score(score)
    advice = (
        "HIGH RISK: Do NOT open or execute this file. Quarantine/delete it immediately."
        if level == "unsafe"
        else "CAUTION: File contains executable scripts, elevated permissions, or suspicious indicators. Inspect in a sandbox first."
        if level == "caution"
        else "File passed static header, entropy, and signature checks."
    )

    return build_response(
        target=filename,
        score=clamped,
        findings=findings,
        tech_details=[
            {"label": "File Size", "value": format_bytes(len(raw_bytes))},
            {"label": "Magic Signature", "value": magic},
            {"label": "Shannon Entropy", "value": f"{entropy} / 8.00 bits/byte"},
            {"label": "Header Hex", "value": bytes_to_hex(raw_bytes, 12)},
            {"label": "SHA-256", "value": sha256},
            {"label": "VirusTotal", "value": vt_summary},
        ],
        advice=advice,
        engines_used=engines_used,
        cloud_intel=cloud_intel,
    )


@app.post("/api/scan-url")
@app.post("/api/scan/url")
async def scan_url(payload: UrlScanRequest) -> dict[str, Any]:
    """Analyze a URL using local heuristics + Google Safe Browsing + VirusTotal."""
    raw_url = payload.url.strip()
    if not raw_url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")

    score, findings, meta = analyze_url_heuristics(raw_url)
    engines_used = ["local_static"]
    cloud_intel: dict[str, Any] = {}
    keys = get_api_keys()

    gsb_summary = "Not configured"
    if keys["safe_browsing"]:
        try:
            gsb = await query_google_safe_browsing(meta["normalized_url"], keys["safe_browsing"])
            if gsb and "matches" in gsb:
                engines_used.append("google_safe_browsing")
                cloud_intel["google_safe_browsing"] = gsb
                matches = gsb["matches"]
                if matches:
                    threat_types = sorted({m.get("threatType", "THREAT") for m in matches})
                    gsb_summary = f"FLAGGED ({', '.join(threat_types)})"
                    score = max(score + 60, 85)
                    findings.insert(0, {
                        "severity": "high",
                        "title": "Google Safe Browsing Threat Match",
                        "detail": f"URL flagged by Google Safe Browsing for: {', '.join(threat_types)}.",
                    })
                else:
                    gsb_summary = "No threats matched"
                    findings.append({
                        "severity": "low",
                        "title": "Google Safe Browsing Clean",
                        "detail": "URL is not currently listed in Google Safe Browsing threat feeds.",
                    })
            elif gsb:
                gsb_summary = gsb.get("error", "Unavailable")
        except Exception as exc:
            gsb_summary = f"Lookup error: {type(exc).__name__}"

    vt_summary = "Not configured"
    if keys["virustotal"]:
        try:
            vt_url = await query_virustotal_url(meta["normalized_url"], keys["virustotal"])
            if vt_url:
                engines_used.append("virustotal")
                cloud_intel["virustotal"] = vt_url
                mal = vt_url["malicious"]
                susp = vt_url["suspicious"]
                vt_summary = f"{mal} malicious, {susp} suspicious"
                if mal > 0:
                    score = max(score + min(mal * 15, 65), 75)
                    findings.insert(0, {
                        "severity": "high",
                        "title": f"VirusTotal URL Detections ({mal})",
                        "detail": f"{mal} security vendors flagged this URL as malicious.",
                    })
                elif susp > 0:
                    score += 20
                    findings.append({
                        "severity": "medium",
                        "title": f"VirusTotal Suspicious URL ({susp})",
                        "detail": f"{susp} vendor(s) flagged this URL as suspicious.",
                    })
            else:
                vt_summary = "URL not yet indexed in VT"
        except Exception as exc:
            vt_summary = f"Lookup error: {type(exc).__name__}"

    if not findings:
        findings.append({
            "severity": "low",
            "title": "No Malicious URL Indicators Found",
            "detail": "Domain structure, protocol, and query parameters appear clean.",
        })

    _, level, clamped = classify_score(score)
    advice = (
        "UNSAFE LINK: Do NOT open this URL or enter credentials. Block the domain immediately."
        if level == "unsafe"
        else "SUSPICIOUS LINK: Verify the destination independently via the official brand domain."
        if level == "caution"
        else "URL passed heuristic and configured reputation checks."
    )

    return build_response(
        target=raw_url,
        score=clamped,
        findings=findings,
        tech_details=[
            {"label": "Normalized URL", "value": meta["normalized_url"]},
            {"label": "Hostname", "value": meta["host"]},
            {"label": "Scheme", "value": meta["scheme"].upper()},
            {"label": "Google Safe Browsing", "value": gsb_summary},
            {"label": "VirusTotal URL", "value": vt_summary},
        ],
        advice=advice,
        engines_used=engines_used,
        cloud_intel=cloud_intel,
    )


@app.post("/api/scan-message")
@app.post("/api/scan/message")
async def scan_message(payload: MessageScanRequest) -> dict[str, Any]:
    """Analyze message/email content and optional raw headers (+ Gemini AI if configured)."""
    sender = payload.sender.strip()
    subject = payload.subject.strip()
    body = payload.body.strip()
    raw_headers = payload.raw_headers.strip()
    full_text = f"{subject} {body}".strip()

    if not full_text and not sender and not raw_headers:
        raise HTTPException(status_code=400, detail="Provide message content, sender, or email headers to scan.")

    score = 0
    findings: list[dict[str, str]] = []
    tech_details: list[dict[str, str]] = []
    engines_used = ["local_static"]
    cloud_intel: dict[str, Any] = {}

    # 1. URL extraction and inspection
    urls = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", full_text, re.I)
    if urls:
        tech_details.append({
            "label": "Extracted URLs",
            "value": ", ".join(urls[:4]) + (f" (+{len(urls) - 4} more)" if len(urls) > 4 else ""),
        })
        for u in urls[:5]:
            u_score, u_findings, _ = analyze_url_heuristics(u)
            score += u_score
            findings.extend(u_findings)

    # 2. Sender checks & domain mismatch
    if sender:
        tech_details.append({"label": "Sender", "value": sender})
        s_lower = sender.lower()
        if any(b in s_lower for b in SPOOF_BRANDS) or any(s_lower.endswith(t) for t in SUSPICIOUS_TLDS):
            score += 32
            findings.append({
                "severity": "high",
                "title": "Suspicious Sender Domain",
                "detail": f"Sender '{sender}' uses a high-risk TLD or brand-spoofing pattern.",
            })
        email_match = re.search(r"@([a-z0-9.-]+\.[a-z]{2,})", s_lower)
        if email_match and urls:
            sender_dom = email_match.group(1)
            for u in urls:
                u_norm = u if re.match(r"^https?://", u, re.I) else f"https://{u}"
                u_host = (urlparse(u_norm).hostname or "").lower()
                if u_host and not u_host.endswith(sender_dom) and not sender_dom.endswith(u_host):
                    score += 20
                    findings.append({
                        "severity": "medium",
                        "title": "Sender & Link Domain Mismatch",
                        "detail": f"Sender domain ({sender_dom}) does not match link host ({u_host}).",
                    })
                    break

    # 3. Social engineering patterns
    se_patterns = [
        (r"\b(urgent|immediately|action required|within 24 hours|expires? today|final warning|last chance)\b", "Artificial Urgency"),
        (r"\b(account suspended|account blocked|unauthorized login|unusual activity|kyc (expired|pending|update)|verify your account)\b", "Account Threat / KYC Scare"),
        (r"\b(won a prize|lottery|jackpot|claim your reward|congratulations! you|free gift|inheritance)\b", "Fake Prize / Lottery Lure"),
        (r"\b(legal action|arrest warrant|tax refund|customs fee|parcel held)\b", "Authority / Fee Impersonation"),
    ]
    for pattern, label in se_patterns:
        if re.search(pattern, full_text, re.I):
            score += 18
            findings.append({
                "severity": "medium",
                "title": label,
                "detail": "Message uses pressure or lure tactics common in social engineering.",
            })

    # 4. Sensitive credential / financial harvesting
    if re.search(r"\b(otp|cvv|pin number|password|bank details|credit card|aadhaar|pan card|social security|seed phrase|private key|gift card)\b", full_text, re.I):
        score += 30
        findings.append({
            "severity": "high",
            "title": "Sensitive Credential / Financial Request",
            "detail": "Message asks for or references OTPs, PINs, passwords, or government/card IDs.",
        })

    # 5. Raw email headers (SPF/DKIM/DMARC/Reply-To)
    if raw_headers:
        h_score, h_findings, h_meta = analyze_email_headers(raw_headers)
        score += h_score
        findings.extend(h_findings)
        for k, v in h_meta.items():
            tech_details.append({"label": k, "value": v})

    # 6. Gemini AI deep social-engineering analysis (if key set)
    keys = get_api_keys()
    gemini_advice = ""
    gemini_status = "Not configured (Local heuristic mode)"
    if keys["gemini"] and genai is not None:
        try:
            client = genai.Client(api_key=keys["gemini"])
            prompt = (
                "Analyze this message/email for phishing, social engineering, brand impersonation, "
                "or financial scam risk. Return concise, accurate indicators.\n"
                f"Sender: {sender or '(none)'}\n"
                f"Subject: {subject or '(none)'}\n"
                f"Body:\n{body[:4000]}\n"
            )
            response = await asyncio.to_thread(
                client.models.generate_content,
                model="gemini-2.5-flash",
                contents=prompt,
                config=genai_types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=GeminiMessageSchema,
                    temperature=0.1,
                ),
            )
            parsed = json.loads(response.text)
            engines_used.append("gemini-2.5-flash")
            cloud_intel["gemini"] = parsed
            gemini_status = f"Analyzed ({parsed.get('verdict', 'OK')}, AI score {parsed.get('risk_score', 0)})"
            ai_score = int(parsed.get("risk_score", 0))
            ai_verdict = str(parsed.get("verdict", "")).upper()
            if ai_verdict in ("UNSAFE", "PHISHING", "FAKE", "SCAM", "VIRUS_INJECTED") and ai_score < 55:
                ai_score = 70
            score = max(score, round((score + ai_score) / 2) if score > 0 else ai_score)
            for ind in parsed.get("indicators", [])[:4]:
                sev = ind.get("severity", "medium").lower()
                if sev not in ("high", "medium", "low"):
                    sev = "medium"
                findings.append({
                    "severity": sev,
                    "title": f"[Gemini AI] {ind.get('title', 'Social Engineering Signal')}",
                    "detail": ind.get("detail", ""),
                })
            gemini_advice = parsed.get("advice", "")
        except Exception as exc:
            gemini_status = f"Fallback to local ({type(exc).__name__})"

    tech_details.append({"label": "Gemini AI", "value": gemini_status})

    if not findings:
        findings.append({
            "severity": "low",
            "title": "No Phishing Indicators Found",
            "detail": "No suspicious URLs, spoofed domains, header failures, or credential lures were detected.",
        })

    _, level, clamped = classify_score(score)
    advice = gemini_advice or (
        "Do NOT click links, download attachments, or share OTPs/passwords. Block the sender immediately."
        if level == "unsafe"
        else "Treat with caution. Independently verify the sender via their official website or app."
        if level == "caution"
        else "Message appears safe based on heuristic and configured checks."
    )

    target_label = subject or (sender if raw_headers and not body else (full_text[:45] + ("..." if len(full_text) > 45 else "")))
    return build_response(
        target=target_label or "Email Header Inspection",
        score=clamped,
        findings=findings,
        tech_details=tech_details,
        advice=advice,
        engines_used=engines_used,
        cloud_intel=cloud_intel,
    )


@app.post("/api/scan-image")
@app.post("/api/scan/image")
async def scan_image(file: UploadFile = File(...)) -> dict[str, Any]:
    """Inspect images for steganographic trailing payloads, polyglot ZIPs, SVG XSS, and EXIF scripts."""
    raw_bytes = await file.read()
    filename = file.filename or "image"
    lower_name = filename.lower()
    ext = f".{lower_name.rsplit('.', 1)[-1]}" if "." in lower_name else "(none)"

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    magic = detect_magic_signature(raw_bytes)
    score = 0
    findings: list[dict[str, str]] = []
    engines_used = ["local_static"]
    trailing_bytes = 0

    # 1. Executable masquerading as image
    if "Executable" in magic:
        score += 75
        findings.append({
            "severity": "high",
            "title": "Executable Disguised as Image!",
            "detail": f"File '{filename}' has an executable header ({magic}) instead of valid image bytes.",
        })

    # 2. Trailing bytes after EOF markers
    if magic == "PNG Image":
        iend_end = find_png_iend_end(raw_bytes)
        if 0 < iend_end < len(raw_bytes):
            trailing_bytes = len(raw_bytes) - iend_end
            score += 55
            findings.append({
                "severity": "high",
                "title": "Hidden Payload After PNG IEND Marker",
                "detail": f"Detected {trailing_bytes} extra byte(s) appended after the official PNG IEND chunk.",
            })
    elif magic == "JPEG Image":
        eoi_end = find_jpeg_eoi_end(raw_bytes)
        if eoi_end > 0 and len(raw_bytes) > eoi_end + 2:
            trailing_bytes = len(raw_bytes) - eoi_end
            score += 50
            findings.append({
                "severity": "high",
                "title": "Hidden Payload After JPEG EOI (FF D9)",
                "detail": f"Detected {trailing_bytes} extra byte(s) appended after JPEG End-Of-Image marker.",
            })
    elif magic == "GIF Image" and raw_bytes and raw_bytes[-1] != 0x3B:
        last_semi = raw_bytes.rfind(b";")
        if last_semi > 0 and (len(raw_bytes) - 1 - last_semi) > 4:
            trailing_bytes = len(raw_bytes) - 1 - last_semi
            score += 45
            findings.append({
                "severity": "high",
                "title": "Trailing Data After GIF Trailer",
                "detail": f"Found {trailing_bytes} unexpected bytes after GIF trailer (0x3B).",
            })
    elif magic == "WebP Image" and len(raw_bytes) >= 12:
        riff_size = int.from_bytes(raw_bytes[4:8], "little")
        expected_end = 8 + riff_size
        if 12 <= expected_end and len(raw_bytes) > expected_end + 4:
            trailing_bytes = len(raw_bytes) - expected_end
            score += 50
            findings.append({
                "severity": "high",
                "title": "Hidden Payload After WebP RIFF Container",
                "detail": f"Detected {trailing_bytes} extra byte(s) appended past the WebP RIFF boundary.",
            })

    # 3. SVG XSS & EXIF/metadata script injection
    decoded = raw_bytes[:2097152].decode("utf-8", errors="ignore")
    if ext == ".svg" or "SVG" in magic:
        if re.search(r"<script[\s>]|on(load|error|click|mouseover)\s*=|javascript:", decoded, re.I):
            score += 65
            findings.append({
                "severity": "high",
                "title": "Malicious Script / XSS Inside SVG",
                "detail": "SVG contains <script> tags, javascript: URIs, or inline event handlers.",
            })

    if re.search(r"<\?php|<script[\s>]|powershell|WScript\.Shell|eval\s*\(|base64_decode\s*\(", decoded, re.I):
        score += 50
        findings.append({
            "severity": "high",
            "title": "Injected Code Signature in Image Bytes",
            "detail": "Detected PHP, JavaScript, or Shell payload embedded in image metadata or trailing bytes.",
        })

    # 4. Polyglot ZIP inside image
    pk_offset = raw_bytes.find(b"PK\x03\x04", 10)
    if pk_offset != -1:
        score += 50
        findings.append({
            "severity": "high",
            "title": "Hidden ZIP Archive Embedded (Polyglot)",
            "detail": f"Found a PK\\x03\\x04 ZIP archive signature at byte offset {pk_offset}.",
        })

    # 5. Extract any URLs embedded in image metadata/payload and inspect them
    embedded_urls = re.findall(r"https?://[^\s<>\"'\x00-\x1f]+", decoded, re.I)
    for emb_u in embedded_urls[:3]:
        u_score, u_findings, _ = analyze_url_heuristics(emb_u)
        if u_score > 0:
            score += u_score
            findings.extend(u_findings)

    # 6. VirusTotal hash lookup & Gemini Vision phishing overlay inspection if configured
    cloud_intel: dict[str, Any] = {}
    keys = get_api_keys()
    vt_summary = "Not configured"
    if keys["virustotal"]:
        try:
            vt_res = await query_virustotal_file(sha256, None, filename, keys["virustotal"])
            if vt_res and "malicious" in vt_res:
                engines_used.append("virustotal")
                cloud_intel["virustotal"] = vt_res
                mal = vt_res["malicious"]
                susp = vt_res["suspicious"]
                vt_summary = f"{mal} malicious, {susp} suspicious ({vt_res['source']})"
                if mal > 0:
                    score = max(score + min(mal * 15, 70), 75)
                    findings.insert(0, {
                        "severity": "high",
                        "title": f"VirusTotal Image Hash Flagged ({mal} engines)",
                        "detail": "Known malicious image/polyglot hash reported by VirusTotal.",
                    })
            elif vt_res:
                vt_summary = vt_res.get("source", "Unavailable")
        except Exception as exc:
            vt_summary = f"Lookup error: {type(exc).__name__}"

    gemini_img_status = "Not configured"
    mime_map = {
        "PNG Image": "image/png",
        "JPEG Image": "image/jpeg",
        "GIF Image": "image/gif",
        "WebP Image": "image/webp",
    }
    if keys["gemini"] and genai is not None and magic in mime_map and len(raw_bytes) <= 8 * 1024 * 1024:
        try:
            client = genai.Client(api_key=keys["gemini"])
            img_part = genai_types.Part.from_bytes(data=raw_bytes, mime_type=mime_map[magic])
            vision_prompt = (
                "Inspect this image strictly for cybersecurity threats: phishing text overlays, fake bank/KYC/prize scam notices, "
                "credential harvesting prompts, manipulated scam screenshots, or malicious QR code lures. "
                "If the image is benign or normal, return verdict='SAFE', risk_score=0, and indicators=[]."
            )
            response = await asyncio.to_thread(
                client.models.generate_content,
                model="gemini-2.5-flash",
                contents=[img_part, vision_prompt],
                config=genai_types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=GeminiMessageSchema,
                    temperature=0.1,
                ),
            )
            parsed = json.loads(response.text)
            engines_used.append("gemini-2.5-flash")
            cloud_intel["gemini"] = parsed
            ai_score = int(parsed.get("risk_score", 0))
            ai_verdict = str(parsed.get("verdict", "")).upper()
            if ai_verdict in ("UNSAFE", "PHISHING", "FAKE", "SCAM", "VIRUS_INJECTED") and ai_score < 55:
                ai_score = 70
            gemini_img_status = f"Analyzed ({parsed.get('verdict', 'OK')}, AI score {ai_score})"
            if ai_score >= 25:
                score = max(score, ai_score)
            for ind in parsed.get("indicators", [])[:3]:
                sev = ind.get("severity", "medium").lower()
                if sev not in ("high", "medium", "low"):
                    sev = "medium"
                if sev != "low" or ai_score >= 25:
                    findings.append({
                        "severity": sev,
                        "title": f"[Gemini Vision] {ind.get('title', 'Visual Threat Signal')}",
                        "detail": ind.get("detail", ""),
                    })
        except Exception as exc:
            gemini_img_status = f"Fallback to local ({type(exc).__name__})"

    if not findings:
        findings.append({
            "severity": "low",
            "title": "Clean Image Structure",
            "detail": "Image header is valid, no trailing bytes exist after EOF, and no embedded scripts or polyglots were found.",
        })

    _, level, clamped = classify_score(score)
    advice = (
        "UNSAFE IMAGE: Contains trailing payload bytes, embedded scripts, or disguised executable data. Do not open or share."
        if level == "unsafe"
        else "SUSPICIOUS IMAGE: Unusual metadata or structure detected. Re-encode or strip EXIF before sharing."
        if level == "caution"
        else "Image structure is clean and safe to view."
    )

    return build_response(
        target=filename,
        score=clamped,
        findings=findings,
        tech_details=[
            {"label": "Image Size", "value": format_bytes(len(raw_bytes))},
            {"label": "Detected Format", "value": magic},
            {"label": "Trailing / Hidden Bytes", "value": f"{trailing_bytes} bytes"},
            {"label": "Header Hex", "value": bytes_to_hex(raw_bytes, 12)},
            {"label": "SHA-256", "value": sha256},
            {"label": "VirusTotal", "value": vt_summary},
            {"label": "Gemini Vision", "value": gemini_img_status},
        ],
        advice=advice,
        engines_used=engines_used,
        cloud_intel=cloud_intel,
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)

