/**
 * ThreatLens Live Guard — Background Service Worker (Manifest V3)
 * Strict Silent-When-Safe / Alert-Only-On-Threat engine across:
 * Images, QR Codes, Gmail/Outlook, WhatsApp/Chats, URLs, Downloads/APKs, and Password Prefixes.
 */

const API_CANDIDATES = ['http://127.0.0.1:8000', 'http://localhost:8000'];
const FALLBACK_FRONTEND_URL = 'http://127.0.0.1:5500';
let activeApiBase = 'http://127.0.0.1:8000';
let backendWasOnline = true;

const DEFAULT_SETTINGS = {
  webGuard: true,
  emailGuard: true,
  whatsappGuard: true,
  fileGuard: true
};

const THREAT_VERDICTS = new Set(['UNSAFE', 'SUSPICIOUS', 'FAKE', 'PHISHING', 'VIRUS_INJECTED']);

const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at'];
const SUSPICIOUS_TLDS = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.click', '.zip', '.mov', '.work', '.loan', '.support', '.online', '.icu'];
const SPOOF_BRANDS = ['paypa1', 'g00gle', 'amaz0n', 'micros0ft', 'app1e', 'netf1ix', 'sbi-kyc', 'hdfc-verify', 'icici-alert', 'faceb00k', 'instagrarn'];
const WATCHED_FILE_EXTS = ['.apk', '.exe', '.zip', '.pdf', '.eml', '.docm'];
const APK_DANGEROUS_PERMS = [
  ['BIND_ACCESSIBILITY_SERVICE', 'high', 35, 'APK Requests Accessibility Service Abuse'],
  ['READ_SMS', 'high', 25, 'APK Reads SMS Messages (OTP Interception)'],
  ['RECEIVE_SMS', 'high', 25, 'APK Intercepts Incoming SMS'],
  ['SYSTEM_ALERT_WINDOW', 'medium', 20, 'APK Requests Screen Overlay / Tapjacking'],
  ['REQUEST_INSTALL_PACKAGES', 'high', 30, 'APK Requests Silent App Install Permission']
];

const recentTabScanCache = new Map();
const scannedDownloads = new Set();
const notificationTargets = new Map();

function todayKey() {
  return new Date().toISOString().slice(0, 10);
}

function isThreatVerdict(verdict) {
  return THREAT_VERDICTS.has(String(verdict || '').toUpperCase());
}

async function getStore() {
  const data = await chrome.storage.local.get([
    'webGuard',
    'emailGuard',
    'whatsappGuard',
    'fileGuard',
    'statsDate',
    'scannedToday',
    'blockedToday',
    'recentAlerts'
  ]);
  const today = todayKey();
  const isNewDay = data.statsDate !== today;
  const store = {
    webGuard: data.webGuard !== undefined ? data.webGuard : DEFAULT_SETTINGS.webGuard,
    emailGuard: data.emailGuard !== undefined ? data.emailGuard : DEFAULT_SETTINGS.emailGuard,
    whatsappGuard: data.whatsappGuard !== undefined ? data.whatsappGuard : DEFAULT_SETTINGS.whatsappGuard,
    fileGuard: data.fileGuard !== undefined ? data.fileGuard : DEFAULT_SETTINGS.fileGuard,
    statsDate: today,
    scannedToday: isNewDay ? 0 : (data.scannedToday || 0),
    blockedToday: isNewDay ? 0 : (data.blockedToday || 0),
    recentAlerts: isNewDay ? [] : (data.recentAlerts || [])
  };
  if (isNewDay) {
    await chrome.storage.local.set(store);
  }
  return store;
}

async function recordScanResult(verdictData, sourceLabel, categoryLabel = '') {
  const store = await getStore();
  const scannedToday = store.scannedToday + 1;
  const isThreat = isThreatVerdict(verdictData.verdict);
  const blockedToday = store.blockedToday + (isThreat ? 1 : 0);
  const recentAlerts = [...store.recentAlerts];

  if (isThreat) {
    recentAlerts.unshift({
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      verdict: verdictData.verdict,
      category: categoryLabel || verdictData.verdict,
      risk_score: verdictData.risk_score,
      source: sourceLabel,
      target: String(verdictData.target || '').slice(0, 80),
      reason: verdictData.findings?.[0]?.title || 'Threat detected'
    });
  }

  await chrome.storage.local.set({
    statsDate: store.statsDate,
    scannedToday,
    blockedToday,
    recentAlerts: recentAlerts.slice(0, 12)
  });
}

// --- Backend Connectivity ---
async function checkBackendHealth() {
  for (const candidate of API_CANDIDATES) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 2000);
      const res = await fetch(`${candidate}/api/health`, { signal: ctrl.signal });
      clearTimeout(timer);
      if (!res.ok) continue;
      const data = await res.json();
      activeApiBase = candidate;
      backendWasOnline = true;
      const keys = data.keys || {};
      const activeKeys = Object.entries(keys).filter(([, v]) => v).map(([k]) => k);
      return {
        online: true,
        apiBase: candidate,
        mode: activeKeys.length > 0 ? 'live_cloud' : 'local_static',
        activeKeys
      };
    } catch (_) {}
  }
  backendWasOnline = false;
  return {
    online: false,
    apiBase: activeApiBase,
    mode: 'local_fallback',
    activeKeys: []
  };
}

async function postJsonBackend(path, payload, timeoutMs = 8000) {
  for (const base of [activeApiBase, ...API_CANDIDATES.filter(b => b !== activeApiBase)]) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      const res = await fetch(`${base}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: ctrl.signal
      });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      activeApiBase = base;
      backendWasOnline = true;
      return await res.json();
    } catch (_) {}
  }
  backendWasOnline = false;
  throw new Error('Backend unreachable');
}

async function postFileBackend(path, blob, filename, timeoutMs = 20000) {
  for (const base of [activeApiBase, ...API_CANDIDATES.filter(b => b !== activeApiBase)]) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs);
      const fd = new FormData();
      fd.append('file', blob, filename);
      const res = await fetch(`${base}${path}`, {
        method: 'POST',
        body: fd,
        signal: ctrl.signal
      });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      activeApiBase = base;
      backendWasOnline = true;
      return await res.json();
    } catch (_) {}
  }
  backendWasOnline = false;
  throw new Error('Backend unreachable');
}

// --- Local Heuristic Fallbacks ---
function classifyScore(score) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  if (clamped >= 55) return { verdict: 'UNSAFE', level: 'unsafe', risk_score: clamped };
  if (clamped >= 25) return { verdict: 'SUSPICIOUS', level: 'caution', risk_score: clamped };
  return { verdict: 'SAFE', level: 'safe', risk_score: clamped };
}

function analyzeUrlLocal(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  const lower = trimmed.toLowerCase();
  let host = '';
  try {
    host = new URL(lower.startsWith('http') ? trimmed : `https://${trimmed}`).hostname.toLowerCase();
  } catch (_) {
    host = lower;
  }

  let score = 0;
  const findings = [];

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 45;
    findings.push({ severity: 'high', title: 'Raw IP Address Host', detail: `URL connects directly to IP (${host}) instead of a trusted domain.` });
  }
  if (lower.startsWith('http://') && host !== 'localhost' && host !== '127.0.0.1') {
    score += 25;
    findings.push({ severity: 'medium', title: 'Unencrypted HTTP Site', detail: 'Connection does not use HTTPS encryption.' });
  }
  if (host.includes('xn--')) {
    score += 45;
    findings.push({ severity: 'high', title: 'Punycode / Homograph Domain', detail: `Domain "${host}" uses xn-- encoding to spoof legitimate brands.` });
  }
  if (trimmed.includes('@')) {
    score += 35;
    findings.push({ severity: 'high', title: 'Credential Masking (@ in URL)', detail: 'URL contains "@" to hide the true destination host.' });
  }
  if (SHORTENERS.some(s => host === s || host.endsWith('.' + s))) {
    score += 25;
    findings.push({ severity: 'medium', title: 'URL Shortener Detected', detail: `Shortened link (${host}) obscures final destination.` });
  }
  if (SUSPICIOUS_TLDS.some(tld => host.endsWith(tld))) {
    score += 28;
    findings.push({ severity: 'medium', title: 'High-Risk Phishing TLD', detail: `Domain "${host}" uses a TLD heavily abused in phishing.` });
  }
  if (SPOOF_BRANDS.some(b => host.includes(b))) {
    score += 55;
    findings.push({ severity: 'high', title: 'Typosquatting Brand Domain', detail: `Domain "${host}" mimics a well-known brand.` });
  }

  const cls = classifyScore(score);
  return {
    ...cls,
    target: trimmed,
    engine_mode: 'local_fallback',
    findings,
    advice: cls.verdict === 'UNSAFE' ? 'Leave this site and do not enter credentials.' : 'Verify domain authenticity.'
  };
}

function analyzeMessageLocal(sender = '', subject = '', body = '') {
  const fullText = `${subject} ${body}`.trim();
  let score = 0;
  const findings = [];

  const urls = fullText.match(/https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/gi) || [];
  urls.slice(0, 5).forEach(u => {
    const uRes = analyzeUrlLocal(u);
    if (isThreatVerdict(uRes.verdict)) {
      score += uRes.risk_score;
      findings.push(...uRes.findings);
    }
  });

  if (sender) {
    const sLower = sender.toLowerCase();
    if (SPOOF_BRANDS.some(b => sLower.includes(b)) || SUSPICIOUS_TLDS.some(t => sLower.endsWith(t))) {
      score += 38;
      findings.push({ severity: 'high', title: 'Spoofed / High-Risk Sender Domain', detail: `Sender "${sender}" uses a suspicious or lookalike domain.` });
    }
  }

  if (/\b(urgent|immediately|action required|within 24 hours|account suspended|account blocked|kyc (expired|pending|update)|verify your account)\b/i.test(fullText)) {
    score += 26;
    findings.push({ severity: 'medium', title: 'Urgency / KYC Scam Lure', detail: 'Message uses account suspension or KYC pressure tactics.' });
  }
  if (/\b(otp|cvv|pin number|password|bank details|credit card|aadhaar|pan card|seed phrase|private key)\b/i.test(fullText)) {
    score += 35;
    findings.push({ severity: 'high', title: 'OTP / Credential Harvesting Attempt', detail: 'Message asks for or references OTPs, PINs, passwords, or IDs.' });
  }
  if (/\b(won a prize|lottery|jackpot|claim your reward|free gift)\b/i.test(fullText)) {
    score += 25;
    findings.push({ severity: 'medium', title: 'Fake Prize / Lottery Lure', detail: 'Message contains reward/lottery bait.' });
  }

  const cls = classifyScore(score);
  return {
    ...cls,
    target: subject || fullText.slice(0, 48) || sender,
    engine_mode: 'local_fallback',
    findings,
    advice: 'Do not click links or share OTPs, passwords, or financial details.'
  };
}

function analyzeImageLocal(bytes, filename = 'image.png') {
  let score = 0;
  const findings = [];

  if (bytes.length >= 2 && bytes[0] === 0x4D && bytes[1] === 0x5A) {
    score += 75;
    findings.push({ severity: 'high', title: 'Executable Disguised as Image (MZ)', detail: 'File starts with a Windows PE executable header.' });
  }

  // PNG IEND check
  if (bytes.length > 12 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47) {
    let offset = 8;
    while (offset + 12 <= bytes.length) {
      const len = ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0;
      const type = String.fromCharCode(bytes[offset + 4], bytes[offset + 5], bytes[offset + 6], bytes[offset + 7]);
      const next = offset + 12 + len;
      if (type === 'IEND') {
        if (next < bytes.length) {
          score += 55;
          findings.push({ severity: 'high', title: 'Trailing Payload After PNG IEND', detail: `${bytes.length - next} hidden bytes appended after PNG IEND marker.` });
        }
        break;
      }
      if (next <= offset || next > bytes.length) break;
      offset = next;
    }
  }

  // JPEG FF D9 EOI check
  if (bytes.length > 4 && bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF) {
    let lastEoi = -1;
    for (let i = 2; i < bytes.length - 1; i++) {
      if (bytes[i] === 0xFF && bytes[i + 1] === 0xD9) lastEoi = i + 2;
    }
    if (lastEoi > 0 && bytes.length > lastEoi + 2) {
      score += 55;
      findings.push({ severity: 'high', title: 'Trailing Payload After JPEG EOI (FF D9)', detail: `${bytes.length - lastEoi} hidden bytes appended after JPEG EOI.` });
    }
  }

  // GIF 0x3B trailer check
  if (bytes.length > 6 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38 && bytes[bytes.length - 1] !== 0x3B) {
    const lastSemi = bytes.lastIndexOf(0x3B);
    if (lastSemi > 0 && bytes.length - 1 - lastSemi > 4) {
      score += 45;
      findings.push({ severity: 'high', title: 'Trailing Data After GIF Trailer', detail: `${bytes.length - 1 - lastSemi} bytes appended after GIF 0x3B trailer.` });
    }
  }

  // WebP RIFF container check
  if (bytes.length > 12 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) {
    const riffSize = (bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24)) >>> 0;
    const expectedEnd = 8 + riffSize;
    if (expectedEnd >= 12 && bytes.length > expectedEnd + 4) {
      score += 50;
      findings.push({ severity: 'high', title: 'Trailing Payload After WebP RIFF', detail: `${bytes.length - expectedEnd} hidden bytes appended after WebP container.` });
    }
  }

  // Polyglot ZIP check
  for (let i = 10; i < bytes.length - 4; i++) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4B && bytes[i + 2] === 0x03 && bytes[i + 3] === 0x04) {
      score += 55;
      findings.push({ severity: 'high', title: 'Embedded Polyglot ZIP Archive', detail: `Found PK ZIP signature at offset ${i}.` });
      break;
    }
  }

  const textSample = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(0, 524288));
  if (/<\?php|<script[\s>]|powershell|WScript\.Shell|eval\s*\(/i.test(textSample)) {
    score += 55;
    findings.push({ severity: 'high', title: 'Injected Script / Shell Signature in Image', detail: 'Detected PHP, JavaScript, or Shell payload inside image bytes or metadata.' });
  }

  const cls = classifyScore(score);
  return {
    ...cls,
    target: filename,
    engine_mode: 'local_fallback',
    findings,
    advice: 'Do not open, download, or forward this image.'
  };
}

function analyzeFileLocal(bytes, filename = 'file.bin') {
  const lower = filename.toLowerCase();
  const ext = lower.includes('.') ? '.' + lower.split('.').pop() : '';
  let score = 0;
  const findings = [];

  if (/\u202E|\u202D/.test(filename)) {
    score += 60;
    findings.push({ severity: 'high', title: 'Unicode RLO Filename Spoofing', detail: 'Filename uses hidden Right-to-Left Override characters.' });
  }
  if (/\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\.(exe|bat|cmd|ps1|vbs|js|scr|hta|msi|apk)$/i.test(lower)) {
    score += 60;
    findings.push({ severity: 'high', title: 'Double Extension Masquerading', detail: `File "${filename}" hides an executable extension behind a decoy extension.` });
  }
  if (bytes && bytes.length >= 2 && bytes[0] === 0x4D && bytes[1] === 0x5A && !['.exe', '.dll', '.scr', '.sys'].includes(ext)) {
    score += 65;
    findings.push({ severity: 'high', title: 'Disguised Executable (MZ Header Mismatch)', detail: `File claims "${ext}" but starts with Windows MZ executable bytes.` });
  }
  if (ext === '.docm') {
    score += 30;
    findings.push({ severity: 'medium', title: 'Macro-Enabled Word Document (.docm)', detail: '.docm files can execute embedded VBA macros.' });
  }
  if (['.exe', '.bat', '.ps1', '.vbs', '.hta', '.scr'].includes(ext)) {
    score += 40;
    findings.push({ severity: 'high', title: `High-Risk Executable File (${ext})`, detail: `File extension "${ext}" can execute arbitrary code.` });
  }

  if (bytes && bytes.length) {
    const sample = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(0, 524288));
    if (/powershell(\.exe)?\s+(-enc|-encodedcommand|-w\s+hidden|iex)|WScript\.Shell|\b(AutoOpen|Document_Open|Workbook_Open)\b|\/(JavaScript|Launch|OpenAction)/i.test(sample)) {
      score += 45;
      findings.push({ severity: 'high', title: 'Embedded Macro / PowerShell / PDF Script Payload', detail: 'Detected active script or auto-execution trigger inside file bytes.' });
    }
    if (ext === '.apk' || sample.includes('AndroidManifest.xml')) {
      const utf16Even = new TextDecoder('utf-16le', { fatal: false }).decode(bytes.slice(0, 1048576));
      const utf16Odd = new TextDecoder('utf-16le', { fatal: false }).decode(bytes.slice(1, 1048576));
      const combined = sample + '\n' + utf16Even + '\n' + utf16Odd;
      for (const [perm, sev, pts, label] of APK_DANGEROUS_PERMS) {
        if (combined.includes(perm)) {
          score += pts;
          findings.push({ severity: sev, title: label, detail: `APK references dangerous permission ${perm}.` });
        }
      }
    }
  }

  const cls = classifyScore(score);
  return {
    ...cls,
    target: filename,
    engine_mode: 'local_fallback',
    findings,
    advice: 'Do not open or install this file.'
  };
}

// --- Alerts & Notifications (STRICT: ONLY ON THREAT) ---
function getDashboardUrl(params = {}) {
  const base = backendWasOnline ? activeApiBase : FALLBACK_FRONTEND_URL;
  const qs = new URLSearchParams(params).toString();
  return qs ? `${base}/?${qs}` : `${base}/`;
}

async function notifyThreat(tabId, result, { category, source, elementId = null, dashboardParams = {} }) {
  // CORE RULE: Never trigger any alert or notification for SAFE verdicts
  if (!result || !isThreatVerdict(result.verdict)) return;

  const nonLowReasons = (result.findings || [])
    .filter(f => f.severity !== 'low')
    .slice(0, 4)
    .map(f => f.title);

  if (!nonLowReasons.length && result.risk_score < 25) return;

  const reasons = nonLowReasons.length ? nonLowReasons : [result.findings?.[0]?.title || 'Malicious indicator detected'];
  const reportUrl = getDashboardUrl(dashboardParams);

  // 1. Floating warning card inside active webpage
  if (typeof tabId === 'number' && tabId >= 0) {
    chrome.tabs.sendMessage(tabId, {
      type: 'SHOW_THREAT_ALERT',
      payload: {
        badge: category,
        verdict: result.verdict,
        risk_score: result.risk_score,
        source,
        target: result.target,
        reasons,
        advice: result.advice || '',
        elementId,
        reportUrl
      }
    }).catch(() => {});
  }

  // 2. Native Chrome system notification
  try {
    const notifId = `tl_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    notificationTargets.set(notifId, reportUrl);
    chrome.notifications.create(notifId, {
      type: 'basic',
      iconUrl: 'icons/icon128.png',
      title: `ThreatLens: ${category} (${result.risk_score}%)`,
      message: `${source}: ${reasons[0]}`,
      priority: result.verdict === 'UNSAFE' ? 2 : 1
    });
  } catch (_) {}
}

chrome.notifications.onClicked.addListener(notifId => {
  const url = notificationTargets.get(notifId) || getDashboardUrl();
  notificationTargets.delete(notifId);
  chrome.tabs.create({ url });
});

// --- Scan Pipelines ---
async function scanUrlPipeline(url) {
  try {
    return await postJsonBackend('/api/scan/url', { url }, 7000);
  } catch (_) {
    return analyzeUrlLocal(url);
  }
}

async function scanMessagePipeline({ sender = '', subject = '', body = '', urls = [] }) {
  let result;
  try {
    result = await postJsonBackend('/api/scan/message', { sender, subject, body, raw_headers: '' }, 10000);
  } catch (_) {
    result = analyzeMessageLocal(sender, subject, body);
  }

  if (Array.isArray(urls) && urls.length) {
    for (const u of urls.slice(0, 3)) {
      const uRes = await scanUrlPipeline(u);
      if (isThreatVerdict(uRes.verdict)) {
        result.risk_score = Math.min(100, Math.max(result.risk_score, uRes.risk_score));
        result.verdict = result.risk_score >= 55 ? 'UNSAFE' : 'SUSPICIOUS';
        result.findings = [...(uRes.findings || []).filter(f => f.severity !== 'low').slice(0, 2), ...(result.findings || [])];
      }
    }
  }
  return result;
}

function base64ToUint8Array(base64) {
  const clean = base64.includes(',') ? base64.split(',')[1] : base64;
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function mergeQrThreat(result, qrText) {
  if (!qrText) return result;
  const isUrl = /^(https?:\/\/|www\.)/i.test(qrText.trim());
  const qrRes = isUrl ? await scanUrlPipeline(qrText) : analyzeMessageLocal('', 'QR Payload', qrText);
  if (isThreatVerdict(qrRes.verdict)) {
    result.risk_score = Math.min(100, Math.max(result.risk_score || 0, qrRes.risk_score));
    result.verdict = result.risk_score >= 55 ? 'UNSAFE' : 'SUSPICIOUS';
    result.hasMaliciousQr = true;
    result.findings = [
      {
        severity: qrRes.risk_score >= 55 ? 'high' : 'medium',
        title: `Malicious QR Code Payload (${qrText.slice(0, 48)})`,
        detail: qrRes.findings?.[0]?.title || 'Decoded QR code points to a dangerous link or scam.'
      },
      ...(result.findings || [])
    ];
  }
  return result;
}

async function scanImageBytesPipeline({ filename = 'image.png', mimeType = 'image/png', bytes, qrText = '' }) {
  const blob = new Blob([bytes], { type: mimeType });
  let result;
  try {
    result = await postFileBackend('/api/scan/image', blob, filename, 20000);
  } catch (_) {
    result = analyzeImageLocal(bytes, filename);
  }
  return await mergeQrThreat(result, qrText);
}

async function scanFilePipeline({ filename, mimeType = 'application/octet-stream', bytes }) {
  const isApk = filename.toLowerCase().endsWith('.apk');
  const endpoint = isApk ? '/api/scan/apk' : '/api/scan/file';
  const blob = new Blob([bytes], { type: mimeType });
  try {
    return await postFileBackend(endpoint, blob, filename, 25000);
  } catch (_) {
    return analyzeFileLocal(bytes, filename);
  }
}

function getImageCategory(result) {
  if (result.hasMaliciousQr) return 'MALICIOUS QR CODE';
  const titles = (result.findings || []).map(f => (f.title || '').toLowerCase()).join(' ');
  if (titles.includes('gemini vision') || titles.includes('scam') || titles.includes('fake')) {
    return 'FAKE OR SCAM IMAGE';
  }
  return 'VIRUS-INJECTED IMAGE';
}

// --- 1. Automatic Tab Navigation URL Guard ---
function isSkippableUrl(url) {
  if (!url || !/^https?:\/\//i.test(url)) return true;
  try {
    const u = new URL(url);
    if ((u.hostname === 'localhost' || u.hostname === '127.0.0.1') && ['8000', '5500'].includes(u.port)) return true;
  } catch (_) {
    return true;
  }
  return false;
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const targetUrl = changeInfo.url || (changeInfo.status === 'complete' ? tab?.url : '');
  if (!targetUrl || isSkippableUrl(targetUrl)) return;

  const store = await getStore();
  if (!store.webGuard) return;

  const cacheKey = `${tabId}:${targetUrl}`;
  const lastTime = recentTabScanCache.get(cacheKey);
  if (lastTime && Date.now() - lastTime < 20000) return;
  recentTabScanCache.set(cacheKey, Date.now());

  const res = await scanUrlPipeline(targetUrl);
  await recordScanResult(res, 'Current URL', 'MALICIOUS URL');
  if (isThreatVerdict(res.verdict)) {
    await notifyThreat(tabId, res, {
      category: 'MALICIOUS URL',
      source: 'Current URL',
      dashboardParams: { tab: 'url', target: targetUrl }
    });
  }
});

// --- 2. Automatic Downloads & APK Trojan Monitor ---
function isWatchedDownload(filename = '', mime = '') {
  const lower = filename.toLowerCase();
  if (WATCHED_FILE_EXTS.some(ext => lower.endsWith(ext))) return true;
  if (/\.(pdf|doc|docx|jpg|png|txt)\.(exe|bat|cmd|ps1|vbs|js|scr|hta|msi|apk)$/i.test(lower)) return true;
  if (mime.includes('android.package-archive') || mime.includes('x-msdownload')) return true;
  return false;
}

async function inspectDownloadItem(item) {
  if (!item || scannedDownloads.has(item.id)) return;
  const filename = item.filename || item.url?.split('/').pop()?.split('?')[0] || '';
  if (!filename && !item.url) return;
  if (!isWatchedDownload(filename, item.mime || '') && item.danger === 'safe') return;

  const store = await getStore();
  if (!store.fileGuard) return;

  scannedDownloads.add(item.id);

  let result = analyzeFileLocal(null, filename || 'download');
  const dlUrl = item.finalUrl || item.url || '';

  // Check download source URL
  if (/^https?:\/\//i.test(dlUrl)) {
    const urlRes = await scanUrlPipeline(dlUrl);
    if (isThreatVerdict(urlRes.verdict)) {
      result.risk_score = Math.min(100, Math.max(result.risk_score, urlRes.risk_score));
      result.verdict = result.risk_score >= 55 ? 'UNSAFE' : 'SUSPICIOUS';
      result.findings = [...(urlRes.findings || []).filter(f => f.severity !== 'low'), ...result.findings];
    }

    // Attempt fetching bytes for deep static / APK / VirusTotal inspection if <= 15 MB
    if (item.fileSize > 0 && item.fileSize <= 15 * 1024 * 1024) {
      try {
        const resp = await fetch(dlUrl);
        if (resp.ok) {
          const buf = await resp.arrayBuffer();
          result = await scanFilePipeline({
            filename: filename || 'download.bin',
            mimeType: item.mime || 'application/octet-stream',
            bytes: new Uint8Array(buf)
          });
        }
      } catch (_) {}
    }
  }

  if (item.danger && item.danger !== 'safe' && item.danger !== 'accepted') {
    result.risk_score = Math.max(result.risk_score, 80);
    result.verdict = 'UNSAFE';
    result.findings.unshift({
      severity: 'high',
      title: `Browser Flagged Dangerous Download (${item.danger})`,
      detail: `Download "${filename}" was flagged by browser download protection.`
    });
  }

  const isApk = filename.toLowerCase().endsWith('.apk');
  const category = isApk ? 'APK TROJAN DETECTED' : 'INFECTED FILE';
  await recordScanResult(result, 'Download Guard', category);

  if (isThreatVerdict(result.verdict)) {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    await notifyThreat(activeTab?.id, result, {
      category,
      source: isApk ? 'Downloaded APK' : 'Downloaded File',
      dashboardParams: { tab: isApk ? 'apk' : 'file', target: filename }
    });
  }
}

chrome.downloads.onCreated.addListener(item => {
  if (item.filename) inspectDownloadItem(item);
});

chrome.downloads.onChanged.addListener(delta => {
  if (delta.state?.current === 'complete' || delta.danger?.current) {
    chrome.downloads.search({ id: delta.id }, items => {
      if (items && items[0]) inspectDownloadItem(items[0]);
    });
  }
});

// --- 3. Message Listener (Content Scripts & Popup) ---
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender?.tab?.id;

  (async () => {
    if (message.type === 'GET_STATE') {
      const [store, health] = await Promise.all([getStore(), checkBackendHealth()]);
      sendResponse({ ok: true, store, health });
      return;
    }

    if (message.type === 'UPDATE_SETTINGS') {
      const next = {};
      ['webGuard', 'emailGuard', 'whatsappGuard', 'fileGuard'].forEach(k => {
        if (typeof message[k] === 'boolean') next[k] = message[k];
      });
      await chrome.storage.local.set(next);
      sendResponse({ ok: true });
      return;
    }

    if (message.type === 'OPEN_DASHBOARD') {
      await checkBackendHealth();
      const url = getDashboardUrl(message.params || {});
      chrome.tabs.create({ url });
      sendResponse({ ok: true, url });
      return;
    }

    if (message.type === 'SCAN_URL') {
      const store = await getStore();
      if (!store.webGuard) {
        sendResponse({ ok: true, skipped: true });
        return;
      }
      const res = await scanUrlPipeline(message.url);
      await recordScanResult(res, message.source || 'URL Guard', 'MALICIOUS URL');
      if (message.notifyOnThreat !== false && isThreatVerdict(res.verdict)) {
        await notifyThreat(tabId, res, {
          category: 'MALICIOUS URL',
          source: message.source || 'Current URL',
          dashboardParams: { tab: 'url', target: message.url }
        });
      }
      sendResponse({ ok: true, result: res });
      return;
    }

    if (message.type === 'SCAN_QR') {
      const store = await getStore();
      if (!store.whatsappGuard) {
        sendResponse({ ok: true, skipped: true });
        return;
      }
      const qrText = String(message.qrText || '').trim();
      const isUrl = /^https?:\/\/|^www\./i.test(qrText);
      const res = isUrl ? await scanUrlPipeline(qrText) : analyzeMessageLocal('', 'QR Payload', qrText);
      await recordScanResult(res, message.source || 'QR Scanner', 'MALICIOUS QR CODE');
      if (isThreatVerdict(res.verdict)) {
        await notifyThreat(tabId, res, {
          category: 'MALICIOUS QR CODE',
          source: message.source || 'QR Code on Page',
          elementId: message.elementId || null,
          dashboardParams: { tab: 'qr', target: qrText }
        });
      }
      sendResponse({ ok: true, result: res });
      return;
    }

    if (message.type === 'SCAN_MESSAGE') {
      const store = await getStore();
      const src = message.source || 'Web Chat';
      const isEmail = src.toLowerCase().includes('gmail') || src.toLowerCase().includes('outlook');
      if (isEmail && !store.emailGuard) {
        sendResponse({ ok: true, skipped: true });
        return;
      }
      if (!isEmail && !store.whatsappGuard) {
        sendResponse({ ok: true, skipped: true });
        return;
      }
      const category = isEmail ? 'PHISHING / THIEF EMAIL' : 'SCAM / THIEF MESSAGE';
      const res = await scanMessagePipeline(message);
      await recordScanResult(res, src, category);
      if (isThreatVerdict(res.verdict)) {
        await notifyThreat(tabId, res, {
          category,
          source: src,
          elementId: message.elementId || null,
          dashboardParams: {
            tab: 'message',
            sender: message.sender || '',
            subject: message.subject || '',
            body: (message.body || '').slice(0, 1200)
          }
        });
      }
      sendResponse({ ok: true, result: res });
      return;
    }

    if (message.type === 'SCAN_IMAGE') {
      const store = await getStore();
      if (!store.whatsappGuard) {
        sendResponse({ ok: true, skipped: true });
        return;
      }
      const bytes = base64ToUint8Array(message.base64Data);
      const res = await scanImageBytesPipeline({
        filename: message.filename || 'image.png',
        mimeType: message.mimeType || 'image/png',
        bytes,
        qrText: message.qrText || ''
      });
      const category = getImageCategory(res);
      await recordScanResult(res, message.source || 'Image Guard', category);
      if (isThreatVerdict(res.verdict)) {
        await notifyThreat(tabId, res, {
          category,
          source: message.source || 'Visible Image',
          elementId: message.elementId || null,
          dashboardParams: { tab: 'image', target: message.qrText || message.filename || 'Image' }
        });
      }
      sendResponse({ ok: true, result: res });
      return;
    }

    if (message.type === 'SCAN_IMAGE_URL') {
      const store = await getStore();
      if (!store.whatsappGuard) {
        sendResponse({ ok: true, skipped: true });
        return;
      }
      try {
        const resp = await fetch(message.imageUrl);
        if (!resp.ok) {
          sendResponse({ ok: false, error: `HTTP ${resp.status}` });
          return;
        }
        const blob = await resp.blob();
        if (!blob || blob.size < 200 || blob.size > 10 * 1024 * 1024) {
          sendResponse({ ok: true, skipped: true });
          return;
        }
        const bytes = new Uint8Array(await blob.arrayBuffer());
        const filename = message.filename || message.imageUrl.split('/').pop()?.split('?')[0] || 'web_image.png';
        const res = await scanImageBytesPipeline({
          filename,
          mimeType: blob.type || 'image/png',
          bytes,
          qrText: message.qrText || ''
        });
        const category = getImageCategory(res);
        await recordScanResult(res, message.source || 'Image Guard', category);
        if (isThreatVerdict(res.verdict)) {
          await notifyThreat(tabId, res, {
            category,
            source: message.source || 'Visible Image',
            elementId: message.elementId || null,
            dashboardParams: { tab: 'image', target: message.imageUrl }
          });
        }
        sendResponse({ ok: true, result: res });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || 'Image fetch failed' });
      }
      return;
    }

    if (message.type === 'SCAN_FILE') {
      const store = await getStore();
      if (!store.fileGuard) {
        sendResponse({ ok: true, skipped: true });
        return;
      }
      const bytes = base64ToUint8Array(message.base64Data);
      const filename = message.filename || 'upload.bin';
      const isApk = filename.toLowerCase().endsWith('.apk');
      const res = await scanFilePipeline({
        filename,
        mimeType: message.mimeType || 'application/octet-stream',
        bytes
      });
      const category = isApk ? 'APK TROJAN DETECTED' : 'INFECTED FILE';
      await recordScanResult(res, message.source || 'File Upload Guard', category);
      if (isThreatVerdict(res.verdict)) {
        await notifyThreat(tabId, res, {
          category,
          source: isApk ? 'Selected APK' : 'Selected File',
          elementId: message.elementId || null,
          dashboardParams: { tab: isApk ? 'apk' : 'file', target: filename }
        });
      }
      sendResponse({ ok: true, result: res });
      return;
    }

    if (message.type === 'CHECK_PASSWORD_PREFIX') {
      const store = await getStore();
      if (!store.fileGuard) {
        sendResponse({ ok: true, skipped: true });
        return;
      }
      let breachCount = 0;
      try {
        const resp = await fetch(`https://api.pwnedpasswords.com/range/${message.prefix5}`);
        if (resp.ok) {
          const txt = await resp.text();
          const line = txt.split('\n').find(l => l.startsWith(message.suffix35));
          if (line) breachCount = parseInt(line.split(':')[1] || '1', 10);
        }
      } catch (_) {}

      const reasons = [...(message.weakReasons || [])];
      let score = Number(message.weakScore || 0);
      if (breachCount > 0) {
        score = Math.max(score + 65, 90);
        reasons.unshift(`Password exposed in ${breachCount.toLocaleString()} public data breaches`);
      }

      const urlRes = message.pageUrl && /^https?:\/\//i.test(message.pageUrl) ? analyzeUrlLocal(message.pageUrl) : null;
      if (message.isInsecureHttp) {
        score = Math.max(score + 40, 65);
        reasons.unshift('Entering password on an unencrypted HTTP page');
      } else if (urlRes && isThreatVerdict(urlRes.verdict)) {
        score = Math.max(score + 50, 80);
        reasons.unshift('Entering password on a suspected phishing/unsafe domain');
      }

      const cls = classifyScore(score);
      const isThreat = breachCount > 0 || message.isInsecureHttp || message.isCriticallyWeak || (urlRes && isThreatVerdict(urlRes.verdict));
      const result = {
        verdict: isThreat ? (cls.risk_score >= 55 ? 'UNSAFE' : 'SUSPICIOUS') : 'SAFE',
        risk_score: cls.risk_score,
        target: message.hostname || 'Password Field',
        findings: reasons.map(r => ({ severity: 'high', title: r, detail: r }))
      };

      await recordScanResult(result, 'Password Guard', 'COMPROMISED PASSWORD');
      if (isThreat) {
        await notifyThreat(tabId, result, {
          category: 'COMPROMISED PASSWORD',
          source: 'Password Field',
          elementId: message.elementId || null,
          dashboardParams: { tab: 'password' }
        });
      }
      sendResponse({ ok: true, isThreat, breachCount, reasons, result });
      return;
    }

    sendResponse({ ok: false, error: 'Unknown message type' });
  })().catch(err => {
    sendResponse({ ok: false, error: err?.message || 'Internal error' });
  });

  return true;
});
