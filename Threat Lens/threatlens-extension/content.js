/**
 * ThreatLens Live Guard — Content Script
 * Strict Silent-When-Safe / Alert-Only-On-Threat across all 8 categories:
 * Visible Images, QR Codes, Gmail/Outlook, WhatsApp/Web Chats, Links, File Inputs, and Password Fields.
 */

(() => {
  if (window.__threatLensInjected) return;
  window.__threatLensInjected = true;

  const THREAT_VERDICTS = new Set(['UNSAFE', 'SUSPICIOUS', 'FAKE', 'PHISHING', 'VIRUS_INJECTED']);
  const WATCHED_FILE_EXTS = ['.apk', '.exe', '.zip', '.pdf', '.eml', '.docm'];

  const scannedNodes = new WeakSet();
  const observedElements = new WeakSet();
  const scannedHashes = new Set();
  const recentToasts = new Map();
  const elementRegistry = new Map();
  const passwordBadges = new WeakMap();
  let elementCounter = 0;

  let settings = { webGuard: true, emailGuard: true, whatsappGuard: true, fileGuard: true };
  chrome.storage.local.get(['webGuard', 'emailGuard', 'whatsappGuard', 'fileGuard'], res => {
    settings = {
      webGuard: res.webGuard !== undefined ? res.webGuard : true,
      emailGuard: res.emailGuard !== undefined ? res.emailGuard : true,
      whatsappGuard: res.whatsappGuard !== undefined ? res.whatsappGuard : true,
      fileGuard: res.fileGuard !== undefined ? res.fileGuard : true
    };
  });
  chrome.storage.onChanged.addListener(changes => {
    ['webGuard', 'emailGuard', 'whatsappGuard', 'fileGuard'].forEach(k => {
      if (changes[k]) settings[k] = changes[k].newValue;
    });
  });

  function isThreatVerdict(verdict) {
    return THREAT_VERDICTS.has(String(verdict || '').toUpperCase());
  }

  function hashString(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16);
  }

  function escapeText(s) {
    const div = document.createElement('div');
    div.textContent = String(s ?? '');
    return div.innerHTML;
  }

  function registerElement(el) {
    if (!el) return null;
    const id = `tl_el_${++elementCounter}`;
    elementRegistry.set(id, el);
    return id;
  }

  function highlightUnsafeElement(elementId, badge, reason) {
    if (!elementId) return;
    const el = elementRegistry.get(elementId);
    if (!el || !el.isConnected) return;
    el.classList.add('tl-unsafe-element');
    const existingTitle = el.getAttribute('title');
    if (!existingTitle) {
      el.setAttribute('title', `ThreatLens Warning (${badge}): ${reason || 'Malicious indicator detected'}`);
    }
  }

  // --- Floating ThreatLens Warning Card (NEVER renders for SAFE) ---
  function ensureToastContainer() {
    let container = document.getElementById('threatlens-toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'threatlens-toast-container';
      document.documentElement.appendChild(container);
    }
    return container;
  }

  function showThreatToast(payload, proceedUrl = null) {
    if (!payload || !isThreatVerdict(payload.verdict)) return;

    const dedupKey = `${payload.source}:${payload.target}:${payload.badge}`;
    const last = recentToasts.get(dedupKey);
    if (last && Date.now() - last < 12000) return;
    recentToasts.set(dedupKey, Date.now());

    highlightUnsafeElement(payload.elementId, payload.badge, payload.reasons?.[0]);

    const container = ensureToastContainer();
    const toast = document.createElement('div');
    const isSuspicious = String(payload.verdict).toUpperCase() === 'SUSPICIOUS';
    toast.className = `tl-toast${isSuspicious ? ' tl-suspicious' : ''}`;

    const reasonsHtml = (payload.reasons || [])
      .slice(0, 4)
      .map(r => `<li>${escapeText(r)}</li>`)
      .join('');

    toast.innerHTML = `
      <div class="tl-toast-header">
        <div class="tl-brand">
          <span class="tl-brand-dot"></span>
          <span>ThreatLens Alert</span>
        </div>
        <span class="tl-badge">${escapeText(payload.badge || payload.verdict)}</span>
      </div>
      <div class="tl-meta-row">
        <span class="tl-source-pill">${escapeText(payload.source || 'Live Guard')}</span>
        <span>Risk Score: <strong>${Number(payload.risk_score || 0)}%</strong></span>
      </div>
      ${payload.target ? `<div class="tl-target">${escapeText(String(payload.target).slice(0, 140))}</div>` : ''}
      <ul class="tl-reasons">${reasonsHtml}</ul>
      <div class="tl-actions">
        ${proceedUrl ? '<button type="button" class="tl-btn tl-btn-proceed">Proceed Anyway</button>' : ''}
        <button type="button" class="tl-btn tl-btn-dismiss">Dismiss</button>
        <button type="button" class="tl-btn tl-btn-report">Inspect in ThreatLens</button>
      </div>
    `;

    toast.querySelector('.tl-btn-dismiss').addEventListener('click', () => toast.remove());
    toast.querySelector('.tl-btn-report').addEventListener('click', () => {
      const srcLower = String(payload.source || '').toLowerCase();
      const tab = srcLower.includes('email') || srcLower.includes('chat') ? 'message'
        : srcLower.includes('apk') ? 'apk'
        : srcLower.includes('file') ? 'file'
        : srcLower.includes('qr') ? 'qr'
        : srcLower.includes('password') ? 'password'
        : srcLower.includes('image') || srcLower.includes('png') || srcLower.includes('whatsapp') ? 'image'
        : 'url';
      chrome.runtime.sendMessage({
        type: 'OPEN_DASHBOARD',
        params: { tab, target: payload.target || window.location.href }
      });
    });

    const proceedBtn = toast.querySelector('.tl-btn-proceed');
    if (proceedBtn && proceedUrl) {
      proceedBtn.addEventListener('click', () => {
        toast.remove();
        window.open(proceedUrl, '_blank', 'noopener');
      });
    }

    container.appendChild(toast);
    setTimeout(() => {
      if (toast.isConnected) toast.remove();
    }, 18000);
  }

  chrome.runtime.onMessage.addListener(msg => {
    if (msg && msg.type === 'SHOW_THREAT_ALERT' && msg.payload && isThreatVerdict(msg.payload.verdict)) {
      showThreatToast(msg.payload);
    }
  });

  // --- Helpers for Images, QR & Files ---
  async function tryDecodeQrFromSource(sourceObj) {
    if (typeof BarcodeDetector !== 'function') return '';
    try {
      const detector = new BarcodeDetector({ formats: ['qr_code'] });
      if (sourceObj instanceof Blob) {
        const bitmap = await createImageBitmap(sourceObj);
        const codes = await detector.detect(bitmap);
        if (typeof bitmap.close === 'function') bitmap.close();
        return codes?.[0]?.rawValue || '';
      }
      const codes = await detector.detect(sourceObj);
      return codes?.[0]?.rawValue || '';
    } catch (_) {
      return '';
    }
  }

  function blobToBase64(blob) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onloadend = () => resolve(String(reader.result || ''));
      reader.onerror = reject;
      reader.readAsDataURL(blob);
    });
  }

  // --- 1 & 2. All Visible Images (.png/.jpg/.webp/.gif/blob:/data:) & QR Codes ---
  const host = window.location.hostname.toLowerCase();
  const isWhatsApp = host.includes('web.whatsapp.com');
  const isGmail = host.includes('mail.google.com');
  const isOutlook = host.includes('outlook.live.com') || host.includes('outlook.office.com') || host.includes('outlook.office365.com');
  const isOwnDashboard = (host === 'localhost' || host === '127.0.0.1') && ['8000', '5500'].includes(window.location.port);

  async function inspectVisibleImage(img) {
    if (isOwnDashboard || !settings.whatsappGuard || scannedNodes.has(img)) return;
    const src = img.currentSrc || img.src || '';
    if (!src) return;
    if (!/^(blob:|data:image\/|https?:\/\/)/i.test(src)) return;

    const w = img.naturalWidth || img.clientWidth || 0;
    const h = img.naturalHeight || img.clientHeight || 0;
    if (w < 48 && h < 48) return;
    if (img.closest('header nav') && !isWhatsApp) return;

    const sig = hashString(src);
    if (scannedHashes.has(sig)) {
      scannedNodes.add(img);
      return;
    }
    scannedNodes.add(img);
    scannedHashes.add(sig);

    const elementId = registerElement(img);
    const sourceLabel = isWhatsApp ? 'WhatsApp Web Image' : isGmail ? 'Gmail Image' : 'Visible Webpage Image';

    // Try reading image bytes in page context (works for blob:, data:image, same-origin, CORS-enabled)
    try {
      const resp = await fetch(src);
      if (resp.ok) {
        const blob = await resp.blob();
        if (blob && blob.size >= 200 && blob.size <= 10 * 1024 * 1024) {
          const mimeType = blob.type || 'image/png';
          if (mimeType.startsWith('image/') || /\.(png|jpe?g|webp|gif|svg)/i.test(src)) {
            const ext = mimeType.includes('jpeg') ? 'jpg'
              : mimeType.includes('webp') ? 'webp'
              : mimeType.includes('gif') ? 'gif'
              : mimeType.includes('svg') ? 'svg'
              : 'png';
            const [base64Data, qrText] = await Promise.all([
              blobToBase64(blob),
              tryDecodeQrFromSource(blob)
            ]);
            chrome.runtime.sendMessage({
              type: 'SCAN_IMAGE',
              filename: `visible_image_${Date.now()}.${ext}`,
              mimeType,
              base64Data,
              qrText,
              elementId,
              source: sourceLabel
            });
            return;
          }
        }
      }
    } catch (_) {
      // Cross-origin CORS blocked in page context; delegate fetch to background service worker
    }

    if (/^https?:\/\//i.test(src)) {
      const qrText = await tryDecodeQrFromSource(img);
      chrome.runtime.sendMessage({
        type: 'SCAN_IMAGE_URL',
        imageUrl: src,
        qrText,
        elementId,
        source: sourceLabel
      });
    }
  }

  async function inspectVisibleCanvas(canvas) {
    if (isOwnDashboard || !settings.whatsappGuard || scannedNodes.has(canvas)) return;
    if (canvas.width < 48 || canvas.height < 48) return;
    scannedNodes.add(canvas);

    const qrText = await tryDecodeQrFromSource(canvas);
    if (!qrText) return;

    const sig = hashString(`qr:${qrText}`);
    if (scannedHashes.has(sig)) return;
    scannedHashes.add(sig);

    const elementId = registerElement(canvas);
    chrome.runtime.sendMessage({
      type: 'SCAN_QR',
      qrText,
      elementId,
      source: 'QR Code on Screen'
    });
  }

  const visibilityObserver = new IntersectionObserver(entries => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      const el = entry.target;
      visibilityObserver.unobserve(el);
      if (el.tagName === 'IMG') {
        if (el.complete) inspectVisibleImage(el);
        else el.addEventListener('load', () => inspectVisibleImage(el), { once: true });
      } else if (el.tagName === 'CANVAS') {
        inspectVisibleCanvas(el);
      }
    }
  }, { threshold: 0.1 });

  function observeMediaNodes(root = document) {
    if (isOwnDashboard) return;
    root.querySelectorAll('img, canvas').forEach(el => {
      if (!observedElements.has(el) && !scannedNodes.has(el)) {
        observedElements.add(el);
        visibilityObserver.observe(el);
      }
    });
  }

  // --- 3. Cross-App Suspicious Link Click Interceptor ---
  function isQuickSuspiciousLink(href) {
    if (!href || !/^https?:\/\//i.test(href)) return false;
    try {
      const u = new URL(href);
      const h = u.hostname.toLowerCase();
      if (h === 'localhost' || h === '127.0.0.1') return false;
      if (u.protocol === 'http:') return true;
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
      if (href.includes('@') || h.includes('xn--')) return true;
      if (/\.(xyz|top|tk|ml|ga|cf|gq|click|zip|icu)$/i.test(h)) return true;
      if (/(paypa1|g00gle|amaz0n|micros0ft|app1e|netf1ix|hdfc-verify|sbi-kyc)/i.test(h)) return true;
    } catch (_) {
      return false;
    }
    return false;
  }

  document.addEventListener('click', event => {
    if (isOwnDashboard || !settings.webGuard) return;
    const anchor = event.target?.closest?.('a[href]');
    if (!anchor) return;
    const href = anchor.href;
    if (!isQuickSuspiciousLink(href)) return;

    event.preventDefault();
    event.stopPropagation();

    chrome.runtime.sendMessage({
      type: 'SCAN_URL',
      url: href,
      source: 'Link Guard',
      notifyOnThreat: false
    }, resp => {
      const res = resp?.result;
      if (res && isThreatVerdict(res.verdict)) {
        showThreatToast({
          badge: 'MALICIOUS URL',
          verdict: res.verdict,
          risk_score: res.risk_score,
          source: 'Suspicious Link Clicked',
          target: href,
          reasons: (res.findings || []).filter(f => f.severity !== 'low').map(f => f.title)
        }, href);
      } else {
        window.open(href, anchor.target || '_self');
      }
    });
  }, true);

  // --- 4. Automatic Email Phishing Scanner (Gmail & Outlook Web) ---
  function scanOpenedEmail() {
    if (!settings.emailGuard) return;

    let sender = '';
    let subject = '';
    let bodyEl = null;

    if (isGmail) {
      const subjEl = document.querySelector('h2.hP');
      const senderEl = document.querySelector('span.gD[email]') || document.querySelector('span[email]');
      const bodies = document.querySelectorAll('div.a3s.aiL, div.a3s');
      bodyEl = bodies.length ? bodies[bodies.length - 1] : null;
      subject = subjEl?.innerText?.trim() || '';
      sender = senderEl?.getAttribute('email') || senderEl?.innerText?.trim() || '';
    } else if (isOutlook) {
      const subjEl = document.querySelector('[role="heading"][aria-level="2"], [data-testid="SubjectLine"]');
      const senderEl = document.querySelector('[data-testid="SenderPersona"], span[title*="@"]');
      bodyEl = document.querySelector('[aria-label*="Message body"], div[role="document"], .rps_');
      subject = subjEl?.innerText?.trim() || '';
      sender = senderEl?.getAttribute('title') || senderEl?.innerText?.trim() || '';
    }

    if (!bodyEl) return;
    const bodyText = (bodyEl.innerText || '').trim();
    if (!bodyText && !subject) return;

    const sig = hashString(`email:${sender}|${subject}|${bodyText.slice(0, 400)}`);
    if (scannedNodes.has(bodyEl) && scannedHashes.has(sig)) return;
    scannedNodes.add(bodyEl);
    scannedHashes.add(sig);

    const elementId = registerElement(bodyEl);
    const links = Array.from(bodyEl.querySelectorAll('a[href]'))
      .map(a => a.href)
      .filter(h => /^https?:\/\//i.test(h))
      .slice(0, 6);

    chrome.runtime.sendMessage({
      type: 'SCAN_MESSAGE',
      sender,
      subject,
      body: bodyText.slice(0, 4000),
      urls: links,
      elementId,
      source: isGmail ? 'Gmail Message' : 'Outlook Message'
    });
  }

  // --- 5. Automatic WhatsApp Web Chat Message Scanner ---
  function scanWhatsAppMessages() {
    if (!settings.whatsappGuard) return;
    const root = document.querySelector('#main') || document.body;
    if (!root) return;

    root.querySelectorAll('.message-in, [data-testid="msg-container"]').forEach(bubble => {
      if (scannedNodes.has(bubble)) return;
      if (bubble.closest('.message-out')) return;
      const textEl = bubble.querySelector('.selectable-text, span[dir="ltr"], span[dir="auto"]');
      const text = (textEl?.innerText || '').trim();
      if (!text || (text.length < 10 && !/https?:\/\//i.test(text))) return;

      const sig = hashString(`wa:${text}`);
      scannedNodes.add(bubble);
      if (scannedHashes.has(sig)) return;
      scannedHashes.add(sig);

      const elementId = registerElement(bubble);
      const urls = text.match(/https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/gi) || [];
      chrome.runtime.sendMessage({
        type: 'SCAN_MESSAGE',
        sender: 'WhatsApp Contact',
        subject: '',
        body: text.slice(0, 3000),
        urls,
        elementId,
        source: 'WhatsApp Web Chat'
      });
    });
  }

  // Global DOM MutationObserver for visible images, canvases, Gmail/Outlook, and WhatsApp
  let domTimer = null;
  const globalObserver = new MutationObserver(() => {
    clearTimeout(domTimer);
    domTimer = setTimeout(() => {
      observeMediaNodes(document);
      if (isGmail || isOutlook) scanOpenedEmail();
      if (isWhatsApp) scanWhatsAppMessages();
    }, 650);
  });

  if (!isOwnDashboard && document.body) {
    observeMediaNodes(document);
    globalObserver.observe(document.body, { childList: true, subtree: true });
    if (isGmail || isOutlook) setTimeout(scanOpenedEmail, 1400);
    if (isWhatsApp) setTimeout(scanWhatsAppMessages, 1400);
  }

  // --- 6. File Input Scanner (<input type="file">) ---
  async function scanSelectedFile(file, inputEl) {
    if (isOwnDashboard || !settings.fileGuard || !file) return;
    const lower = file.name.toLowerCase();
    const isWatched = WATCHED_FILE_EXTS.some(ext => lower.endsWith(ext))
      || /\.(pdf|doc|docx|jpg|png|txt)\.(exe|bat|cmd|ps1|vbs|js|scr|hta|msi|apk)$/i.test(lower);
    if (!isWatched || file.size > 15 * 1024 * 1024) return;

    const base64Data = await blobToBase64(file);
    const elementId = registerElement(inputEl);
    chrome.runtime.sendMessage({
      type: 'SCAN_FILE',
      filename: file.name,
      mimeType: file.type || 'application/octet-stream',
      base64Data,
      elementId,
      source: lower.endsWith('.apk') ? 'Selected APK File' : 'Selected File Upload'
    });
  }

  document.addEventListener('change', event => {
    const input = event.target;
    if (!input || input.tagName !== 'INPUT' || input.type !== 'file') return;
    Array.from(input.files || []).slice(0, 5).forEach(f => scanSelectedFile(f, input));
  }, true);

  // --- 7. Password Field Guard (Silent when Safe, Warning ONLY on Breach/Weak/Insecure) ---
  async function sha1HexUpper(str) {
    const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  }

  function clearPasswordWarning(inputEl) {
    inputEl.classList.remove('tl-unsafe-element');
    const badge = passwordBadges.get(inputEl);
    if (badge && badge.isConnected) badge.remove();
    passwordBadges.delete(inputEl);
  }

  function showPasswordBadge(inputEl, text) {
    clearPasswordWarning(inputEl);
    inputEl.classList.add('tl-unsafe-element');
    const rect = inputEl.getBoundingClientRect();
    if (!rect.width && !rect.height) return;

    const badge = document.createElement('div');
    badge.className = 'tl-pwd-badge';
    badge.style.top = `${Math.max(6, rect.bottom + 4)}px`;
    badge.style.left = `${Math.max(6, Math.min(window.innerWidth - 260, rect.left))}px`;
    badge.innerHTML = `<span class="tl-pwd-badge-dot"></span><span>${escapeText(text)}</span>`;
    document.documentElement.appendChild(badge);
    passwordBadges.set(inputEl, badge);
    setTimeout(() => {
      if (badge.isConnected) badge.remove();
    }, 10000);
  }

  const pwdTimers = new WeakMap();
  async function evaluatePasswordInput(inputEl) {
    if (isOwnDashboard || !settings.fileGuard || !inputEl) return;
    const val = inputEl.value || '';
    const isInsecureHttp = window.location.protocol === 'http:' && host !== 'localhost' && host !== '127.0.0.1';

    if (!val && !isInsecureHttp) {
      clearPasswordWarning(inputEl);
      return;
    }

    const weakReasons = [];
    let weakScore = 0;
    let isCriticallyWeak = false;

    if (val) {
      if (val.length < 8) {
        weakScore += 45;
        isCriticallyWeak = true;
        weakReasons.push('Password is critically short (< 8 characters)');
      }
      if (/^(123456|12345678|password|qwerty|admin|letmein|welcome|iloveyou|abc123|monkey|dragon|111111)/i.test(val) || /^(.)\1+$/.test(val)) {
        weakScore += 55;
        isCriticallyWeak = true;
        weakReasons.push('Commonly guessed or repeated password pattern');
      }
      const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter(re => re.test(val)).length;
      if (classes === 1 && val.length < 12) {
        weakScore += 30;
        isCriticallyWeak = true;
        weakReasons.push('Single character type makes password trivial to crack');
      }
    }

    let prefix5 = '';
    let suffix35 = '';
    if (val.length >= 4) {
      const sha1 = await sha1HexUpper(val);
      prefix5 = sha1.slice(0, 5);
      suffix35 = sha1.slice(5);
    }

    const elementId = registerElement(inputEl);
    chrome.runtime.sendMessage({
      type: 'CHECK_PASSWORD_PREFIX',
      prefix5,
      suffix35,
      isInsecureHttp,
      isCriticallyWeak,
      weakScore,
      weakReasons,
      pageUrl: window.location.href,
      hostname: host,
      elementId
    }, resp => {
      if (resp && resp.isThreat) {
        const badgeText = resp.breachCount > 0
          ? `ThreatLens: Breached Password (${resp.breachCount.toLocaleString()}x)`
          : isInsecureHttp
          ? 'ThreatLens: Unencrypted HTTP Password Field'
          : `ThreatLens: ${resp.reasons?.[0] || 'Weak Password Risk'}`;
        showPasswordBadge(inputEl, badgeText);
      } else {
        clearPasswordWarning(inputEl);
      }
    });
  }

  document.addEventListener('input', event => {
    const el = event.target;
    if (!el || el.tagName !== 'INPUT' || el.type !== 'password') return;
    clearTimeout(pwdTimers.get(el));
    pwdTimers.set(el, setTimeout(() => evaluatePasswordInput(el), 550));
  }, true);

  document.addEventListener('change', event => {
    const el = event.target;
    if (!el || el.tagName !== 'INPUT' || el.type !== 'password') return;
    evaluatePasswordInput(el);
  }, true);

  document.addEventListener('focus', event => {
    const el = event.target;
    if (!el || el.tagName !== 'INPUT' || el.type !== 'password') return;
    if (window.location.protocol === 'http:' && host !== 'localhost' && host !== '127.0.0.1') {
      evaluatePasswordInput(el);
    }
  }, true);
})();
