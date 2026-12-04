/**
 * ThreatLens Live Guard — Popup Controller
 */

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = String(str ?? '');
  return div.innerHTML;
}

function renderState(data) {
  if (!data || !data.ok) return;
  const { store, health } = data;

  const dot = document.getElementById('statusDot');
  const txt = document.getElementById('statusText');

  if (health?.online && health.mode === 'live_cloud') {
    dot.className = 'dot cloud';
    txt.textContent = 'Live Cloud';
  } else if (health?.online) {
    dot.className = 'dot local-api';
    txt.textContent = 'FastAPI Local';
  } else {
    dot.className = 'dot fallback';
    txt.textContent = 'Local Heuristic Mode';
  }

  document.getElementById('scannedCount').textContent = String(store.scannedToday || 0);
  document.getElementById('blockedCount').textContent = String(store.blockedToday || 0);

  document.getElementById('toggleWebGuard').checked = Boolean(store.webGuard);
  document.getElementById('toggleEmailGuard').checked = Boolean(store.emailGuard);
  document.getElementById('toggleWhatsappGuard').checked = Boolean(store.whatsappGuard);
  document.getElementById('toggleFileGuard').checked = Boolean(store.fileGuard);

  const alertsBox = document.getElementById('alertsBox');
  const alerts = store.recentAlerts || [];
  if (!alerts.length) {
    alertsBox.innerHTML = '<div class="alert-empty">No threats flagged today.</div>';
  } else {
    alertsBox.innerHTML = alerts.slice(0, 5).map(a => `
      <div class="alert-item">
        <span class="alert-reason" title="${escapeHtml(a.reason)}">${escapeHtml(a.category || a.reason)}</span>
        <span class="alert-meta">${escapeHtml(a.source)} • ${Number(a.risk_score || 0)}%</span>
      </div>
    `).join('');
  }
}

function refreshState() {
  chrome.runtime.sendMessage({ type: 'GET_STATE' }, renderState);
}

function saveToggles() {
  chrome.runtime.sendMessage({
    type: 'UPDATE_SETTINGS',
    webGuard: document.getElementById('toggleWebGuard').checked,
    emailGuard: document.getElementById('toggleEmailGuard').checked,
    whatsappGuard: document.getElementById('toggleWhatsappGuard').checked,
    fileGuard: document.getElementById('toggleFileGuard').checked
  });
}

document.getElementById('toggleWebGuard').addEventListener('change', saveToggles);
document.getElementById('toggleEmailGuard').addEventListener('change', saveToggles);
document.getElementById('toggleWhatsappGuard').addEventListener('change', saveToggles);
document.getElementById('toggleFileGuard').addEventListener('change', saveToggles);
document.getElementById('statusBtn').addEventListener('click', refreshState);
document.getElementById('launchDashBtn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'OPEN_DASHBOARD', params: {} });
});

document.addEventListener('DOMContentLoaded', refreshState);
