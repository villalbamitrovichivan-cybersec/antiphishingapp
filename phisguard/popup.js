// popup.js — Popup Controller
// Handles: saving the API key, triggering a scan, and displaying results.
// Communicates with background.js via chrome.runtime.sendMessage().

// ─────────────────────────────────────────────
// On popup load: restore the saved API key (masked) if one exists
// ─────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', async () => {
  const { vtApiKey } = await chrome.storage.local.get('vtApiKey');
  if (vtApiKey) {
    // Show a placeholder so the user knows a key is already saved
    document.getElementById('apiKeyInput').placeholder = '●●●●●●●● (key saved)';
  }
});

// ─────────────────────────────────────────────
// SAVE KEY BUTTON: store the API key in chrome.storage.local
// We never hardcode it — storage is safer and user-specific.
// ─────────────────────────────────────────────
document.getElementById('saveKeyBtn').addEventListener('click', async () => {
  const key = document.getElementById('apiKeyInput').value.trim();
  if (!key) {
    setStatus('Please enter an API key first.', 'error');
    return;
  }
  await chrome.storage.local.set({ vtApiKey: key });
  document.getElementById('apiKeyInput').value = '';
  document.getElementById('apiKeyInput').placeholder = '●●●●●●●● (key saved)';
  setStatus('API key saved ✓', 'ok');
});

// ─────────────────────────────────────────────
// SCAN BUTTON: send a message to background.js to start the scan
// ─────────────────────────────────────────────
document.getElementById('scanBtn').addEventListener('click', async () => {
  const scanBtn = document.getElementById('scanBtn');
  scanBtn.disabled = true;
  clearResults();
  setStatus('⟳ Scanning… (15s delay between requests — free tier)', '');

  // Get the currently active tab so background.js knows where to inject
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

  // Send the scan request to the service worker
  chrome.runtime.sendMessage(
    { action: 'startScan', tabId: tab.id },
    (response) => {
      scanBtn.disabled = false;

      // Handle edge cases
      if (chrome.runtime.lastError) {
        setStatus('Error: ' + chrome.runtime.lastError.message, 'error');
        return;
      }
      if (!response) {
        setStatus('No response from background. Try reloading the extension.', 'error');
        return;
      }
      if (response.error === 'NO_API_KEY') {
        setStatus('⚠ No API key found. Please save your VirusTotal key above.', 'error');
        return;
      }
      if (response.error) {
        setStatus(`API Error (HTTP ${response.status || response.error})`, 'error');
        return;
      }

      // Success — render the results
      renderResults(response);
    }
  );
});

// ─────────────────────────────────────────────
// RENDER: display the scan summary and flagged URLs list
// ─────────────────────────────────────────────
function renderResults(response) {
  const { total, flagged } = response;

  // Show summary box
  document.getElementById('summary').style.display = 'block';
  document.getElementById('totalCount').textContent = total;
  document.getElementById('flaggedCount').textContent = flagged.length;

  if (flagged.length === 0) {
    setStatus(`✓ Scan complete. No threats found in ${total} URLs.`, 'ok');
    return;
  }

  setStatus(`⚠ Scan complete. ${flagged.length} threat(s) detected!`, 'error');

  // Build the flagged URLs list
  const list = document.getElementById('flaggedList');
  for (const item of flagged) {
    const li = document.createElement('li');

    if (item.error === 'NOT_FOUND') {
      li.innerHTML = `
        <span class="url">${escapeHtml(item.url)}</span>
        <span class="stats">Not in VT database</span>
      `;
    } else if (item.error) {
      li.innerHTML = `
        <span class="url">${escapeHtml(item.url)}</span>
        <span class="stats">Error: HTTP ${item.status || item.error}</span>
      `;
    } else {
      li.innerHTML = `
        <span class="url">${escapeHtml(item.url)}</span>
        <span class="stats">
          <b>Malicious: ${item.stats.malicious}</b> |
          Suspicious: ${item.stats.suspicious} |
          Harmless: ${item.stats.harmless}
        </span>
      `;
    }
    list.appendChild(li);
  }
}

// ─────────────────────────────────────────────
// HELPER: update the status text and style
// ─────────────────────────────────────────────
function setStatus(message, type) {
  const el = document.getElementById('status');
  el.textContent = message;
  el.className = type; // 'ok', 'error', or ''
}

// ─────────────────────────────────────────────
// HELPER: clear previous results before a new scan
// ─────────────────────────────────────────────
function clearResults() {
  document.getElementById('summary').style.display = 'none';
  document.getElementById('totalCount').textContent = '0';
  document.getElementById('flaggedCount').textContent = '0';
  document.getElementById('flaggedList').innerHTML = '';
}

// ─────────────────────────────────────────────
// HELPER: escape HTML to prevent XSS when rendering URLs
// URLs can contain characters like <, >, & — never trust raw strings in innerHTML
// ─────────────────────────────────────────────
function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
