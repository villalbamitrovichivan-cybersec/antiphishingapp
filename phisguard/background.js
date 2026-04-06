// background.js — Service Worker
// This runs in the background (no access to the DOM).
// Its job: receive messages from popup.js, inject content.js,
// call the VirusTotal API for each URL, and send results back.

// ─────────────────────────────────────────────
// HELPER: base64url encode a URL string
// VirusTotal requires URLs to be base64url-encoded (no padding)
// so it can safely use them as part of a URL path without
// special characters like /, ?, = breaking the request.
// ─────────────────────────────────────────────
function encodeUrlForVT(url) {
  // Step 1: Convert the URL string into a Uint8Array of UTF-8 bytes
  const bytes = new TextEncoder().encode(url);

  // Step 2: Convert each byte to a character and join into a binary string
  const binaryString = Array.from(bytes).map(b => String.fromCharCode(b)).join('');

  // Step 3: Base64-encode the binary string using the built-in btoa()
  const base64 = btoa(binaryString);

  // Step 4: Make it "base64url" safe:
  //   '+' → '-'  ('+' is not URL-safe)
  //   '/' → '_'  ('/' would break the URL path)
  //   '=' → ''   (padding chars are not needed by VirusTotal)
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

// ─────────────────────────────────────────────
// HELPER: wait a given number of milliseconds
// Used to respect the VT free-tier rate limit (4 requests/min).
// We wait 15 seconds between each request to stay safe.
// ─────────────────────────────────────────────
function delay(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// ─────────────────────────────────────────────
// HELPER: call the VirusTotal API for a single URL
// Returns the last_analysis_stats object or a special error object.
// ─────────────────────────────────────────────
async function checkUrlWithVT(url, apiKey) {
  const urlId = encodeUrlForVT(url);
  const endpoint = `https://www.virustotal.com/api/v3/urls/${urlId}`;

  let response;
  try {
    response = await fetch(endpoint, {
      method: 'GET',
      headers: {
        'x-apikey': apiKey
      }
    });
  } catch (networkError) {
    // Network failure (no internet, blocked, etc.)
    return { error: 'NETWORK_ERROR', message: networkError.message };
  }

  // 404 means VT has no data for this URL — not necessarily dangerous
  if (response.status === 404) {
    return { error: 'NOT_FOUND' };
  }

  // Any other non-OK status is an unexpected API error
  if (!response.ok) {
    return { error: 'API_ERROR', status: response.status };
  }

  const data = await response.json();

  // The stats we care about live here:
  // malicious   = engines that flagged this URL as malicious
  // suspicious  = engines that flagged it as suspicious
  // harmless    = engines that confirmed it is safe
  // undetected  = engines that have no opinion on it
  return data.data?.attributes?.last_analysis_stats ?? { error: 'NO_STATS' };
}

// ─────────────────────────────────────────────
// MAIN: listen for messages from popup.js
// Expected message: { action: 'startScan', tabId: number }
// We respond with: { flagged: [...], total: number }
// ─────────────────────────────────────────────
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action !== 'startScan') return;

  // We use an async IIFE because onMessage listeners can't be async directly
  (async () => {
    const tabId = message.tabId;

    // Step 1: Retrieve the stored API key from chrome.storage.local
    const { vtApiKey } = await chrome.storage.local.get('vtApiKey');
    if (!vtApiKey) {
      sendResponse({ error: 'NO_API_KEY' });
      return;
    }

    // Step 2: Inject content.js into the active tab so it can scan the DOM
    await chrome.scripting.executeScript({
      target: { tabId },
      files: ['content.js']
    });

    // Step 3: Ask content.js to collect all hrefs from <a> tags on the page
    const [{ result: urls }] = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        // This runs inside the page's context
        const anchors = Array.from(document.querySelectorAll('a[href]'));
        // Filter out non-http links (mailto:, javascript:, #anchors, etc.)
        return anchors
          .map(a => a.href)
          .filter(href => href.startsWith('http://') || href.startsWith('https://'));
      }
    });

    // Deduplicate URLs so we don't waste API calls
    const uniqueUrls = [...new Set(urls)];

    const flagged = [];   // URLs that are malicious or suspicious
    let scanned = 0;

    // Step 4: For each unique URL, call the VT API (with rate-limit delay)
    for (const url of uniqueUrls) {
      // Wait 15 seconds between requests to stay within 4 req/min limit
      if (scanned > 0) {
        await delay(15000);
      }

      const stats = await checkUrlWithVT(url, vtApiKey);
      scanned++;

      // Step 5: Determine if this URL should be flagged
      if (stats.error === 'NOT_FOUND') {
        // Not in VT database — we'll show a neutral tooltip
        // We don't flag these as dangerous
      } else if (stats.error) {
        // Something went wrong — send the error back so the popup can show it
        flagged.push({ url, error: stats.error, status: stats.status });
      } else if (stats.malicious > 0 || stats.suspicious > 0) {
        // This URL was flagged by at least one engine — mark it dangerous
        flagged.push({ url, stats });

        // Step 6: Tell content.js to visually flag this link on the page
        await chrome.scripting.executeScript({
          target: { tabId },
          func: (dangerousUrl, malicious, suspicious) => {
            // This runs inside the page's context
            document.querySelectorAll(`a[href="${dangerousUrl}"]`).forEach(link => {
              // Red border to make it visually obvious
              link.style.border = '2px solid red';
              link.style.borderRadius = '3px';

              // Tooltip via title attribute
              link.title = `⚠ Malicious: ${malicious} | Suspicious: ${suspicious} engines flagged this URL`;
            });
          },
          args: [url, stats.malicious, stats.suspicious]
        });

        // Step 7: Log to console for developer visibility
        console.warn('[PhishGuard] Flagged URL:', url, stats);
      }
    }

    // Step 8: Send the final summary back to popup.js
    sendResponse({ flagged, total: scanned });
  })();

  // Return true to keep the message channel open for the async response
  return true;
});
