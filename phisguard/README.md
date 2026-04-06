# PhishGuard — VirusTotal Link Scanner

## What is this?

PhishGuard is a Chrome extension built as a **blue team portfolio project**. It scans every link on a web page by querying the VirusTotal API — a service that aggregates results from 70+ antivirus and URL-scanning engines — and visually flags any link that has been identified as malicious or suspicious. The goal is to demonstrate real-world threat detection techniques using freely available tools, and to show how security tooling can be embedded directly into the browser to assist analysts or everyday users in identifying phishing and malware URLs before clicking them.

IMPORTANT NOTE: The tool is VERY SLOW, it was made for use only on example.com or pages with very little links to check, at the time of creation, I could only use a free api.

---

## Project Structure

```
phishguard/
├── manifest.json   — Extension metadata: permissions, version, entry points (Manifest V3)
├── background.js   — Service worker: handles API calls to VirusTotal + rate limiting
├── content.js      — Injected into the active page; provides DOM access + injection guard
├── popup.html      — Extension popup UI: API key input, scan button, results display
├── popup.js        — Popup logic: saves API key, triggers scan, renders results
└── README.md       — This file (duh)
```

---

## How It Works (Architecture)

Here's the full data flow, step by step:

**1. User clicks "Scan" in the popup**
The popup UI (`popup.html` / `popup.js`) becomes active when you click the extension icon. Pressing "Scan" triggers the process.

**2. `popup.js` sends a message to `background.js`**
Chrome extensions use a message-passing system because each piece (popup, background, content) runs in an isolated context. `popup.js` calls `chrome.runtime.sendMessage({ action: 'startScan', tabId })` to hand off the work to the service worker.

**3. `background.js` injects `content.js` into the active tab**
The service worker uses `chrome.scripting.executeScript()` to inject `content.js` into the current page. This is required because the background script has no access to the page's DOM.

**4. `content.js` (via an inline function) scans all `<a>` tags and collects `href`s**
`background.js` runs a function inside the page that queries `document.querySelectorAll('a[href]')`, filters out non-HTTP links (like `mailto:`, `javascript:`, or `#anchor` links), and returns the list of real URLs.

**5. Each URL is base64url-encoded to generate the VT `url_id`**
VirusTotal's API identifies URLs by a unique ID that is the **base64url-encoded** version of the URL string (with no `=` padding). This encoding is necessary because URLs contain characters like `/`, `?`, and `=` that would break a URL path if used literally. Base64url is a variant of standard Base64 that replaces `+` with `-` and `/` with `_`, making it safe to embed in a URL.

**6. `background.js` calls `GET /v3/urls/{url_id}` with the `x-apikey` header**
For each URL, the extension calls the VirusTotal REST API. The API key is passed as a request header (never in the URL). A 15-second delay is added between requests to respect the free-tier rate limit of 4 requests per minute.

**7. The response's `last_analysis_stats` are read**
The API returns a JSON object. Inside `data.attributes.last_analysis_stats`, you'll find:
- **malicious** — engines that confirmed this URL delivers malware or is a phishing page
- **suspicious** — engines that think the URL *might* be dangerous but aren't certain
- **harmless** — engines that confirmed the URL is safe
- **undetected** — engines that scanned it but have no verdict

If `malicious > 0` OR `suspicious > 0`, the URL is flagged.

**8. `content.js` applies a red border + tooltip to flagged links on the page**
For every dangerous URL, `background.js` injects an inline function that finds all `<a>` tags pointing to that URL and adds a red CSS border and a `title` tooltip showing: `⚠ Malicious: X | Suspicious: Y engines flagged this URL`.

**9. `popup.js` displays the summary**
Once all URLs have been checked, `background.js` sends the results back to `popup.js`, which renders: total links scanned, number of threats found, and a detailed list of flagged URLs with their stats.

---

## Tech Concepts Used

### Chrome Manifest V3 and why it replaced V2
Manifest V3 is the current standard for Chrome extensions. It replaced V2 in 2023 because V2 allowed extensions to use persistent background pages and broad `webRequest` blocking APIs, which could be abused by malicious extensions or ad blockers to intercept and modify all browser traffic. V3 uses service workers (which terminate when idle) and a more restricted permissions model, making extensions safer and more transparent.

### Service Workers (`background.js`) and why extensions use them
A service worker is a background script that runs separately from any page — it has no DOM access and wakes up only when needed (to handle a message, for example), then goes back to sleep. Extensions use service workers to run logic that doesn't belong on any specific page, like making API calls or managing state. In Manifest V3, all background scripts must be service workers.

### `chrome.storage.local` and why it's safer than hardcoding API keys
`chrome.storage.local` stores data locally on your machine, scoped to the extension. Unlike hardcoding an API key directly in source code (which would be visible to anyone who inspects the extension files or sees the code on GitHub), `storage.local` keeps the key out of the codebase. This means the extension can be shared publicly without exposing anyone's credentials.

### base64url encoding and why VirusTotal uses it to identify URLs
Base64 is a way to represent arbitrary bytes as printable ASCII characters. VirusTotal uses base64url (a URL-safe variant) to convert a URL into a fixed-format identifier that can be safely placed inside another URL path without special characters causing parsing errors. The "url" variant swaps `+` → `-` and `/` → `_`, and removes `=` padding, because those characters have special meaning in URLs.

### Rate limiting and why APIs enforce it
A rate limit is a cap on how many requests you can make to an API in a given time window. APIs enforce them to prevent abuse, protect infrastructure costs, and ensure fair usage across all users. VirusTotal's free tier allows 4 requests per minute. PhishGuard enforces this by waiting 15 seconds between each API call, which keeps you safely under the limit even accounting for timing variations.

---

## Setup Guide

**Step 1: Get a free VirusTotal API key**
1. Go to [https://www.virustotal.com](https://www.virustotal.com)
2. Click **Sign up** (top right) and register with your email
3. After confirming your email, log in and go to your profile → **API Key**
4. Copy the key — it looks like a 64-character hex string


**Step 2: Get the extension files**
Clone or download this repository to a folder on your computer:
```bash
git clone https://github.com/villalbamitrovichivan-cybersec/phishguard.git
```
Or download and unzip it manually. 

**Step 3: Load the extension in Chrome**
1. Open Chrome and navigate to `chrome://extensions`
2. Enable **Developer Mode** (toggle in the top-right corner)
3. Click **Load unpacked**
4. Select the `phishguard/` folder



**Step 4: Enter your API key**
1. Click the PhishGuard icon in the Chrome toolbar
2. Paste your VirusTotal API key into the input field
3. Click **Save** — the key is stored locally and will persist

**Step 5: You're ready to scan.**

---

## Usage

1. Navigate to any web page you want to inspect (e.g., an email link preview, a forum post, a suspicious site)
2. Click the **PhishGuard** extension icon in your toolbar
3. Click **⟳ Scan Page Links**
4. Wait — the extension checks each unique URL with a 15-second delay between requests (free tier limit)
5. When the scan completes:
   - The **popup** shows a summary: how many links were scanned and how many were flagged
   - **Dangerous links** on the page are highlighted with a **red border** — hover over them to see the tooltip with malicious/suspicious counts
   - The browser **console** (`F12` → Console) logs each flagged URL with its full stats

   **IMPORTANT NOTE** Yet again I insist, it was made for a low-link page, I could do a more powerful one with a paid api.

---

## Limitations

- **Free tier rate limit**: VirusTotal's free API allows only 4 requests per minute. On pages with many links, the scan can take several minutes. A 15-second delay between requests is enforced automatically.
- **URLs not in VT database**: If VirusTotal has never seen a URL, the API returns a 404. PhishGuard shows "Not in VT database" in the tooltip — this doesn't mean the URL is safe, just that it hasn't been analyzed yet.
- **No new submissions**: This extension only checks existing VirusTotal reports. It does **not** submit new URLs for scanning. To submit a URL for analysis, visit [virustotal.com](https://www.virustotal.com) directly.
- **False positives/negatives**: VirusTotal aggregates many engines, but no threat detection system is perfect. A low malicious count doesn't guarantee safety; always use your own judgment.

---

## License

MIT — free to use, modify, and distribute.


---

## Author
Ivan — [villalbamitrovichivan-cybersec](https://github.com/villalbamitrovichivan-cybersec)