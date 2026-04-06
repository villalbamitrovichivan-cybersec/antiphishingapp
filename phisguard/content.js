// content.js — Content Script
// This file is injected INTO the active web page by background.js.
// It has direct access to the page's DOM.
//
// Most of the heavy lifting (API calls, flagging) is done in background.js.
// content.js mainly acts as a "bridge" to the DOM when needed.
//
// Note: The actual DOM manipulation for flagging links is done via
// chrome.scripting.executeScript() in background.js using inline functions,
// so this file's presence is mainly required for the initial injection step.
// You can add additional DOM utilities here if the project grows.

// Guard: prevent this script from running twice if injected multiple times
if (!window.__phishguardInjected) {
  window.__phishguardInjected = true;
  console.log('[PhishGuard] Content script loaded and ready.');
}
