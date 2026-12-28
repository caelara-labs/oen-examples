[![Powered by Caelara Labs](https://benchmarks.caelaralabs.com/verify/powered-by.svg)](https://caelaralabs.com)

# Caelara Shield (browser extension)

A zero-dependency Manifest V3 extension for Chrome and Safari from **Caelara Shield by Caelara Labs**.

- **One switch, then out of the way:** the popup uses the obsidian brushed-metal 1-Tap design shared with the web app and the Telegram Mini App. When Shield is turned on, the power switch folds away and only a compact `SHIELD ACTIVE` chip shows, with a thin sage line along the top edge; nothing covers the popup. Click the chip for a small popover with Turn Shield off, Hide and Manage or remove extension (Escape or a click outside closes it). Hide keeps Shield on, docks the pill into the browser toolbar (a 2-second `ON` badge) and shows "Shield is on · browser bar only" with Show pill. The toolbar icon is the browser light on every tab, even after the page is closed: a glowing green dot while Shield is on, a red dot and `!` after a risky page is stopped (until you open the popup), and a dimmed icon with `off` while Shield is off. Keyboard accessible, and it does not animate under reduced motion.
- **Toolbar popup and `Alt+Shift+S`:** one tap on the Shield control reads the active tab's title and URL and any selected text, screens it for prompt-injection and phishing-style patterns, redacts personal data and secrets, and saves the clean note to your **Screened Thought Vault**.
- **Right-click menu:** select text or a link on any page, email or chat, then choose **Screen with Caelara Shield**.
- **Saved Notes:** search, copy the clean text, and export to Markdown or JSON. Only the redacted text is stored, in this browser (`storage.local`). Each note carries a SHA-256 fingerprint computed on the device and re-checked whenever the list is shown, so a note changed outside the extension is flagged (tamper-evident, not tamper-proof).
- **Live check (optional):** with a Caelara key, the popup also calls `POST /v1/shield/prompt` (with `redact`) and `POST /v1/shield/output` on `shield.caelaralabs.com` and shows the audit receipt.
- **Free use:** 3 free live calls to test — after 3 free calls, pay as you go from $1 (no subscription). Get a free trial key (3 live calls, no card) or a one-time prepaid EGU pack at https://caelaralabs.com/pass/?src=shield, copy the key, then open the popup, turn on **Live check**, paste the key and press **Save key**.

- **Also on your other devices:** the 1-Tap web app (https://app.caelaralabs.com), Telegram (@CaelaraLabsBot), iPhone and iPad (the web app on the Home Screen plus its encrypted DNS profile), Android (the web app installed from Chrome) and IDE and agent tools (`npx -y @caelaralabs/shield-mcp init`).

Local checks run on your device with the same rules as the hosted Shield engine's local layer; the text is not sent anywhere unless you turn on Live check. Every check is a heuristic: a clean result is not proof that something is safe.

## Install

**Chrome (and Chromium browsers)**

1. Open the Chrome Web Store listing: https://chromewebstore.google.com/detail/caelara-shield/lbncfcmfbjmncljhilgghbngcbpgbdha
2. Click **Add to Chrome**, then pin Caelara Shield from the puzzle-piece menu.

**Safari (macOS, Xcode required)**

1. Unzip the download.
2. Run `xcrun safari-web-extension-converter ./caelara-shield-extension --app-name "Caelara Shield"` and open the generated Xcode project.
3. Build and run, then enable the extension in Safari > Settings > Extensions (allow unsigned extensions in the Develop menu while testing).

## Develop

```bash
npm test                 # unit tests
node package.mjs         # build dist/caelara-shield-extension.zip
```

`engine.js` and `lib/url.js` are built, minified files: the on-device screening rules the extension ships.

## License

MIT. See `LICENSE`.

Powered by Caelara Labs · https://caelaralabs.com · ops@caelaralabs.com
