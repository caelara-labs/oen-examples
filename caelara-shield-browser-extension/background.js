/* Caelara Shield extension service worker. Powered by Caelara Labs.
 * One ON / OFF switch (popup). While ON:
 *   - every top-level navigation is screened before the page loads with the same URL rules as the Caelara Shield edge
 *     (lib/url.js); a lookalike, deceptive or known-threat address is replaced by the Shield notice page;
 *   - tracking identifiers are removed from links (static ruleset rules/trackers.json);
 *   - hidden text that tries to instruct a browsing agent is removed from pages (content.js);
 *   - domains on the published threat list of the verified rulepack are blocked (dynamic rules).
 * The toolbar icon is the browser light (syncBrowserLight): green while on, red with "!" after an interception, dimmed when
 * off. Safe browsing is silent. The "Screen with Caelara Shield" context menu stays.
 * Works in Chrome and Safari (Safari exposes the same API as browser.*). */
importScripts('engine.js', 'lib/meter.js', 'lib/vault.js', 'lib/url.js', 'lib/guard.js')
var api = globalThis.browser || globalThis.chrome
var MENU = 'caelara-screen-save'
var RULEPACK_URL = 'https://caelaralabs.com/shield/bundle.json'
var IOC_RULE_BASE = 1000

function get(keys) { return new Promise(function (res) { api.storage.local.get(keys, function (v) { res(v || {}) }) }) }
function set(obj) { return new Promise(function (res) { api.storage.local.set(obj, res) }) }
var now = function () { return (typeof performance !== 'undefined' ? performance.now() : Date.now()) }

// ---- switch state applied to the rulesets and the badge
async function applyState() {
  var s = await CaelaraGuard.readState()
  if (api.declarativeNetRequest) {
    await api.declarativeNetRequest.updateEnabledRulesets(s.on ? { enableRulesetIds: ['trackers'] } : { disableRulesetIds: ['trackers'] }).catch(function () {})
  }
  var st = await get(['intercepts'])
  await setBadge()
  return s
}
// ---- the browser light: the toolbar icon is the persistent status signal, on every tab and with the popup's SHIELD ACTIVE
// pill hidden. Armed: the Shield icon with a glowing emerald dot. Alert (an interception the popup has not shown yet, within
// the last hour): a red dot and "!". Off: the icon dimmed to slate, no dot, "off". Drawn with OffscreenCanvas; where that is
// missing (older Safari) the stock icon stays and only the badge and title change.
var LIGHT = { green: '#10B981', red: '#EF4444', ring: '#0B0F14', slate: '#5A6270' }
var ALERT_WINDOW_MS = 3600e3
var iconBitmap = null, docking = 0
async function baseIcon() {
  if (iconBitmap) return iconBitmap
  var blob = await (await fetch(api.runtime.getURL('icons/icon-128.png'))).blob()
  return (iconBitmap = await createImageBitmap(blob))
}
async function lightIcon(mode) {
  if (typeof OffscreenCanvas === 'undefined' || typeof createImageBitmap === 'undefined') return null
  var img = await baseIcon(), out = {}
  ;[16, 32].forEach(function (size) {
    var cv = new OffscreenCanvas(size, size), g = cv.getContext('2d')
    if (mode === 'off') { g.globalAlpha = 0.4; g.filter = 'grayscale(1)' }
    g.drawImage(img, 0, 0, size, size)
    g.globalAlpha = 1; g.filter = 'none'
    if (mode !== 'off') {
      var r = size * 0.21, cx = size - r - size / 32, cy = size - r - size / 32
      g.beginPath(); g.arc(cx, cy, r + size / 16, 0, Math.PI * 2); g.fillStyle = LIGHT.ring; g.fill()
      g.shadowColor = mode === 'alert' ? LIGHT.red : LIGHT.green; g.shadowBlur = size / 6
      g.beginPath(); g.arc(cx, cy, r, 0, Math.PI * 2); g.fillStyle = mode === 'alert' ? LIGHT.red : LIGHT.green; g.fill()
      g.shadowBlur = 0
      g.beginPath(); g.arc(cx, cy, r, 0, Math.PI * 2); g.lineWidth = Math.max(1, size / 32); g.strokeStyle = 'rgba(255,255,255,0.45)'; g.stroke()
    }
    out[size] = g.getImageData(0, 0, size, size)
  })
  return out
}
async function syncBrowserLight() {
  if (!api.action) return
  var s = await CaelaraGuard.readState()
  var st = await get(['lastIntercept', 'alertSeenAt'])
  var last = st.lastIntercept
  var mode = !s.on ? 'off' : last && last.at > (st.alertSeenAt || 0) && Date.now() - last.at < ALERT_WINDOW_MS ? 'alert' : 'armed'
  try { var data = await lightIcon(mode); if (data && api.action.setIcon) await api.action.setIcon({ imageData: data }) } catch (e) { /* the stock icon stays */ }
  if (api.action.setTitle) api.action.setTitle({ title: mode === 'off' ? 'Caelara Shield: Off' : mode === 'alert' ? 'Caelara Shield: Active (a risky page was stopped)' : 'Caelara Shield: Active (Working in browser)' })
  if (docking > Date.now() || !api.action.setBadgeText) return mode
  api.action.setBadgeText({ text: mode === 'off' ? 'off' : mode === 'alert' ? '!' : '' })
  api.action.setBadgeBackgroundColor({ color: mode === 'alert' ? LIGHT.red : mode === 'off' ? LIGHT.slate : LIGHT.green })
  return mode
}
// Kept for the existing callers: every status change repaints the browser light.
function setBadge() { return syncBrowserLight().catch(function () {}) }
// Hide in the popup: the pill docks into the toolbar. A 2-second "ON" confirms it, then the light alone stays.
function dock() {
  docking = Date.now() + 2000
  if (api.action && api.action.setBadgeText) { api.action.setBadgeText({ text: 'ON' }); api.action.setBadgeBackgroundColor({ color: LIGHT.green }) }
  setTimeout(function () { docking = 0; setBadge() }, 2000)
}

// ---- verified rulepack: published threat domains become block rules (only after the integrity check passes)
async function refreshRulepack() {
  try {
    var r = await fetch(RULEPACK_URL, { cache: 'no-cache' })
    var pack = await CaelaraGuard.verifyRulepack(await r.json())
    if (!pack) { await set({ rulepack: { ok: false, at: new Date().toISOString() } }); return }
    var domains = ((pack.iocs && pack.iocs.domains) || []).filter(function (d) { return /^[a-z0-9.-]{3,253}$/.test(d) }).slice(0, 20000)
    if (api.declarativeNetRequest) {
      var old = (await api.declarativeNetRequest.getDynamicRules()).map(function (x) { return x.id }).filter(function (id) { return id >= IOC_RULE_BASE })
      // One block rule per 1,000 domains (requestDomains also matches their subdomains).
      var add = []
      for (var i = 0; i < domains.length; i += 1000) add.push({ id: IOC_RULE_BASE + i / 1000, priority: 2, action: { type: 'redirect', redirect: { extensionPath: '/blocked.html#' + encodeURIComponent(JSON.stringify({ c: ['known_threat_domain'] })) } }, condition: { requestDomains: domains.slice(i, i + 1000), resourceTypes: ['main_frame'] } })
      await api.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old, addRules: add })
    }
    await set({ rulepack: { ok: true, version: pack.version, domains: domains.length, at: new Date().toISOString() } })
  } catch (e) { /* offline: the last verified pack stays in force */ }
}

async function intercept(tabId, url, codes, ms) {
  var st = await get(['intercepts'])
  var n = (st.intercepts || 0) + 1
  await set({ intercepts: n, lastIntercept: { url: url, codes: codes, ms: ms, at: Date.now() } })
  await setBadge()
  api.tabs.update(tabId, { url: api.runtime.getURL('blocked.html') + '#' + encodeURIComponent(JSON.stringify({ u: url, c: codes, ms: ms })) })
}

if (api.webNavigation) {
  api.webNavigation.onBeforeNavigate.addListener(function (d) {
    if (d.frameId !== 0 || !/^https?:/i.test(d.url)) return
    CaelaraGuard.readState().then(function (s) {
      if (!s.on) return
      var t0 = now()
      var reasons = CaelaraUrl.urlReasons(d.url)
      var v = CaelaraUrl.verdictOf(reasons).verdict
      if (v === 'block') intercept(d.tabId, d.url, reasons.map(function (r) { return r.code }), Math.round(now() - t0))
    })
  })
}

api.runtime.onInstalled.addListener(function () {
  api.contextMenus.create({ id: MENU, title: 'Screen with Caelara Shield', contexts: ['selection', 'link'] })
  applyState(); refreshRulepack()
  if (api.alarms) api.alarms.create('rulepack', { periodInMinutes: 24 * 60 })
})
if (api.runtime.onStartup) api.runtime.onStartup.addListener(function () { applyState(); refreshRulepack() })
if (api.tabs && api.tabs.onActivated) api.tabs.onActivated.addListener(function () { setBadge() })
if (api.tabs && api.tabs.onRemoved) api.tabs.onRemoved.addListener(function () { setBadge() })
if (api.storage && api.storage.onChanged) api.storage.onChanged.addListener(function (changes, area) {
  if (area === 'local' && (changes.shieldState || changes.lastIntercept || changes.alertSeenAt || changes.indicatorHidden)) setBadge()
})
if (api.alarms) api.alarms.onAlarm.addListener(function (a) { if (a.name === 'rulepack') refreshRulepack() })
// The Shield notice page (blocked.html) may only pause Shield: an OFF request from this extension's own page, loaded as the
// top frame of a tab. Web pages cannot message the extension, and content scripts report the web page's URL, so both are refused.
function pauseFromNotice(msg, sender) {
  var base = api.runtime.getURL('blocked.html'), u = sender && sender.url
  return msg.on === false && !!u && (u === base || u.indexOf(base + '#') === 0) && sender.id === api.runtime.id && !!sender.tab && sender.frameId === 0
}
if (api.runtime.onMessage) api.runtime.onMessage.addListener(function (msg, sender, reply) {
  if (msg && msg.type === 'shield:set' && ((sender.url && sender.url.indexOf(api.runtime.getURL('popup.html')) === 0) || pauseFromNotice(msg, sender))) {
    // Turning Shield off clears a hidden indicator, so the next ON shows the SHIELD ACTIVE chip again.
    if (!msg.on) set({ indicatorHidden: false })
    CaelaraGuard.writeState(!!msg.on).then(applyState).then(function (s) { reply({ ok: true, on: s.on }) })
    return true
  }
  if (msg && msg.type === 'shield:neutralized' && sender.tab) {
    get(['intercepts']).then(function (st) { var n = (st.intercepts || 0) + 1; set({ intercepts: n, lastIntercept: { url: sender.tab.url, codes: ['hidden_agent_injection'], ms: msg.ms, at: Date.now() } }).then(setBadge) })
  }
  // Hide from the popup only: Shield stays on (no state change), the toolbar light confirms it.
  if (msg && msg.type === 'shield:docked' && sender.url && sender.url.indexOf(api.runtime.getURL('popup.html')) === 0) { dock(); reply({ ok: true }); return true }
  if (msg && msg.type === 'shield:state') { CaelaraGuard.readState().then(function (s) { reply(s) }); return true }
})

async function screenAndSave(text, source, url, title) {
  var st = await get(['meter', 'vault', 'caelaraKey'])
  var t = Date.now()
  var used = CaelaraMeter.consume(st.meter, t, !!st.caelaraKey)
  if (!used.ok) { await set({ meter: used.state, lastResult: { blocked: 'limit', at: t } }); return { limit: true } }
  var result = CaelaraEngine.screenLocal(text)
  var added = CaelaraVault.add(st.vault || [], { result: result, source: source, url: url, title: title })
  var item = await CaelaraVault.seal(added.item)
  added.items[0] = item
  await set({ meter: used.state, vault: added.items, lastResult: { verdict: result.verdict, id: item.id, at: t } })
  return { verdict: result.verdict, item: item }
}

api.contextMenus.onClicked.addListener(function (info, tab) {
  if (info.menuItemId !== MENU) return
  var text = info.selectionText || info.linkUrl || ''
  if (!text) return
  screenAndSave(text, info.linkUrl && !info.selectionText ? 'link' : 'selection', (tab && tab.url) || '', (tab && tab.title) || '')
})

if (typeof module !== 'undefined' && module.exports) module.exports = { screenAndSave: screenAndSave, MENU: MENU }
