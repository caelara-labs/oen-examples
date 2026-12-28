// The ways out of Caelara Shield: Turn Shield off (popup), Pause Shield (notice page), Manage and Remove extension.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'
import { FILES } from '../package.mjs'

const here = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (f) => readFileSync(join(here, f), 'utf8')
const ID = 'abcdefghijklmnopabcdefghijklmnop', BASE = 'chrome-extension://' + ID + '/'

const plain = (o) => JSON.parse(JSON.stringify(o)) // objects made inside the vm realm
function fakeChrome(calls) {
  return {
    runtime: { id: ID, getURL: (p) => BASE + p, sendMessage: (m, cb) => { calls.push(['send', plain(m)]); if (cb) cb({ ok: true, on: m.on !== false }) } },
    tabs: { create: (o) => calls.push(['tab', plain(o)]) },
    management: { uninstallSelf: (o) => { calls.push(['uninstall', plain(o)]); return Promise.reject(new Error('cancelled')) } },
  }
}
function fakeDom() {
  const els = {}
  const el = (id) => (els[id] ||= { id, hidden: false, disabled: false, textContent: '', on: {}, addEventListener(t, fn) { this.on[t] = fn }, focus() {} })
  return { els, document: { getElementById: el } }
}
function runNotice(extra = {}) {
  const calls = [], dom = fakeDom()
  const ctx = { chrome: fakeChrome(calls), document: dom.document, history: { length: 3, go() {} },
    location: { hash: '#' + encodeURIComponent(JSON.stringify({ u: 'http://paypa1-login.example.com/', c: ['lookalike_paypal'], ms: 2 })), href: '' } }
  ctx.globalThis = ctx; ctx.window = ctx; ctx.top = 'top' in extra ? extra.top : ctx
  vm.createContext(ctx)
  for (const f of ['lib/manage.js', 'blocked.js']) vm.runInContext(read(f), ctx)
  return { calls, els: dom.els }
}

test('notice page: Pause Shield sends the OFF request only on a trusted click, and says what off means', () => {
  const { calls, els } = runNotice()
  els.pause.on.click({ isTrusted: false })
  assert.deepEqual(calls, [], 'a scripted click sends nothing')
  els.pause.on.click({ isTrusted: true })
  assert.deepEqual(calls, [['send', { type: 'shield:set', on: false }]])
  assert.match(els['pause-msg'].textContent, /not screened/); assert.equal(els.pause.disabled, true)
  const html = read('blocked.html')
  for (const t of ['Pause Shield', 'Manage or remove extension', 'Manage extension', 'Remove extension', 'Links and pages are not screened while Shield is off']) assert.ok(html.includes(t), t)
  for (const id of ['pause', 'manage', 'remove']) assert.match(html, new RegExp('<button id="' + id + '" class="chip[^"]*" type="button">'), id + ' is a button')
  assert.ok(html.indexOf('lib/manage.js') < html.indexOf('blocked.js"'))
  assert.match(read('blocked.css'), /\.blocked \.chip\{min-height:44px/, '44 px targets')
  assert.doesNotMatch(html, /Web Store/i)
})

test('notice page shown inside a frame cannot pause Shield', () => {
  const { calls, els } = runNotice({ top: {} })
  assert.equal(els.pause.disabled, true)
  els.pause.on.click({ isTrusted: true })
  assert.deepEqual(calls, [])
})

test("Manage opens this extension's details page; Remove asks the browser with its own confirm dialog; both need a real click", async () => {
  const { calls, els } = runNotice()
  els.manage.on.click({ isTrusted: false }); els.remove.on.click({ isTrusted: false })
  assert.deepEqual(calls, [])
  els.manage.on.click({ isTrusted: true }); els.remove.on.click({ isTrusted: true })
  assert.deepEqual(calls, [['tab', { url: 'chrome://extensions/?id=' + ID }], ['uninstall', { showConfirmDialog: true }]])
  await new Promise((r) => setTimeout(r, 0)) // a cancelled dialog is swallowed, not an unhandled rejection
  const m = JSON.parse(read('manifest.json'))
  assert.ok(!m.permissions.includes('management') && !m.permissions.includes('tabs'), 'no extra permission')
  assert.equal(m.version, '1.3.8')
  assert.ok(FILES.includes('lib/manage.js'), 'lib/manage.js is packaged')
})

test('background accepts the OFF request from the notice page and still refuses web pages and content scripts', async () => {
  const listeners = {}, writes = []
  const chrome = {
    storage: { local: { get: (k, cb) => cb({}), set: (o, cb) => cb && cb() } },
    runtime: { id: ID, getURL: (p) => BASE + p, onInstalled: { addListener() {} }, onMessage: { addListener: (fn) => (listeners.msg = fn) } },
    contextMenus: { create() {}, onClicked: { addListener() {} } },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
  }
  const ctx = { chrome, TextDecoder, TextEncoder, crypto: globalThis.crypto, atob, Date, Promise, module: { exports: {} } }
  ctx.importScripts = (...files) => { for (const f of files) if (f !== 'lib/guard.js') vm.runInContext(read(f), ctx) }
  ctx.globalThis = ctx
  vm.createContext(ctx)
  ctx.CaelaraGuard = { readState: async () => ({ on: writes.length ? writes[writes.length - 1] : true }), writeState: async (on) => { writes.push(on) } }
  vm.runInContext(read('background.js'), ctx)
  const send = (msg, sender) => new Promise((res) => { if (listeners.msg(msg, sender, (r) => res(JSON.parse(JSON.stringify(r)))) !== true) res('refused') })
  const notice = { id: ID, url: BASE + 'blocked.html#%7B%7D', tab: { id: 4 }, frameId: 0 }
  const off = { type: 'shield:set', on: false }
  assert.equal(await send(off, { id: ID, url: 'https://evil.example/', tab: { id: 4 }, frameId: 0 }), 'refused', 'a content script on a web page')
  assert.equal(await send(off, { id: ID, url: 'https://evil.example/?' + BASE + 'blocked.html', tab: { id: 4 }, frameId: 0 }), 'refused', 'a web page naming the notice URL')
  assert.equal(await send(off, { ...notice, id: 'another-extension' }), 'refused', 'another extension')
  assert.equal(await send(off, { ...notice, frameId: 1 }), 'refused', 'a framed copy')
  assert.equal(await send(off, { ...notice, tab: undefined }), 'refused', 'not in a tab')
  assert.equal(await send(off, { ...notice, url: BASE + 'blocked.html.evil' }), 'refused', 'only the exact page')
  assert.equal(await send({ type: 'shield:set', on: true }, notice), 'refused', 'the notice page can only pause')
  assert.deepEqual(writes, [])
  assert.deepEqual(await send(off, notice), { ok: true, on: false })
  assert.deepEqual(writes, [false])
  assert.deepEqual(await send({ type: 'shield:set', on: true }, { id: ID, url: BASE + 'popup.html' }), { ok: true, on: true }, 'the popup keeps both directions')
})

// A popup with the real popup-switch.js and lib/manage.js run against a small fake DOM and chrome.storage.
function runPopup({ on = true, stored = {} } = {}) {
  const calls = [], store = { ...stored }, dom = fakeDom(), api = fakeChrome(calls)
  let state = on
  api.storage = { local: { get: (k, cb) => cb(Object.fromEntries([].concat(k).filter((x) => x in store).map((x) => [x, store[x]]))), set: (o) => Object.assign(store, plain(o)) } }
  api.runtime.sendMessage = (m, cb) => {
    if (m.type === 'shield:state') return cb({ on: state })
    calls.push(['send', plain(m)]); state = m.on !== false; if (cb) cb({ ok: true, on: state })
  }
  const focus = { id: null }
  const node = (id) => ({ id, attrs: {}, cls: {}, hidden: false, on: {}, textContent: '', classList: { toggle(c, v) { this.o.cls[c] = v } }, setAttribute(k, v) { this.attrs[k] = v }, getAttribute(k) { return this.attrs[k] }, addEventListener(t, fn) { this.on[t] = fn }, focus() { focus.id = id }, contains(t) { return t === this } })
  const ids = ['stage', 'ck-chip', 'ck-standby', 'ck-switch', 'ck-pop', 'ck-off', 'ck-hide', 'ck-manage', 'ck-hidden', 'ck-show', 'ck-live', 'ck-label', 'ck-readout', 'ck-status', 'ck-word', 'ck-protect']
  const els = Object.fromEntries(ids.map((id) => { const n = node(id); n.classList.o = n; return [id, n] }))
  els['ck-chip'].hidden = true; els['ck-pop'].hidden = true; els['ck-hidden'].hidden = true
  const docOn = {}
  const doc = { body: { classList: { toggle() {} } }, getElementById: (id) => els[id] || dom.document.getElementById(id), addEventListener: (t, fn) => { docOn[t] = fn } }
  const ctx = { chrome: api, document: doc, setTimeout: (fn) => fn() }
  ctx.globalThis = ctx; vm.createContext(ctx)
  vm.runInContext(read('lib/manage.js'), ctx); vm.runInContext(read('popup-switch.js'), ctx)
  return { calls, store, els, docOn, focus }
}

test('popup: the SHIELD ACTIVE chip opens a small popover with Turn Shield off, Hide and Manage or remove extension', () => {
  const html = read('popup.html'), kit = read('shield-kit.css')
  assert.match(html, /<div class="ck-pop" id="ck-pop" role="dialog" aria-label="Shield controls" hidden>\s*<div class="ck-exit" id="ck-exit">\s*<button type="button" class="ck-off" id="ck-off">Turn Shield off<\/button>\s*<p class="ck-off-note" id="ck-off-note">Links and pages are not screened while Shield is off\.<\/p>\s*<button type="button" class="ck-hide" id="ck-hide">Hide<\/button>[\s\S]*?<button type="button" class="ck-manage" id="ck-manage">Manage or remove extension<\/button>/, 'inside the popover')
  assert.match(html, /<div class="ck-hidden" id="ck-hidden" hidden><span>Shield is on · browser bar only<\/span><button type="button" class="ck-show" id="ck-show">Show pill<\/button><\/div>/)
  assert.match(html, /<p class="sr" id="ck-live" aria-live="polite"><\/p>/)
  assert.ok(html.indexOf('lib/manage.js') < html.indexOf('popup-switch.js'))
  assert.match(kit, /\.ck-off\{min-height:44px/); assert.match(kit, /\.ck-manage\{min-height:44px/); assert.match(kit, /\.ck-hide\{min-height:44px/); assert.match(kit, /\.ck-show\{min-height:44px/)
  assert.match(kit, /\.ck-off:focus-visible,\.ck-manage:focus-visible\{outline/); assert.match(kit, /\.ck-hide:focus-visible,\.ck-show:focus-visible\{outline/)

  const { calls, els, docOn, focus } = runPopup()
  const chip = els['ck-chip'], dial = els['ck-switch'], pop = els['ck-pop']
  assert.equal(chip.hidden, false); assert.equal(els['ck-standby'].hidden, true, 'ON: the top bar shows SHIELD ACTIVE, not STANDBY')
  assert.equal(dial.attrs['aria-checked'], 'true'); assert.equal(els['ck-label'].textContent, 'ON', 'the dial stays in view and reads ON')
  assert.equal(els['ck-status'].textContent, 'SHIELD ACTIVE'); assert.equal(els['ck-word'].textContent, 'Protected')
  assert.equal(pop.hidden, true, 'the popover opens only on a click')
  chip.on.click(); assert.equal(pop.hidden, false); assert.equal(chip.attrs['aria-expanded'], 'true'); assert.equal(focus.id, 'ck-off')
  docOn.keydown({ key: 'Escape', preventDefault() {} }); assert.equal(pop.hidden, true, 'Escape closes it'); assert.equal(focus.id, 'ck-chip')
  chip.on.click(); docOn.pointerdown({ target: {} }); assert.equal(pop.hidden, true, 'a click outside closes it')
  chip.on.click()
  const off = els['ck-off']
  off.on.click({ isTrusted: false }); assert.deepEqual(calls, [], 'a scripted click sends nothing')
  off.on.click({ isTrusted: true })
  assert.deepEqual(calls, [['send', { type: 'shield:set', on: false }]])
  assert.equal(chip.hidden, true); assert.equal(pop.hidden, true)
  assert.equal(els['ck-standby'].hidden, false); assert.equal(els['ck-label'].textContent, 'OFF'); assert.equal(els['ck-status'].textContent, 'STANDBY'); assert.equal(els['ck-word'].textContent, 'Paused')
  assert.equal(els['ck-protect'].textContent, 'Protect This Device')
  assert.equal(els['ck-live'].textContent, 'Shield is off.')
  els['ck-manage'].on.click({ isTrusted: true })
  assert.deepEqual(calls[1], ['tab', { url: 'chrome://extensions/?id=' + ID }])
})

test('popup: Hide keeps Shield on, stores indicatorHidden, docks into the toolbar light, and Show pill brings the chip back; OFF clears the flag', () => {
  const p = runPopup()
  p.els['ck-chip'].on.click(); p.els['ck-hide'].on.click()
  assert.deepEqual(p.calls, [['send', { type: 'shield:docked' }]], 'Hide sends no state change, only the dock signal: Shield stays on')
  assert.equal(typeof p.store.alertSeenAt, 'number', 'opening the popup marks the last alert as seen')
  assert.equal(p.store.indicatorHidden, true)
  assert.equal(p.els['ck-chip'].hidden, true); assert.equal(p.els['ck-pop'].hidden, true); assert.equal(p.els['ck-hidden'].hidden, false)
  assert.equal(p.focus.id, 'ck-show'); assert.equal(p.els['ck-live'].textContent, 'Pill hidden. Shield stays on in the browser bar.')
  // Reopening the popup: still hidden, still on.
  const q = runPopup({ stored: { indicatorHidden: true } })
  assert.equal(q.els['ck-chip'].hidden, true); assert.equal(q.els['ck-hidden'].hidden, false); assert.equal(q.els['ck-label'].textContent, 'ON', 'hidden pill, dial still ON')
  q.els['ck-show'].on.click()
  assert.equal(q.store.indicatorHidden, false); assert.equal(q.els['ck-chip'].hidden, false); assert.equal(q.els['ck-hidden'].hidden, true); assert.equal(q.focus.id, 'ck-chip')
  // OFF clears a hidden flag; the next ON shows the chip again.
  const s = runPopup({ on: false, stored: { indicatorHidden: true } })
  assert.equal(s.store.indicatorHidden, false, 'an OFF popup clears a stale hidden flag')
  assert.equal(s.els['ck-chip'].hidden, true); assert.equal(s.els['ck-hidden'].hidden, true)
  s.els['ck-switch'].on.click({ isTrusted: true })
  assert.deepEqual(s.calls, [['send', { type: 'shield:set', on: true }]])
  assert.equal(s.els['ck-chip'].hidden, false, 'ON again: the chip shows'); assert.equal(s.els['ck-label'].textContent, 'ON')
})

test('popup: Protect This Device turns Shield on from a real click; once on it opens the setup for other devices', () => {
  const p = runPopup({ on: false })
  assert.equal(p.els['ck-protect'].textContent, 'Protect This Device')
  p.els['ck-protect'].on.click({ isTrusted: false }); assert.deepEqual(p.calls, [], 'a scripted click sends nothing')
  p.els['ck-protect'].on.click({ isTrusted: true })
  assert.deepEqual(p.calls, [['send', { type: 'shield:set', on: true }]])
  assert.equal(p.els['ck-label'].textContent, 'ON'); assert.equal(p.els['ck-protect'].textContent, 'Protect Another Device')
  p.els['ck-protect'].on.click({ isTrusted: true })
  assert.deepEqual(p.calls[1], ['tab', { url: 'https://app.caelaralabs.com/#ck-devices' }])
  // the dial itself toggles both ways, only from a real click
  p.els['ck-switch'].on.click({ isTrusted: false }); assert.equal(p.calls.length, 2)
  p.els['ck-switch'].on.click({ isTrusted: true }); assert.deepEqual(p.calls[2], ['send', { type: 'shield:set', on: false }]); assert.equal(p.els['ck-label'].textContent, 'OFF')
})

test('background: OFF clears the hidden indicator; the browser light is armed while Shield is on, with or without the pill', async () => {
  const listeners = {}, badge = [], stored = { indicatorHidden: true }
  const chrome = {
    storage: { local: { get: (k, cb) => cb({}), set: (o, cb) => { Object.assign(stored, JSON.parse(JSON.stringify(o))); if (cb) cb() } } },
    runtime: { id: ID, getURL: (p) => BASE + p, onInstalled: { addListener() {} }, onMessage: { addListener: (fn) => (listeners.msg = fn) } },
    contextMenus: { create() {}, onClicked: { addListener() {} } },
    action: { setBadgeText: (o) => badge.push(o.text), setBadgeBackgroundColor() {} },
  }
  let on = true
  const ctx = { chrome, TextDecoder, TextEncoder, crypto: globalThis.crypto, atob, Date, Promise, module: { exports: {} } }
  ctx.importScripts = (...files) => { for (const f of files) if (f !== 'lib/guard.js') vm.runInContext(read(f), ctx) }
  ctx.globalThis = ctx
  vm.createContext(ctx)
  ctx.CaelaraGuard = { readState: async () => ({ on }), writeState: async (v) => { on = v } }
  vm.runInContext(read('background.js'), ctx)
  const send = (msg) => new Promise((res) => listeners.msg(msg, { id: ID, url: BASE + 'popup.html' }, res))
  await send({ type: 'shield:set', on: true })
  assert.equal(stored.indicatorHidden, true, 'ON leaves the choice alone'); assert.equal(badge.at(-1), '', 'armed: the green light, no text badge')
  await send({ type: 'shield:set', on: false })
  assert.equal(stored.indicatorHidden, false); assert.equal(badge.at(-1), 'off')
})

// The service worker with a fake chrome.action, storage and OffscreenCanvas that records what is drawn.
function runWorker({ on = true, stored = {}, canvas = true } = {}) {
  const listeners = {}, badge = [], colors = [], titles = [], icons = [], store = { ...stored }, timers = []
  const chrome = {
    storage: { local: { get: (k, cb) => cb(Object.fromEntries([].concat(k).filter((x) => x in store).map((x) => [x, store[x]]))), set: (o, cb) => { Object.assign(store, JSON.parse(JSON.stringify(o))); if (cb) cb() } }, onChanged: { addListener: (fn) => (listeners.changed = fn) } },
    runtime: { id: ID, getURL: (p) => BASE + p, onInstalled: { addListener: (fn) => (listeners.installed = fn) }, onStartup: { addListener: (fn) => (listeners.startup = fn) }, onMessage: { addListener: (fn) => (listeners.msg = fn) } },
    tabs: { onActivated: { addListener: (fn) => (listeners.activated = fn) }, onRemoved: { addListener: (fn) => (listeners.removed = fn) }, update() {} },
    contextMenus: { create() {}, onClicked: { addListener() {} } },
    action: { setBadgeText: (o) => badge.push(o.text), setBadgeBackgroundColor: (o) => colors.push(o.color), setTitle: (o) => titles.push(o.title), setIcon: async (o) => icons.push(o.imageData) },
  }
  const fills = []
  class FakeCanvas { constructor(w, h) { this.w = w; this.h = h } getContext() { const g = { globalAlpha: 1, filter: 'none', beginPath() {}, arc() {}, stroke() {}, drawImage() {}, fill() { fills.push(g.fillStyle) }, getImageData: (x, y, w, h) => ({ width: w, height: h }) }; return g } }
  const ctx = { chrome, TextDecoder, TextEncoder, crypto: globalThis.crypto, atob, Date, Promise, Math, module: { exports: {} }, setTimeout: (fn, ms) => timers.push({ fn, ms }) }
  if (canvas) Object.assign(ctx, { OffscreenCanvas: FakeCanvas, createImageBitmap: async () => ({}), fetch: async () => ({ blob: async () => ({}) }) })
  ctx.importScripts = (...files) => { for (const f of files) if (f !== 'lib/guard.js') vm.runInContext(read(f), ctx) }
  ctx.globalThis = ctx
  vm.createContext(ctx)
  ctx.CaelaraGuard = { readState: async () => ({ on }), writeState: async (v) => { on = v } }
  vm.runInContext(read('background.js'), ctx)
  const settle = () => new Promise((r) => setTimeout(r, 5))
  return { listeners, badge, colors, titles, icons, store, timers, fills, settle, send: (msg, url = BASE + 'popup.html') => new Promise((res) => { if (listeners.msg(msg, { id: ID, url }, res) !== true) res('refused') }) }
}

test('browser light: armed draws the emerald dot at 16 and 32 px, clears the badge and names it Active', async () => {
  const w = runWorker()
  w.listeners.startup(); await w.settle()
  assert.deepEqual(Object.keys(w.icons.at(-1)).sort(), ['16', '32'])
  assert.ok(w.fills.includes('#10B981') && !w.fills.includes('#EF4444'))
  assert.equal(w.badge.at(-1), ''); assert.equal(w.titles.at(-1), 'Caelara Shield: Active (Working in browser)')
})

test('browser light: an unseen interception turns it red with "!"; opening the popup (alertSeenAt) returns it to green', async () => {
  const at = Date.now() - 1000
  const w = runWorker({ stored: { lastIntercept: { at, codes: ['lookalike_domain'] } } })
  w.listeners.activated({ tabId: 1 }); await w.settle()
  assert.ok(w.fills.includes('#EF4444')); assert.equal(w.badge.at(-1), '!'); assert.equal(w.colors.at(-1), '#EF4444')
  w.store.alertSeenAt = Date.now(); w.listeners.changed({ alertSeenAt: {} }, 'local'); await w.settle()
  assert.equal(w.badge.at(-1), ''); assert.equal(w.titles.at(-1), 'Caelara Shield: Active (Working in browser)')
  const old = runWorker({ stored: { lastIntercept: { at: Date.now() - 2 * 3600e3 } } })
  old.listeners.removed(1); await old.settle()
  assert.equal(old.badge.at(-1), '', 'an alert older than an hour has faded')
})

test('browser light: off is the dimmed slate icon with no dot and the title Caelara Shield: Off', async () => {
  const w = runWorker({ on: false })
  w.listeners.installed(); await w.settle()
  assert.ok(!w.fills.includes('#10B981') && !w.fills.includes('#EF4444'), 'no light')
  assert.equal(w.badge.at(-1), 'off'); assert.equal(w.titles.at(-1), 'Caelara Shield: Off')
})

test('browser light: Hide from the popup docks with a 2-second ON badge and never changes the Shield state; web pages cannot dock', async () => {
  const w = runWorker()
  assert.equal(await w.send({ type: 'shield:docked' }, 'https://evil.example/'), 'refused')
  assert.deepEqual(JSON.parse(JSON.stringify(await w.send({ type: 'shield:docked' }))), { ok: true })
  assert.equal(w.badge.at(-1), 'ON'); assert.equal(w.colors.at(-1), '#10B981')
  assert.equal(w.timers.at(-1).ms, 2000)
  w.listeners.changed({ indicatorHidden: {} }, 'local'); await w.settle()
  assert.equal(w.badge.at(-1), 'ON', 'the confirmation is not cut short by a repaint')
  w.timers.at(-1).fn(); await w.settle()
  assert.equal(w.badge.at(-1), ''); assert.equal(w.titles.at(-1), 'Caelara Shield: Active (Working in browser)')
  assert.equal(w.store.shieldState, undefined, 'no state write: Shield stays on')
})

test('browser light: without OffscreenCanvas the stock icon stays and the badge and title still change', async () => {
  const w = runWorker({ canvas: false })
  w.listeners.startup(); await w.settle()
  assert.equal(w.icons.length, 0); assert.equal(w.badge.at(-1), ''); assert.equal(w.titles.at(-1), 'Caelara Shield: Active (Working in browser)')
  const m = JSON.parse(read('manifest.json'))
  assert.ok(!m.permissions.includes('tabs'), 'tab events need no extra permission')
})


test('version 1.3.8', () => {
  assert.equal(JSON.parse(read('manifest.json')).version, '1.3.8')
})
