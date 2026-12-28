/* Popup for Caelara Shield (pre-execution security by Caelara Labs). One tap screens the selected text on this device (and live with a
 * saved key), saves only the redacted copy to Saved Notes with a SHA-256 integrity seal, and offers the clean text to
 * copy. Powered by Caelara Labs. */
var api = globalThis.browser || globalThis.chrome
var $ = function (id) { return document.getElementById(id) }
var state = { meter: null, vault: [], key: '', tab: null, last: null, busy: false }
var LABEL = { allow: ['Protected', 'Saved Clean'], review: ['Caution', 'Review Suggested'], block: ['Blocked', 'Threat & Data Stripped'] }
var MIN_SCREEN_MS = 650 // long enough to read as deliberate, short enough to feel instant
function get(keys) { return new Promise(function (res) { api.storage.local.get(keys, function (v) { res(v || {}) }) }) }
function set(obj) { return new Promise(function (res) { api.storage.local.set(obj, res) }) }
function wait(ms) { return new Promise(function (r) { setTimeout(r, ms) }) }

function renderPill() {
  var s = CaelaraMeter.status(state.meter, Date.now(), !!state.key)
  var p = $('pill')
  p.className = 'pill' + (s.mode === 'free' ? (s.checksLeft ? ' low' : ' out') : '')
  p.textContent = s.mode === 'key' ? 'Key active' : s.checksLeft + ' free checks left · Refuel'
}
function setStatus(verdict, text) {
  var el = $('status'); el.textContent = ''
  if (!verdict) { el.textContent = text; return }
  var b = document.createElement('b'); b.className = 's-' + verdict; b.textContent = LABEL[verdict][0]
  el.append(b, document.createTextNode(' · ' + LABEL[verdict][1]))
}
function renderVault() {
  var items = CaelaraVault.search(state.vault, $('q').value)
  $('count').textContent = state.vault.length ? String(state.vault.length) : ''
  var ul = $('vault'); ul.textContent = ''
  if (!items.length) { var e = document.createElement('li'); e.className = 'note'; e.textContent = state.vault.length ? 'No saved note matches.' : 'Nothing saved yet.'; ul.append(e); return }
  items.slice(0, 50).forEach(function (x) {
    var li = document.createElement('li')
    var top = document.createElement('div'); top.className = 'top'
    var dot = document.createElement('span'); dot.className = 'dot ' + x.verdict
    var when = document.createElement('span'); when.textContent = (x.title || x.source) + ' · ' + x.at.slice(0, 16).replace('T', ' ')
    var del = document.createElement('button'); del.className = 'del'; del.type = 'button'; del.textContent = 'Remove'
    del.addEventListener('click', async function () { state.vault = CaelaraVault.remove(state.vault, x.id); await set({ vault: state.vault }); renderVault() })
    top.append(dot, when, del)
    var t = document.createElement('div'); t.className = 'txt'; t.textContent = x.text
    var seal = document.createElement('span'); seal.className = 'seal'; seal.textContent = x.sha256 ? 'SHA-256 ' + x.sha256.slice(0, 8) : 'Not sealed'
    li.append(top, t, seal); ul.append(li)
    CaelaraVault.verify(x).then(function (ok) {
      if (ok === true) { seal.className = 'seal ok'; seal.textContent = 'SHA-256 ' + x.sha256.slice(0, 8) + ' · Verified' }
      else if (ok === false) { seal.className = 'seal bad'; seal.textContent = 'SHA-256 mismatch · changed outside Caelara Shield' }
    })
  })
}
function showResult(r) {
  $('result').hidden = false
  var ul = $('findings'); ul.textContent = ''
  ;(r.findings.length ? r.findings : [{ detail: 'No known risky pattern found.' }]).slice(0, 8).forEach(function (f) { var li = document.createElement('li'); li.textContent = f.detail || f.id; ul.append(li) })
  $('clean').textContent = r.redacted || ''
  $('copy').className = 'chip'; $('copy').textContent = 'Copy Clean Text'
  if (r.receipt) { $('receipt').hidden = false; $('receipt').textContent = 'Live check · SHA-256 audit receipt ' + r.receipt.slice(0, 16) + '…' } else $('receipt').hidden = true
}
function download(name, text, type) {
  var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: type })); a.download = name; a.click()
  setTimeout(function () { URL.revokeObjectURL(a.href) }, 1000)
}

async function init() {
  var st = await get(['meter', 'vault', 'caelaraKey'])
  state.meter = st.meter || CaelaraMeter.fresh(Date.now()); state.key = st.caelaraKey || ''
  state.vault = await CaelaraVault.sealAll(st.vault || [])
  if (!st.meter) await set({ meter: state.meter })
  if ((st.vault || []).some(function (x) { return !x.sha256 })) await set({ vault: state.vault })
  try {
    var tabs = await new Promise(function (res) { api.tabs.query({ active: true, currentWindow: true }, res) })
    state.tab = tabs && tabs[0]
    if (state.tab) {
      $('ctx').textContent = (state.tab.title || '') + (state.tab.url ? ' · ' + state.tab.url : '')
      if (api.scripting && /^https?:/.test(state.tab.url || '')) {
        var out = await api.scripting.executeScript({ target: { tabId: state.tab.id }, func: function () { return String(getSelection() || '') } })
        var sel = out && out[0] && out[0].result
        $('note').value = sel || state.tab.url || ''
      }
    }
  } catch (e) { /* no tab access: the person can paste text */ }
  renderPill(); renderVault()
}

$('screen').addEventListener('click', async function () {
  var text = $('note').value
  if (state.busy) return
  if (!text.trim()) { setStatus(null, 'Select or paste something to screen first.'); $('note').focus(); return }
  var used = CaelaraMeter.consume(state.meter, Date.now(), !!state.key)
  if (!used.ok) { renderPill(); setStatus(null, 'The 3 free checks are used. Pay as you go from $1 (no subscription) at caelaralabs.com/pass, then paste your key under Live check.'); return }
  state.busy = true
  var btn = $('screen'); btn.dataset.state = 'screening'; setStatus(null, 'Screening on this device…')
  state.meter = used.state; await set({ meter: state.meter })
  var started = Date.now()
  var r = CaelaraEngine.screenLocal(text)
  if ($('live').checked && state.key) {
    var live = await CaelaraLive.screenLive(text, state.key)
    if (live.ok) r = { verdict: CaelaraLive.worst(r.verdict, live.verdict), findings: r.findings.concat(live.findings), redacted: live.redacted || r.redacted, receipt: live.receipt, engine: 'live' }
  }
  await wait(Math.max(0, MIN_SCREEN_MS - (Date.now() - started)))
  var added = CaelaraVault.add(state.vault, { result: r, source: 'popup', url: state.tab && state.tab.url, title: state.tab && state.tab.title })
  added.items[0] = await CaelaraVault.seal(added.item)
  state.vault = added.items; await set({ vault: state.vault })
  state.last = r; btn.dataset.state = r.verdict; setStatus(r.verdict); showResult(r); renderPill(); renderVault()
  state.busy = false
})
$('copy').addEventListener('click', function () {
  if (!state.last || !navigator.clipboard) return
  navigator.clipboard.writeText(state.last.redacted || '').then(function () { $('copy').className = 'chip done'; $('copy').textContent = 'Copied' })
})
$('q').addEventListener('input', renderVault)
$('md').addEventListener('click', function () { download('screened-thoughts.md', CaelaraVault.toMarkdown(state.vault), 'text/markdown') })
$('json').addEventListener('click', function () { download('screened-thoughts.json', CaelaraVault.toJson(state.vault), 'application/json') })
$('savekey').addEventListener('click', async function () {
  var k = $('key').value.trim()
  if (k && !/^ck_(trial|live|pass|edge)_[A-Za-z0-9_-]{8,}$/.test(k)) { $('key').value = ''; $('key').placeholder = 'That does not look like a Caelara key'; return }
  state.key = k; await set({ caelaraKey: k }); $('key').value = ''; $('key').placeholder = k ? 'Key saved on this device' : 'Key removed'; renderPill()
})
init()
