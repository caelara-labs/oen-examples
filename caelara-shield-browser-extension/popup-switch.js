/* The popup's 1-Tap dial, matching https://app.caelaralabs.com: a brushed-metal ON / OFF dial that stays in view in both
   states, a sage detent ring while on, SHIELD ACTIVE / STANDBY under it (Protected / Paused), the three protection chips and
   one Protect This Device button. The state is signed by the service worker (lib/guard.js); this page only asks it to change,
   and only from a real click. The service worker keeps the toolbar icon and badge in step with the state.
   Top bar: STANDBY while off; while on, the compact SHIELD ACTIVE chip. Clicking the chip opens a small popover anchored under
   it with "Turn Shield off" (one real click), "Hide" and "Manage or remove extension" (lib/manage.js); Escape or a click
   outside closes it. Hide keeps Shield on, stores indicatorHidden in chrome.storage and shows "Shield is on · browser bar
   only" with "Show pill"; the service worker docks the pill into the toolbar (a 2-second ON badge) and its green browser
   light stays the persistent ON signal. Opening the popup marks the last alert as seen. Turning Shield off clears the hidden
   flag (here and in the service worker), so the next ON shows the chip again. */
;(function () {
  var api = globalThis.browser || globalThis.chrome
  var $ = function (id) { return document.getElementById(id) }
  var btn = $('ck-switch'), label = $('ck-label'), line = $('ck-readout'), status = $('ck-status'), word = $('ck-word')
  var chip = $('ck-chip'), standby = $('ck-standby'), pop = $('ck-pop'), protect = $('ck-protect')
  var off = $('ck-off'), manage = $('ck-manage'), hide = $('ck-hide')
  var hiddenRow = $('ck-hidden'), show = $('ck-show'), live = $('ck-live')
  var OTHER_DEVICES = 'https://app.caelaralabs.com/#ck-devices'
  var isOn = false, isHidden = false
  function say(t) { if (live) live.textContent = t }
  function openPop() { pop.hidden = false; chip.setAttribute('aria-expanded', 'true'); chip.classList.toggle('is-open', true); off.focus() }
  function closePop(refocus) {
    if (pop.hidden) return
    pop.hidden = true; chip.setAttribute('aria-expanded', 'false'); chip.classList.toggle('is-open', false)
    if (refocus && !chip.hidden) chip.focus()
  }
  function paint(on) {
    isOn = !!on
    if (!isOn && isHidden) { isHidden = false; api.storage.local.set({ indicatorHidden: false }) }
    btn.setAttribute('aria-checked', String(isOn))
    label.textContent = isOn ? 'ON' : 'OFF'
    status.textContent = isOn ? 'SHIELD ACTIVE' : 'STANDBY'
    word.textContent = isOn ? 'Protected' : 'Paused'
    document.body.classList.toggle('on', isOn)
    document.body.classList.toggle('shield-on', isOn)
    standby.hidden = isOn
    chip.hidden = !isOn || isHidden
    hiddenRow.hidden = !isOn || !isHidden
    protect.textContent = isOn ? 'Protect Another Device' : 'Protect This Device'
    if (chip.hidden) closePop(false)
  }
  function readout() {
    api.storage.local.get(['intercepts', 'lastIntercept', 'rulepack', 'shieldState', 'lastHeard'], function (v) {
      var on = !(v.shieldState && v.shieldState.on === false)
      if (!on) { line.textContent = 'Turn ON to screen links, pages and actions before they run.'; line.className = 'ck-readout mono'; return }
      var last = v.lastIntercept
      if (last && Date.now() - last.at < 24 * 3600e3) {
        // A fresh interception since the last look: the double pulse, if a click has unlocked audio in this popup.
        if (last.at > (v.lastHeard || 0) && globalThis.CaelaraSound && globalThis.CaelaraSound.alert()) api.storage.local.set({ lastHeard: last.at })
        var what = (last.codes || [])[0] === 'hidden_agent_injection' ? 'NEUTRALIZED · HIDDEN AGENT TEXT REMOVED' : 'INTERCEPTED · ' + String((last.codes || [])[0] || 'risky page').replace(/_/g, ' ').toUpperCase()
        line.textContent = what + (typeof last.ms === 'number' ? ' (' + last.ms + ' ms LOCAL)' : '') + ' · ' + (v.intercepts || 0) + ' total'
        line.className = 'ck-readout mono ' + ((last.codes || [])[0] === 'hidden_agent_injection' ? 'warn' : 'bad')
      } else {
        line.textContent = 'Silent on safe pages. ' + (v.rulepack && v.rulepack.ok ? 'Rulepack ' + v.rulepack.version + ' verified.' : 'Rulepack check pending.')
        line.className = 'ck-readout mono ok'
      }
    })
  }
  /** One real click turns Shield on or off; the service worker answers with the signed state. */
  function setShield(next, ev) {
    var sound = globalThis.CaelaraSound
    if (sound) { if (next) sound.on(ev); else sound.off(ev) }
    btn.classList.toggle('press', false); void btn.offsetWidth; btn.classList.toggle('press', true)
    api.runtime.sendMessage({ type: 'shield:set', on: next }, function (r) {
      var on = !!(r && r.on)
      paint(on); readout()
      say(on ? 'Shield is on.' : 'Shield is off.')
    })
  }
  // The popup shows the last interception, so the toolbar's red alert light returns to green.
  api.storage.local.set({ alertSeenAt: Date.now() })
  api.storage.local.get(['indicatorHidden'], function (v) {
    isHidden = !!(v && v.indicatorHidden)
    api.runtime.sendMessage({ type: 'shield:state' }, function (s) { var on = !s || s.on; paint(on); readout() })
  })
  btn.addEventListener('click', function (ev) {
    if (!ev.isTrusted) return
    setShield(btn.getAttribute('aria-checked') !== 'true', ev)
  })
  // Protect This Device turns Shield on here; once on, it opens the setup for your other devices.
  protect.addEventListener('click', function (ev) {
    if (!ev.isTrusted) return
    if (!isOn) setShield(true, ev)
    else if (api.tabs && api.tabs.create) api.tabs.create({ url: OTHER_DEVICES })
  })
  // The labelled way out: one real click turns Shield off; the dial shows OFF.
  off.addEventListener('click', function (ev) {
    if (globalThis.CaelaraManage) globalThis.CaelaraManage.pause(ev, function (r) { paint(!!(r && r.on)); readout(); say('Shield is off.'); btn.focus() })
  })
  manage.addEventListener('click', function (ev) { if (globalThis.CaelaraManage) globalThis.CaelaraManage.manage(ev) })
  chip.addEventListener('click', function () { if (pop.hidden) openPop(); else closePop(true) })
  // Hide: the chip goes away, Shield stays on (no state change is sent), the choice is remembered.
  hide.addEventListener('click', function () {
    isHidden = true; api.storage.local.set({ indicatorHidden: true })
    api.runtime.sendMessage({ type: 'shield:docked' }, function () {})
    paint(isOn); show.focus()
    say('Pill hidden. Shield stays on in the browser bar.')
  })
  show.addEventListener('click', function () {
    isHidden = false; api.storage.local.set({ indicatorHidden: false })
    paint(isOn); chip.focus()
    say('Shield is on. Pill shown.')
  })
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !pop.hidden) { e.preventDefault(); closePop(true) } })
  document.addEventListener('pointerdown', function (e) { if (!pop.hidden && !pop.contains(e.target) && !chip.contains(e.target)) closePop(false) })
})()
