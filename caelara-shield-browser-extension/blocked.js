/* The notice shown in place of an intercepted page: what was caught, how long the check took, and a way back.
   Also the ways out: Pause Shield (one real click, signed by the service worker), Manage extension and Remove extension. */
;(function () {
  var LABEL = { login_over_http: 'a sign-in page over an unencrypted connection', userinfo_deception: 'an address that hides its real destination', ip_host: 'a raw IP address instead of a named site', mixed_script_host: 'a name that mixes alphabets to imitate another', known_threat_domain: 'a domain on the published threat list', non_web_scheme: 'a non-web address scheme' }
  var d = {}
  try { d = JSON.parse(decodeURIComponent(location.hash.slice(1))) } catch (e) { d = { c: [location.hash.slice(1)] } }
  var codes = d.c || []
  var said = codes.map(function (c) { return /^lookalike_/.test(c) ? 'an imitation of ' + c.slice(10) : LABEL[c] || c.replace(/_/g, ' ') })
  document.getElementById('why').textContent = 'INTERCEPTED · ' + (said[0] || 'a risky address').toUpperCase() + (typeof d.ms === 'number' ? ' (' + d.ms + ' ms LOCAL)' : '')
  document.getElementById('addr').textContent = d.u || ''
  document.getElementById('back').addEventListener('click', function () { history.length > 2 ? history.go(-2) : window.close() })
  var go = document.getElementById('proceed')
  if (!d.u) go.hidden = true
  go.addEventListener('click', function () { if (d.u) location.href = d.u })
  var M = globalThis.CaelaraManage, pause = document.getElementById('pause'), msg = document.getElementById('pause-msg')
  // Shown only as the top page of a tab: a framed copy cannot be used to trick a click.
  if (window.top !== window) pause.disabled = true
  pause.addEventListener('click', function (ev) {
    if (window.top !== window) return
    M.pause(ev, function (r) {
      if (r && r.on === false) { pause.disabled = true; msg.textContent = 'Shield is off. Links and pages are not screened until you turn it back on.' }
      else msg.textContent = 'Shield is still on. Try again from the Caelara Shield button in the toolbar.'
    })
  })
  document.getElementById('manage').addEventListener('click', function (ev) { M.manage(ev) })
  document.getElementById('remove').addEventListener('click', function (ev) { M.remove(ev) })
})()
